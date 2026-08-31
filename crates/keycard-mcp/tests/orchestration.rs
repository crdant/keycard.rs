use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use keycard::{
    AccessContext, AccessToken, ApplicationCredential, ClientAuthentication, ClientSecret,
    CredentialContext, CredentialError, Error, HttpRequest, HttpResponse, HttpTransport, Result,
    SecretString, StatusCode, Url, ACCESS_TOKEN_TYPE, SUBSTITUTE_USER_TOKEN_TYPE,
    TOKEN_EXCHANGE_GRANT,
};
use keycard_http::{protected_resource_metadata_url, AuthContext};
use keycard_mcp::{AuthProvider, Grant, MetadataBuilder, ProviderErrorKind};

#[derive(Clone, Default)]
struct ScriptedTransport {
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    token_number: Arc<Mutex<usize>>,
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    url: Url,
    authorization: Option<String>,
    form: HashMap<String, String>,
}

#[async_trait]
impl HttpTransport for ScriptedTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
        let form: HashMap<String, String> = url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect();
        self.requests.lock().unwrap().push(RecordedRequest {
            method: request.method.to_string(),
            url: request.url.clone(),
            authorization: request
                .headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            form: form.clone(),
        });

        let body = if request.method == keycard::Method::GET {
            let issuer = format!(
                "{}://{}",
                request.url.scheme(),
                request.url.host_str().unwrap()
            );
            format!(r#"{{"issuer":"{issuer}","token_endpoint":"{issuer}/token"}}"#)
        } else if form.get("resource").is_some_and(|value| value == "denied") {
            return Ok(response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_target","error_description":"resource is unavailable","private":"do-not-leak"}"#,
            ));
        } else if form
            .get("resource")
            .is_some_and(|value| value == "opaque-failure")
        {
            return Ok(response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "secret OAuth body and bearer material",
            ));
        } else {
            let mut number = self.token_number.lock().unwrap();
            *number += 1;
            format!(r#"{{"access_token":"delegated-{number}"}}"#)
        };
        Ok(response(StatusCode::OK, &body))
    }
}

fn response(status: StatusCode, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: Default::default(),
        body: body.as_bytes().to_vec(),
    }
}

fn token(issuer: &str) -> AccessToken {
    AccessToken {
        token: SecretString::new("inbound-bearer-secret"),
        issuer: issuer.to_owned(),
        subject: "subject".into(),
        audiences: vec!["mcp".into()],
        client_id: "client".into(),
        scopes: vec!["inbound".into()],
        expires_at: 2_000_000_000,
        resource: Some("mcp".into()),
    }
}

fn provider(transport: &ScriptedTransport) -> AuthProvider {
    AuthProvider::builder()
        .issuer("https://one.example/")
        .transport(transport.clone())
        .build()
        .unwrap()
}

fn post_requests(transport: &ScriptedTransport) -> Vec<RecordedRequest> {
    transport
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.method == "POST")
        .cloned()
        .collect()
}

#[tokio::test]
async fn bare_exchange_is_sequential_applies_scope_selection_and_preserves_partial_success() {
    let transport = ScriptedTransport::default();
    let context = provider(&transport)
        .exchange_token(
            &token("https://one.example"),
            &Grant::for_resources(["first", "denied", "last"])
                .scopes(["default:read", "default:write"])
                .scopes_for("denied", ["denied:read"])
                .scopes_for("last", Vec::<String>::new()),
        )
        .await;

    assert_eq!(
        context.successful_resources().collect::<Vec<_>>(),
        ["first", "last"]
    );
    assert_eq!(context.failed_resources().collect::<Vec<_>>(), ["denied"]);
    let denied = context.resource_error("denied").unwrap();
    assert_eq!(denied.code.as_deref(), Some("invalid_target"));
    assert_eq!(
        denied.description.as_deref(),
        Some("resource is unavailable")
    );
    assert!(denied.raw_error.is_none());

    let requests = post_requests(&transport);
    assert_eq!(
        requests
            .iter()
            .map(|request| request.form["resource"].as_str())
            .collect::<Vec<_>>(),
        ["first", "denied", "last"]
    );
    assert_eq!(requests[0].form["scope"], "default:read default:write");
    assert_eq!(requests[1].form["scope"], "denied:read");
    assert!(!requests[2].form.contains_key("scope"));
    for request in requests {
        assert_eq!(request.form["grant_type"], TOKEN_EXCHANGE_GRANT);
        assert_eq!(request.form["subject_token"], "inbound-bearer-secret");
        assert_eq!(request.form["subject_token_type"], ACCESS_TOKEN_TYPE);
        assert!(request.authorization.is_none());
    }
}

#[tokio::test]
async fn credential_issuers_route_requests_and_discovery_is_cached_per_issuer() {
    let transport = ScriptedTransport::default();
    let credential = ClientSecret::multi_zone([
        (
            Url::parse("https://one.example/").unwrap(),
            "one-client".into(),
            SecretString::new("one-secret"),
        ),
        (
            Url::parse("https://two.example").unwrap(),
            "two-client".into(),
            SecretString::new("two-secret"),
        ),
    ])
    .unwrap();
    let provider = AuthProvider::builder()
        .credential(credential)
        .transport(transport.clone())
        .build()
        .unwrap();

    for issuer in [
        "https://one.example",
        "https://one.example/",
        "https://two.example",
    ] {
        let context = provider
            .exchange_token(&token(issuer), &Grant::for_resource("api"))
            .await;
        assert!(!context.has_errors());
    }

    let requests = transport.requests.lock().unwrap();
    let discoveries = requests
        .iter()
        .filter(|request| request.method == "GET")
        .collect::<Vec<_>>();
    assert_eq!(discoveries.len(), 2);
    assert_eq!(discoveries[0].url.host_str(), Some("one.example"));
    assert_eq!(discoveries[1].url.host_str(), Some("two.example"));
    let posts = requests
        .iter()
        .filter(|request| request.method == "POST")
        .collect::<Vec<_>>();
    assert_eq!(posts.len(), 3);
    assert!(posts[0]
        .authorization
        .as_deref()
        .unwrap()
        .starts_with("Basic "));
    assert_eq!(posts[2].url.host_str(), Some("two.example"));
}

#[tokio::test]
async fn unknown_or_invalid_verified_issuer_is_a_global_failure_without_io() {
    let transport = ScriptedTransport::default();
    let provider = provider(&transport);
    for (issuer, code) in [
        ("https://unknown.example", "unknown_issuer"),
        ("not a URL", "invalid_issuer"),
    ] {
        let context = provider
            .exchange_token(&token(issuer), &Grant::for_resource("api"))
            .await;
        assert!(context.has_error());
        assert_eq!(context.error().unwrap().code.as_deref(), Some(code));
    }
    assert!(transport.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn stacked_grants_reuse_auth_context_and_later_resource_result_wins() {
    let transport = ScriptedTransport::default();
    let provider = provider(&transport);
    let auth = AuthContext {
        access_token: token("https://one.example"),
    };
    let mut context = AccessContext::new();
    provider
        .exchange_into(
            &auth,
            &Grant::for_resources(["one", "shared"]),
            &mut context,
        )
        .await;
    let first_shared = context
        .access("shared")
        .unwrap()
        .access_token
        .expose_secret()
        .to_owned();
    provider
        .exchange_into(
            &auth,
            &Grant::for_resources(["two", "shared"]),
            &mut context,
        )
        .await;

    assert_eq!(
        context.successful_resources().collect::<Vec<_>>(),
        ["one", "shared", "two"]
    );
    assert_ne!(
        context
            .access("shared")
            .unwrap()
            .access_token
            .expose_secret(),
        first_shared
    );
}

#[tokio::test]
async fn impersonation_takes_precedence_over_the_inbound_subject_token() {
    let transport = ScriptedTransport::default();
    provider(&transport)
        .exchange_token(
            &token("https://one.example"),
            &Grant::for_resource("api")
                .scope("read")
                .impersonate("verified-user-123"),
        )
        .await;

    let request = post_requests(&transport).pop().unwrap();
    assert_eq!(
        request.form["subject_token_type"],
        SUBSTITUTE_USER_TOKEN_TYPE
    );
    assert_ne!(request.form["subject_token"], "inbound-bearer-secret");
    let payload = request.form["subject_token"].split('.').nth(1).unwrap();
    let decoded = base64_url_decode(payload);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&decoded).unwrap()["sub"],
        "verified-user-123"
    );
    assert_eq!(request.form["scope"], "read");
}

fn base64_url_decode(value: &str) -> Vec<u8> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.decode(value).unwrap()
}

#[derive(Debug)]
struct FailingCredential;

#[async_trait]
impl ApplicationCredential for FailingCredential {
    async fn prepare(&self, _: CredentialContext<'_>) -> Result<ClientAuthentication> {
        Err(Error::Credential(CredentialError::Storage(
            "internal transport and assertion secret".into(),
        )))
    }
}

#[tokio::test]
async fn credential_and_http_bodies_are_redacted_and_each_resource_continues() {
    let transport = ScriptedTransport::default();
    let credential_provider = AuthProvider::builder()
        .issuer("https://one.example")
        .credential(FailingCredential)
        .transport(transport.clone())
        .build()
        .unwrap();
    let context = credential_provider
        .exchange_token(
            &token("https://one.example"),
            &Grant::for_resources(["first", "second"]),
        )
        .await;
    assert_eq!(context.failed_resources().count(), 2);
    for (_, detail) in context.resource_errors() {
        let rendered = format!("{detail:?}");
        assert_eq!(detail.code.as_deref(), Some("credential_error"));
        assert!(!rendered.contains("assertion secret"));
        assert!(detail.raw_error.is_none());
    }

    let transport = ScriptedTransport::default();
    let context = provider(&transport)
        .exchange_token(
            &token("https://one.example"),
            &Grant::for_resources(["opaque-failure", "success"]),
        )
        .await;
    let error = context.resource_error("opaque-failure").unwrap();
    assert_eq!(error.code.as_deref(), Some("http_error"));
    assert!(!format!("{error:?}").contains("secret OAuth body"));
    assert!(context.access("success").is_ok());
}

#[test]
fn provider_configuration_and_debug_are_typed_and_secret_safe() {
    let missing = AuthProvider::builder().build().unwrap_err();
    assert_eq!(missing.kind(), ProviderErrorKind::MissingIssuer);
    let invalid = AuthProvider::builder()
        .issuer("https://user:password@issuer.example/path?secret=bearer")
        .build()
        .unwrap_err();
    assert_eq!(invalid.kind(), ProviderErrorKind::InvalidIssuer);
    assert!(!format!("{invalid:?} {invalid}").contains("password"));
    assert!(!format!("{invalid:?} {invalid}").contains("bearer"));

    let provider = AuthProvider::builder()
        .issuer("https://issuer.example")
        .credential(ClientSecret::new("client", "client-secret"))
        .build()
        .unwrap();
    let debug = format!("{provider:?}");
    assert!(debug.contains("issuer.example"));
    assert!(!debug.contains("client-secret"));
}

#[test]
fn metadata_builder_reuses_rfc9728_types_and_path_aware_helper() {
    let resource = Url::parse("https://mcp.example/team/tools?ignored=true").unwrap();
    let issuer = Url::parse("https://issuer.example").unwrap();
    let metadata = MetadataBuilder::new(resource.clone())
        .authorization_server(issuer.clone())
        .scopes(["tools:read", "tools:write"])
        .resource_name("Team MCP")
        .documentation(Url::parse("https://docs.example/mcp").unwrap())
        .jwks_uri(Url::parse("https://mcp.example/.well-known/jwks.json").unwrap())
        .build();

    assert_eq!(metadata.resource, resource);
    assert_eq!(metadata.authorization_servers, [issuer]);
    assert_eq!(metadata.bearer_methods_supported, ["header"]);
    assert_eq!(metadata.resource_name.as_deref(), Some("Team MCP"));
    assert_eq!(
        protected_resource_metadata_url(&metadata.resource).as_str(),
        "https://mcp.example/.well-known/oauth-protected-resource/team/tools"
    );
}

#[tokio::test]
async fn concurrent_cold_exchanges_share_one_lazy_client_and_discovery() {
    let transport = ScriptedTransport::default();
    let provider = provider(&transport);
    let token = token("https://one.example");
    let grant = Grant::for_resource("api");
    let (first, second) = tokio::join!(
        provider.exchange_token(&token, &grant),
        provider.exchange_token(&token, &grant)
    );
    assert!(!first.has_errors());
    assert!(!second.has_errors());
    let requests = transport.requests.lock().unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.method == "GET")
            .count(),
        1
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.method == "POST")
            .count(),
        2
    );
}

impl fmt::Debug for ScriptedTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScriptedTransport")
    }
}
