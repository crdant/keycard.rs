use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use keycard::{
    ApplicationCredential, Client, ClientAuthentication, ConfigurationErrorKind, CredentialContext,
    Error, HeaderMap, HttpRequest, HttpResponse, HttpTransport, Result, SecretString, StatusCode,
    Url,
};

#[derive(Clone)]
struct RecordingTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
    responses: Arc<Mutex<VecDeque<HttpResponse>>>,
}

impl RecordingTransport {
    fn responding(status: StatusCode, body: &'static [u8]) -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            responses: Arc::new(Mutex::new(VecDeque::from([HttpResponse {
                status,
                headers: HeaderMap::new(),
                body: body.to_vec(),
            }]))),
        }
    }

    fn take_request(&self) -> HttpRequest {
        self.requests.lock().unwrap().remove(0)
    }

    fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

#[async_trait]
impl HttpTransport for RecordingTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
        self.requests.lock().unwrap().push(request);
        Ok(self.responses.lock().unwrap().pop_front().unwrap())
    }
}

fn client(transport: RecordingTransport) -> keycard::ClientBuilder {
    Client::builder("https://issuer.example")
        .token_endpoint(Url::parse("https://issuer.example/token").unwrap())
        .transport(transport)
}

fn form(request: &HttpRequest) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(&request.body)
        .into_owned()
        .collect()
}

#[tokio::test]
async fn confidential_client_sends_refresh_fields_with_basic_authentication() {
    let transport = RecordingTransport::responding(
        StatusCode::OK,
        br#"{"access_token":"new-access","refresh_token":"rotated-refresh"}"#,
    );
    let client = client(transport.clone())
        .basic_auth("confidential-client", "client-secret")
        .build()
        .unwrap();

    let token = client
        .refresh_token(SecretString::new("original-refresh"))
        .resource("https://api.example")
        .scopes(["read", "write"])
        .send()
        .await
        .unwrap();

    assert_eq!(token.access_token, "new-access");
    assert_eq!(token.refresh_token.unwrap(), "rotated-refresh");
    let request = transport.take_request();
    assert_eq!(request.method, keycard::Method::POST);
    assert_eq!(request.url.as_str(), "https://issuer.example/token");
    assert_eq!(
        request.headers["authorization"],
        "Basic Y29uZmlkZW50aWFsLWNsaWVudDpjbGllbnQtc2VjcmV0"
    );
    assert_eq!(
        form(&request),
        BTreeMap::from([
            ("grant_type".into(), "refresh_token".into()),
            ("refresh_token".into(), "original-refresh".into()),
            ("resource".into(), "https://api.example".into()),
            ("scope".into(), "read write".into()),
        ])
    );
}

#[tokio::test]
async fn public_client_sends_client_id_without_authorization() {
    let transport =
        RecordingTransport::responding(StatusCode::OK, br#"{"access_token":"public-access"}"#);
    let client = client(transport.clone()).build().unwrap();

    client
        .refresh_token("public-refresh")
        .client_id("public-client")
        .scope("openid")
        .send()
        .await
        .unwrap();

    let request = transport.take_request();
    assert!(request.headers.get("authorization").is_none());
    assert_eq!(
        form(&request),
        BTreeMap::from([
            ("client_id".into(), "public-client".into()),
            ("grant_type".into(), "refresh_token".into()),
            ("refresh_token".into(), "public-refresh".into()),
            ("scope".into(), "openid".into()),
        ])
    );
}

type CapturedContext = (String, Option<String>);

struct AssertionCredential {
    contexts: Arc<Mutex<Vec<CapturedContext>>>,
}

#[async_trait]
impl ApplicationCredential for AssertionCredential {
    async fn prepare(&self, context: CredentialContext<'_>) -> Result<ClientAuthentication> {
        self.contexts.lock().unwrap().push((
            context.grant_type.to_owned(),
            context.resource.map(str::to_owned),
        ));
        assert!(context.subject_token.is_none());
        Ok(ClientAuthentication::Assertion {
            client_id: Some("credential-client".into()),
            assertion: SecretString::new("signed-assertion"),
            assertion_type: "urn:example:assertion-type".into(),
        })
    }
}

#[tokio::test]
async fn application_credential_authenticates_the_refresh_request() {
    let transport =
        RecordingTransport::responding(StatusCode::OK, br#"{"access_token":"credential-access"}"#);
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let client = client(transport.clone())
        .credential(AssertionCredential {
            contexts: contexts.clone(),
        })
        .build()
        .unwrap();

    client
        .refresh_token("credential-refresh")
        .resource("https://resource.example")
        .send()
        .await
        .unwrap();

    assert_eq!(
        *contexts.lock().unwrap(),
        [(
            "refresh_token".into(),
            Some("https://resource.example".into())
        )]
    );
    let request = transport.take_request();
    let form = form(&request);
    assert_eq!(form["client_id"], "credential-client");
    assert_eq!(form["client_assertion"], "signed-assertion");
    assert_eq!(form["client_assertion_type"], "urn:example:assertion-type");
}

#[tokio::test]
async fn oauth_failure_is_typed_and_does_not_expose_refresh_token() {
    let transport = RecordingTransport::responding(
        StatusCode::BAD_REQUEST,
        br#"{"error":"invalid_grant","error_description":"refresh token expired"}"#,
    );
    let client = client(transport.clone())
        .basic_auth("client", "secret")
        .build()
        .unwrap();

    let error = client
        .refresh_token(SecretString::new("do-not-expose-this-refresh-token"))
        .send()
        .await
        .unwrap_err();

    let oauth = error.as_oauth().unwrap();
    assert_eq!(oauth.status, StatusCode::BAD_REQUEST);
    assert_eq!(oauth.code, "invalid_grant");
    assert_eq!(oauth.description.as_deref(), Some("refresh token expired"));
    assert!(!format!("{error:?}").contains("do-not-expose-this-refresh-token"));
}

#[tokio::test]
async fn unauthenticated_refresh_fails_before_transport() {
    let transport = RecordingTransport::responding(
        StatusCode::OK,
        br#"{"access_token":"must-not-be-returned"}"#,
    );
    let client = client(transport.clone()).build().unwrap();

    assert!(matches!(
        client.refresh_token("refresh").send().await,
        Err(Error::Configuration(error))
            if error.kind() == ConfigurationErrorKind::MissingRequiredValue
                && error.message().contains("client_id")
    ));
    assert_eq!(transport.request_count(), 0);
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_client_has_refresh_token_parity() {
    let transport =
        RecordingTransport::responding(StatusCode::OK, br#"{"access_token":"blocking-access"}"#);
    let client = keycard::blocking::Client::builder("https://issuer.example")
        .token_endpoint(Url::parse("https://issuer.example/token").unwrap())
        .transport(transport.clone())
        .build()
        .unwrap();

    let token = client
        .refresh_token(SecretString::new("blocking-refresh"))
        .client_id("blocking-public-client")
        .resource("https://api.example")
        .scopes(["one", "two"])
        .send()
        .unwrap();

    assert_eq!(token.access_token, "blocking-access");
    assert_eq!(
        form(&transport.take_request()),
        BTreeMap::from([
            ("client_id".into(), "blocking-public-client".into()),
            ("grant_type".into(), "refresh_token".into()),
            ("refresh_token".into(), "blocking-refresh".into()),
            ("resource".into(), "https://api.example".into()),
            ("scope".into(), "one two".into()),
        ])
    );
}
