#[path = "conformance/support.rs"]
mod support;

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use keycard::{
    authorize_url, generate_pkce, AuthorizeRequest, Client, ClientRegistration, Error,
    ProtocolErrorKind, StatusCode, Url, ACCESS_TOKEN_TYPE,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use support::{fixture, FixtureTransport};

const ISSUER: &str = "https://issuer.example";
const TOKEN_ENDPOINT: &str = "https://issuer.example/token";

fn token_client(transport: FixtureTransport) -> Client {
    Client::builder(ISSUER)
        .token_endpoint(Url::parse(TOKEN_ENDPOINT).unwrap())
        .transport(transport)
        .build()
        .unwrap()
}

#[tokio::test]
async fn discovery_uses_rfc8414_path_validates_issuer_and_caches_metadata() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/discovery/success.json"
    )));
    let client = Client::builder("https://issuer.example/tenant/")
        .transport(transport.clone())
        .build()
        .unwrap();

    let first = client.discover().await.unwrap();
    let second = client.discover().await.unwrap();

    assert!(std::ptr::eq(first, second));
    assert_eq!(
        first.token_endpoint.as_ref().unwrap().as_str(),
        TOKEN_ENDPOINT
    );
    assert_eq!(first.extra["custom_metadata"], true);
    assert_eq!(transport.request_count(), 1);
    transport.assert_finished();
}

#[tokio::test]
async fn discovery_rejects_an_issuer_mismatch() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/discovery/issuer_mismatch.json"
    )));
    let client = Client::builder(ISSUER)
        .transport(transport.clone())
        .build()
        .unwrap();

    let error = client.discover().await.unwrap_err();
    assert!(matches!(
        error,
        Error::Protocol(error) if error.kind() == ProtocolErrorKind::IssuerMismatch
    ));
    transport.assert_finished();
}

#[tokio::test]
async fn discovery_rejects_malformed_json() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/discovery/malformed.json"
    )));
    let client = Client::builder(ISSUER)
        .transport(transport.clone())
        .build()
        .unwrap();

    let error = client.discover().await.unwrap_err();
    assert!(matches!(
        error,
        Error::Protocol(error) if error.kind() == ProtocolErrorKind::InvalidResponse
    ));
    transport.assert_finished();
}

#[tokio::test]
async fn client_credentials_conforms_to_the_basic_auth_fixture() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/client_credentials/basic.json"
    )));
    let client = Client::builder(ISSUER)
        .token_endpoint(Url::parse(TOKEN_ENDPOINT).unwrap())
        .basic_auth("client", "secret")
        .transport(transport.clone())
        .build()
        .unwrap();

    let token = client
        .client_credentials()
        .resource("https://api.example")
        .scopes(["read", "write"])
        .send()
        .await
        .unwrap();

    assert_eq!(token.access_token, "issued-token");
    assert_eq!(token.token_type, "Bearer");
    assert_eq!(token.expires_in, Some(300));
    assert_eq!(token.scope, ["read", "write"]);
    assert_eq!(token.extra["extension"], 42);
    transport.assert_finished();
}

#[tokio::test]
async fn token_exchange_conforms_to_rfc8693_fixture() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/token_exchange/rfc8693.json"
    )));
    let client = token_client(transport.clone());

    let token = client
        .exchange("subject-token")
        .audience("example-audience")
        .resource("https://api.example")
        .scopes(["read", "write"])
        .requested_token_type(ACCESS_TOKEN_TYPE)
        .actor_token("actor-token", "urn:example:actor")
        .send()
        .await
        .unwrap();

    assert_eq!(token.access_token, "exchanged-token");
    assert_eq!(token.issued_token_type.as_deref(), Some(ACCESS_TOKEN_TYPE));
    transport.assert_finished();
}

#[tokio::test]
async fn impersonation_conforms_to_the_substitute_user_fixture() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/token_exchange/impersonation.json"
    )));
    let client = token_client(transport.clone());

    let token = client
        .impersonate("person@example.com", "https://api.example")
        .scopes(["profile", "email"])
        .send()
        .await
        .unwrap();

    assert_eq!(token.access_token, "impersonated-token");
    transport.assert_finished();
}

#[tokio::test]
async fn dynamic_registration_conforms_to_rfc7591_fixture() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/registration/dynamic.json"
    )));
    let client = Client::builder(ISSUER)
        .registration_endpoint(Url::parse("https://issuer.example/register").unwrap())
        .initial_access_token("initial-token")
        .transport(transport.clone())
        .build()
        .unwrap();
    let registration = ClientRegistration::new()
        .client_name("Conformance Client")
        .redirect_uri(Url::parse("http://127.0.0.1/callback").unwrap())
        .grant_type("authorization_code")
        .extension("software_statement", "statement");

    let registered = client.register(registration).send().await.unwrap();

    assert_eq!(registered.client_id, "registered-client");
    assert_eq!(
        registered
            .client_secret
            .as_ref()
            .map(|secret| secret.expose_secret()),
        Some("registered-secret")
    );
    assert_eq!(registered.extra["custom_response"], true);
    transport.assert_finished();
}

#[tokio::test]
async fn authorization_code_exchange_conforms_for_a_public_client() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/authorization_code/public.json"
    )));
    let client = token_client(transport.clone());

    let token = client
        .authorization_code(
            "authorization-code",
            "verifier",
            Url::parse("http://127.0.0.1/callback").unwrap(),
        )
        .client_id("public-client")
        .resource("https://api.example")
        .send()
        .await
        .unwrap();

    assert_eq!(token.access_token, "code-token");
    assert_eq!(
        token
            .refresh_token
            .as_ref()
            .map(|secret| secret.expose_secret()),
        Some("refresh-token")
    );
    transport.assert_finished();
}

#[tokio::test]
async fn oauth_error_fields_and_status_are_preserved() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/errors/oauth.json"
    )));
    let client = token_client(transport.clone());

    let error = client.client_credentials().send().await.unwrap_err();
    let oauth = error.as_oauth().expect("expected typed OAuth error");

    assert_eq!(oauth.status, StatusCode::BAD_REQUEST);
    assert_eq!(oauth.code, "invalid_client");
    assert_eq!(oauth.description.as_deref(), Some("credentials rejected"));
    assert_eq!(
        oauth.uri.as_deref(),
        Some("https://issuer.example/errors/invalid-client")
    );
    transport.assert_finished();
}

#[tokio::test]
async fn malformed_successful_token_response_is_a_protocol_error() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/errors/malformed_token.json"
    )));
    let client = token_client(transport.clone());

    let error = client.client_credentials().send().await.unwrap_err();

    assert!(matches!(
        error,
        Error::Protocol(error) if error.kind() == ProtocolErrorKind::MissingRequiredField
    ));
    transport.assert_finished();
}

#[tokio::test]
async fn endpoint_overrides_bypass_discovery() {
    let token_transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/overrides/token.json"
    )));
    let token_client = Client::builder(ISSUER)
        .token_endpoint(Url::parse("https://override.example/oauth/token").unwrap())
        .transport(token_transport.clone())
        .build()
        .unwrap();
    let token = token_client.client_credentials().send().await.unwrap();
    assert_eq!(token.access_token, "override-token");
    token_transport.assert_finished();

    let registration_transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/overrides/registration.json"
    )));
    let registration_client = Client::builder(ISSUER)
        .registration_endpoint(Url::parse("https://override.example/oauth/register").unwrap())
        .transport(registration_transport.clone())
        .build()
        .unwrap();
    let registered = registration_client
        .register(ClientRegistration::new().client_name("Override Client"))
        .send()
        .await
        .unwrap();
    assert_eq!(registered.client_id, "override-client");
    registration_transport.assert_finished();
}

#[derive(Deserialize)]
struct PkceFixture {
    verifier: String,
    challenge: String,
    authorization_endpoint: String,
    query: BTreeMap<String, String>,
}

#[test]
fn pkce_generation_and_authorization_url_conform_to_rfc7636() {
    let expected: PkceFixture =
        serde_json::from_str(include_str!("conformance/fixtures/pkce.json")).unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(expected.verifier.as_bytes())),
        expected.challenge
    );

    let generated = generate_pkce();
    assert!((43..=128).contains(&generated.verifier.expose_secret().len()));
    assert!(generated
        .verifier
        .expose_secret()
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')));
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(
            generated.verifier.expose_secret().as_bytes()
        )),
        generated.challenge
    );

    let request = AuthorizeRequest::new(
        "public-client",
        Url::parse("http://127.0.0.1/callback").unwrap(),
        &expected.challenge,
    )
    .scopes(["openid", "profile"])
    .state("csrf-state")
    .resource("https://api.example");
    let url = authorize_url(
        &Url::parse(&expected.authorization_endpoint).unwrap(),
        &request,
    );
    let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query, expected.query);
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_client_executes_the_same_client_credentials_fixture() {
    let transport = FixtureTransport::new(fixture(include_str!(
        "conformance/fixtures/client_credentials/basic.json"
    )));
    let client = keycard::blocking::Client::builder(ISSUER)
        .token_endpoint(Url::parse(TOKEN_ENDPOINT).unwrap())
        .basic_auth("client", "secret")
        .transport(transport.clone())
        .build()
        .unwrap();

    let token = client
        .client_credentials()
        .resource("https://api.example")
        .scopes(["read", "write"])
        .send()
        .unwrap();

    assert_eq!(token.access_token, "issued-token");
    assert_eq!(token.scope, ["read", "write"]);
    transport.assert_finished();
}
