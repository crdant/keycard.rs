use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use http::{
    header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE},
    HeaderMap, HeaderValue, StatusCode,
};
use keycard::{AccessToken, SecretString, Url};
use keycard_http::{
    protected_resource_metadata_url, AuthenticationErrorKind, BearerAuthenticator,
    BearerTokenVerifier, ProtectedResourceMetadata, VerificationError,
};

#[derive(Clone)]
struct MockVerifier {
    calls: Arc<Mutex<Vec<String>>>,
    result: Result<AccessToken, VerificationError>,
}

#[async_trait]
impl BearerTokenVerifier for MockVerifier {
    async fn verify(&self, token: SecretString) -> Result<AccessToken, VerificationError> {
        self.calls
            .lock()
            .unwrap()
            .push(token.expose_secret().to_owned());
        self.result.clone()
    }
}

fn access_token(scopes: &[&str]) -> AccessToken {
    AccessToken {
        token: SecretString::new("verified-secret"),
        issuer: "https://issuer.example".into(),
        subject: "user-123".into(),
        audiences: vec!["https://api.example".into()],
        client_id: "client-123".into(),
        scopes: scopes.iter().map(|scope| (*scope).into()).collect(),
        expires_at: 2_000_000_000,
        resource: Some("https://api.example".into()),
    }
}

fn verifier(result: Result<AccessToken, VerificationError>) -> MockVerifier {
    MockVerifier {
        calls: Arc::new(Mutex::new(Vec::new())),
        result,
    }
}

fn headers(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
    headers
}

fn resource() -> Url {
    Url::parse("https://api.example/mcp/tools?ignored=true#fragment").unwrap()
}

async fn error_for(
    header: Option<&str>,
    verification: Result<AccessToken, VerificationError>,
) -> keycard_http::AuthenticationError {
    let verifier = verifier(verification);
    let headers = header.map(headers).unwrap_or_default();
    BearerAuthenticator::new(verifier)
        .authenticate(&headers, &resource())
        .await
        .unwrap_err()
}

#[tokio::test]
async fn accepts_rfc6750_grammar_and_invokes_verifier_once() {
    for value in [
        "Bearer abc.DEF_123-~/+==",
        "bearer abc.DEF_123-~/+==",
        "BEARER    abc.DEF_123-~/+==",
    ] {
        let verifier = verifier(Ok(access_token(&["read"])));
        let calls = verifier.calls.clone();
        let context = BearerAuthenticator::new(verifier)
            .authenticate(&headers(value), &resource())
            .await
            .unwrap();
        assert_eq!(context.access_token.subject, "user-123");
        assert_eq!(&*calls.lock().unwrap(), &["abc.DEF_123-~/+=="]);
        assert!(!format!("{context:?}").contains("verified-secret"));
    }
}

#[tokio::test]
async fn rejects_malformed_grammar_without_invoking_verifier() {
    for value in [
        "Bearer",
        "Bearer ",
        "Bearer\ttoken",
        "Bearer token extra",
        "Bearer token,other",
        "Bearer =",
        "Bearer token===x",
    ] {
        let verifier = verifier(Ok(access_token(&[])));
        let calls = verifier.calls.clone();
        let error = BearerAuthenticator::new(verifier)
            .authenticate(&headers(value), &resource())
            .await
            .unwrap_err();
        assert_eq!(
            error.kind(),
            AuthenticationErrorKind::MalformedHeader,
            "{value}"
        );
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(error.into_http_outcome().status, StatusCode::BAD_REQUEST);
    }

    let verifier = verifier(Ok(access_token(&[])));
    let calls = verifier.calls.clone();
    let mut duplicate = headers("Bearer first");
    duplicate.append(AUTHORIZATION, HeaderValue::from_static("Bearer second"));
    let error = BearerAuthenticator::new(verifier)
        .authenticate(&duplicate, &resource())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), AuthenticationErrorKind::MalformedHeader);
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn status_and_challenge_classes_are_safe_and_path_aware() {
    let cases = [
        (
            None,
            Ok(access_token(&[])),
            AuthenticationErrorKind::MissingCredentials,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
        ),
        (
            Some("Basic secret"),
            Ok(access_token(&[])),
            AuthenticationErrorKind::UnsupportedScheme,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
        ),
        (
            Some("Bearer malformed token"),
            Ok(access_token(&[])),
            AuthenticationErrorKind::MalformedHeader,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            Some("Bearer opaque-secret"),
            Err(VerificationError::InvalidToken),
            AuthenticationErrorKind::InvalidToken,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
        ),
        (
            Some("Bearer expired-secret"),
            Err(VerificationError::ExpiredToken),
            AuthenticationErrorKind::ExpiredToken,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
        ),
        (
            Some("Bearer signature-secret"),
            Err(VerificationError::InvalidSignature),
            AuthenticationErrorKind::InvalidSignature,
            StatusCode::UNAUTHORIZED,
            "invalid_token",
        ),
    ];

    for (header, verification, kind, status, code) in cases {
        let error = error_for(header, verification).await;
        assert_eq!(error.kind(), kind);
        let outcome = error.into_http_outcome();
        assert_eq!(outcome.status, status);
        assert_eq!(outcome.headers[CONTENT_TYPE], "application/json");
        let challenge = outcome.headers[WWW_AUTHENTICATE].to_str().unwrap();
        assert!(challenge.starts_with("Bearer "));
        assert!(challenge.contains(&format!("error=\"{code}\"")));
        assert!(challenge.contains(
            "resource_metadata=\"https://api.example/.well-known/oauth-protected-resource/mcp/tools\""
        ));
        let body: serde_json::Value = serde_json::from_slice(&outcome.body).unwrap();
        assert_eq!(body["error"], code);
        let rendered = format!("{outcome:?}");
        assert!(!rendered.contains("opaque-secret"));
        assert!(!rendered.contains("expired-secret"));
        assert!(!rendered.contains("signature-secret"));
        assert!(!rendered.contains("Basic secret"));
    }
}

#[tokio::test]
async fn required_scopes_use_all_of_semantics_and_emit_scope() {
    let authenticator = BearerAuthenticator::new(verifier(Ok(access_token(&["read"]))))
        .required_scopes(["read", "write"]);
    let error = authenticator
        .authenticate(&headers("Bearer token"), &resource())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), AuthenticationErrorKind::InsufficientScope);
    assert_eq!(error.required_scopes(), &["read", "write"]);
    let outcome = error.into_http_outcome();
    assert_eq!(outcome.status, StatusCode::FORBIDDEN);
    assert!(outcome.headers[WWW_AUTHENTICATE]
        .to_str()
        .unwrap()
        .contains("error=\"insufficient_scope\""));
    assert!(outcome.headers[WWW_AUTHENTICATE]
        .to_str()
        .unwrap()
        .contains("scope=\"read write\""));
    let body: serde_json::Value = serde_json::from_slice(&outcome.body).unwrap();
    assert_eq!(body["scope"], "read write");

    BearerAuthenticator::new(verifier(Ok(access_token(&["read", "write", "extra"]))))
        .required_scopes(["read", "write"])
        .authenticate(&headers("Bearer token"), &resource())
        .await
        .unwrap();
}

#[tokio::test]
async fn transient_verifier_failures_are_redacted_503_without_challenge() {
    let error = error_for(
        Some("Bearer top-secret-token"),
        Err(VerificationError::TemporarilyUnavailable),
    )
    .await;
    assert_eq!(
        error.kind(),
        AuthenticationErrorKind::TemporarilyUnavailable
    );
    assert!(!format!("{error:?} {error}").contains("top-secret-token"));
    let outcome = error.into_http_outcome();
    assert_eq!(outcome.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!outcome.headers.contains_key(WWW_AUTHENTICATE));
    let body = String::from_utf8(outcome.body).unwrap();
    assert!(body.contains("temporarily_unavailable"));
    assert!(!body.contains("top-secret-token"));
}

#[test]
fn metadata_url_inserts_normalized_original_path() {
    let cases = [
        (
            "https://api.example",
            "https://api.example/.well-known/oauth-protected-resource",
        ),
        (
            "https://api.example/",
            "https://api.example/.well-known/oauth-protected-resource",
        ),
        (
            "https://api.example/a/b/?q=secret#fragment",
            "https://api.example/.well-known/oauth-protected-resource/a/b",
        ),
        (
            "https://user:password@api.example:8443/a",
            "https://api.example:8443/.well-known/oauth-protected-resource/a",
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(
            protected_resource_metadata_url(&Url::parse(input).unwrap()).as_str(),
            expected
        );
    }
}

#[test]
fn metadata_model_serializes_expected_rfc9728_json_and_response() {
    let mut metadata =
        ProtectedResourceMetadata::new(Url::parse("https://api.example/mcp").unwrap());
    metadata.authorization_servers = vec![Url::parse("https://id.example").unwrap()];
    metadata.scopes_supported = vec!["read".into(), "write".into()];
    metadata.resource_name = Some("Example API".into());
    metadata.jwks_uri = Some(Url::parse("https://api.example/jwks").unwrap());

    let json = serde_json::to_value(&metadata).unwrap();
    assert_eq!(json["resource"], "https://api.example/mcp");
    assert_eq!(json["authorization_servers"][0], "https://id.example/");
    assert_eq!(
        json["bearer_methods_supported"],
        serde_json::json!(["header"])
    );
    assert_eq!(
        json["scopes_supported"],
        serde_json::json!(["read", "write"])
    );
    assert_eq!(json["resource_name"], "Example API");
    assert_eq!(json["jwks_uri"], "https://api.example/jwks");
    assert!(json.get("resource_documentation").is_none());

    let decoded: ProtectedResourceMetadata = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, metadata);
    let response = metadata.http_response().unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.headers[CONTENT_TYPE], "application/json");
    assert_eq!(response.headers[CACHE_CONTROL], "public, max-age=3600");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["resource_name"],
        "Example API"
    );
}
