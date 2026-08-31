use std::{
    convert::Infallible,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::FromRequestParts,
    http::{header, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use keycard::{AccessToken, SecretString, Url};
use keycard_axum::{
    protected_resource_metadata_router, Authenticated, KeycardLayer, MissingAuthContext,
};
use keycard_http::{
    AuthContext, BearerAuthenticator, BearerTokenVerifier, ProtectedResourceMetadata,
    VerificationError,
};
use serde_json::{json, Value};
use tower::{service_fn, Layer, ServiceExt};

const RESOURCE: &str = "https://public.example/api/mcp?deployment=blue";
const METADATA_URL: &str = "https://public.example/.well-known/oauth-protected-resource/api/mcp";

#[derive(Clone)]
struct FixedVerifier {
    result: Result<AccessToken, VerificationError>,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl BearerTokenVerifier for FixedVerifier {
    async fn verify(&self, _token: SecretString) -> Result<AccessToken, VerificationError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }
}

fn access_token(scopes: &[&str]) -> AccessToken {
    AccessToken {
        token: SecretString::new("secret-bearer-token"),
        issuer: "https://issuer.example".to_owned(),
        subject: "alice".to_owned(),
        audiences: vec!["api".to_owned()],
        client_id: "client".to_owned(),
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        expires_at: 4_000_000_000,
        resource: Some(RESOURCE.to_owned()),
    }
}

fn verifier(result: Result<AccessToken, VerificationError>) -> (FixedVerifier, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    (
        FixedVerifier {
            result,
            calls: calls.clone(),
        },
        calls,
    )
}

fn layer(verifier: impl BearerTokenVerifier + 'static) -> KeycardLayer<impl BearerTokenVerifier> {
    KeycardLayer::new(
        BearerAuthenticator::new(verifier),
        Url::parse(RESOURCE).unwrap(),
    )
}

fn authorized_request(uri: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header(header::AUTHORIZATION, "Bearer opaque-token")
        .body(Body::empty())
        .unwrap()
}

async fn body(response: Response) -> Vec<u8> {
    to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

#[tokio::test]
async fn inserts_context_and_typed_extractor_reads_it() {
    let (verifier, calls) = verifier(Ok(access_token(&["read"])));
    let app = Router::new()
        .route(
            "/protected",
            get(|auth: Authenticated| async move { auth.access_token.subject.clone() }),
        )
        .route_layer(layer(verifier));

    let response = app.oneshot(authorized_request("/protected")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body(response).await, b"alice");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn inserts_the_existing_auth_context_extension_before_calling_inner() {
    let (verifier, _) = verifier(Ok(access_token(&["read"])));
    let service = layer(verifier).layer(service_fn(|request: Request<Body>| async move {
        let subject = request
            .extensions()
            .get::<AuthContext>()
            .expect("middleware inserts AuthContext")
            .access_token
            .subject
            .clone();
        Ok::<_, Infallible>(subject.into_response())
    }));

    let response = service
        .oneshot(authorized_request("/protected"))
        .await
        .unwrap();
    assert_eq!(body(response).await, b"alice");
}

#[tokio::test]
async fn preserves_the_application_service_error_type() {
    #[derive(Debug, Eq, PartialEq)]
    struct ApplicationError;

    let (verifier, _) = verifier(Ok(access_token(&["read"])));
    let service = layer(verifier).layer(service_fn(|_: Request<Body>| async {
        Err::<Response, _>(ApplicationError)
    }));

    let error = service
        .oneshot(authorized_request("/protected"))
        .await
        .unwrap_err();
    assert_eq!(error, ApplicationError);
}

#[tokio::test]
async fn extractor_rejects_missing_context_and_preserves_it_for_other_consumers() {
    let app = Router::new().route(
        "/unprotected",
        get(|_auth: Authenticated| async { StatusCode::NO_CONTENT }),
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri("/unprotected")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        body(response).await,
        b"authenticated request context is missing"
    );

    let request = Request::new(());
    let (mut parts, _) = request.into_parts();
    parts.extensions.insert(AuthContext {
        access_token: access_token(&["read"]),
    });
    let extracted = Authenticated::from_request_parts(&mut parts, &())
        .await
        .unwrap();
    assert_eq!(extracted.access_token.subject, "alice");
    assert_eq!(
        parts
            .extensions
            .get::<AuthContext>()
            .unwrap()
            .access_token
            .subject,
        "alice"
    );
}

#[tokio::test]
async fn authentication_denials_preserve_policy_outcomes_and_skip_inner() {
    struct Case {
        name: &'static str,
        authorization: Option<&'static str>,
        result: Result<AccessToken, VerificationError>,
        scopes: &'static [&'static str],
        status: StatusCode,
        code: &'static str,
        description: &'static str,
        scope: Option<&'static str>,
        has_challenge: bool,
        verifier_calls: usize,
    }

    let cases = [
        Case {
            name: "missing",
            authorization: None,
            result: Ok(access_token(&["read"])),
            scopes: &[],
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_token",
            description: "Bearer credentials are required.",
            scope: None,
            has_challenge: true,
            verifier_calls: 0,
        },
        Case {
            name: "malformed",
            authorization: Some("Bearer token with spaces"),
            result: Ok(access_token(&["read"])),
            scopes: &[],
            status: StatusCode::BAD_REQUEST,
            code: "invalid_request",
            description: "The Authorization header is malformed.",
            scope: None,
            has_challenge: true,
            verifier_calls: 0,
        },
        Case {
            name: "invalid",
            authorization: Some("Bearer opaque-token"),
            result: Err(VerificationError::InvalidToken),
            scopes: &[],
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_token",
            description: "The bearer token is invalid or expired.",
            scope: None,
            has_challenge: true,
            verifier_calls: 1,
        },
        Case {
            name: "scope",
            authorization: Some("Bearer opaque-token"),
            result: Ok(access_token(&["read"])),
            scopes: &["write", "admin"],
            status: StatusCode::FORBIDDEN,
            code: "insufficient_scope",
            description: "The bearer token does not grant the required scope.",
            scope: Some("write admin"),
            has_challenge: true,
            verifier_calls: 1,
        },
        Case {
            name: "backend",
            authorization: Some("Bearer opaque-token"),
            result: Err(VerificationError::TemporarilyUnavailable),
            scopes: &[],
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "temporarily_unavailable",
            description: "Token verification is temporarily unavailable.",
            scope: None,
            has_challenge: false,
            verifier_calls: 1,
        },
    ];

    for case in cases {
        let (verifier, verifier_calls) = verifier(case.result);
        let inner_calls = Arc::new(AtomicUsize::new(0));
        let inner_count = inner_calls.clone();
        let authenticator =
            BearerAuthenticator::new(verifier).required_scopes(case.scopes.iter().copied());
        let service = KeycardLayer::new(authenticator, Url::parse(RESOURCE).unwrap()).layer(
            service_fn(move |_request: Request<Body>| {
                inner_count.fetch_add(1, Ordering::SeqCst);
                async { Ok::<_, Infallible>(StatusCode::NO_CONTENT.into_response()) }
            }),
        );
        let mut request = Request::builder().uri("http://internal.local/protected");
        if let Some(value) = case.authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        let response = service
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), case.status, "{} status", case.name);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/json")),
            "{} content type",
            case.name
        );
        let challenge = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .map(|value| value.to_str().unwrap().to_owned());
        if case.has_challenge {
            let mut expected = format!(
                "Bearer error=\"{}\", error_description=\"{}\", resource_metadata=\"{}\"",
                case.code, case.description, METADATA_URL
            );
            if let Some(scope) = case.scope {
                expected.push_str(&format!(", scope=\"{scope}\""));
            }
            assert_eq!(
                challenge.as_deref(),
                Some(expected.as_str()),
                "{}",
                case.name
            );
        } else {
            assert!(challenge.is_none(), "{} challenge", case.name);
        }

        let value: Value = serde_json::from_slice(&body(response).await).unwrap();
        let mut expected = json!({
            "error": case.code,
            "error_description": case.description,
        });
        if let Some(scope) = case.scope {
            expected["scope"] = Value::String(scope.to_owned());
        }
        assert_eq!(value, expected, "{} body", case.name);
        assert_eq!(inner_calls.load(Ordering::SeqCst), 0, "{} inner", case.name);
        assert_eq!(
            verifier_calls.load(Ordering::SeqCst),
            case.verifier_calls,
            "{} verifier",
            case.name
        );
    }
}

#[tokio::test]
async fn explicit_resource_url_ignores_request_and_proxy_headers() {
    let (verifier, _) = verifier(Ok(access_token(&[])));
    let service = layer(verifier).layer(service_fn(|_: Request<Body>| async {
        Ok::<_, Infallible>(StatusCode::NO_CONTENT.into_response())
    }));
    let request = Request::builder()
        .uri("http://internal.local/private?spoofed=true")
        .header(header::HOST, "attacker.example")
        .header("forwarded", "host=forwarded.example;proto=https")
        .header("x-forwarded-host", "forwarded.example")
        .body(Body::empty())
        .unwrap();
    let response = service.oneshot(request).await.unwrap();
    let challenge = response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(challenge.contains(METADATA_URL));
    assert!(!challenge.contains("internal.local"));
    assert!(!challenge.contains("attacker.example"));
    assert!(!challenge.contains("forwarded.example"));
}

#[tokio::test]
async fn metadata_router_uses_exact_derived_path_and_preserves_response() {
    let mut metadata = ProtectedResourceMetadata::new(Url::parse(RESOURCE).unwrap());
    metadata.authorization_servers = vec![Url::parse("https://issuer.example").unwrap()];
    metadata.scopes_supported = vec!["read".to_owned(), "write".to_owned()];
    let expected = metadata.http_response().unwrap();
    let app = protected_resource_metadata_router(metadata);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource/api/mcp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), expected.status);
    for (name, value) in &expected.headers {
        assert_eq!(response.headers().get(name), Some(value));
    }
    assert_eq!(body(response).await, expected.body);

    let wrong_path = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_path.status(), StatusCode::NOT_FOUND);
}

#[test]
fn debug_and_errors_do_not_expose_bearer_tokens() {
    let authenticated = Authenticated(AuthContext {
        access_token: access_token(&["read"]),
    });
    let debug = format!("{authenticated:?}");
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains("secret-bearer-token"));

    let rejection = MissingAuthContext;
    assert!(!format!("{rejection:?} {rejection}").contains("secret-bearer-token"));
}

struct ConcurrentVerifier {
    active: Arc<AtomicUsize>,
    maximum: Arc<AtomicUsize>,
}

#[async_trait]
impl BearerTokenVerifier for ConcurrentVerifier {
    async fn verify(&self, _token: SecretString) -> Result<AccessToken, VerificationError> {
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.maximum.fetch_max(active, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(25)).await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(access_token(&[]))
    }
}

#[tokio::test]
async fn cloned_services_authenticate_concurrently_without_cloning_the_verifier() {
    let maximum = Arc::new(AtomicUsize::new(0));
    let verifier = ConcurrentVerifier {
        active: Arc::new(AtomicUsize::new(0)),
        maximum: maximum.clone(),
    };
    let service = layer(verifier).layer(service_fn(|_: Request<Body>| async {
        Ok::<_, Infallible>(StatusCode::NO_CONTENT.into_response())
    }));

    let first = service.clone().oneshot(authorized_request("/one"));
    let second = service.oneshot(authorized_request("/two"));
    let (first, second) = tokio::join!(first, second);
    assert_eq!(first.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(second.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(maximum.load(Ordering::SeqCst), 2);
}
