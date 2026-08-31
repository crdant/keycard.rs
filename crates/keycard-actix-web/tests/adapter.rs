use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use actix_web::{
    http::{header, StatusCode},
    test, web, App, HttpResponse,
};
use async_trait::async_trait;
use keycard::{AccessToken, SecretString, Url};
use keycard_actix_web::{
    protected_resource_metadata, KeycardAuth, KeycardAuthContext, MissingAuthContext,
};
use keycard_http::{
    BearerAuthenticator, BearerTokenVerifier, ProtectedResourceMetadata, VerificationError,
};

struct MockVerifier {
    calls: Arc<AtomicUsize>,
    result: Result<AccessToken, VerificationError>,
}

#[async_trait]
impl BearerTokenVerifier for MockVerifier {
    async fn verify(&self, _token: SecretString) -> Result<AccessToken, VerificationError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }
}

fn access_token(scopes: &[&str]) -> AccessToken {
    AccessToken {
        token: SecretString::new("verified-top-secret"),
        issuer: "https://issuer.example".into(),
        subject: "user-123".into(),
        audiences: vec!["https://api.example".into()],
        client_id: "client-123".into(),
        scopes: scopes.iter().map(|scope| (*scope).into()).collect(),
        expires_at: 2_000_000_000,
        resource: Some("https://api.example/protected".into()),
    }
}

fn middleware(
    result: Result<AccessToken, VerificationError>,
    required_scopes: &[&str],
    calls: Arc<AtomicUsize>,
) -> KeycardAuth<MockVerifier> {
    let authenticator = BearerAuthenticator::new(MockVerifier { calls, result })
        .required_scopes(required_scopes.iter().copied());
    KeycardAuth::new(
        authenticator,
        Url::parse("https://public.example/protected?configured=yes").unwrap(),
    )
}

#[actix_web::test]
async fn success_exposes_typed_context_and_invokes_inner_service() {
    let verifier_calls = Arc::new(AtomicUsize::new(0));
    let inner_calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&inner_calls);
    let app = test::init_service(
        App::new()
            .wrap(middleware(
                Ok(access_token(&["read"])),
                &["read"],
                Arc::clone(&verifier_calls),
            ))
            .route(
                "/protected",
                web::get().to(move |auth: KeycardAuthContext| {
                    counted.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let diagnostics = format!("{auth:?}");
                        assert!(diagnostics.contains("user-123"));
                        assert!(!diagnostics.contains("verified-top-secret"));
                        HttpResponse::Ok().body(auth.access_token.subject.clone())
                    }
                }),
            ),
    )
    .await;

    let request = test::TestRequest::get()
        .uri("/protected")
        .insert_header((header::AUTHORIZATION, "Bearer incoming-top-secret"))
        .to_request();
    let response = test::call_service(&app, request).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(test::read_body(response).await, "user-123");
    assert_eq!(verifier_calls.load(Ordering::SeqCst), 1);
    assert_eq!(inner_calls.load(Ordering::SeqCst), 1);
}

#[actix_web::test]
async fn every_denial_class_preserves_policy_response_and_skips_inner_service() {
    struct Case {
        authorization: Option<&'static str>,
        result: Result<AccessToken, VerificationError>,
        scopes: &'static [&'static str],
        status: StatusCode,
        code: &'static str,
        challenge: bool,
        verifier_calls: usize,
    }

    let cases = [
        Case {
            authorization: None,
            result: Ok(access_token(&[])),
            scopes: &[],
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_token",
            challenge: true,
            verifier_calls: 0,
        },
        Case {
            authorization: Some("Basic hidden-secret"),
            result: Ok(access_token(&[])),
            scopes: &[],
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_token",
            challenge: true,
            verifier_calls: 0,
        },
        Case {
            authorization: Some("Bearer malformed token"),
            result: Ok(access_token(&[])),
            scopes: &[],
            status: StatusCode::BAD_REQUEST,
            code: "invalid_request",
            challenge: true,
            verifier_calls: 0,
        },
        Case {
            authorization: Some("Bearer invalid-secret"),
            result: Err(VerificationError::InvalidToken),
            scopes: &[],
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_token",
            challenge: true,
            verifier_calls: 1,
        },
        Case {
            authorization: Some("Bearer expired-secret"),
            result: Err(VerificationError::ExpiredToken),
            scopes: &[],
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_token",
            challenge: true,
            verifier_calls: 1,
        },
        Case {
            authorization: Some("Bearer signature-secret"),
            result: Err(VerificationError::InvalidSignature),
            scopes: &[],
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_token",
            challenge: true,
            verifier_calls: 1,
        },
        Case {
            authorization: Some("Bearer scoped-secret"),
            result: Ok(access_token(&["read"])),
            scopes: &["read", "write"],
            status: StatusCode::FORBIDDEN,
            code: "insufficient_scope",
            challenge: true,
            verifier_calls: 1,
        },
        Case {
            authorization: Some("Bearer unavailable-secret"),
            result: Err(VerificationError::TemporarilyUnavailable),
            scopes: &[],
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "temporarily_unavailable",
            challenge: false,
            verifier_calls: 1,
        },
    ];

    for case in cases {
        let calls = Arc::new(AtomicUsize::new(0));
        let inner_calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&inner_calls);
        let app = test::init_service(
            App::new()
                .wrap(middleware(case.result, case.scopes, Arc::clone(&calls)))
                .default_service(web::to(move || {
                    counted.fetch_add(1, Ordering::SeqCst);
                    async { HttpResponse::Ok().finish() }
                })),
        )
        .await;
        let mut request = test::TestRequest::get().uri("/protected");
        if let Some(value) = case.authorization {
            request = request.insert_header((header::AUTHORIZATION, value));
        }
        // These attacker-controlled values must not affect the advertised URL.
        let request = request
            .insert_header((header::HOST, "attacker.example"))
            .insert_header(("forwarded", "host=attacker.example;proto=http"))
            .insert_header(("x-forwarded-host", "attacker.example"))
            .to_request();
        let response = test::call_service(&app, request).await;

        assert_eq!(response.status(), case.status);
        assert_eq!(inner_calls.load(Ordering::SeqCst), 0);
        assert_eq!(calls.load(Ordering::SeqCst), case.verifier_calls);
        let challenge = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .map(|value| value.to_str().unwrap().to_owned());
        assert_eq!(challenge.is_some(), case.challenge);
        if let Some(challenge) = challenge {
            assert!(challenge.contains(
                "resource_metadata=\"https://public.example/.well-known/oauth-protected-resource/protected\""
            ));
            assert!(!challenge.contains("attacker.example"));
        }
        let body = test::read_body(response).await;
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains(case.code));
        for secret in [
            "hidden-secret",
            "invalid-secret",
            "expired-secret",
            "signature-secret",
            "scoped-secret",
            "unavailable-secret",
            "verified-top-secret",
        ] {
            assert!(!body.contains(secret));
        }
    }
}

#[actix_web::test]
async fn duplicate_authorization_headers_are_rejected_without_verification() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = test::init_service(
        App::new()
            .wrap(middleware(Ok(access_token(&[])), &[], Arc::clone(&calls)))
            .default_service(web::to(HttpResponse::Ok)),
    )
    .await;
    let request = test::TestRequest::get()
        .append_header((header::AUTHORIZATION, "Bearer first"))
        .append_header((header::AUTHORIZATION, "Bearer second"))
        .to_request();
    let response = test::call_service(&app, request).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[actix_web::test]
async fn missing_extractor_context_is_predictable_and_secret_safe() {
    assert_eq!(
        actix_web::ResponseError::status_code(&MissingAuthContext),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        MissingAuthContext.to_string(),
        "Keycard authentication context is missing"
    );

    let app = test::init_service(App::new().route(
        "/unprotected",
        web::get().to(|_auth: KeycardAuthContext| async { HttpResponse::Ok().finish() }),
    ))
    .await;
    let response = test::call_service(
        &app,
        test::TestRequest::get().uri("/unprotected").to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = test::read_body(response).await;
    let body = std::str::from_utf8(&body).unwrap();
    assert_eq!(body, "Keycard authentication context is missing");
}

#[actix_web::test]
async fn metadata_helper_mounts_only_the_exact_rfc9728_path() {
    let mut metadata = ProtectedResourceMetadata::new(
        Url::parse("https://public.example/protected?ignored=yes").unwrap(),
    );
    metadata.authorization_servers = vec![Url::parse("https://issuer.example").unwrap()];
    metadata.resource_name = Some("Protected API".into());
    let app = test::init_service(
        App::new().service(protected_resource_metadata(metadata.clone()).unwrap()),
    )
    .await;

    let exact = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/.well-known/oauth-protected-resource/protected")
            .to_request(),
    )
    .await;
    assert_eq!(exact.status(), StatusCode::OK);
    assert_eq!(
        exact.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(
        exact.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=3600"
    );
    let body: serde_json::Value = test::read_body_json(exact).await;
    assert_eq!(body["resource"], metadata.resource.as_str());
    assert_eq!(body["resource_name"], "Protected API");

    let wrong = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/.well-known/oauth-protected-resource")
            .to_request(),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn clone_can_initialize_independent_worker_local_services_without_clone_verifier() {
    let calls = Arc::new(AtomicUsize::new(0));
    let auth = middleware(Ok(access_token(&[])), &[], Arc::clone(&calls));
    let first = test::init_service(
        App::new()
            .wrap(auth.clone())
            .default_service(web::to(HttpResponse::NoContent)),
    )
    .await;
    let second = test::init_service(
        App::new()
            .wrap(auth)
            .default_service(web::to(HttpResponse::NoContent)),
    )
    .await;

    for app in [&first, &second] {
        let request = test::TestRequest::get()
            .insert_header((header::AUTHORIZATION, "Bearer valid"))
            .to_request();
        assert_eq!(
            test::call_service(app, request).await.status(),
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
