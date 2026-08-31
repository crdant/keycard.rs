#![cfg(feature = "server")]

use std::collections::HashMap;

use async_trait::async_trait;
use keycard::{
    AccessContext, AccessContextStatus, AccessToken, ErrorDetail, HttpRequest, HttpResponse,
    HttpTransport, Result as KeycardResult, SecretString, StatusCode,
};
use keycard_http::AuthContext;
use keycard_mcp::{AuthProvider, Grant};
use keycard_rmcp::{KeycardAccess, KeycardContextExt};
use rmcp::{
    handler::server::router::tool::ToolRouter,
    model::{ErrorCode, Extensions},
    tool, tool_handler, tool_router, ServerHandler,
};

#[derive(Clone, Default)]
struct ScriptedTransport;

#[async_trait]
impl HttpTransport for ScriptedTransport {
    async fn execute(&self, request: HttpRequest) -> KeycardResult<HttpResponse> {
        if request.method == keycard::Method::GET {
            return Ok(response(
                StatusCode::OK,
                r#"{"issuer":"https://issuer.example","token_endpoint":"https://issuer.example/token"}"#,
            ));
        }

        let form: HashMap<_, _> = url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect();
        if form.get("resource").is_some_and(|value| value == "denied") {
            Ok(response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_target","error_description":"resource unavailable"}"#,
            ))
        } else {
            Ok(response(
                StatusCode::OK,
                r#"{"access_token":"delegated-secret"}"#,
            ))
        }
    }
}

fn response(status: StatusCode, body: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: Default::default(),
        body: body.as_bytes().to_vec(),
    }
}

fn auth(issuer: &str) -> AuthContext {
    AuthContext {
        access_token: AccessToken {
            token: SecretString::new("root-secret"),
            issuer: issuer.to_owned(),
            subject: "user".to_owned(),
            audiences: vec!["mcp".to_owned()],
            client_id: "client".to_owned(),
            scopes: vec![],
            expires_at: u64::MAX,
            resource: None,
        },
    }
}

fn provider() -> AuthProvider {
    AuthProvider::builder()
        .issuer("https://issuer.example")
        .transport(ScriptedTransport)
        .build()
        .unwrap()
}

#[test]
fn insertion_extraction_and_missing_behavior_are_stable() {
    let mut extensions = Extensions::new();
    let missing = KeycardAccess::from_extensions(&extensions).unwrap_err();
    assert_eq!(missing.code, ErrorCode::INVALID_PARAMS);
    assert_eq!(missing.message, "Keycard access context is missing");
    assert!(missing.data.is_none());

    extensions.insert_keycard_access(KeycardAccess::default());
    assert_eq!(
        KeycardAccess::from_extensions(&extensions)
            .unwrap()
            .status(),
        AccessContextStatus::Success
    );
}

#[tokio::test]
async fn grant_execution_merges_and_preserves_partial_and_global_errors() {
    let mut extensions = Extensions::new();

    let access = extensions
        .apply_keycard_grant(
            &provider(),
            &auth("https://issuer.example"),
            &Grant::for_resources(["allowed", "denied"]),
        )
        .await;

    assert_eq!(access.status(), AccessContextStatus::PartialError);
    assert!(!access.has_error());
    assert_eq!(
        access.successful_resources().collect::<Vec<_>>(),
        ["allowed"]
    );
    assert_eq!(access.failed_resources().collect::<Vec<_>>(), ["denied"]);
    assert!(extensions.keycard_access().is_some());

    let access = extensions
        .apply_keycard_grant(
            &provider(),
            &auth("https://issuer.example"),
            &Grant::for_resources(["later", "allowed"]),
        )
        .await;
    assert_eq!(
        access.successful_resources().collect::<Vec<_>>(),
        ["allowed", "later"]
    );
    assert_eq!(access.failed_resources().collect::<Vec<_>>(), ["denied"]);

    let mut stacked = access.into_access_context();
    stacked.set_error(ErrorDetail::new("existing global failure"));
    extensions.insert_keycard_access(stacked.into());
    let access = extensions
        .apply_keycard_grant(
            &provider(),
            &auth("https://unknown.example"),
            &Grant::for_resource("later"),
        )
        .await;
    assert_eq!(access.status(), AccessContextStatus::Error);
    assert_eq!(
        access.error().unwrap().code.as_deref(),
        Some("unknown_issuer")
    );
    assert_eq!(
        access.successful_resources().collect::<Vec<_>>(),
        ["allowed", "later"]
    );
    assert_eq!(access.failed_resources().collect::<Vec<_>>(), ["denied"]);
}

#[test]
fn debug_redacts_tokens_and_error_details() {
    let mut access = AccessContext::new();
    access.set_error(ErrorDetail {
        message: "private diagnostic".to_owned(),
        code: Some("private-code".to_owned()),
        description: None,
        raw_error: Some("raw secret".to_owned()),
    });
    let debug = format!("{:?}", KeycardAccess::new(access));
    assert!(debug.contains("KeycardAccess"));
    for secret in ["private diagnostic", "private-code", "raw secret"] {
        assert!(!debug.contains(secret));
    }
}

#[derive(Clone)]
struct MacroServer {
    tool_router: ToolRouter<Self>,
}

impl MacroServer {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }
}

#[tool_router]
impl MacroServer {
    #[tool]
    async fn protected_tool(&self, access: KeycardAccess) -> String {
        format!("{:?}", access.status())
    }
}

#[tool_handler]
impl ServerHandler for MacroServer {}

#[test]
fn keycard_extractor_is_accepted_by_tool_handler_macros() {
    let server = MacroServer::new();
    assert_eq!(server.tool_router.list_all().len(), 1);
}
