use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use keycard::{
    Client, HeaderMap, HttpRequest, HttpResponse, HttpTransport, Method, Result as HttpResult,
    SecretString, StatusCode, Url,
};
use keycard_a2a::{DelegationClient, Error, Message, ServiceDiscovery};
use serde_json::Value;

#[derive(Clone, Copy)]
enum InvocationResponse {
    Success,
    RpcError,
    HttpError,
}

#[derive(Clone)]
struct TestTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
    card_has_endpoint: bool,
    invocation_response: InvocationResponse,
    token_error: bool,
    delay: Duration,
}

impl TestTransport {
    fn new() -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            card_has_endpoint: true,
            invocation_response: InvocationResponse::Success,
            token_error: false,
            delay: Duration::ZERO,
        }
    }

    fn requests(&self) -> Arc<Mutex<Vec<HttpRequest>>> {
        self.requests.clone()
    }
}

#[async_trait]
impl HttpTransport for TestTransport {
    async fn execute(&self, request: HttpRequest) -> HttpResult<HttpResponse> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let path = request.url.path().to_owned();
        self.requests.lock().unwrap().push(request);
        let (status, body) = match path.as_str() {
            "/service/.well-known/agent-card.json" => {
                let endpoint = if self.card_has_endpoint {
                    r#", "url":"https://agent.example/custom/rpc""#
                } else {
                    ""
                };
                (
                    StatusCode::OK,
                    format!(r#"{{"name":"target","protocolVersion":"0.3"{endpoint}}}"#),
                )
            }
            "/token" if self.token_error => (
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_grant","error_description":"exchange denied"}"#.into(),
            ),
            "/token" => (
                StatusCode::OK,
                r#"{"access_token":"delegated-secret","token_type":"Bearer"}"#.into(),
            ),
            "/custom/rpc" | "/service/a2a/jsonrpc" => match self.invocation_response {
                InvocationResponse::Success => (
                    StatusCode::OK,
                    r#"{"jsonrpc":"2.0","id":"response","result":{"message":{"messageId":"reply-1","role":"agent","parts":[{"kind":"text","text":"done"}]}}}"#.into(),
                ),
                InvocationResponse::RpcError => (
                    StatusCode::OK,
                    r#"{"jsonrpc":"2.0","id":"response","error":{"code":-32001,"message":"denied","data":{"reason":"policy"}}}"#.into(),
                ),
                InvocationResponse::HttpError => {
                    (StatusCode::BAD_GATEWAY, "upstream unavailable".into())
                }
            },
            other => panic!("unexpected test request path: {other}"),
        };
        Ok(HttpResponse {
            status,
            headers: HeaderMap::new(),
            body: body.into_bytes(),
        })
    }
}

fn target() -> Url {
    Url::parse("https://agent.example/service/").unwrap()
}

fn oauth(transport: TestTransport) -> Client {
    Client::builder("https://issuer.example")
        .token_endpoint(Url::parse("https://issuer.example/token").unwrap())
        .basic_auth("caller", "caller-secret")
        .transport(transport)
        .build()
        .unwrap()
}

#[tokio::test]
async fn discovery_caches_refreshes_and_invalidates_cards() {
    let transport = TestTransport::new();
    let requests = transport.requests();
    let discovery = ServiceDiscovery::with_transport(Arc::new(transport));

    discovery.get_card(&target()).await.unwrap();
    discovery.get_card(&target()).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), 1);

    discovery.refresh(&target()).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), 2);

    discovery.invalidate(&target()).await;
    discovery.get_card(&target()).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), 3);

    discovery.clear_cache().await;
    discovery.get_card(&target()).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), 4);

    let uncached = ServiceDiscovery::with_transport(Arc::new(TestTransport {
        requests: requests.clone(),
        ..TestTransport::new()
    }))
    .with_cache_ttl(Duration::ZERO);
    uncached.get_card(&target()).await.unwrap();
    uncached.get_card(&target()).await.unwrap();
    assert_eq!(requests.lock().unwrap().len(), 6);
}

#[tokio::test]
async fn exchanges_subject_token_and_invokes_advertised_endpoint() {
    let transport = TestTransport::new();
    let requests = transport.requests();
    let client = DelegationClient::builder(oauth(transport.clone()))
        .transport(transport)
        .build()
        .unwrap();

    let result = client
        .invoke(
            &target(),
            &SecretString::new("inbound-secret"),
            Message::text("do work"),
        )
        .await
        .unwrap();
    assert_eq!(result.agent_card.name, "target");
    assert_eq!(result.message.parts[0].text.as_deref(), Some("done"));

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].method, Method::GET);
    assert_eq!(
        requests[0].url.as_str(),
        "https://agent.example/service/.well-known/agent-card.json"
    );

    let exchange = String::from_utf8_lossy(&requests[1].body);
    assert!(exchange.contains("subject_token=inbound-secret"));
    assert!(exchange
        .contains("subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"));
    assert!(exchange.contains("resource=https%3A%2F%2Fagent.example%2Fservice"));
    assert!(exchange.contains("audience=https%3A%2F%2Fagent.example%2Fservice"));

    let invocation = &requests[2];
    assert_eq!(invocation.url.as_str(), "https://agent.example/custom/rpc");
    assert_eq!(
        invocation.headers["authorization"],
        "Bearer delegated-secret"
    );
    assert_eq!(invocation.headers["x-a2a-protocol-version"], "0.3");
    assert_eq!(invocation.headers["accept"], "application/json");
    let body: Value = serde_json::from_slice(&invocation.body).unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["method"], "message/send");
    assert_eq!(body["params"]["message"]["role"], "user");
    assert_eq!(body["params"]["message"]["parts"][0]["text"], "do work");
}

#[tokio::test]
async fn falls_back_to_conventional_jsonrpc_endpoint() {
    let mut transport = TestTransport::new();
    transport.card_has_endpoint = false;
    let requests = transport.requests();
    let client = DelegationClient::builder(oauth(transport.clone()))
        .transport(transport)
        .build()
        .unwrap();

    client
        .invoke(
            &target(),
            &SecretString::new("subject"),
            Message::text("work"),
        )
        .await
        .unwrap();

    assert_eq!(
        requests.lock().unwrap()[2].url.as_str(),
        "https://agent.example/service/a2a/jsonrpc"
    );
}

#[tokio::test]
async fn preserves_jsonrpc_error_details() {
    let mut transport = TestTransport::new();
    transport.invocation_response = InvocationResponse::RpcError;
    let client = DelegationClient::builder(oauth(transport.clone()))
        .transport(transport)
        .build()
        .unwrap();

    let error = client
        .invoke(
            &target(),
            &SecretString::new("subject"),
            Message::text("work"),
        )
        .await
        .unwrap_err();
    match error {
        Error::Invocation {
            status: None,
            rpc_error: Some(error),
            ..
        } => {
            assert_eq!(error.code, -32001);
            assert_eq!(error.message, "denied");
            assert_eq!(error.data.unwrap()["reason"], "policy");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn maps_http_status_and_overall_timeout() {
    let mut http_error_transport = TestTransport::new();
    http_error_transport.invocation_response = InvocationResponse::HttpError;
    let client = DelegationClient::builder(oauth(http_error_transport.clone()))
        .transport(http_error_transport)
        .build()
        .unwrap();
    let error = client
        .invoke(
            &target(),
            &SecretString::new("subject"),
            Message::text("work"),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Invocation {
            status: Some(StatusCode::BAD_GATEWAY),
            ..
        }
    ));

    let mut exchange_error_transport = TestTransport::new();
    exchange_error_transport.token_error = true;
    let client = DelegationClient::builder(oauth(exchange_error_transport.clone()))
        .transport(exchange_error_transport)
        .build()
        .unwrap();
    let error = client
        .invoke(
            &target(),
            &SecretString::new("subject"),
            Message::text("work"),
        )
        .await
        .unwrap_err();
    match error {
        Error::Exchange(error) => {
            assert_eq!(error.as_oauth().unwrap().code, "invalid_grant");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let mut slow_transport = TestTransport::new();
    slow_transport.delay = Duration::from_millis(50);
    let client = DelegationClient::builder(oauth(slow_transport.clone()))
        .transport(slow_transport)
        .invocation_timeout(Duration::from_millis(10))
        .build()
        .unwrap();
    let error = client
        .invoke(
            &target(),
            &SecretString::new("subject"),
            Message::text("work"),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Timeout(duration) if duration == Duration::from_millis(10)));
}
