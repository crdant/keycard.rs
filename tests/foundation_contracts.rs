use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use keycard::{
    ApplicationCredential, Client, ClientAuthentication, CredentialContext, HttpRequest,
    HttpResponse, HttpTransport, Result, SecretString, StatusCode, Url,
};

type CapturedContext = (String, Option<String>, Option<String>);

#[derive(Clone)]
struct RecordingTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

#[async_trait]
impl HttpTransport for RecordingTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
        self.requests.lock().unwrap().push(request);
        Ok(HttpResponse {
            status: StatusCode::OK,
            headers: Default::default(),
            body: br#"{"access_token":"transport-token"}"#.to_vec(),
        })
    }
}

struct AssertionCredential {
    contexts: Arc<Mutex<Vec<CapturedContext>>>,
}

#[async_trait]
impl ApplicationCredential for AssertionCredential {
    async fn prepare(&self, context: CredentialContext<'_>) -> Result<ClientAuthentication> {
        self.contexts.lock().unwrap().push((
            context.grant_type.to_owned(),
            context
                .subject_token
                .map(|token| token.expose_secret().to_owned()),
            context.resource.map(str::to_owned),
        ));
        Ok(ClientAuthentication::Assertion {
            client_id: Some("assertion-client".into()),
            assertion: SecretString::new("signed-assertion"),
            assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
        })
    }
}

#[tokio::test]
async fn custom_transport_and_credential_are_composable() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let contexts = Arc::new(Mutex::new(Vec::new()));
    let client = Client::builder("https://issuer.example")
        .token_endpoint(Url::parse("https://issuer.example/token").unwrap())
        .transport(RecordingTransport {
            requests: requests.clone(),
        })
        .credential(AssertionCredential {
            contexts: contexts.clone(),
        })
        .build()
        .unwrap();

    let token = client
        .exchange("subject-token")
        .resource("https://api.example")
        .send()
        .await
        .unwrap();

    assert_eq!(token.access_token, "transport-token");
    let contexts = contexts.lock().unwrap();
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0].1.as_deref(), Some("subject-token"));
    assert_eq!(contexts[0].2.as_deref(), Some("https://api.example"));

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let body = String::from_utf8_lossy(&requests[0].body);
    assert!(body.contains("client_id=assertion-client"));
    assert!(body.contains("client_assertion=signed-assertion"));
}
