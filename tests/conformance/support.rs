use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use keycard::{
    Error, HeaderMap, HttpRequest, HttpResponse, HttpTransport, ProtocolErrorKind, Result,
    StatusCode,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Clone, Debug, Deserialize)]
pub struct Fixture {
    pub name: String,
    pub exchanges: Vec<Exchange>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Exchange {
    pub request: ExpectedRequest,
    pub response: StubResponse,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ExpectedRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub form: Option<BTreeMap<String, String>>,
    pub json: Option<Value>,
    pub body: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct StubResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub json: Option<Value>,
    pub body: Option<String>,
}

#[derive(Clone)]
pub struct FixtureTransport {
    name: Arc<str>,
    exchanges: Arc<Mutex<VecDeque<Exchange>>>,
    requests: Arc<Mutex<usize>>,
}

impl FixtureTransport {
    pub fn new(fixture: Fixture) -> Self {
        validate_fixture(&fixture);
        Self {
            name: fixture.name.into(),
            exchanges: Arc::new(Mutex::new(fixture.exchanges.into())),
            requests: Arc::new(Mutex::new(0)),
        }
    }

    pub fn request_count(&self) -> usize {
        *self.requests.lock().expect("request count lock poisoned")
    }

    pub fn assert_finished(&self) {
        let remaining = self.exchanges.lock().expect("fixture lock poisoned");
        assert!(
            remaining.is_empty(),
            "fixture `{}` has {} unconsumed exchange(s)",
            self.name,
            remaining.len()
        );
    }
}

#[async_trait]
impl HttpTransport for FixtureTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
        let exchange = self
            .exchanges
            .lock()
            .expect("fixture lock poisoned")
            .pop_front()
            .unwrap_or_else(|| panic!("fixture `{}` received an unexpected request", self.name));
        assert_request(&self.name, &exchange.request, &request);
        *self.requests.lock().expect("request count lock poisoned") += 1;
        response(exchange.response)
    }
}

pub fn fixture(source: &str) -> Fixture {
    serde_json::from_str(source).expect("conformance fixture must be valid JSON")
}

fn validate_fixture(fixture: &Fixture) {
    assert!(!fixture.name.is_empty(), "fixture name cannot be empty");
    assert!(
        !fixture.exchanges.is_empty(),
        "fixture `{}` has no exchanges",
        fixture.name
    );
    for exchange in &fixture.exchanges {
        let request_bodies = [
            exchange.request.form.is_some(),
            exchange.request.json.is_some(),
            exchange.request.body.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count();
        assert!(
            request_bodies <= 1,
            "fixture `{}` request defines more than one body representation",
            fixture.name
        );
        assert!(
            !(exchange.response.json.is_some() && exchange.response.body.is_some()),
            "fixture `{}` response defines both json and body",
            fixture.name
        );
    }
}

fn assert_request(name: &str, expected: &ExpectedRequest, actual: &HttpRequest) {
    assert_eq!(
        actual.method.as_str(),
        expected.method,
        "fixture `{name}` method"
    );
    assert_eq!(actual.url.as_str(), expected.url, "fixture `{name}` URL");
    assert_headers(name, &expected.headers, &actual.headers);

    if let Some(expected_form) = &expected.form {
        let actual_form: BTreeMap<_, _> = url::form_urlencoded::parse(&actual.body)
            .into_owned()
            .collect();
        let expected_form: BTreeMap<_, _> = expected_form
            .iter()
            .map(|(key, value)| (key.clone(), expand_value(value)))
            .collect();
        assert_eq!(actual_form, expected_form, "fixture `{name}` form body");
    } else if let Some(expected_json) = &expected.json {
        let actual_json: Value = serde_json::from_slice(&actual.body)
            .unwrap_or_else(|error| panic!("fixture `{name}` request is not JSON: {error}"));
        assert_eq!(&actual_json, expected_json, "fixture `{name}` JSON body");
    } else if let Some(expected_body) = &expected.body {
        assert_eq!(
            actual.body,
            expected_body.as_bytes(),
            "fixture `{name}` body"
        );
    } else {
        assert!(actual.body.is_empty(), "fixture `{name}` expected no body");
    }
}

fn expand_value(value: &str) -> String {
    let Some(identifier) = value
        .strip_prefix("${substitute_user:")
        .and_then(|value| value.strip_suffix('}'))
    else {
        return value.to_owned();
    };
    let header = URL_SAFE_NO_PAD.encode(b"{\"typ\":\"vnd.kc.su+jwt\",\"alg\":\"none\"}");
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({ "sub": identifier }))
            .expect("fixture user identifier must serialize"),
    );
    format!("{header}.{payload}.")
}

fn assert_headers(name: &str, expected: &BTreeMap<String, String>, actual: &HeaderMap) {
    let actual: BTreeMap<_, _> = actual
        .iter()
        .map(|(key, value)| {
            (
                key.as_str().to_owned(),
                value
                    .to_str()
                    .unwrap_or_else(|error| panic!("fixture `{name}` header is invalid: {error}"))
                    .to_owned(),
            )
        })
        .collect();
    assert_eq!(&actual, expected, "fixture `{name}` headers");
}

fn response(stub: StubResponse) -> Result<HttpResponse> {
    let status = StatusCode::from_u16(stub.status).map_err(|error| {
        Error::protocol(
            ProtocolErrorKind::InvalidResponse,
            format!("fixture has invalid status: {error}"),
        )
    })?;
    let mut headers = HeaderMap::new();
    for (name, value) in stub.headers {
        let name = http::header::HeaderName::from_bytes(name.as_bytes()).map_err(|error| {
            Error::protocol(
                ProtocolErrorKind::InvalidResponse,
                format!("fixture has invalid header name: {error}"),
            )
        })?;
        let value = http::header::HeaderValue::from_str(&value).map_err(|error| {
            Error::protocol(
                ProtocolErrorKind::InvalidResponse,
                format!("fixture has invalid header value: {error}"),
            )
        })?;
        headers.insert(name, value);
    }
    let body = match (stub.json, stub.body) {
        (Some(json), None) => serde_json::to_vec(&json).map_err(|error| {
            Error::protocol(
                ProtocolErrorKind::InvalidResponse,
                format!("fixture JSON cannot be encoded: {error}"),
            )
        })?,
        (None, Some(body)) => body.into_bytes(),
        (None, None) => Vec::new(),
        (Some(_), Some(_)) => unreachable!("validated when transport was created"),
    };
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}
