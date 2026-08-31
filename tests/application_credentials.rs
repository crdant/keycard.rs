use std::{
    collections::HashMap,
    fs,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use keycard::{
    jwt::JwtClaims, ApplicationCredential, Client, ClientAuthentication, ClientSecret, Clock,
    CredentialContext, CredentialError, Error, FilePrivateKeyStorage, HttpRequest, HttpResponse,
    HttpTransport, ManagedRsaKeyring, PrivateKeyStorage, Result, SecretString, StatusCode, Url,
    WebIdentity, JWT_BEARER_ASSERTION_TYPE,
};

#[derive(Clone, Default)]
struct MemoryStorage {
    values: Arc<Mutex<HashMap<String, SecretString>>>,
}

impl PrivateKeyStorage for MemoryStorage {
    fn load(&self, key_id: &str) -> std::result::Result<Option<SecretString>, CredentialError> {
        Ok(self.values.lock().unwrap().get(key_id).cloned())
    }

    fn store(&self, key_id: &str, pem: &SecretString) -> std::result::Result<(), CredentialError> {
        self.values
            .lock()
            .unwrap()
            .insert(key_id.to_owned(), pem.clone());
        Ok(())
    }
}

#[derive(Clone)]
struct FixedClock(u64);

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.0)
    }
}

#[derive(Clone, Default)]
struct RecordingTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

#[derive(Clone, Default)]
struct MissingEndpointTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

#[async_trait]
impl HttpTransport for MissingEndpointTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
        self.requests.lock().unwrap().push(request);
        Ok(HttpResponse {
            status: StatusCode::OK,
            headers: Default::default(),
            body: br#"{"issuer":"https://zone.example/"}"#.to_vec(),
        })
    }
}

#[async_trait]
impl HttpTransport for RecordingTransport {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
        self.requests.lock().unwrap().push(request);
        Ok(HttpResponse {
            status: StatusCode::OK,
            headers: Default::default(),
            body: br#"{"access_token":"ok"}"#.to_vec(),
        })
    }
}

fn context<'a>(issuer: &'a Url, endpoint: &'a Url) -> CredentialContext<'a> {
    CredentialContext {
        issuer,
        token_endpoint: endpoint,
        grant_type: "client_credentials",
        subject_token: None,
        resource: None,
    }
}

async fn web_identity() -> (WebIdentity, MemoryStorage) {
    let storage = MemoryStorage::default();
    let keyring =
        Arc::new(ManagedRsaKeyring::new("application-key", Arc::new(storage.clone())).unwrap());
    let credential = WebIdentity::new("application-client", keyring)
        .unwrap()
        .clock(Arc::new(FixedClock(1_700_000_000)));
    (credential, storage)
}

fn assertion(authentication: ClientAuthentication) -> SecretString {
    match authentication {
        ClientAuthentication::Assertion {
            client_id,
            assertion,
            assertion_type,
        } => {
            assert_eq!(client_id.as_deref(), Some("application-client"));
            assert_eq!(assertion_type, JWT_BEARER_ASSERTION_TYPE);
            assertion
        }
        _ => panic!("expected assertion authentication"),
    }
}

#[tokio::test]
async fn web_identity_uses_exact_rfc7523_header_and_claims_and_is_fresh() {
    let (credential, _) = web_identity().await;
    let issuer = Url::parse("https://zone.example/").unwrap();
    let endpoint = Url::parse("https://zone.example/oauth/token").unwrap();

    let first = assertion(
        credential
            .prepare(context(&issuer, &endpoint))
            .await
            .unwrap(),
    );
    let second = assertion(
        credential
            .prepare(context(&issuer, &endpoint))
            .await
            .unwrap(),
    );
    assert_ne!(first, second, "a fresh assertion is required per request");

    let header = decode_header(first.expose_secret()).unwrap();
    assert_eq!(header.alg, Algorithm::RS256);
    assert_eq!(header.kid.as_deref(), Some("application-key"));

    let jwks = credential.public_jwks().await.unwrap();
    let jwk = &jwks.keys[0];
    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = false;
    validation.required_spec_claims.clear();
    validation.set_audience(&[endpoint.as_str()]);
    validation.set_issuer(&["application-client"]);
    let decoded = decode::<JwtClaims>(
        first.expose_secret(),
        &DecodingKey::from_rsa_components(&jwk.n, &jwk.e).unwrap(),
        &validation,
    )
    .unwrap();
    let claims = decoded.claims;
    assert_eq!(claims.issuer.as_deref(), Some("application-client"));
    assert_eq!(claims.subject.as_deref(), Some("application-client"));
    assert_eq!(claims.audience, vec![endpoint.to_string()]);
    assert_eq!(claims.issued_at, Some(1_700_000_000));
    assert_eq!(claims.expires_at, Some(1_700_000_300));
    let first_jti = claims.jwt_id.unwrap();
    assert!(uuid_like(&first_jti));

    let second_claims = unverified_claims(&second);
    assert_ne!(second_claims.jwt_id.as_deref(), Some(first_jti.as_str()));
    assert_eq!(second_claims.issued_at, Some(1_700_000_000));
}

#[tokio::test]
async fn transport_receives_assertion_form_without_basic_auth() {
    let (credential, _) = web_identity().await;
    let transport = RecordingTransport::default();
    let requests = transport.requests.clone();
    let client = Client::builder("https://zone.example")
        .token_endpoint(Url::parse("https://zone.example/oauth/token").unwrap())
        .credential(credential)
        .transport(transport)
        .build()
        .unwrap();

    client
        .client_credentials()
        .resource("https://api.example")
        .send()
        .await
        .unwrap();

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].headers.get("authorization").is_none());
    let form: HashMap<_, _> = url::form_urlencoded::parse(&requests[0].body)
        .into_owned()
        .collect();
    assert_eq!(form.get("grant_type").unwrap(), "client_credentials");
    assert_eq!(form.get("client_id").unwrap(), "application-client");
    assert_eq!(
        form.get("client_assertion_type").unwrap(),
        JWT_BEARER_ASSERTION_TYPE
    );
    assert_eq!(form.get("client_assertion").unwrap().split('.').count(), 3);
}

#[tokio::test]
async fn multi_zone_credentials_select_by_normalized_issuer_and_fail_closed() {
    let zone = Url::parse("https://one.example/").unwrap();
    let credential = ClientSecret::multi_zone([(
        zone.clone(),
        "one-client".into(),
        SecretString::new("one-secret"),
    )])
    .unwrap();
    let endpoint = Url::parse("https://one.example/token").unwrap();
    let normalized = Url::parse("https://one.example").unwrap();
    match credential
        .prepare(context(&normalized, &endpoint))
        .await
        .unwrap()
    {
        ClientAuthentication::Basic {
            client_id,
            client_secret,
        } => {
            assert_eq!(client_id, "one-client");
            assert_eq!(client_secret, "one-secret");
        }
        _ => panic!("expected Basic authentication"),
    }
    assert_eq!(credential.issuers(), &[zone]);

    let unknown = Url::parse("https://unknown.example").unwrap();
    assert!(matches!(
        credential.prepare(context(&unknown, &endpoint)).await,
        Err(Error::Credential(CredentialError::UnknownIssuer { .. }))
    ));
}

#[tokio::test]
async fn configuration_failures_happen_before_token_dispatch() {
    assert!(matches!(
        WebIdentity::new(
            " ",
            Arc::new(ManagedRsaKeyring::new("key", Arc::new(MemoryStorage::default())).unwrap())
        ),
        Err(CredentialError::MissingClientId)
    ));

    let transport = RecordingTransport::default();
    let requests = transport.requests.clone();
    let credential = ClientSecret::multi_zone([(
        Url::parse("https://configured.example").unwrap(),
        "client".into(),
        SecretString::new("secret"),
    )])
    .unwrap();
    let client = Client::builder("https://unknown.example")
        .token_endpoint(Url::parse("https://unknown.example/token").unwrap())
        .credential(credential)
        .transport(transport)
        .build()
        .unwrap();
    assert!(matches!(
        client.client_credentials().send().await,
        Err(Error::Credential(CredentialError::UnknownIssuer { .. }))
    ));
    assert!(requests.lock().unwrap().is_empty());

    let transport = MissingEndpointTransport::default();
    let requests = transport.requests.clone();
    let client = Client::builder("https://zone.example/")
        .credential(ClientSecret::new("client", "secret"))
        .transport(transport)
        .build()
        .unwrap();
    assert!(matches!(
        client.client_credentials().send().await,
        Err(Error::Credential(CredentialError::MissingTokenEndpoint))
    ));
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "only discovery may be dispatched");
    assert_eq!(requests[0].method, keycard::Method::GET);
}

#[tokio::test]
async fn basic_auth_cannot_be_combined_with_a_client_assertion() {
    let transport = RecordingTransport::default();
    let requests = transport.requests.clone();
    let client = Client::builder("https://zone.example")
        .token_endpoint(Url::parse("https://zone.example/token").unwrap())
        .basic_auth("client", "secret")
        .transport(transport)
        .build()
        .unwrap();
    assert!(matches!(
        client
            .client_credentials()
            .client_assertion("assertion", JWT_BEARER_ASSERTION_TYPE)
            .send()
            .await,
        Err(Error::Configuration(error))
            if error.kind() == keycard::ConfigurationErrorKind::ConflictingOptions
                && error.message()
                    == "client assertion and Basic authentication cannot be combined"
    ));
    assert!(requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn managed_key_persists_as_private_pkcs8_and_reloads_same_jwks() {
    let directory = std::env::temp_dir().join(format!(
        "keycard-application-credentials-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let storage = Arc::new(FilePrivateKeyStorage::new(&directory));
    let first = ManagedRsaKeyring::new("persistent-key", storage.clone()).unwrap();
    let first_jwks = first.public_jwks().await.unwrap();
    let pem_path = directory.join("persistent-key.pem");
    let pem = fs::read_to_string(&pem_path).unwrap();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(
        URL_SAFE_NO_PAD.decode(&first_jwks.keys[0].n).unwrap().len(),
        256
    );
    assert_eq!(first_jwks.keys[0].kty, "RSA");
    assert_eq!(first_jwks.keys[0].alg, "RS256");
    assert_eq!(first_jwks.keys[0].use_, "sig");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&pem_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&pem_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let reloaded = ManagedRsaKeyring::new("persistent-key", storage).unwrap();
    assert_eq!(reloaded.public_jwks().await.unwrap(), first_jwks);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&pem_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn credential_debug_output_is_redacted_and_jwks_url_uses_origin() {
    let secret = ClientSecret::new("visible-client", "never-print-this-secret");
    let debug = format!("{secret:?}");
    assert!(!debug.contains("never-print-this-secret"));
    assert!(debug.contains("REDACTED"));

    let url = Url::parse("https://user:password@app.example/some/path?query=yes#fragment").unwrap();
    assert_eq!(
        WebIdentity::client_jwks_url(&url).as_str(),
        "https://app.example/.well-known/jwks.json"
    );
}

fn unverified_claims(assertion: &SecretString) -> JwtClaims {
    let payload = assertion.expose_secret().split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn uuid_like(value: &str) -> bool {
    value.len() == 36
        && value
            .chars()
            .enumerate()
            .all(|(index, character)| match index {
                8 | 13 | 18 | 23 => character == '-',
                _ => character.is_ascii_hexdigit(),
            })
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_client_uses_the_same_web_identity_credential() {
    let storage = Arc::new(MemoryStorage::default());
    let keyring = Arc::new(ManagedRsaKeyring::new("blocking-key", storage).unwrap());
    let credential = WebIdentity::new("application-client", keyring).unwrap();
    let transport = RecordingTransport::default();
    let requests = transport.requests.clone();
    let client = keycard::blocking::Client::builder("https://zone.example")
        .token_endpoint(Url::parse("https://zone.example/token").unwrap())
        .credential(credential)
        .transport(transport)
        .build()
        .unwrap();
    client.client_credentials().send().unwrap();
    assert_eq!(requests.lock().unwrap().len(), 1);
}
