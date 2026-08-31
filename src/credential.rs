use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::UNIX_EPOCH,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::rngs::OsRng;
use rsa::{
    pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding},
    traits::PublicKeyParts,
    RsaPrivateKey,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

use crate::{
    jwt::{IdentifiableSigningKey, JwtClaims, JwtError, JwtSigner, PrivateKeyring, SigningKey},
    Clock, Error, Result as SdkResult, SecretString, SystemClock,
};

/// RFC 7523 JWT bearer client-assertion type.
pub const JWT_BEARER_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Credential configuration or managed-key failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialError {
    #[error("no application credential is configured for issuer `{issuer}`")]
    UnknownIssuer { issuer: String },
    #[error("application client ID is missing")]
    MissingClientId,
    #[error("token endpoint is missing")]
    MissingTokenEndpoint,
    #[error("invalid application credential: {0}")]
    Configuration(String),
    #[error("managed private-key storage failed: {0}")]
    Storage(String),
    #[error("managed private-key operation failed: {0}")]
    Key(String),
}

/// Context supplied when a credential prepares authentication for a token
/// endpoint request.
pub struct CredentialContext<'a> {
    pub issuer: &'a Url,
    pub token_endpoint: &'a Url,
    pub grant_type: &'a str,
    pub subject_token: Option<&'a SecretString>,
    pub resource: Option<&'a str>,
}

/// Authentication material applied to an OAuth token request.
#[non_exhaustive]
pub enum ClientAuthentication {
    None,
    Basic {
        client_id: String,
        client_secret: SecretString,
    },
    Assertion {
        client_id: Option<String>,
        assertion: SecretString,
        assertion_type: String,
    },
}

/// Supplies application authentication for outbound OAuth token requests.
#[async_trait]
pub trait ApplicationCredential: Send + Sync {
    async fn prepare(&self, context: CredentialContext<'_>) -> SdkResult<ClientAuthentication>;

    fn issuers(&self) -> &[Url] {
        &[]
    }
}

#[derive(Clone)]
struct SecretEntry {
    client_id: String,
    client_secret: SecretString,
}

/// Static OAuth client ID and secret, optionally selected by issuer.
#[derive(Clone)]
pub struct ClientSecret {
    default: Option<SecretEntry>,
    zones: BTreeMap<String, SecretEntry>,
    issuers: Vec<Url>,
}

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientSecret")
            .field("multi_zone", &self.default.is_none())
            .field("issuers", &self.issuers)
            .field("credentials", &"[REDACTED]")
            .finish()
    }
}

impl ClientSecret {
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<SecretString>) -> Self {
        Self {
            default: Some(SecretEntry {
                client_id: client_id.into(),
                client_secret: client_secret.into(),
            }),
            zones: BTreeMap::new(),
            issuers: Vec::new(),
        }
    }

    /// Creates issuer-keyed credentials. Issuers are normalized by removing
    /// trailing slashes, matching OAuth issuer comparison in the SDK.
    pub fn multi_zone(
        credentials: impl IntoIterator<Item = (Url, String, SecretString)>,
    ) -> std::result::Result<Self, CredentialError> {
        let mut zones = BTreeMap::new();
        let mut issuers = Vec::new();
        for (issuer, client_id, client_secret) in credentials {
            validate_pair(&client_id, &client_secret)?;
            let normalized = normalize_issuer(&issuer);
            if zones
                .insert(
                    normalized,
                    SecretEntry {
                        client_id,
                        client_secret,
                    },
                )
                .is_some()
            {
                return Err(CredentialError::Configuration(
                    "duplicate issuer in multi-zone credentials".into(),
                ));
            }
            issuers.push(issuer);
        }
        if zones.is_empty() {
            return Err(CredentialError::Configuration(
                "multi-zone credentials cannot be empty".into(),
            ));
        }
        Ok(Self {
            default: None,
            zones,
            issuers,
        })
    }
}

#[async_trait]
impl ApplicationCredential for ClientSecret {
    async fn prepare(&self, context: CredentialContext<'_>) -> SdkResult<ClientAuthentication> {
        let entry = match &self.default {
            Some(entry) => entry,
            None => self
                .zones
                .get(&normalize_issuer(context.issuer))
                .ok_or_else(|| CredentialError::UnknownIssuer {
                    issuer: context.issuer.to_string(),
                })?,
        };
        validate_pair(&entry.client_id, &entry.client_secret)?;
        Ok(ClientAuthentication::Basic {
            client_id: entry.client_id.clone(),
            client_secret: entry.client_secret.clone(),
        })
    }

    fn issuers(&self) -> &[Url] {
        &self.issuers
    }
}

fn validate_pair(client_id: &str, client_secret: &SecretString) -> Result<(), CredentialError> {
    if client_id.trim().is_empty() {
        return Err(CredentialError::MissingClientId);
    }
    if client_secret.expose_secret().trim().is_empty() {
        return Err(CredentialError::Configuration(
            "application client secret is missing".into(),
        ));
    }
    Ok(())
}

fn normalize_issuer(issuer: &Url) -> String {
    issuer.as_str().trim_end_matches('/').to_owned()
}

/// Storage contract for managed PKCS#8 private PEM keys.
///
/// The public JWK is derived from the private key after every load rather than
/// persisted separately, so custom backends cannot expose stale public data.
pub trait PrivateKeyStorage: Send + Sync {
    fn load(&self, key_id: &str) -> std::result::Result<Option<SecretString>, CredentialError>;
    fn store(&self, key_id: &str, pem: &SecretString) -> std::result::Result<(), CredentialError>;
}

/// Filesystem private-key storage using mode 0600 and atomic replacement.
#[derive(Clone, Debug)]
pub struct FilePrivateKeyStorage {
    directory: PathBuf,
}

impl FilePrivateKeyStorage {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    fn path(&self, key_id: &str) -> Result<PathBuf, CredentialError> {
        if key_id.is_empty()
            || !key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(CredentialError::Configuration(
                "key ID may contain only letters, numbers, '-' and '_'".into(),
            ));
        }
        Ok(self.directory.join(format!("{key_id}.pem")))
    }
}

impl PrivateKeyStorage for FilePrivateKeyStorage {
    fn load(&self, key_id: &str) -> Result<Option<SecretString>, CredentialError> {
        let path = self.path(key_id)?;
        match fs::read_to_string(&path) {
            Ok(pem) => {
                set_private_permissions(&path)?;
                Ok(Some(SecretString::new(pem)))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(CredentialError::Storage(error.to_string())),
        }
    }

    fn store(&self, key_id: &str, pem: &SecretString) -> Result<(), CredentialError> {
        fs::create_dir_all(&self.directory)
            .map_err(|error| CredentialError::Storage(error.to_string()))?;
        let destination = self.path(key_id)?;
        let temporary = self
            .directory
            .join(format!(".{key_id}.{}.tmp", Uuid::new_v4()));
        write_private_file(&temporary, pem.expose_secret().as_bytes())?;
        fs::rename(&temporary, &destination).map_err(|error| {
            let _ = fs::remove_file(&temporary);
            CredentialError::Storage(error.to_string())
        })?;
        set_private_permissions(&destination)?;
        if let Ok(directory) = fs::File::open(&self.directory) {
            let _ = directory.sync_all();
        }
        Ok(())
    }
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), CredentialError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| CredentialError::Storage(error.to_string()))?;
    file.write_all(contents)
        .and_then(|_| file.sync_all())
        .map_err(|error| {
            let _ = fs::remove_file(path);
            CredentialError::Storage(error.to_string())
        })
}

fn set_private_permissions(path: &Path) -> Result<(), CredentialError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| CredentialError::Storage(error.to_string()))?;
    }
    Ok(())
}

/// One public RSA signing key in JWK form.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublicJwk {
    pub kty: String,
    pub n: String,
    pub e: String,
    pub kid: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub use_: String,
}

/// Public JSON Web Key Set for an application credential.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublicJwks {
    pub keys: Vec<PublicJwk>,
}

/// Lazily loaded or generated RSA-2048 private keyring.
pub struct ManagedRsaKeyring {
    key_id: String,
    storage: Arc<dyn PrivateKeyStorage>,
    cached: Mutex<Option<(IdentifiableSigningKey, PublicJwk)>>,
}

impl fmt::Debug for ManagedRsaKeyring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManagedRsaKeyring")
            .field("key_id", &self.key_id)
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl ManagedRsaKeyring {
    pub fn new(
        key_id: impl Into<String>,
        storage: Arc<dyn PrivateKeyStorage>,
    ) -> std::result::Result<Self, CredentialError> {
        let key_id = key_id.into();
        if key_id.is_empty() {
            return Err(CredentialError::Configuration("key ID is missing".into()));
        }
        Ok(Self {
            key_id,
            storage,
            cached: Mutex::new(None),
        })
    }

    pub async fn bootstrap(&self) -> std::result::Result<(), CredentialError> {
        let mut cached = self.cached.lock().await;
        if cached.is_some() {
            return Ok(());
        }
        let pem = match self.storage.load(&self.key_id)? {
            Some(pem) => pem,
            None => {
                let key = RsaPrivateKey::new(&mut OsRng, 2048)
                    .map_err(|error| CredentialError::Key(error.to_string()))?;
                let encoded = key
                    .to_pkcs8_pem(LineEnding::LF)
                    .map_err(|error| CredentialError::Key(error.to_string()))?;
                let pem = SecretString::new(encoded.to_string());
                self.storage.store(&self.key_id, &pem)?;
                pem
            }
        };
        let private = RsaPrivateKey::from_pkcs8_pem(pem.expose_secret())
            .map_err(|error| CredentialError::Key(error.to_string()))?;
        let public = private.to_public_key();
        let jwk = PublicJwk {
            kty: "RSA".into(),
            n: URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
            e: URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
            kid: self.key_id.clone(),
            alg: "RS256".into(),
            use_: "sig".into(),
        };
        let signing_key = IdentifiableSigningKey {
            key: SigningKey::rsa_pem(pem),
            issuer: None,
            kid: self.key_id.clone(),
        };
        *cached = Some((signing_key, jwk));
        Ok(())
    }

    pub async fn public_jwks(&self) -> std::result::Result<PublicJwks, CredentialError> {
        self.bootstrap().await?;
        let cached = self.cached.lock().await;
        Ok(PublicJwks {
            keys: vec![cached.as_ref().expect("bootstrapped").1.clone()],
        })
    }
}

#[async_trait]
impl PrivateKeyring for ManagedRsaKeyring {
    async fn key(&self, _usage: &str) -> std::result::Result<IdentifiableSigningKey, JwtError> {
        self.bootstrap()
            .await
            .map_err(|error| JwtError::Key(error.to_string()))?;
        let cached = self.cached.lock().await;
        Ok(cached.as_ref().expect("bootstrapped").0.clone())
    }
}

/// Managed private-key JWT application credential.
///
/// Unlike SDKs that receive a framework-specific `resource_client_id` during
/// request handling, this framework-neutral API requires the client ID when it
/// is constructed. The token endpoint always comes from [`CredentialContext`],
/// keeping discovery and HTTP dispatch in [`crate::Client`].
#[derive(Clone)]
pub struct WebIdentity {
    client_id: String,
    keyring: Arc<ManagedRsaKeyring>,
    signer: JwtSigner,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for WebIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebIdentity")
            .field("client_id", &self.client_id)
            .field("keyring", &self.keyring)
            .finish_non_exhaustive()
    }
}

impl WebIdentity {
    pub fn new(
        client_id: impl Into<String>,
        keyring: Arc<ManagedRsaKeyring>,
    ) -> std::result::Result<Self, CredentialError> {
        let client_id = client_id.into();
        if client_id.trim().is_empty() {
            return Err(CredentialError::MissingClientId);
        }
        let signer = JwtSigner::new(keyring.clone());
        Ok(Self {
            client_id,
            keyring,
            signer,
            clock: Arc::new(SystemClock),
        })
    }

    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub async fn public_jwks(&self) -> std::result::Result<PublicJwks, CredentialError> {
        self.keyring.public_jwks().await
    }

    /// Returns the conventional JWKS URL at the supplied application's origin.
    pub fn client_jwks_url(application_url: &Url) -> Url {
        let mut url = application_url.clone();
        let _ = url.set_username("");
        let _ = url.set_password(None);
        url.set_path("/.well-known/jwks.json");
        url.set_query(None);
        url.set_fragment(None);
        url
    }
}

#[async_trait]
impl ApplicationCredential for WebIdentity {
    async fn prepare(&self, context: CredentialContext<'_>) -> SdkResult<ClientAuthentication> {
        if self.client_id.trim().is_empty() {
            return Err(CredentialError::MissingClientId.into());
        }
        if context.token_endpoint.as_str().is_empty() {
            return Err(CredentialError::MissingTokenEndpoint.into());
        }
        let issued_at = self
            .clock
            .now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| Error::Credential(CredentialError::Configuration(error.to_string())))?
            .as_secs();
        let claims = JwtClaims {
            issuer: Some(self.client_id.clone()),
            subject: Some(self.client_id.clone()),
            audience: vec![context.token_endpoint.to_string()],
            issued_at: Some(issued_at),
            expires_at: Some(issued_at + 300),
            jwt_id: Some(Uuid::new_v4().to_string()),
            ..JwtClaims::default()
        };
        let assertion = self.signer.sign(claims).await?;
        Ok(ClientAuthentication::Assertion {
            client_id: Some(self.client_id.clone()),
            assertion,
            assertion_type: JWT_BEARER_ASSERTION_TYPE.into(),
        })
    }
}
