//! JWT signing and verification primitives.

use std::{collections::HashSet, fmt, sync::Arc, time::UNIX_EPOCH};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{decode, decode_header, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::{Clock, SecretString, SystemClock};

pub use jsonwebtoken::Algorithm;

/// Errors produced while signing or verifying JWTs.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JwtError {
    #[error("invalid JWT: {0}")]
    InvalidToken(String),
    #[error("JWT issuer is not trusted")]
    UntrustedIssuer,
    #[error("JWT audience is not accepted")]
    InvalidAudience,
    #[error("JWT has expired")]
    Expired,
    #[error("JWT is not yet valid")]
    NotYetValid,
    #[error("JWT signature is invalid")]
    InvalidSignature,
    #[error("JWT signing failed: {0}")]
    Signing(String),
    #[error("JWT key lookup failed: {0}")]
    Key(String),
    #[error(transparent)]
    Jwks(#[from] crate::jwks::JwksError),
    #[error("invalid JWT verifier configuration: {0}")]
    Configuration(String),
}

/// Standard JWT claims plus arbitrary extension claims.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct JwtClaims {
    #[serde(rename = "iss", skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(rename = "sub", skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(
        rename = "aud",
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "audience"
    )]
    pub audience: Vec<String>,
    #[serde(rename = "exp", skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(rename = "nbf", skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    #[serde(rename = "iat", skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
    #[serde(rename = "jti", skip_serializing_if = "Option::is_none")]
    pub jwt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl fmt::Debug for JwtClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtClaims")
            .field("issuer", &self.issuer)
            .field("subject", &self.subject)
            .field("audience", &self.audience)
            .field("expires_at", &self.expires_at)
            .field("not_before", &self.not_before)
            .field("issued_at", &self.issued_at)
            .field("jwt_id", &self.jwt_id)
            .field("scope", &self.scope)
            .field("client_id", &self.client_id)
            .field("extra", &"[REDACTED]")
            .finish()
    }
}

mod audience {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(values: &[String], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if values.len() == 1 {
            values[0].serialize(serializer)
        } else {
            values.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(String),
            Many(Vec<String>),
        }
        Ok(match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(v) => vec![v],
            OneOrMany::Many(v) => v,
        })
    }
}

/// A private signing key. Its material is always redacted from `Debug`.
#[derive(Clone)]
pub struct SigningKey {
    material: SecretString,
    algorithm: Algorithm,
}

impl SigningKey {
    pub fn rsa_pem(pem: impl Into<SecretString>) -> Self {
        Self {
            material: pem.into(),
            algorithm: Algorithm::RS256,
        }
    }
    pub fn ec_pem(pem: impl Into<SecretString>) -> Self {
        Self {
            material: pem.into(),
            algorithm: Algorithm::ES256,
        }
    }
    fn encoding_key(&self) -> Result<EncodingKey, JwtError> {
        let bytes = self.material.expose_secret().as_bytes();
        match self.algorithm {
            Algorithm::RS256 => EncodingKey::from_rsa_pem(bytes),
            Algorithm::ES256 => EncodingKey::from_ec_pem(bytes),
            _ => unreachable!("constructors restrict signing algorithms"),
        }
        .map_err(|e| JwtError::Signing(e.to_string()))
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

/// A signing key and its JOSE identity.
#[derive(Clone, Debug)]
pub struct IdentifiableSigningKey {
    pub key: SigningKey,
    pub issuer: Option<String>,
    pub kid: String,
}

#[async_trait]
pub trait PrivateKeyring: Send + Sync {
    async fn key(&self, usage: &str) -> Result<IdentifiableSigningKey, JwtError>;
}

/// A fixed private keyring suitable for PEM-backed application credentials.
#[derive(Clone, Debug)]
pub struct PemPrivateKeyring {
    key: IdentifiableSigningKey,
}

impl PemPrivateKeyring {
    pub fn new(key: SigningKey, kid: impl Into<String>, issuer: Option<String>) -> Self {
        Self {
            key: IdentifiableSigningKey {
                key,
                kid: kid.into(),
                issuer,
            },
        }
    }
}

#[async_trait]
impl PrivateKeyring for PemPrivateKeyring {
    async fn key(&self, _usage: &str) -> Result<IdentifiableSigningKey, JwtError> {
        Ok(self.key.clone())
    }
}

#[derive(Clone)]
pub struct JwtSigner {
    keyring: Arc<dyn PrivateKeyring>,
}

impl fmt::Debug for JwtSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtSigner").finish_non_exhaustive()
    }
}

impl JwtSigner {
    pub fn new(keyring: Arc<dyn PrivateKeyring>) -> Self {
        Self { keyring }
    }
    pub async fn sign(&self, mut claims: JwtClaims) -> Result<SecretString, JwtError> {
        let identifiable = self.keyring.key("sign").await?;
        if claims.issuer.as_deref().is_none_or(str::is_empty) {
            claims.issuer = identifiable.issuer;
        }
        let mut header = Header::new(identifiable.key.algorithm);
        header.kid = Some(identifiable.kid);
        let token = encode(&header, &claims, &identifiable.key.encoding_key()?)
            .map_err(|e| JwtError::Signing(e.to_string()))?;
        Ok(SecretString::new(token))
    }
}

/// Public verification key returned by an [`OAuthKeyring`].
#[derive(Clone)]
pub struct VerificationKey {
    pub(crate) key: DecodingKey,
    pub(crate) algorithms: Vec<Algorithm>,
}

impl VerificationKey {
    pub fn rsa_pem(pem: &[u8]) -> Result<Self, JwtError> {
        let key =
            DecodingKey::from_rsa_pem(pem).map_err(|error| JwtError::Key(error.to_string()))?;
        Ok(Self {
            key,
            algorithms: vec![Algorithm::RS256],
        })
    }

    pub fn ec_pem(pem: &[u8]) -> Result<Self, JwtError> {
        let key =
            DecodingKey::from_ec_pem(pem).map_err(|error| JwtError::Key(error.to_string()))?;
        Ok(Self {
            key,
            algorithms: vec![Algorithm::ES256],
        })
    }
}

impl fmt::Debug for VerificationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificationKey")
            .field("algorithms", &self.algorithms)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
pub trait OAuthKeyring: Send + Sync {
    async fn key(&self, issuer: &Url, kid: &str)
        -> Result<VerificationKey, crate::jwks::JwksError>;
    async fn invalidate(&self, issuer: &Url, kid: &str);
    async fn clear(&self);
}

/// Verifies JWTs from an explicit issuer allowlist.
#[derive(Clone)]
pub struct JwtVerifier {
    keyring: Arc<dyn OAuthKeyring>,
    issuers: HashSet<String>,
    audiences: HashSet<String>,
    algorithms: Vec<Algorithm>,
    clock_skew: u64,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("issuers", &self.issuers)
            .field("audiences", &self.audiences)
            .field("algorithms", &self.algorithms)
            .field("clock_skew", &self.clock_skew)
            .finish_non_exhaustive()
    }
}

impl JwtVerifier {
    pub fn new(
        keyring: Arc<dyn OAuthKeyring>,
        issuers: impl IntoIterator<Item = Url>,
    ) -> Result<Self, JwtError> {
        let issuers: HashSet<_> = issuers
            .into_iter()
            .map(|u| u.to_string().trim_end_matches('/').to_owned())
            .collect();
        if issuers.is_empty() {
            return Err(JwtError::Configuration(
                "at least one trusted issuer is required".into(),
            ));
        }
        Ok(Self {
            keyring,
            issuers,
            audiences: HashSet::new(),
            algorithms: vec![Algorithm::RS256],
            clock_skew: 0,
            clock: Arc::new(SystemClock),
        })
    }
    pub fn audiences(mut self, values: impl IntoIterator<Item = String>) -> Self {
        self.audiences = values.into_iter().collect();
        self
    }
    pub fn algorithms(
        mut self,
        values: impl IntoIterator<Item = Algorithm>,
    ) -> Result<Self, JwtError> {
        self.algorithms = values.into_iter().collect();
        if self.algorithms.is_empty() {
            return Err(JwtError::Configuration(
                "at least one algorithm is required".into(),
            ));
        }
        Ok(self)
    }
    pub fn clock_skew(mut self, seconds: u64) -> Self {
        self.clock_skew = seconds;
        self
    }
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub async fn clear_cache(&self) {
        self.keyring.clear().await;
    }

    pub async fn verify(&self, token: &SecretString) -> Result<JwtClaims, JwtError> {
        let raw = token.expose_secret();
        let header = decode_header(raw).map_err(|e| JwtError::InvalidToken(e.to_string()))?;
        if !self.algorithms.contains(&header.alg) {
            return Err(JwtError::InvalidToken(
                "JWT algorithm is not allowed".into(),
            ));
        }
        let kid = header
            .kid
            .ok_or_else(|| JwtError::InvalidToken("missing `kid` header".into()))?;
        let claims = unverified_claims(raw)?;
        self.validate_claims(&claims)?;
        let issuer_text = claims.issuer.as_ref().expect("validated issuer");
        let issuer = Url::parse(issuer_text).map_err(|_| JwtError::UntrustedIssuer)?;

        let first = self.keyring.key(&issuer, &kid).await;
        match first {
            Ok(key)
                if self
                    .verify_signature(raw, &claims, header.alg, &key)
                    .is_ok() =>
            {
                Ok(claims)
            }
            Ok(_) | Err(_) => {
                self.keyring.invalidate(&issuer, &kid).await;
                let key = self.keyring.key(&issuer, &kid).await?;
                self.verify_signature(raw, &claims, header.alg, &key)?;
                Ok(claims)
            }
        }
    }

    fn validate_claims(&self, claims: &JwtClaims) -> Result<(), JwtError> {
        let issuer = claims
            .issuer
            .as_deref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| JwtError::InvalidToken("missing required claim `iss`".into()))?;
        let normalized = issuer.trim_end_matches('/');
        if !self.issuers.contains(normalized) {
            return Err(JwtError::UntrustedIssuer);
        }
        if claims.subject.as_deref().is_none_or(str::is_empty) {
            return Err(JwtError::InvalidToken(
                "missing required claim `sub`".into(),
            ));
        }
        if claims.audience.is_empty() {
            return Err(JwtError::InvalidToken(
                "missing required claim `aud`".into(),
            ));
        }
        if claims.issued_at.is_none() {
            return Err(JwtError::InvalidToken(
                "missing required claim `iat`".into(),
            ));
        }
        if claims.client_id.as_deref().is_none_or(str::is_empty) {
            return Err(JwtError::InvalidToken(
                "missing required claim `client_id`".into(),
            ));
        }
        let exp = claims
            .expires_at
            .ok_or_else(|| JwtError::InvalidToken("missing required claim `exp`".into()))?;
        let now = self
            .clock
            .now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| JwtError::InvalidToken("clock is before Unix epoch".into()))?
            .as_secs();
        if now > exp.saturating_add(self.clock_skew) {
            return Err(JwtError::Expired);
        }
        if claims
            .not_before
            .is_some_and(|nbf| now.saturating_add(self.clock_skew) < nbf)
        {
            return Err(JwtError::NotYetValid);
        }
        if !self.audiences.is_empty()
            && !claims
                .audience
                .iter()
                .any(|aud| self.audiences.contains(aud))
        {
            return Err(JwtError::InvalidAudience);
        }
        Ok(())
    }

    fn verify_signature(
        &self,
        raw: &str,
        expected: &JwtClaims,
        algorithm: Algorithm,
        key: &VerificationKey,
    ) -> Result<(), JwtError> {
        if !key.algorithms.contains(&algorithm) {
            return Err(JwtError::InvalidToken(
                "key type does not support JWT algorithm".into(),
            ));
        }
        let mut validation = Validation::new(algorithm);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let decoded = decode::<JwtClaims>(raw, &key.key, &validation).map_err(|error| {
            if matches!(
                error.kind(),
                jsonwebtoken::errors::ErrorKind::InvalidSignature
            ) {
                JwtError::InvalidSignature
            } else {
                JwtError::InvalidToken(error.to_string())
            }
        })?;
        if &decoded.claims != expected {
            return Err(JwtError::InvalidToken(
                "JWT claims changed during verification".into(),
            ));
        }
        Ok(())
    }
}

fn unverified_claims(token: &str) -> Result<JwtClaims, JwtError> {
    let payload = token
        .split('.')
        .nth(1)
        .ok_or_else(|| JwtError::InvalidToken("JWT must contain three segments".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|e| JwtError::InvalidToken(e.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|e| JwtError::InvalidToken(e.to_string()))
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        time::{Duration, SystemTime},
    };

    use rsa::{
        pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
        RsaPrivateKey,
    };

    use super::*;
    use crate::jwks::JwksError;

    #[derive(Debug)]
    struct FixedClock(SystemTime);
    impl Clock for FixedClock {
        fn now(&self) -> SystemTime {
            self.0
        }
    }

    struct RotatingKeyring {
        first: VerificationKey,
        second: VerificationKey,
        calls: AtomicUsize,
        invalidations: AtomicUsize,
    }
    #[async_trait]
    impl OAuthKeyring for RotatingKeyring {
        async fn key(&self, _: &Url, _: &str) -> Result<VerificationKey, JwksError> {
            Ok(if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.first.clone()
            } else {
                self.second.clone()
            })
        }
        async fn invalidate(&self, _: &Url, _: &str) {
            self.invalidations.fetch_add(1, Ordering::SeqCst);
        }
        async fn clear(&self) {}
    }

    fn rsa_pair() -> (String, VerificationKey) {
        let private = RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
        let private_pem = private.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let public_pem = private
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let key = DecodingKey::from_rsa_pem(public_pem.as_bytes()).unwrap();
        (
            private_pem,
            VerificationKey {
                key,
                algorithms: vec![Algorithm::RS256],
            },
        )
    }

    fn claims(issuer: &str, now: u64) -> JwtClaims {
        JwtClaims {
            issuer: Some(issuer.into()),
            subject: Some("subject".into()),
            audience: vec!["api".into()],
            expires_at: Some(now + 60),
            issued_at: Some(now),
            client_id: Some("client".into()),
            ..JwtClaims::default()
        }
    }

    #[tokio::test]
    async fn signer_defaults_issuer_and_redacts_material() {
        let (private, _) = rsa_pair();
        let key = SigningKey::rsa_pem(private.clone());
        assert!(!format!("{key:?}").contains(&private));
        let signer = JwtSigner::new(Arc::new(PemPrivateKeyring::new(
            key,
            "key-1",
            Some("https://issuer.example".into()),
        )));
        let token = signer.sign(JwtClaims::default()).await.unwrap();
        assert!(!format!("{token:?}").contains(token.expose_secret()));
        assert_eq!(
            decode_header(token.expose_secret()).unwrap().kid.as_deref(),
            Some("key-1")
        );
        assert_eq!(
            unverified_claims(token.expose_secret())
                .unwrap()
                .issuer
                .as_deref(),
            Some("https://issuer.example")
        );
    }

    #[tokio::test]
    async fn rejects_untrusted_issuer_before_lookup_and_retries_rotation_once() {
        let now = 1_700_000_000;
        let (wrong_private, wrong) = rsa_pair();
        let (_, right) = rsa_pair();
        let keyring = Arc::new(RotatingKeyring {
            first: wrong,
            second: right.clone(),
            calls: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
        });
        let verifier = JwtVerifier::new(
            keyring.clone(),
            [Url::parse("https://issuer.example").unwrap()],
        )
        .unwrap()
        .clock(Arc::new(FixedClock(UNIX_EPOCH + Duration::from_secs(now))));
        let untrusted = encode(
            &Header {
                kid: Some("key-1".into()),
                ..Header::new(Algorithm::RS256)
            },
            &claims("https://evil.example", now),
            &EncodingKey::from_rsa_pem(wrong_private.as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            verifier.verify(&SecretString::new(untrusted)).await,
            Err(JwtError::UntrustedIssuer)
        ));
        assert_eq!(keyring.calls.load(Ordering::SeqCst), 0);

        let (right_private, right_key) = rsa_pair();
        let rotating = Arc::new(RotatingKeyring {
            first: right,
            second: right_key,
            calls: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
        });
        let verifier = JwtVerifier::new(
            rotating.clone(),
            [Url::parse("https://issuer.example").unwrap()],
        )
        .unwrap()
        .audiences(["api".into()])
        .clock(Arc::new(FixedClock(UNIX_EPOCH + Duration::from_secs(now))));
        let token = encode(
            &Header {
                kid: Some("key-1".into()),
                ..Header::new(Algorithm::RS256)
            },
            &claims("https://issuer.example", now),
            &EncodingKey::from_rsa_pem(right_private.as_bytes()).unwrap(),
        )
        .unwrap();
        verifier.verify(&SecretString::new(token)).await.unwrap();
        assert_eq!(rotating.calls.load(Ordering::SeqCst), 2);
        assert_eq!(rotating.invalidations.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn reports_an_invalid_signature_after_retrying_key_rotation() {
        let now = 1_700_000_000;
        let (_, wrong) = rsa_pair();
        let (signing_private, _) = rsa_pair();
        let keyring = Arc::new(RotatingKeyring {
            first: wrong.clone(),
            second: wrong,
            calls: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
        });
        let verifier = JwtVerifier::new(
            keyring.clone(),
            [Url::parse("https://issuer.example").unwrap()],
        )
        .unwrap()
        .audiences(["api".into()])
        .clock(Arc::new(FixedClock(UNIX_EPOCH + Duration::from_secs(now))));
        let token = encode(
            &Header {
                kid: Some("key-1".into()),
                ..Header::new(Algorithm::RS256)
            },
            &claims("https://issuer.example", now),
            &EncodingKey::from_rsa_pem(signing_private.as_bytes()).unwrap(),
        )
        .unwrap();

        assert!(matches!(
            verifier.verify(&SecretString::new(token)).await,
            Err(JwtError::InvalidSignature)
        ));
        assert_eq!(keyring.calls.load(Ordering::SeqCst), 2);
        assert_eq!(keyring.invalidations.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn validates_required_claims_expiry_and_audience_without_lookup() {
        let (_, key) = rsa_pair();
        let keyring = Arc::new(RotatingKeyring {
            first: key.clone(),
            second: key,
            calls: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
        });
        let verifier = JwtVerifier::new(
            keyring.clone(),
            [Url::parse("https://issuer.example").unwrap()],
        )
        .unwrap()
        .audiences(["expected".into()])
        .clock(Arc::new(FixedClock(UNIX_EPOCH + Duration::from_secs(100))));
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"key-1"}"#);
        let mut missing = claims("https://issuer.example", 1);
        missing.subject = None;
        let mut expired = claims("https://issuer.example", 1);
        expired.expires_at = Some(99);
        for (invalid, expected) in [
            (missing, "required"),
            (expired, "expired"),
            (claims("https://issuer.example", 100), "audience"),
        ] {
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&invalid).unwrap());
            let result = verifier
                .verify(&SecretString::new(format!("{header}.{payload}.x")))
                .await;
            match expected {
                "required" => assert!(matches!(result, Err(JwtError::InvalidToken(_)))),
                "expired" => assert!(matches!(result, Err(JwtError::Expired))),
                _ => assert!(matches!(result, Err(JwtError::InvalidAudience))),
            }
        }
        assert_eq!(keyring.calls.load(Ordering::SeqCst), 0);
    }
}
