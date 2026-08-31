//! RFC 8414 discovery and JSON Web Key Set resolution.

use std::{
    collections::HashMap,
    fmt,
    sync::Arc,
    time::{Duration, SystemTime},
};

use async_trait::async_trait;
use http::{Method, StatusCode};
use jsonwebtoken::{
    jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse},
    Algorithm, DecodingKey,
};
use serde::Deserialize;
use tokio::sync::Mutex;
use url::Url;

use crate::{
    jwt::{OAuthKeyring, VerificationKey},
    protocol::discovery_url,
    Clock, HttpRequest, HttpTransport, ReqwestTransport, SystemClock,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JwksError {
    #[error("authorization-server discovery failed: {0}")]
    Discovery(String),
    #[error("JWKS request failed: {0}")]
    Fetch(String),
    #[error("JWKS does not contain key `{0}`")]
    KeyNotFound(String),
    #[error("invalid JWK: {0}")]
    InvalidKey(String),
}

#[derive(Clone)]
struct Timed<T> {
    value: T,
    expires: SystemTime,
}

#[derive(Default)]
struct Cache {
    discovery: HashMap<String, Timed<Url>>,
    keys: HashMap<(String, String), Timed<VerificationKey>>,
}

/// Network-backed OAuth keyring with issuer-partitioned discovery and key caches.
#[derive(Clone)]
pub struct JwksKeyring {
    transport: Arc<dyn HttpTransport>,
    clock: Arc<dyn Clock>,
    key_ttl: Duration,
    discovery_ttl: Duration,
    fetch_timeout: Duration,
    max_keys: usize,
    cache: Arc<Mutex<Cache>>,
}

impl fmt::Debug for JwksKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwksKeyring")
            .field("key_ttl", &self.key_ttl)
            .field("discovery_ttl", &self.discovery_ttl)
            .field("fetch_timeout", &self.fetch_timeout)
            .field("max_keys", &self.max_keys)
            .finish_non_exhaustive()
    }
}

impl Default for JwksKeyring {
    fn default() -> Self {
        Self::new(Arc::new(ReqwestTransport::new(reqwest::Client::new())))
    }
}

impl JwksKeyring {
    pub fn new(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport,
            clock: Arc::new(SystemClock),
            key_ttl: Duration::from_secs(300),
            discovery_ttl: Duration::from_secs(3600),
            fetch_timeout: Duration::from_secs(10),
            max_keys: 256,
            cache: Arc::new(Mutex::new(Cache::default())),
        }
    }
    pub fn clock(mut self, value: Arc<dyn Clock>) -> Self {
        self.clock = value;
        self
    }
    pub fn key_ttl(mut self, value: Duration) -> Self {
        self.key_ttl = value;
        self
    }
    pub fn discovery_ttl(mut self, value: Duration) -> Self {
        self.discovery_ttl = value;
        self
    }
    pub fn fetch_timeout(mut self, value: Duration) -> Self {
        self.fetch_timeout = value;
        self
    }
    pub fn max_keys(mut self, value: usize) -> Self {
        self.max_keys = value.max(1);
        self
    }

    async fn fetch(&self, url: Url, kind: &'static str) -> Result<Vec<u8>, JwksError> {
        let response = tokio::time::timeout(
            self.fetch_timeout,
            self.transport.execute(HttpRequest::new(Method::GET, url)),
        )
        .await
        .map_err(|_| {
            if kind == "discovery" {
                JwksError::Discovery("request timed out".into())
            } else {
                JwksError::Fetch("request timed out".into())
            }
        })?
        .map_err(|e| {
            if kind == "discovery" {
                JwksError::Discovery(e.to_string())
            } else {
                JwksError::Fetch(e.to_string())
            }
        })?;
        if response.status != StatusCode::OK {
            let message = format!("server returned HTTP {}", response.status);
            return Err(if kind == "discovery" {
                JwksError::Discovery(message)
            } else {
                JwksError::Fetch(message)
            });
        }
        Ok(response.body)
    }

    async fn discovered_jwks(
        &self,
        issuer: &Url,
        cache: &mut Cache,
        now: SystemTime,
    ) -> Result<Url, JwksError> {
        let id = normalize(issuer);
        if let Some(hit) = cache.discovery.get(&id).filter(|v| v.expires > now) {
            return Ok(hit.value.clone());
        }
        #[derive(Deserialize)]
        struct Metadata {
            issuer: Url,
            jwks_uri: Url,
        }
        let body = self.fetch(discovery_url(issuer), "discovery").await?;
        let metadata: Metadata = serde_json::from_slice(&body)
            .map_err(|e| JwksError::Discovery(format!("invalid JSON: {e}")))?;
        if normalize(&metadata.issuer) != id {
            return Err(JwksError::Discovery(
                "metadata issuer does not match requested issuer".into(),
            ));
        }
        if metadata.jwks_uri.origin() != issuer.origin() {
            return Err(JwksError::Discovery(
                "jwks_uri must have the same origin as the issuer".into(),
            ));
        }
        cache.discovery.insert(
            id,
            Timed {
                value: metadata.jwks_uri.clone(),
                expires: now + self.discovery_ttl,
            },
        );
        Ok(metadata.jwks_uri)
    }
}

#[async_trait]
impl OAuthKeyring for JwksKeyring {
    async fn key(&self, issuer: &Url, kid: &str) -> Result<VerificationKey, JwksError> {
        let issuer_id = normalize(issuer);
        let cache_key = (issuer_id.clone(), kid.to_owned());
        let now = self.clock.now();
        let mut cache = self.cache.lock().await;
        if let Some(hit) = cache.keys.get(&cache_key).filter(|v| v.expires > now) {
            return Ok(hit.value.clone());
        }
        cache.keys.remove(&cache_key);
        let jwks_uri = self.discovered_jwks(issuer, &mut cache, now).await?;
        let body = self.fetch(jwks_uri, "jwks").await?;
        let set: JwkSet = serde_json::from_slice(&body)
            .map_err(|e| JwksError::Fetch(format!("invalid JSON: {e}")))?;
        let jwk = set
            .keys
            .iter()
            .find(|jwk| jwk.common.key_id.as_deref() == Some(kid))
            .ok_or_else(|| JwksError::KeyNotFound(kid.to_owned()))?;
        let key = verification_key(jwk)?;
        if cache.keys.len() >= self.max_keys {
            if let Some(oldest) = cache
                .keys
                .iter()
                .min_by_key(|(_, v)| v.expires)
                .map(|(k, _)| k.clone())
            {
                cache.keys.remove(&oldest);
            }
        }
        cache.keys.insert(
            cache_key,
            Timed {
                value: key.clone(),
                expires: now + self.key_ttl,
            },
        );
        Ok(key)
    }
    async fn invalidate(&self, issuer: &Url, kid: &str) {
        let mut cache = self.cache.lock().await;
        let id = normalize(issuer);
        cache.keys.remove(&(id.clone(), kid.to_owned()));
        cache.discovery.remove(&id);
    }
    async fn clear(&self) {
        *self.cache.lock().await = Cache::default();
    }
}

fn normalize(url: &Url) -> String {
    url.as_str().trim_end_matches('/').to_owned()
}

fn verification_key(jwk: &Jwk) -> Result<VerificationKey, JwksError> {
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|usage| *usage != PublicKeyUse::Signature)
        || jwk
            .common
            .key_operations
            .as_ref()
            .is_some_and(|operations| !operations.contains(&KeyOperations::Verify))
    {
        return Err(JwksError::InvalidKey(
            "JWK is not permitted for signature verification".into(),
        ));
    }
    let algorithms = match jwk.common.key_algorithm {
        Some(KeyAlgorithm::RS256) => vec![Algorithm::RS256],
        Some(KeyAlgorithm::ES256) => vec![Algorithm::ES256],
        Some(_) => {
            return Err(JwksError::InvalidKey(
                "JWK algorithm is not supported".into(),
            ))
        }
        None => match jwk.algorithm {
            AlgorithmParameters::RSA(_) => vec![Algorithm::RS256],
            AlgorithmParameters::EllipticCurve(_) => vec![Algorithm::ES256],
            _ => {
                return Err(JwksError::InvalidKey(
                    "JWK key type is not supported".into(),
                ))
            }
        },
    };
    let key = DecodingKey::from_jwk(jwk).map_err(|e| JwksError::InvalidKey(e.to_string()))?;
    Ok(VerificationKey { key, algorithms })
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::Arc};

    use http::HeaderMap;

    use super::*;
    use crate::{Error, HttpResponse, Result};

    struct MockTransport {
        responses: Mutex<VecDeque<HttpResponse>>,
        urls: Mutex<Vec<Url>>,
    }
    #[async_trait]
    impl HttpTransport for MockTransport {
        async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
            self.urls.lock().await.push(request.url);
            self.responses.lock().await.pop_front().ok_or_else(|| {
                Error::protocol(
                    crate::ProtocolErrorKind::InvalidResponse,
                    "unexpected request",
                )
            })
        }
    }
    fn response(body: impl Into<Vec<u8>>) -> HttpResponse {
        HttpResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: body.into(),
        }
    }
    const JWKS: &str = r#"{"keys":[{"kty":"RSA","kid":"same-kid","alg":"RS256","n":"yRE6rHuNR0QbHO3H3Kt2pOKGVhQqGZXInOduQNxXzuKlvQTLUTv4l4sggh5_CYYi_cvI-SXVT9kPWSKXxJXBXd_4LkvcPuUakBoAkfh-eiFVMh2VrUyWyj3MFl0HTVF9KwRXLAcwkREiS3npThHRyIxuy0ZMeZfxVL5arMhw1SRELB8HoGfG_AtH89BIE9jDBHZ9dLelK9a184zAf8LwoPLxvJb3Il5nncqPcSfKDDodMFBIMc4lQzDKL5gvmiXLXB1AGLm8KBjfE8s3L5xqi-yUod-j8MtvIj812dkS4QMiRVN_by2h3ZY8LYVGrqZXZTcgn2ujn8uKjXLZVD5TdQ","e":"AQAB"}]}"#;

    #[tokio::test]
    async fn caches_discovery_by_issuer_and_keys_by_issuer_and_kid() {
        let transport = Arc::new(MockTransport {
            responses: Mutex::new(VecDeque::from([
                response(
                    r#"{"issuer":"https://one.example","jwks_uri":"https://one.example/keys"}"#,
                ),
                response(JWKS),
                response(
                    r#"{"issuer":"https://two.example","jwks_uri":"https://two.example/keys"}"#,
                ),
                response(JWKS),
            ])),
            urls: Mutex::new(Vec::new()),
        });
        let keyring = JwksKeyring::new(transport.clone());
        let one = Url::parse("https://one.example").unwrap();
        let two = Url::parse("https://two.example").unwrap();
        keyring.key(&one, "same-kid").await.unwrap();
        keyring.key(&one, "same-kid").await.unwrap();
        keyring.key(&two, "same-kid").await.unwrap();
        let urls = transport.urls.lock().await;
        assert_eq!(urls.len(), 4);
        assert_eq!(urls[0].path(), "/.well-known/oauth-authorization-server");
    }

    #[tokio::test]
    async fn invalidation_drops_key_and_discovery_and_cross_origin_jwks_is_rejected() {
        let transport = Arc::new(MockTransport {
            responses: Mutex::new(VecDeque::from([response(
                r#"{"issuer":"https://issuer.example","jwks_uri":"https://keys.evil/keys"}"#,
            )])),
            urls: Mutex::new(Vec::new()),
        });
        let keyring = JwksKeyring::new(transport);
        let error = keyring
            .key(&Url::parse("https://issuer.example").unwrap(), "same-kid")
            .await
            .unwrap_err();
        assert!(matches!(error, JwksError::Discovery(_)));
    }
}
