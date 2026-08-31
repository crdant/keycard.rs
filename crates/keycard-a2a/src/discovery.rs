use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use http::{header::ACCEPT, HeaderValue, Method, StatusCode};
use keycard::{HttpRequest, HttpTransport, ReqwestTransport, Url};
use tokio::sync::Mutex;

use crate::{AgentCard, Error, Result};

/// Default duration for which discovered cards remain fresh (15 minutes).
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Clone)]
struct CacheEntry {
    card: AgentCard,
    expires_at: Instant,
}

/// Discovers and caches A2A agent cards.
#[derive(Clone)]
pub struct ServiceDiscovery {
    transport: Arc<dyn HttpTransport>,
    cache_ttl: Duration,
    cache: Arc<Mutex<HashMap<String, CacheEntry>>>,
}

impl Default for ServiceDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceDiscovery {
    /// Creates discovery backed by a default Reqwest transport.
    pub fn new() -> Self {
        Self::with_transport(Arc::new(ReqwestTransport::new(reqwest::Client::new())))
    }

    /// Creates discovery using a shared SDK transport.
    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport,
            cache_ttl: DEFAULT_CACHE_TTL,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Sets the cache TTL. A zero TTL disables effective caching.
    #[must_use = "the cache TTL is applied to the returned discovery service"]
    pub fn with_cache_ttl(mut self, cache_ttl: Duration) -> Self {
        self.cache_ttl = cache_ttl;
        self
    }

    /// Returns a fresh cached card or discovers and caches one.
    pub async fn get_card(&self, target: &Url) -> Result<AgentCard> {
        let key = normalized_target(target);
        let mut cache = self.cache.lock().await;
        if let Some(entry) = cache.get(&key) {
            if Instant::now() < entry.expires_at {
                return Ok(entry.card.clone());
            }
        }

        // Holding the lock coalesces concurrent misses and prevents stale refreshes
        // from overwriting a newer card.
        let card = self.discover(target).await?;
        cache.insert(
            key,
            CacheEntry {
                card: card.clone(),
                expires_at: Instant::now() + self.cache_ttl,
            },
        );
        Ok(card)
    }

    /// Fetches the card regardless of cache state and replaces its cache entry.
    pub async fn refresh(&self, target: &Url) -> Result<AgentCard> {
        let key = normalized_target(target);
        let mut cache = self.cache.lock().await;
        let card = self.discover(target).await?;
        cache.insert(
            key,
            CacheEntry {
                card: card.clone(),
                expires_at: Instant::now() + self.cache_ttl,
            },
        );
        Ok(card)
    }

    /// Invalidates the cached card for one target.
    pub async fn invalidate(&self, target: &Url) {
        self.cache.lock().await.remove(&normalized_target(target));
    }

    /// Invalidates every cached card.
    pub async fn clear_cache(&self) {
        self.cache.lock().await.clear();
    }

    async fn discover(&self, target: &Url) -> Result<AgentCard> {
        let url = endpoint(target, "/.well-known/agent-card.json")?;
        let mut request = HttpRequest::new(Method::GET, url.clone());
        request
            .headers
            .insert(ACCEPT, HeaderValue::from_static("application/json"));
        let response = self
            .transport
            .execute(request)
            .await
            .map_err(Error::discovery_transport)?;
        if response.status != StatusCode::OK {
            return Err(Error::Discovery {
                message: format!("{url} returned HTTP {}", response.status),
                status: Some(response.status),
                source: None,
            });
        }
        let card: AgentCard = serde_json::from_slice(&response.body)
            .map_err(|error| Error::discovery(format!("invalid card from {url}: {error}")))?;
        if card.name.is_empty() {
            return Err(Error::discovery(format!(
                "card from {url} has an empty `name`"
            )));
        }
        Ok(card)
    }
}

pub(crate) fn normalized_target(target: &Url) -> String {
    let mut normalized = target.clone();
    let path = normalized.path().trim_end_matches('/').to_owned();
    normalized.set_path(&path);
    normalized.set_query(None);
    normalized.set_fragment(None);
    normalized.as_str().trim_end_matches('/').to_owned()
}

pub(crate) fn endpoint(target: &Url, suffix: &str) -> Result<Url> {
    if !matches!(target.scheme(), "http" | "https") || target.host_str().is_none() {
        return Err(Error::Configuration(format!(
            "target must be an absolute HTTP(S) URL: {target}"
        )));
    }
    Url::parse(&format!("{}{}", normalized_target(target), suffix)).map_err(|error| {
        Error::Configuration(format!(
            "target URL cannot be extended with `{suffix}`: {error}"
        ))
    })
}
