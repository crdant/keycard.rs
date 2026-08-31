use std::{collections::BTreeMap, fmt, sync::Arc};

use keycard::{
    AccessContext, AccessToken, ApplicationCredential, Client, Error, ErrorDetail, HttpTransport,
    ReqwestTransport, Url,
};
use keycard_http::AuthContext;
use tokio::sync::OnceCell;

use crate::Grant;

/// Stable classes of provider configuration failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProviderErrorKind {
    MissingIssuer,
    InvalidIssuer,
}

/// A secret-safe provider configuration error.
pub struct ProviderError {
    kind: ProviderErrorKind,
    message: String,
}

impl ProviderError {
    fn new(kind: ProviderErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Returns the stable failure class.
    pub fn kind(&self) -> ProviderErrorKind {
        self.kind
    }
}

impl fmt::Debug for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProviderError {}

struct IssuerClient {
    issuer: Url,
    client: OnceCell<Client>,
}

/// Framework-neutral authentication provider and issuer-scoped client cache.
#[derive(Clone)]
pub struct AuthProvider {
    inner: Arc<ProviderInner>,
}

struct ProviderInner {
    issuers: BTreeMap<String, IssuerClient>,
    credential: Option<Arc<dyn ApplicationCredential>>,
    transport: Arc<dyn HttpTransport>,
}

impl fmt::Debug for AuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthProvider")
            .field(
                "issuers",
                &self
                    .inner
                    .issuers
                    .values()
                    .map(|entry| &entry.issuer)
                    .collect::<Vec<_>>(),
            )
            .field(
                "credential",
                &self.inner.credential.as_ref().map(|_| "[OPAQUE]"),
            )
            .field("transport", &"[OPAQUE]")
            .finish()
    }
}

/// Fallible configuration for an [`AuthProvider`].
#[derive(Default)]
#[must_use = "an authentication provider builder does nothing until build is called"]
pub struct AuthProviderBuilder {
    issuers: Vec<String>,
    credential: Option<Arc<dyn ApplicationCredential>>,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl AuthProvider {
    /// Starts explicit provider configuration.
    pub fn builder() -> AuthProviderBuilder {
        AuthProviderBuilder::default()
    }

    /// Exchanges grants using a verified HTTP authentication context.
    pub async fn exchange(&self, auth: &AuthContext, grant: &Grant) -> AccessContext {
        self.exchange_token(&auth.access_token, grant).await
    }

    /// Exchanges grants using a verified root access token.
    pub async fn exchange_token(&self, token: &AccessToken, grant: &Grant) -> AccessContext {
        let mut context = AccessContext::new();
        self.exchange_token_into(token, grant, &mut context).await;
        context
    }

    /// Executes a stacked grant and merges it into `context`.
    ///
    /// Later results use [`AccessContext::merge`] semantics: for the same
    /// resource, a later token or error replaces the earlier entry. Unrelated
    /// entries and an earlier global error are preserved.
    pub async fn exchange_into(
        &self,
        auth: &AuthContext,
        grant: &Grant,
        context: &mut AccessContext,
    ) {
        self.exchange_token_into(&auth.access_token, grant, context)
            .await;
    }

    /// Root-token form of [`Self::exchange_into`].
    pub async fn exchange_token_into(
        &self,
        token: &AccessToken,
        grant: &Grant,
        context: &mut AccessContext,
    ) {
        let mut next = AccessContext::new();
        let issuer_key = match issuer_key_from_claim(&token.issuer) {
            Ok(key) => key,
            Err(error) => {
                next.set_error(error);
                context.merge(&next);
                return;
            }
        };
        let Some(entry) = self.inner.issuers.get(&issuer_key) else {
            next.set_error(global_error(
                "unknown_issuer",
                "The verified token issuer is not trusted by this provider.",
            ));
            context.merge(&next);
            return;
        };

        let client = match entry
            .client
            .get_or_try_init(|| async {
                let mut builder = Client::builder(entry.issuer.as_str())
                    .transport_arc(self.inner.transport.clone());
                if let Some(credential) = &self.inner.credential {
                    builder = builder.credential_arc(credential.clone());
                }
                builder.build()
            })
            .await
        {
            Ok(client) => client,
            Err(_) => {
                next.set_error(global_error(
                    "provider_initialization_failed",
                    "The issuer client could not be initialized.",
                ));
                context.merge(&next);
                return;
            }
        };

        for resource in &grant.resources {
            let scopes = grant.scopes_for_resource(resource).iter().cloned();
            let result = if let Some(user_identifier) = grant.substitute_user() {
                client
                    .impersonate(user_identifier, resource)
                    .scopes(scopes)
                    .send()
                    .await
            } else {
                client
                    .exchange(token.token.expose_secret().to_owned())
                    .resource(resource)
                    .scopes(scopes)
                    .send()
                    .await
            };
            match result {
                Ok(exchanged) => next.set_token(resource, exchanged),
                Err(error) => next.set_resource_error(resource, exchange_error(resource, &error)),
            }
        }
        context.merge(&next);
    }
}

impl AuthProviderBuilder {
    /// Trusts one issuer. Calling this repeatedly configures multiple issuers.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuers.push(issuer.into());
        self
    }

    /// Trusts multiple issuers.
    pub fn issuers<I, S>(mut self, issuers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.issuers.extend(issuers.into_iter().map(Into::into));
        self
    }

    /// Configures a shared application credential for every issuer client.
    pub fn credential(mut self, credential: impl ApplicationCredential + 'static) -> Self {
        self.credential = Some(Arc::new(credential));
        self
    }

    /// Configures an already-shared application credential.
    pub fn credential_arc(mut self, credential: Arc<dyn ApplicationCredential>) -> Self {
        self.credential = Some(credential);
        self
    }

    /// Injects the shared transport used for discovery and every exchange.
    pub fn transport(mut self, transport: impl HttpTransport + 'static) -> Self {
        self.transport = Some(Arc::new(transport));
        self
    }

    /// Injects an already-shared transport.
    pub fn transport_arc(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Validates configuration and constructs the provider.
    ///
    /// Issuers advertised by a multi-zone credential are included. At least
    /// one explicit or credential-provided issuer is required.
    pub fn build(self) -> Result<AuthProvider, ProviderError> {
        let mut configured = self.issuers;
        if let Some(credential) = &self.credential {
            configured.extend(credential.issuers().iter().map(Url::to_string));
        }
        if configured.is_empty() {
            return Err(ProviderError::new(
                ProviderErrorKind::MissingIssuer,
                "at least one trusted issuer is required",
            ));
        }

        let mut issuers = BTreeMap::new();
        for issuer in configured {
            let parsed = parse_issuer(&issuer)?;
            let key = normalize_issuer(&parsed);
            issuers.entry(key).or_insert_with(|| IssuerClient {
                issuer: parsed,
                client: OnceCell::new(),
            });
        }

        let transport = self.transport.unwrap_or_else(|| {
            Arc::new(ReqwestTransport::new(Default::default())) as Arc<dyn HttpTransport>
        });
        Ok(AuthProvider {
            inner: Arc::new(ProviderInner {
                issuers,
                credential: self.credential,
                transport,
            }),
        })
    }
}

fn parse_issuer(value: &str) -> Result<Url, ProviderError> {
    let issuer = Url::parse(value).map_err(|_| {
        ProviderError::new(
            ProviderErrorKind::InvalidIssuer,
            "issuer must be an absolute HTTP(S) URL",
        )
    })?;
    if !matches!(issuer.scheme(), "http" | "https")
        || issuer.host_str().is_none()
        || !issuer.username().is_empty()
        || issuer.password().is_some()
        || issuer.query().is_some()
        || issuer.fragment().is_some()
    {
        return Err(ProviderError::new(
            ProviderErrorKind::InvalidIssuer,
            "issuer must be an absolute HTTP(S) URL without credentials, query, or fragment",
        ));
    }
    Ok(issuer)
}

fn normalize_issuer(issuer: &Url) -> String {
    issuer.as_str().trim_end_matches('/').to_owned()
}

fn issuer_key_from_claim(issuer: &str) -> Result<String, ErrorDetail> {
    parse_issuer(issuer)
        .map(|issuer| normalize_issuer(&issuer))
        .map_err(|_| {
            global_error(
                "invalid_issuer",
                "The verified token contains an invalid issuer.",
            )
        })
}

fn global_error(code: &str, message: &str) -> ErrorDetail {
    ErrorDetail {
        message: message.to_owned(),
        code: Some(code.to_owned()),
        description: None,
        raw_error: None,
    }
}

fn exchange_error(resource: &str, error: &Error) -> ErrorDetail {
    let mut detail = ErrorDetail {
        message: format!("Token exchange failed for resource `{resource}`."),
        code: Some(exchange_error_code(error).to_owned()),
        description: None,
        raw_error: None,
    };
    if let Some(oauth) = error.as_oauth() {
        detail.code = Some(oauth.code.clone());
        detail.description = oauth.description.clone();
    }
    detail
}

fn exchange_error_code(error: &Error) -> &'static str {
    match error {
        Error::Credential(_) => "credential_error",
        Error::Transport { .. } => "transport_error",
        Error::Http(_) => "http_error",
        Error::OAuth(_) => "oauth_error",
        Error::Configuration(_) => "configuration_error",
        Error::Protocol(_) => "protocol_error",
        Error::Jwt(_) | Error::Jwks(_) => "verification_dependency_error",
        _ => "exchange_error",
    }
}
