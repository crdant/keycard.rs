mod authorization_code;
mod client_credentials;
mod refresh_token;
mod registration;
mod token_exchange;

use std::{sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine};
use http::{
    header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    Method,
};
use serde::de::DeserializeOwned;
use tokio::sync::OnceCell;
use url::Url;

use crate::{
    protocol::{discovery_url, parse_token, response_error, validate_metadata},
    ApplicationCredential, AuthorizationServerMetadata, ClientAuthentication, ClientSecret,
    ConfigurationErrorKind, CredentialContext, CredentialError, Error, HttpRequest, HttpResponse,
    HttpTransport, ProtocolErrorKind, ReqwestTransport, Result, SecretString, TokenResponse,
};

pub use authorization_code::AuthorizationCodeBuilder;
pub use client_credentials::ClientCredentialsBuilder;
pub use refresh_token::RefreshTokenBuilder;
pub use registration::RegistrationBuilder;
pub use token_exchange::{ImpersonationBuilder, TokenExchangeBuilder};

#[derive(Clone)]
struct Inner {
    issuer: Url,
    transport: Arc<dyn HttpTransport>,
    credential: Option<Arc<dyn ApplicationCredential>>,
    initial_access_token: Option<SecretString>,
    token_endpoint: Option<Url>,
    registration_endpoint: Option<Url>,
    metadata: OnceCell<AuthorizationServerMetadata>,
}

/// Asynchronous Keycard OAuth client and entry point for fluent OAuth operations.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

/// Fluent configuration for an asynchronous [`Client`].
#[must_use = "a client builder does nothing until build is called"]
pub struct ClientBuilder {
    issuer: String,
    credential: Option<Arc<dyn ApplicationCredential>>,
    initial_access_token: Option<SecretString>,
    token_endpoint: Option<Url>,
    registration_endpoint: Option<Url>,
    timeout: Duration,
    http: Option<reqwest::Client>,
    transport: Option<Arc<dyn HttpTransport>>,
}

impl Client {
    pub fn builder(issuer: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            issuer: issuer.into(),
            credential: None,
            initial_access_token: None,
            token_endpoint: None,
            registration_endpoint: None,
            timeout: Duration::from_secs(30),
            http: None,
            transport: None,
        }
    }

    pub fn new(issuer: impl Into<String>) -> Result<Self> {
        Self::builder(issuer).build()
    }

    /// Returns cached metadata, discovering it on the first call.
    pub async fn discover(&self) -> Result<&AuthorizationServerMetadata> {
        self.inner
            .metadata
            .get_or_try_init(|| async {
                let mut request = HttpRequest::new(Method::GET, discovery_url(&self.inner.issuer));
                request
                    .headers
                    .insert(ACCEPT, HeaderValue::from_static("application/json"));
                let response = self.inner.transport.execute(request).await?;
                parse_json_response(response, |metadata| {
                    validate_metadata(&self.inner.issuer, metadata)
                })
            })
            .await
    }

    /// Resolves the token endpoint from an override or cached discovery.
    pub async fn token_endpoint(&self) -> Result<Url> {
        if let Some(endpoint) = &self.inner.token_endpoint {
            return Ok(endpoint.clone());
        }
        self.discover()
            .await?
            .token_endpoint
            .clone()
            .ok_or(CredentialError::MissingTokenEndpoint.into())
    }

    /// Resolves the authorization endpoint from cached discovery metadata.
    pub async fn authorization_endpoint(&self) -> Result<Url> {
        self.discover()
            .await?
            .authorization_endpoint
            .clone()
            .ok_or_else(|| {
                Error::protocol(
                    ProtocolErrorKind::MissingRequiredField,
                    "metadata does not advertise an authorization_endpoint",
                )
            })
    }

    async fn registration_endpoint(&self) -> Result<Url> {
        if let Some(endpoint) = &self.inner.registration_endpoint {
            return Ok(endpoint.clone());
        }
        self.discover()
            .await?
            .registration_endpoint
            .clone()
            .ok_or_else(|| {
                Error::protocol(
                    ProtocolErrorKind::MissingRequiredField,
                    "metadata does not advertise a registration_endpoint",
                )
            })
    }

    async fn post_form(&self, form: Vec<(&'static str, String)>) -> Result<TokenResponse> {
        let endpoint = self.token_endpoint().await?;
        let mut form = form;
        let mut authorization = None;
        if let Some(credential) = &self.inner.credential {
            let subject_token = form_value(&form, "subject_token").map(SecretString::from);
            let context = CredentialContext {
                issuer: &self.inner.issuer,
                token_endpoint: &endpoint,
                grant_type: form_value(&form, "grant_type").unwrap_or_default(),
                subject_token: subject_token.as_ref(),
                resource: form_value(&form, "resource"),
            };
            match credential.prepare(context).await? {
                ClientAuthentication::None => {}
                ClientAuthentication::Basic {
                    client_id,
                    client_secret,
                } => {
                    if form_value(&form, "client_assertion").is_some()
                        || form_value(&form, "client_assertion_type").is_some()
                    {
                        return Err(Error::configuration(
                            ConfigurationErrorKind::ConflictingOptions,
                            "client assertion and Basic authentication cannot be combined",
                        ));
                    }
                    let encoded =
                        STANDARD.encode(format!("{client_id}:{}", client_secret.expose_secret()));
                    authorization = Some(format!("Basic {encoded}"));
                }
                ClientAuthentication::Assertion {
                    client_id,
                    assertion,
                    assertion_type,
                } => {
                    if let Some(client_id) = client_id {
                        set(&mut form, "client_id", client_id);
                    }
                    set(&mut form, "client_assertion", assertion.into_inner());
                    set(&mut form, "client_assertion_type", assertion_type);
                }
            }
        }

        let body = {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer.extend_pairs(form.iter().map(|(key, value)| (*key, value.as_str())));
            serializer.finish().into_bytes()
        };
        let mut request = HttpRequest::new(Method::POST, endpoint);
        request.headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        if let Some(authorization) = authorization {
            let value = HeaderValue::from_str(&authorization).map_err(|error| {
                Error::configuration(
                    ConfigurationErrorKind::InvalidValue,
                    format!("credential produced an invalid header: {error}"),
                )
            })?;
            request.headers.insert(AUTHORIZATION, value);
        }
        request.body = body;
        let response = self.inner.transport.execute(request).await?;
        if !response.status.is_success() {
            return Err(response_error(
                response.status,
                response.headers,
                &response.body,
            ));
        }
        parse_token(&response.body)
    }

    pub(crate) fn has_credential(&self) -> bool {
        self.inner.credential.is_some()
    }
}

impl ClientBuilder {
    pub fn basic_auth(
        mut self,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        self.credential = Some(Arc::new(ClientSecret::new(client_id, client_secret.into())));
        self
    }

    pub fn credential(mut self, credential: impl ApplicationCredential + 'static) -> Self {
        self.credential = Some(Arc::new(credential));
        self
    }

    pub fn credential_arc(mut self, credential: Arc<dyn ApplicationCredential>) -> Self {
        self.credential = Some(credential);
        self
    }

    pub fn initial_access_token(mut self, token: impl Into<String>) -> Self {
        self.initial_access_token = Some(token.into().into());
        self
    }

    pub fn token_endpoint(mut self, endpoint: Url) -> Self {
        self.token_endpoint = Some(endpoint);
        self
    }

    pub fn registration_endpoint(mut self, endpoint: Url) -> Self {
        self.registration_endpoint = Some(endpoint);
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http = Some(client);
        self
    }

    pub fn transport(mut self, transport: impl HttpTransport + 'static) -> Self {
        self.transport = Some(Arc::new(transport));
        self
    }

    pub fn transport_arc(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    pub fn build(self) -> Result<Client> {
        let issuer = Url::parse(&self.issuer).map_err(|error| {
            Error::configuration(
                ConfigurationErrorKind::InvalidUrl,
                format!("invalid issuer URL: {error}"),
            )
        })?;
        if !matches!(issuer.scheme(), "http" | "https") || issuer.host_str().is_none() {
            return Err(Error::configuration(
                ConfigurationErrorKind::InvalidUrl,
                "issuer must be an absolute HTTP(S) URL",
            ));
        }
        if issuer.query().is_some() || issuer.fragment().is_some() {
            return Err(Error::configuration(
                ConfigurationErrorKind::InvalidUrl,
                "issuer URL cannot contain a query or fragment",
            ));
        }
        if self.transport.is_some() && self.http.is_some() {
            return Err(Error::configuration(
                ConfigurationErrorKind::ConflictingOptions,
                "configure either transport or http_client, not both",
            ));
        }
        let transport: Arc<dyn HttpTransport> = match self.transport {
            Some(transport) => transport,
            None => {
                let http = match self.http {
                    Some(client) => client,
                    None => reqwest::Client::builder()
                        .timeout(self.timeout)
                        .build()
                        .map_err(Error::transport)?,
                };
                Arc::new(ReqwestTransport::new(http))
            }
        };
        Ok(Client {
            inner: Arc::new(Inner {
                issuer,
                transport,
                credential: self.credential,
                initial_access_token: self.initial_access_token,
                token_endpoint: self.token_endpoint,
                registration_endpoint: self.registration_endpoint,
                metadata: OnceCell::new(),
            }),
        })
    }
}

fn push(form: &mut Vec<(&'static str, String)>, key: &'static str, value: Option<String>) {
    if let Some(value) = value {
        form.push((key, value));
    }
}

fn set(form: &mut Vec<(&'static str, String)>, key: &'static str, value: String) {
    if let Some((_, current)) = form.iter_mut().find(|(candidate, _)| *candidate == key) {
        *current = value;
    } else {
        form.push((key, value));
    }
}

fn push_joined(form: &mut Vec<(&'static str, String)>, key: &'static str, values: Vec<String>) {
    if !values.is_empty() {
        form.push((key, values.join(" ")));
    }
}

fn form_value<'a>(form: &'a [(&str, String)], key: &str) -> Option<&'a str> {
    form.iter()
        .find_map(|(candidate, value)| (*candidate == key).then_some(value.as_str()))
}

fn parse_json_response<T, F>(response: HttpResponse, validate: F) -> Result<T>
where
    T: DeserializeOwned,
    F: FnOnce(T) -> Result<T>,
{
    if !response.status.is_success() {
        return Err(response_error(
            response.status,
            response.headers,
            &response.body,
        ));
    }
    let parsed = serde_json::from_slice(&response.body).map_err(|error| {
        Error::protocol(
            ProtocolErrorKind::InvalidResponse,
            format!("response is not valid JSON: {error}"),
        )
    })?;
    validate(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_http_issuers() {
        assert!(matches!(
            Client::new("file:///tmp/issuer"),
            Err(Error::Configuration(_))
        ));
    }

    #[test]
    fn accepts_endpoint_overrides() {
        let client = Client::builder("https://issuer.example")
            .token_endpoint(Url::parse("https://issuer.example/token").unwrap())
            .build()
            .unwrap();
        assert_eq!(
            client.inner.token_endpoint.as_ref().unwrap().as_str(),
            "https://issuer.example/token"
        );
    }

    #[test]
    fn rejects_multiple_transport_configurations() {
        let http = reqwest::Client::new();
        let transport = ReqwestTransport::new(http.clone());
        assert!(matches!(
            Client::builder("https://issuer.example")
                .http_client(http)
                .transport(transport)
                .build(),
            Err(Error::Configuration(_))
        ));
    }
}
