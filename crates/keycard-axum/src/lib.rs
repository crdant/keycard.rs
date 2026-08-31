//! Axum and Tower adapters for Keycard authentication.
//!
//! [`KeycardLayer`] authenticates requests using the framework-neutral policy
//! in [`keycard_http`]. The protected resource URL passed to
//! [`KeycardLayer::new`] is always used for OAuth metadata challenges; request
//! `Host`, `Forwarded`, and `X-Forwarded-*` headers are never trusted.
//!
//! Apply [`Router::route_layer`] after adding protected routes when public and
//! protected routes share a router. Unlike [`Router::layer`], `route_layer`
//! only wraps routes that already exist, so a missing route is not turned into
//! an authentication failure:
//!
//! ```
//! # use axum::{routing::get, Router};
//! # use keycard_axum::KeycardLayer;
//! # use keycard_http::{BearerAuthenticator, BearerTokenVerifier};
//! # use url::Url;
//! # fn app<V: BearerTokenVerifier + 'static>(verifier: V) -> Router {
//! let auth = KeycardLayer::new(
//!     BearerAuthenticator::new(verifier),
//!     Url::parse("https://api.example.com/mcp").unwrap(),
//! );
//! let protected = Router::new()
//!     .route("/mcp", get(|| async { "ok" }))
//!     .route_layer(auth);
//! let app = Router::new().merge(protected);
//! # app
//! # }
//! ```
//!
//! To protect every route in a nested service, apply [`Router::layer`] to that
//! router before nesting it. Tower users can equivalently call
//! `KeycardLayer::new(...).layer(service)`.

use std::{
    fmt,
    future::Future,
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use axum::{
    body::Body,
    extract::FromRequestParts,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use http::{request::Parts, Request, StatusCode};
use keycard_http::{
    protected_resource_metadata_url, AuthContext, BearerAuthenticator, BearerTokenVerifier,
    HttpOutcome, ProtectedResourceMetadata,
};
use tower::{Layer, Service};

/// A cloneable Tower layer that authenticates bearer credentials.
///
/// `resource_url` is explicit so deployment-facing security metadata never
/// depends on untrusted request or proxy headers.
pub struct KeycardLayer<V> {
    authenticator: Arc<BearerAuthenticator<V>>,
    resource_url: url::Url,
}

impl<V> KeycardLayer<V> {
    pub fn new(authenticator: BearerAuthenticator<V>, resource_url: url::Url) -> Self {
        Self {
            authenticator: Arc::new(authenticator),
            resource_url,
        }
    }

    /// Returns the externally visible protected-resource URL used by this layer.
    pub fn resource_url(&self) -> &url::Url {
        &self.resource_url
    }
}

impl<V> Clone for KeycardLayer<V> {
    fn clone(&self) -> Self {
        Self {
            authenticator: self.authenticator.clone(),
            resource_url: self.resource_url.clone(),
        }
    }
}

impl<V: fmt::Debug> fmt::Debug for KeycardLayer<V> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeycardLayer")
            .field("authenticator", &self.authenticator)
            .field("resource_url", &self.resource_url)
            .finish()
    }
}

impl<S, V> Layer<S> for KeycardLayer<V> {
    type Service = KeycardService<S, V>;

    fn layer(&self, inner: S) -> Self::Service {
        KeycardService {
            inner,
            authenticator: self.authenticator.clone(),
            resource_url: self.resource_url.clone(),
        }
    }
}

/// The Tower service produced by [`KeycardLayer`].
pub struct KeycardService<S, V> {
    inner: S,
    authenticator: Arc<BearerAuthenticator<V>>,
    resource_url: url::Url,
}

impl<S: Clone, V> Clone for KeycardService<S, V> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            authenticator: self.authenticator.clone(),
            resource_url: self.resource_url.clone(),
        }
    }
}

impl<S: fmt::Debug, V: fmt::Debug> fmt::Debug for KeycardService<S, V> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeycardService")
            .field("inner", &self.inner)
            .field("authenticator", &self.authenticator)
            .field("resource_url", &self.resource_url)
            .finish()
    }
}

impl<S, V, B, R> Service<Request<B>> for KeycardService<S, V>
where
    S: Service<Request<B>, Response = R> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    V: BearerTokenVerifier + Send + Sync + 'static,
    B: Send + 'static,
    R: IntoResponse + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        // Call the instance that poll_ready observed, replacing it with a clone
        // for the next request as recommended for cloneable Tower services.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let authenticator = self.authenticator.clone();
        let resource_url = self.resource_url.clone();

        Box::pin(async move {
            match authenticator
                .authenticate(request.headers(), &resource_url)
                .await
            {
                Ok(context) => {
                    request.extensions_mut().insert(context);
                    inner.call(request).await.map(IntoResponse::into_response)
                }
                Err(error) => Ok(outcome_response(error.into_http_outcome())),
            }
        })
    }
}

fn outcome_response(outcome: HttpOutcome) -> Response {
    let mut response = Response::new(Body::from(outcome.body));
    *response.status_mut() = outcome.status;
    *response.headers_mut() = outcome.headers;
    response
}

/// Authenticated request context extracted from request extensions.
///
/// Extraction removes the context from extensions instead of cloning it, so
/// raw bearer-token storage is not duplicated. Put this extractor after any
/// other extractor that directly reads `AuthContext` from extensions.
pub struct Authenticated(pub AuthContext);

impl Deref for Authenticated {
    type Target = AuthContext;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Authenticated {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl fmt::Debug for Authenticated {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Authenticated")
            .field(&self.0)
            .finish()
    }
}

impl<S> FromRequestParts<S> for Authenticated
where
    S: Send + Sync,
{
    type Rejection = MissingAuthContext;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .remove::<AuthContext>()
            .map(Self)
            .ok_or(MissingAuthContext)
    }
}

/// Extractor rejection indicating that authentication middleware did not run.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MissingAuthContext;

impl fmt::Display for MissingAuthContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("authenticated request context is missing")
    }
}

impl std::error::Error for MissingAuthContext {}

impl IntoResponse for MissingAuthContext {
    fn into_response(self) -> Response {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request context is missing",
        )
            .into_response()
    }
}

/// Builds a router serving metadata at the RFC 9728 path for its resource.
///
/// The response status, headers, and body come directly from
/// [`ProtectedResourceMetadata::http_response`]. The route is ordinarily
/// merged outside the authenticated router so clients can discover it.
pub fn protected_resource_metadata_router(metadata: ProtectedResourceMetadata) -> Router {
    let path = protected_resource_metadata_url(&metadata.resource)
        .path()
        .to_owned();
    let outcome = metadata
        .http_response()
        .expect("protected-resource metadata contains only serializable fields");
    Router::new().route(
        &path,
        get(move || {
            let outcome = outcome.clone();
            async move { outcome_response(outcome) }
        }),
    )
}
