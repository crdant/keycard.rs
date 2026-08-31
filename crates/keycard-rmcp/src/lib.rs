//! RMCP adapters for Keycard authentication and delegated access.
//!
//! This crate stores framework-neutral Keycard state in RMCP request
//! extensions. HTTP adapters remain responsible for bearer authentication;
//! after that boundary, use [`KeycardContextExt::apply_keycard_grant`] with the
//! verified [`keycard_http::AuthContext`]. Non-HTTP transports can insert an
//! already prepared [`KeycardAccess`] directly.

use std::{fmt, future::Future, ops::Deref};

use keycard_http::AuthContext;
use keycard_mcp::{AccessContext, AuthProvider, Grant};
use rmcp::{
    handler::server::common::{AsRequestContext, FromContextPart},
    model::Extensions,
    service::RequestContext,
    ErrorData, RoleServer,
};

/// Keycard delegated access attached to one RMCP request.
///
/// Its `Debug` output reports only status and resource names; token and error
/// details are deliberately omitted.
#[derive(Clone, Default)]
pub struct KeycardAccess(AccessContext);

impl KeycardAccess {
    /// Wraps framework-neutral delegated access for insertion into RMCP.
    pub fn new(access: AccessContext) -> Self {
        Self(access)
    }

    /// Returns the framework-neutral access context.
    pub fn as_access_context(&self) -> &AccessContext {
        &self.0
    }

    /// Unwraps the framework-neutral access context.
    pub fn into_access_context(self) -> AccessContext {
        self.0
    }

    /// Extracts Keycard access from an RMCP extension map.
    ///
    /// The error is intentionally stable and contains no type paths or access
    /// diagnostics.
    pub fn from_extensions(extensions: &Extensions) -> Result<Self, ErrorData> {
        extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(missing_access_error)
    }
}

impl From<AccessContext> for KeycardAccess {
    fn from(value: AccessContext) -> Self {
        Self::new(value)
    }
}

impl Deref for KeycardAccess {
    type Target = AccessContext;

    fn deref(&self) -> &Self::Target {
        self.as_access_context()
    }
}

impl fmt::Debug for KeycardAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeycardAccess")
            .field("status", &self.status())
            .field(
                "successful_resources",
                &self.successful_resources().collect::<Vec<_>>(),
            )
            .field(
                "failed_resources",
                &self.failed_resources().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl<C> FromContextPart<C> for KeycardAccess
where
    C: AsRequestContext,
{
    fn from_context_part(context: &mut C) -> Result<Self, ErrorData> {
        Self::from_extensions(&context.as_request_context().extensions)
    }
}

/// Adds and executes Keycard grants on RMCP request-local extension storage.
///
/// Implemented for both [`Extensions`] and `RequestContext<RoleServer>`, so a
/// caller can prepare extensions before dispatch or enrich a live request
/// context without constructing or pattern-matching RMCP's non-exhaustive
/// context type.
pub trait KeycardContextExt {
    /// Returns the currently attached Keycard access, if any.
    fn keycard_access(&self) -> Option<&KeycardAccess>;

    /// Inserts already prepared access and returns the previous value.
    fn insert_keycard_access(&mut self, access: KeycardAccess) -> Option<KeycardAccess>;

    /// Executes `grant` from verified authentication and merges its result into
    /// any existing access using [`AccessContext::merge`] semantics.
    ///
    /// Exchange failures remain represented in the returned and inserted
    /// access context; they are not promoted to RMCP transport errors.
    fn apply_keycard_grant<'a>(
        &'a mut self,
        provider: &'a AuthProvider,
        auth: &'a AuthContext,
        grant: &'a Grant,
    ) -> impl Future<Output = KeycardAccess> + Send + 'a;
}

impl KeycardContextExt for Extensions {
    fn keycard_access(&self) -> Option<&KeycardAccess> {
        self.get()
    }

    fn insert_keycard_access(&mut self, access: KeycardAccess) -> Option<KeycardAccess> {
        self.insert(access)
    }

    #[allow(
        clippy::manual_async_fn,
        reason = "preserves the trait's explicit Send future contract"
    )]
    fn apply_keycard_grant<'a>(
        &'a mut self,
        provider: &'a AuthProvider,
        auth: &'a AuthContext,
        grant: &'a Grant,
    ) -> impl Future<Output = KeycardAccess> + Send + 'a {
        async move {
            let mut access = self
                .keycard_access()
                .map(|access| access.0.clone())
                .unwrap_or_default();
            provider.exchange_into(auth, grant, &mut access).await;
            let access = KeycardAccess::new(access);
            self.insert_keycard_access(access.clone());
            access
        }
    }
}

impl KeycardContextExt for RequestContext<RoleServer> {
    fn keycard_access(&self) -> Option<&KeycardAccess> {
        self.extensions.keycard_access()
    }

    fn insert_keycard_access(&mut self, access: KeycardAccess) -> Option<KeycardAccess> {
        self.extensions.insert_keycard_access(access)
    }

    fn apply_keycard_grant<'a>(
        &'a mut self,
        provider: &'a AuthProvider,
        auth: &'a AuthContext,
        grant: &'a Grant,
    ) -> impl Future<Output = KeycardAccess> + Send + 'a {
        self.extensions.apply_keycard_grant(provider, auth, grant)
    }
}

fn missing_access_error() -> ErrorData {
    ErrorData::invalid_params("Keycard access context is missing", None)
}
