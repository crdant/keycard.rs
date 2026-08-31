use std::collections::BTreeMap;

/// A request-local grant for one or more downstream resources.
///
/// Default scopes apply to every resource unless that resource has an
/// explicit override. An explicit empty override suppresses the defaults.
///
/// An adapter may set [`Grant::impersonate`] only from an already-resolved
/// identity derived from verified claims. It must never derive impersonation
/// from an untrusted header, request body, or tool argument.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[must_use = "a grant must be passed to an authentication provider"]
pub struct Grant {
    pub(crate) resources: Vec<String>,
    pub(crate) scopes: Vec<String>,
    pub(crate) resource_scopes: BTreeMap<String, Vec<String>>,
    pub(crate) substitute_user: Option<String>,
}

impl Grant {
    /// Creates a grant for one resource.
    pub fn for_resource(resource: impl Into<String>) -> Self {
        Self {
            resources: vec![resource.into()],
            ..Self::default()
        }
    }

    /// Creates a grant for many resources in exchange order.
    pub fn for_resources<I, R>(resources: I) -> Self
    where
        I: IntoIterator<Item = R>,
        R: Into<String>,
    {
        Self {
            resources: resources.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Appends a downstream resource.
    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resources.push(resource.into());
        self
    }

    /// Adds a default outbound scope.
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    /// Adds default outbound scopes.
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes.extend(scopes.into_iter().map(Into::into));
        self
    }

    /// Adds a scope override for one resource.
    pub fn scope_for(mut self, resource: impl Into<String>, scope: impl Into<String>) -> Self {
        self.resource_scopes
            .entry(resource.into())
            .or_default()
            .push(scope.into());
        self
    }

    /// Replaces the scope override for one resource.
    ///
    /// Passing an empty iterator explicitly requests no scopes for that
    /// resource, rather than falling back to the defaults.
    pub fn scopes_for<I, S>(mut self, resource: impl Into<String>, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.resource_scopes.insert(
            resource.into(),
            scopes.into_iter().map(Into::into).collect(),
        );
        self
    }

    /// Uses substitute-user impersonation for every resource.
    ///
    /// `user_identifier` must already have been resolved from verified claims
    /// by the adapter. This value takes precedence over caller-token exchange.
    pub fn impersonate(mut self, user_identifier: impl Into<String>) -> Self {
        self.substitute_user = Some(user_identifier.into());
        self
    }

    /// Returns resources in deterministic exchange order.
    pub fn resources(&self) -> &[String] {
        &self.resources
    }

    /// Returns the default scopes.
    pub fn default_scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Returns the resolved scopes for a resource.
    pub fn scopes_for_resource(&self, resource: &str) -> &[String] {
        self.resource_scopes
            .get(resource)
            .map(Vec::as_slice)
            .unwrap_or(&self.scopes)
    }

    /// Returns the already-resolved substitute-user identifier, if any.
    pub fn substitute_user(&self) -> Option<&str> {
        self.substitute_user.as_deref()
    }
}
