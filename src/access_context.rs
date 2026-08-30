use crate::{ErrorDetail, ResourceAccessError, TokenResponse};

/// The aggregate result of delegated access-token exchanges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessContextStatus {
    /// Every recorded resource exchange succeeded.
    Success,
    /// At least one resource exchange failed, with no global failure.
    PartialError,
    /// A global failure prevents access to every resource.
    Error,
}

/// Request-local delegated access to multiple resources.
///
/// Resources retain insertion order. Replacing an existing token or error
/// retains its position; changing a resource from success to failure (or back)
/// appends it to the corresponding enumeration.
#[derive(Clone, Debug, Default)]
pub struct AccessContext {
    tokens: Vec<(String, TokenResponse)>,
    resource_errors: Vec<(String, ErrorDetail)>,
    error: Option<ErrorDetail>,
}

impl AccessContext {
    /// Creates an empty, successful access context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an access context populated with successful resource tokens.
    pub fn with_tokens<I, R>(tokens: I) -> Self
    where
        I: IntoIterator<Item = (R, TokenResponse)>,
        R: Into<String>,
    {
        let mut context = Self::new();
        context.set_tokens(tokens);
        context
    }

    /// Returns the aggregate exchange status.
    pub fn status(&self) -> AccessContextStatus {
        if self.error.is_some() {
            AccessContextStatus::Error
        } else if self.resource_errors.is_empty() {
            AccessContextStatus::Success
        } else {
            AccessContextStatus::PartialError
        }
    }

    /// Returns whether the context contains a global or resource failure.
    pub fn has_errors(&self) -> bool {
        self.error.is_some() || !self.resource_errors.is_empty()
    }

    /// Returns whether the context contains a global failure.
    pub fn has_error(&self) -> bool {
        self.error.is_some()
    }

    /// Returns the global failure detail, if one is present.
    pub fn error(&self) -> Option<&ErrorDetail> {
        self.error.as_ref()
    }

    /// Returns whether a resource-specific failure is present.
    pub fn has_resource_error(&self, resource: &str) -> bool {
        self.resource_error(resource).is_some()
    }

    /// Returns the failure detail for a resource, if one is present.
    pub fn resource_error(&self, resource: &str) -> Option<&ErrorDetail> {
        find(&self.resource_errors, resource)
    }

    /// Iterates over resource-specific failures in deterministic order.
    pub fn resource_errors(&self) -> impl ExactSizeIterator<Item = (&str, &ErrorDetail)> {
        self.resource_errors
            .iter()
            .map(|(resource, error)| (resource.as_str(), error))
    }

    /// Returns a token for `resource`, or a typed reason access failed.
    ///
    /// A global error takes precedence over a resource error, which takes
    /// precedence over a missing token.
    pub fn access(&self, resource: &str) -> Result<&TokenResponse, ResourceAccessError> {
        if let Some(details) = &self.error {
            return Err(ResourceAccessError::GlobalError {
                resource: resource.to_owned(),
                details: details.clone(),
            });
        }

        if let Some(details) = self.resource_error(resource) {
            return Err(ResourceAccessError::ResourceError {
                resource: resource.to_owned(),
                details: details.clone(),
            });
        }

        find(&self.tokens, resource).ok_or_else(|| ResourceAccessError::MissingToken {
            resource: resource.to_owned(),
            available_resources: self.successful_resources().map(str::to_owned).collect(),
        })
    }

    /// Iterates over resources with tokens in deterministic order.
    pub fn successful_resources(&self) -> impl ExactSizeIterator<Item = &str> {
        self.tokens.iter().map(|(resource, _)| resource.as_str())
    }

    /// Iterates over resources with errors in deterministic order.
    pub fn failed_resources(&self) -> impl ExactSizeIterator<Item = &str> {
        self.resource_errors
            .iter()
            .map(|(resource, _)| resource.as_str())
    }

    /// Sets a resource token and clears any error for that resource.
    pub fn set_token(&mut self, resource: impl Into<String>, token: TokenResponse) {
        let resource = resource.into();
        remove(&mut self.resource_errors, &resource);
        insert_or_replace(&mut self.tokens, resource, token);
    }

    /// Sets multiple resource tokens using [`Self::set_token`] semantics.
    pub fn set_tokens<I, R>(&mut self, tokens: I)
    where
        I: IntoIterator<Item = (R, TokenResponse)>,
        R: Into<String>,
    {
        for (resource, token) in tokens {
            self.set_token(resource, token);
        }
    }

    /// Sets a resource error and clears any token for that resource.
    pub fn set_resource_error(&mut self, resource: impl Into<String>, error: ErrorDetail) {
        let resource = resource.into();
        remove(&mut self.tokens, &resource);
        insert_or_replace(&mut self.resource_errors, resource, error);
    }

    /// Sets or replaces the global error.
    pub fn set_error(&mut self, error: ErrorDetail) {
        self.error = Some(error);
    }

    /// Merges a later grant into this context.
    ///
    /// Entries from `other` replace entries for the same resource. A global
    /// error from `other` replaces this context's global error; if `other` has
    /// no global error, the existing one is preserved.
    pub fn merge(&mut self, other: &Self) {
        for (resource, token) in &other.tokens {
            self.set_token(resource.clone(), token.clone());
        }
        for (resource, error) in &other.resource_errors {
            self.set_resource_error(resource.clone(), error.clone());
        }
        if let Some(error) = &other.error {
            self.set_error(error.clone());
        }
    }
}

fn find<'a, T>(entries: &'a [(String, T)], resource: &str) -> Option<&'a T> {
    entries
        .iter()
        .find_map(|(candidate, value)| (candidate == resource).then_some(value))
}

fn remove<T>(entries: &mut Vec<(String, T)>, resource: &str) {
    if let Some(index) = entries
        .iter()
        .position(|(candidate, _)| candidate == resource)
    {
        entries.remove(index);
    }
}

fn insert_or_replace<T>(entries: &mut Vec<(String, T)>, resource: String, value: T) {
    if let Some((_, current)) = entries
        .iter_mut()
        .find(|(candidate, _)| candidate == &resource)
    {
        *current = value;
    } else {
        entries.push((resource, value));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Map;

    use super::*;
    use crate::SecretString;

    fn token(value: &str) -> TokenResponse {
        TokenResponse {
            access_token: SecretString::new(value),
            token_type: "Bearer".to_owned(),
            expires_in: None,
            refresh_token: None,
            id_token: None,
            scope: Vec::new(),
            issued_token_type: None,
            extra: Map::new(),
        }
    }

    #[test]
    fn status_reflects_global_and_resource_errors() {
        let mut context = AccessContext::new();
        assert_eq!(context.status(), AccessContextStatus::Success);
        assert!(!context.has_errors());

        let resource_error = ErrorDetail {
            message: "denied".to_owned(),
            code: Some("access_denied".to_owned()),
            description: Some("resource policy rejected access".to_owned()),
            raw_error: Some("upstream diagnostic".to_owned()),
        };
        context.set_resource_error("resource", resource_error.clone());
        assert_eq!(context.status(), AccessContextStatus::PartialError);
        assert!(context.has_errors());
        assert!(!context.has_error());
        assert_eq!(context.resource_error("resource"), Some(&resource_error));
        assert_eq!(
            context.resource_errors().collect::<Vec<_>>(),
            [("resource", &resource_error)]
        );

        let global_error = ErrorDetail::new("authentication failed");
        context.set_error(global_error.clone());
        assert_eq!(context.status(), AccessContextStatus::Error);
        assert!(context.has_error());
        assert_eq!(context.error(), Some(&global_error));
    }

    #[test]
    fn access_returns_each_typed_failure_with_the_expected_precedence() {
        let mut context = AccessContext::with_tokens([("available", token("token"))]);

        assert!(matches!(
            context.access("missing"),
            Err(ResourceAccessError::MissingToken {
                resource,
                available_resources,
            }) if resource == "missing" && available_resources == ["available"]
        ));

        context.set_resource_error("denied", ErrorDetail::new("resource denied"));
        assert!(matches!(
            context.access("denied"),
            Err(ResourceAccessError::ResourceError { resource, details })
                if resource == "denied" && details.message == "resource denied"
        ));

        context.set_error(ErrorDetail::new("global failure"));
        assert!(matches!(
            context.access("denied"),
            Err(ResourceAccessError::GlobalError { resource, details })
                if resource == "denied" && details.message == "global failure"
        ));
    }

    #[test]
    fn token_and_resource_error_replace_each_other() {
        let mut context = AccessContext::new();
        context.set_resource_error("resource", ErrorDetail::new("first error"));
        context.set_token("resource", token("first token"));

        assert!(!context.has_resource_error("resource"));
        assert_eq!(
            context
                .access("resource")
                .unwrap()
                .access_token
                .expose_secret(),
            "first token"
        );

        context.set_resource_error("resource", ErrorDetail::new("second error"));
        assert!(matches!(
            context.access("resource"),
            Err(ResourceAccessError::ResourceError { details, .. })
                if details.message == "second error"
        ));
        assert_eq!(context.successful_resources().count(), 0);
    }

    #[test]
    fn merge_is_deterministic_and_later_grants_win() {
        let mut earlier =
            AccessContext::with_tokens([("one", token("one-old")), ("two", token("two-old"))]);
        earlier.set_resource_error("failed", ErrorDetail::new("old failure"));
        earlier.set_error(ErrorDetail::new("old global"));

        let mut later =
            AccessContext::with_tokens([("three", token("three")), ("failed", token("recovered"))]);
        later.set_resource_error("two", ErrorDetail::new("new failure"));
        later.set_error(ErrorDetail::new("new global"));

        earlier.merge(&later);

        assert_eq!(
            earlier.successful_resources().collect::<Vec<_>>(),
            ["one", "three", "failed"]
        );
        assert_eq!(earlier.failed_resources().collect::<Vec<_>>(), ["two"]);
        assert_eq!(earlier.error().unwrap().message, "new global");
        assert_eq!(
            find(&earlier.tokens, "failed")
                .unwrap()
                .access_token
                .expose_secret(),
            "recovered"
        );
        assert_eq!(
            earlier.resource_error("two").unwrap().message,
            "new failure"
        );
    }

    #[test]
    fn merge_without_a_global_error_preserves_the_existing_error() {
        let mut earlier = AccessContext::new();
        earlier.set_error(ErrorDetail::new("existing"));
        earlier.merge(&AccessContext::with_tokens([("resource", token("token"))]));

        assert_eq!(earlier.error().unwrap().message, "existing");
    }
}
