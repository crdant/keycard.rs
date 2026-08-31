use keycard::Url;
use keycard_http::ProtectedResourceMetadata;

/// Fluent, framework-neutral RFC 9728 metadata configuration.
#[derive(Clone, Debug)]
#[must_use = "a metadata builder does nothing until build is called"]
pub struct MetadataBuilder {
    metadata: ProtectedResourceMetadata,
}

impl MetadataBuilder {
    /// Starts metadata for the exact externally visible MCP resource URL.
    pub fn new(resource: Url) -> Self {
        Self {
            metadata: ProtectedResourceMetadata::new(resource),
        }
    }

    /// Advertises one trusted authorization server.
    pub fn authorization_server(mut self, issuer: Url) -> Self {
        self.metadata.authorization_servers.push(issuer);
        self
    }

    /// Advertises trusted authorization servers.
    pub fn authorization_servers<I>(mut self, issuers: I) -> Self
    where
        I: IntoIterator<Item = Url>,
    {
        self.metadata.authorization_servers.extend(issuers);
        self
    }

    /// Advertises a public resource JWKS.
    pub fn jwks_uri(mut self, uri: Url) -> Self {
        self.metadata.jwks_uri = Some(uri);
        self
    }

    /// Advertises supported scopes.
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.metadata.scopes_supported = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the human-readable resource name.
    pub fn resource_name(mut self, name: impl Into<String>) -> Self {
        self.metadata.resource_name = Some(name.into());
        self
    }

    /// Sets resource documentation.
    pub fn documentation(mut self, url: Url) -> Self {
        self.metadata.resource_documentation = Some(url);
        self
    }

    /// Returns the reusable HTTP-layer metadata value.
    pub fn build(self) -> ProtectedResourceMetadata {
        self.metadata
    }
}
