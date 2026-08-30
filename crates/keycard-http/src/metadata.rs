use http::{header::CACHE_CONTROL, HeaderValue, StatusCode};
use keycard::Url;
use serde::{Deserialize, Serialize};

use crate::HttpOutcome;

/// RFC 9728 OAuth protected-resource metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: Url,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_servers: Vec<Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<Url>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    #[serde(default = "header_bearer_method")]
    pub bearer_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_signing_alg_values_supported: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_documentation: Option<Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_policy_uri: Option<Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_tos_uri: Option<Url>,
}

impl ProtectedResourceMetadata {
    pub fn new(resource: Url) -> Self {
        Self {
            resource,
            authorization_servers: Vec::new(),
            jwks_uri: None,
            scopes_supported: Vec::new(),
            bearer_methods_supported: header_bearer_method(),
            resource_signing_alg_values_supported: Vec::new(),
            resource_name: None,
            resource_documentation: None,
            resource_policy_uri: None,
            resource_tos_uri: None,
        }
    }

    /// Serializes the metadata as a cacheable JSON HTTP response.
    pub fn http_response(&self) -> Result<HttpOutcome, serde_json::Error> {
        let mut response = HttpOutcome::json(StatusCode::OK, serde_json::to_vec(self)?);
        response.headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=3600"),
        );
        Ok(response)
    }
}

fn header_bearer_method() -> Vec<String> {
    vec!["header".to_owned()]
}

/// Returns `/.well-known/oauth-protected-resource[/original-path]` at the
/// resource's origin. Query and fragment components are excluded.
pub fn protected_resource_metadata_url(resource: &Url) -> Url {
    let mut metadata = resource.clone();
    let _ = metadata.set_username("");
    let _ = metadata.set_password(None);
    let suffix = resource.path().trim_matches('/');
    let path = if suffix.is_empty() {
        "/.well-known/oauth-protected-resource".to_owned()
    } else {
        format!("/.well-known/oauth-protected-resource/{suffix}")
    };
    metadata.set_path(&path);
    metadata.set_query(None);
    metadata.set_fragment(None);
    metadata
}
