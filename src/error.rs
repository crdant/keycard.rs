use std::{borrow::Cow, error::Error as StdError, fmt};

use http::{header::RETRY_AFTER, HeaderMap, HeaderValue, StatusCode};

pub(crate) type BoxError = Box<dyn StdError + Send + Sync>;

/// Diagnostic detail recorded for a global or resource token-exchange failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErrorDetail {
    pub message: String,
    pub code: Option<String>,
    pub description: Option<String>,
    pub raw_error: Option<String>,
}

impl ErrorDetail {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: None,
            description: None,
            raw_error: None,
        }
    }
}

/// The reason a resource token could not be accessed.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ResourceAccessError {
    #[error(
        "cannot access resource '{resource}': global authentication error: {}",
        details.message
    )]
    GlobalError {
        resource: String,
        details: ErrorDetail,
    },

    #[error("cannot access resource '{resource}': {}", details.message)]
    ResourceError {
        resource: String,
        details: ErrorDetail,
    },

    #[error(
        "no access token available for resource '{resource}'; available resources: {}",
        available_resources.join(", ")
    )]
    MissingToken {
        resource: String,
        available_resources: Vec<String>,
    },
}

/// Stable category for an invalid SDK configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConfigurationErrorKind {
    InvalidUrl,
    MissingRequiredValue,
    ConflictingOptions,
    InvalidValue,
    Unsupported,
    RuntimeInitialization,
}

/// Details about an invalid SDK configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigurationError {
    kind: ConfigurationErrorKind,
    message: String,
}

impl ConfigurationError {
    /// Returns the machine-matchable configuration failure category.
    pub fn kind(&self) -> ConfigurationErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ConfigurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid configuration: {}", self.message)
    }
}

impl StdError for ConfigurationError {}

/// Stable category for a response or OAuth protocol failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProtocolErrorKind {
    InvalidResponse,
    MissingRequiredField,
    IssuerMismatch,
    InvalidMetadata,
    InvalidChallenge,
    InvalidCallback,
}

/// Details about a response or OAuth protocol failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolError {
    kind: ProtocolErrorKind,
    message: String,
}

impl ProtocolError {
    /// Returns the machine-matchable protocol failure category.
    pub fn kind(&self) -> ProtocolErrorKind {
        self.kind
    }

    /// Returns the human-readable diagnostic.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid OAuth response: {}", self.message)
    }
}

impl StdError for ProtocolError {}

/// A bounded, explicitly accessed diagnostic from a non-OAuth HTTP response.
///
/// Its contents are intentionally omitted from `Debug` and `Display` output.
pub struct ResponseDiagnostic {
    bytes: Vec<u8>,
    truncated: bool,
}

impl ResponseDiagnostic {
    /// Maximum number of upstream response-body bytes retained.
    pub const MAX_BYTES: usize = 512;

    fn from_body(body: &[u8]) -> Self {
        Self {
            bytes: body[..body.len().min(Self::MAX_BYTES)].to_vec(),
            truncated: body.len() > Self::MAX_BYTES,
        }
    }

    /// Returns the retained response-body prefix as bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the retained response-body prefix with invalid UTF-8 replaced.
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }

    /// Reports whether the upstream body exceeded [`Self::MAX_BYTES`].
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl fmt::Debug for ResponseDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseDiagnostic")
            .field("retained_bytes", &self.bytes.len())
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ResponseDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("response diagnostic redacted")
    }
}

/// A non-OAuth unsuccessful HTTP response.
pub struct HttpError {
    status: StatusCode,
    headers: Box<HeaderMap>,
    diagnostic: ResponseDiagnostic,
}

impl HttpError {
    /// Returns the upstream HTTP status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the upstream response headers for explicit inspection.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the upstream `Retry-After` header, when present.
    pub fn retry_after(&self) -> Option<&HeaderValue> {
        self.headers.get(RETRY_AFTER)
    }

    /// Returns the bounded response-body diagnostic for explicit inspection.
    pub fn diagnostic(&self) -> &ResponseDiagnostic {
        &self.diagnostic
    }
}

impl fmt::Debug for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpError")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("diagnostic", &self.diagnostic)
            .finish()
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "server returned HTTP {}", self.status)
    }
}

impl StdError for HttpError {}

/// Errors returned by the Keycard SDK.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Configuration(ConfigurationError),

    #[error(transparent)]
    Credential(#[from] crate::credential::CredentialError),

    #[error("HTTP transport failed: {source}")]
    Transport {
        #[source]
        source: BoxError,
    },

    #[error(transparent)]
    Http(HttpError),

    #[error(transparent)]
    OAuth(OAuthError),

    #[error(transparent)]
    Protocol(ProtocolError),

    #[error(transparent)]
    Jwt(#[from] crate::jwt::JwtError),

    #[error(transparent)]
    Jwks(#[from] crate::jwks::JwksError),
}

/// Error response returned by an OAuth endpoint.
pub struct OAuthError {
    pub status: StatusCode,
    pub code: String,
    pub description: Option<String>,
    pub uri: Option<String>,
    headers: Box<HeaderMap>,
}

impl OAuthError {
    /// Returns the upstream response headers, when the error came from HTTP.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the upstream `Retry-After` header, when present.
    pub fn retry_after(&self) -> Option<&HeaderValue> {
        self.headers.get(RETRY_AFTER)
    }
}

impl fmt::Debug for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthError")
            .field("status", &self.status)
            .field("code", &self.code)
            .field("description", &self.description)
            .field("uri", &self.uri)
            .field("header_count", &self.headers.len())
            .finish()
    }
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OAuth error `{}`", self.code)?;
        if let Some(description) = &self.description {
            write!(f, ": {description}")?;
        }
        if let Some(uri) = &self.uri {
            write!(f, " ({uri})")?;
        }
        Ok(())
    }
}

impl StdError for OAuthError {}

impl Error {
    /// Creates a categorized configuration error.
    pub fn configuration(kind: ConfigurationErrorKind, message: impl Into<String>) -> Self {
        Self::Configuration(ConfigurationError {
            kind,
            message: message.into(),
        })
    }

    /// Creates a categorized protocol error.
    pub fn protocol(kind: ProtocolErrorKind, message: impl Into<String>) -> Self {
        Self::Protocol(ProtocolError {
            kind,
            message: message.into(),
        })
    }

    pub(crate) fn transport(error: impl StdError + Send + Sync + 'static) -> Self {
        Self::Transport {
            source: Box::new(error),
        }
    }

    /// Creates a non-OAuth HTTP error with a bounded response-body diagnostic.
    pub fn http(status: StatusCode, headers: HeaderMap, body: &[u8]) -> Self {
        Self::Http(HttpError {
            status,
            headers: Box::new(headers),
            diagnostic: ResponseDiagnostic::from_body(body),
        })
    }

    /// Creates a typed OAuth endpoint error.
    pub fn oauth(
        status: StatusCode,
        headers: HeaderMap,
        code: String,
        description: Option<String>,
        uri: Option<String>,
    ) -> Self {
        Self::OAuth(OAuthError {
            status,
            code,
            description,
            uri,
            headers: Box::new(headers),
        })
    }

    /// Returns the OAuth endpoint error, if this error came from an OAuth
    /// error response.
    pub fn as_oauth(&self) -> Option<&OAuthError> {
        if let Self::OAuth(error) = self {
            Some(error)
        } else {
            None
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_error_formatting_redacts_headers_and_body() {
        let mut headers = HeaderMap::new();
        headers.insert("x-secret", HeaderValue::from_static("header-secret"));
        let error = Error::http(StatusCode::INTERNAL_SERVER_ERROR, headers, b"body-secret");
        let formatted = format!("{error:?} {error}");
        assert!(!formatted.contains("header-secret"));
        assert!(!formatted.contains("body-secret"));
        assert!(formatted.contains("500"));
    }

    #[test]
    fn http_diagnostic_is_bounded_and_explicit() {
        let body = vec![b'x'; ResponseDiagnostic::MAX_BYTES + 73];
        let Error::Http(error) = Error::http(StatusCode::BAD_GATEWAY, HeaderMap::new(), &body)
        else {
            unreachable!();
        };
        assert_eq!(
            error.diagnostic().as_bytes().len(),
            ResponseDiagnostic::MAX_BYTES
        );
        assert!(error.diagnostic().is_truncated());
        assert_eq!(
            error.diagnostic().to_string_lossy().len(),
            ResponseDiagnostic::MAX_BYTES
        );
    }

    #[test]
    fn oauth_remains_typed_and_transport_preserves_its_source() {
        let oauth = Error::oauth(
            StatusCode::BAD_REQUEST,
            HeaderMap::new(),
            "invalid_grant".into(),
            None,
            None,
        );
        assert_eq!(oauth.as_oauth().unwrap().code, "invalid_grant");
        assert!(StdError::source(&oauth).is_none());

        let transport = Error::transport(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection reset",
        ));
        assert_eq!(
            StdError::source(&transport)
                .unwrap()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }
}
