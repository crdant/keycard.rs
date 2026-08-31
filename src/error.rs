use std::error::Error as StdError;

use http::StatusCode;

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

/// Errors returned by the Keycard SDK.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid configuration: {0}")]
    Configuration(String),

    #[error(transparent)]
    Credential(#[from] crate::credential::CredentialError),

    #[error("HTTP transport failed: {source}")]
    Transport {
        #[source]
        source: BoxError,
    },

    #[error("server returned HTTP {status}: {body}")]
    Http { status: StatusCode, body: String },

    #[error(transparent)]
    OAuth(OAuthError),

    #[error("invalid OAuth response: {0}")]
    Protocol(String),

    #[error(transparent)]
    Jwt(#[from] crate::jwt::JwtError),

    #[error(transparent)]
    Jwks(#[from] crate::jwks::JwksError),
}

/// Error response returned by an OAuth endpoint.
#[derive(Debug)]
pub struct OAuthError {
    pub status: StatusCode,
    pub code: String,
    pub description: Option<String>,
    pub uri: Option<String>,
}

impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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

impl std::error::Error for OAuthError {}

impl Error {
    pub(crate) fn transport(error: impl StdError + Send + Sync + 'static) -> Self {
        Self::Transport {
            source: Box::new(error),
        }
    }

    pub(crate) fn oauth(
        status: StatusCode,
        code: String,
        description: Option<String>,
        uri: Option<String>,
    ) -> Self {
        Self::OAuth(OAuthError {
            status,
            code,
            description,
            uri,
        })
    }
}

impl Error {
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
