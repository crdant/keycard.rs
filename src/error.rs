use std::error::Error as StdError;

use http::StatusCode;

pub(crate) type BoxError = Box<dyn StdError + Send + Sync>;

/// Errors returned by the Keycard SDK.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid configuration: {0}")]
    Configuration(String),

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
