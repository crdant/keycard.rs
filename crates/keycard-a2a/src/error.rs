use std::time::Duration;

use keycard::StatusCode;

use crate::JsonRpcError;

/// Errors produced by A2A discovery and delegation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid A2A configuration: {0}")]
    Configuration(String),

    #[error("agent-card discovery failed: {message}")]
    Discovery {
        message: String,
        status: Option<StatusCode>,
        #[source]
        source: Option<Box<keycard::Error>>,
    },

    #[error("A2A token exchange failed: {0}")]
    Exchange(#[source] Box<keycard::Error>),

    #[error("A2A invocation failed: {message}")]
    Invocation {
        message: String,
        status: Option<StatusCode>,
        rpc_error: Option<JsonRpcError>,
        #[source]
        source: Option<Box<keycard::Error>>,
    },

    #[error("A2A invocation exceeded its {0:?} overall timeout")]
    Timeout(Duration),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn discovery(message: impl Into<String>) -> Self {
        Self::Discovery {
            message: message.into(),
            status: None,
            source: None,
        }
    }

    pub(crate) fn discovery_transport(error: keycard::Error) -> Self {
        Self::Discovery {
            message: "HTTP transport failed".into(),
            status: None,
            source: Some(Box::new(error)),
        }
    }

    pub(crate) fn invocation(message: impl Into<String>) -> Self {
        Self::Invocation {
            message: message.into(),
            status: None,
            rpc_error: None,
            source: None,
        }
    }
}
