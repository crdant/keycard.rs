use async_trait::async_trait;
use url::Url;

use crate::{Result, SecretString};

/// Context supplied when a credential prepares authentication for a token
/// endpoint request.
pub struct CredentialContext<'a> {
    pub issuer: &'a Url,
    pub token_endpoint: &'a Url,
    pub grant_type: &'a str,
    pub subject_token: Option<&'a SecretString>,
    pub resource: Option<&'a str>,
}

/// Authentication material applied to an OAuth token request.
#[non_exhaustive]
pub enum ClientAuthentication {
    None,
    Basic {
        client_id: String,
        client_secret: SecretString,
    },
    Assertion {
        client_id: Option<String>,
        assertion: SecretString,
        assertion_type: String,
    },
}

/// Supplies application authentication for outbound OAuth token requests.
///
/// Implementations can select credentials by issuer and asynchronously obtain
/// workload assertions. Unknown issuers should fail closed.
#[async_trait]
pub trait ApplicationCredential: Send + Sync {
    async fn prepare(&self, context: CredentialContext<'_>) -> Result<ClientAuthentication>;

    fn issuers(&self) -> &[Url] {
        &[]
    }
}

/// Static OAuth client ID and secret.
#[derive(Clone, Debug)]
pub struct ClientSecret {
    client_id: String,
    client_secret: SecretString,
}

impl ClientSecret {
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<SecretString>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
        }
    }
}

#[async_trait]
impl ApplicationCredential for ClientSecret {
    async fn prepare(&self, _context: CredentialContext<'_>) -> Result<ClientAuthentication> {
        Ok(ClientAuthentication::Basic {
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
        })
    }
}
