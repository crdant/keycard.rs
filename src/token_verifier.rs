use std::{fmt, sync::Arc};

use url::Url;

use crate::{
    jwks::JwksKeyring,
    jwt::{Algorithm, JwtError, JwtVerifier, OAuthKeyring},
    Clock, SecretString,
};

/// A verified RFC 9068 access token. Raw token material is redacted from `Debug`.
#[derive(Clone)]
pub struct AccessToken {
    pub token: SecretString,
    pub issuer: String,
    pub subject: String,
    pub audiences: Vec<String>,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub expires_at: u64,
    pub resource: Option<String>,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("token", &self.token)
            .field("issuer", &self.issuer)
            .field("subject", &self.subject)
            .field("audiences", &self.audiences)
            .field("client_id", &self.client_id)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .field("resource", &self.resource)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct TokenVerifier {
    jwt: JwtVerifier,
    required_scopes: Vec<String>,
}

impl TokenVerifier {
    pub fn builder(issuers: impl IntoIterator<Item = Url>) -> TokenVerifierBuilder {
        TokenVerifierBuilder {
            issuers: issuers.into_iter().collect(),
            audiences: Vec::new(),
            required_scopes: Vec::new(),
            algorithms: None,
            keyring: None,
            clock: None,
            clock_skew: 0,
        }
    }
    pub async fn verify_token(
        &self,
        token: impl Into<SecretString>,
    ) -> Result<AccessToken, JwtError> {
        let token = token.into();
        let claims = self.jwt.verify(&token).await?;
        let scopes: Vec<String> = claims
            .scope
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if !self
            .required_scopes
            .iter()
            .all(|required| scopes.contains(required))
        {
            return Err(JwtError::InvalidToken(
                "token is missing a required scope".into(),
            ));
        }
        Ok(AccessToken {
            token,
            issuer: claims.issuer.expect("verified"),
            subject: claims.subject.expect("verified"),
            audiences: claims.audience.clone(),
            client_id: claims.client_id.expect("verified"),
            scopes,
            expires_at: claims.expires_at.expect("verified"),
            resource: claims
                .extra
                .get("resource")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .or_else(|| claims.audience.first().cloned()),
        })
    }
    pub async fn clear_cache(&self) {
        self.jwt.clear_cache().await;
    }
}

#[must_use = "a token verifier builder does nothing until build is called"]
pub struct TokenVerifierBuilder {
    issuers: Vec<Url>,
    audiences: Vec<String>,
    required_scopes: Vec<String>,
    algorithms: Option<Vec<Algorithm>>,
    keyring: Option<Arc<dyn OAuthKeyring>>,
    clock: Option<Arc<dyn Clock>>,
    clock_skew: u64,
}

impl TokenVerifierBuilder {
    pub fn audiences(mut self, values: impl IntoIterator<Item = String>) -> Self {
        self.audiences = values.into_iter().collect();
        self
    }
    pub fn required_scopes(mut self, values: impl IntoIterator<Item = String>) -> Self {
        self.required_scopes = values.into_iter().collect();
        self
    }
    pub fn algorithms(mut self, values: impl IntoIterator<Item = Algorithm>) -> Self {
        self.algorithms = Some(values.into_iter().collect());
        self
    }
    pub fn keyring(mut self, value: Arc<dyn OAuthKeyring>) -> Self {
        self.keyring = Some(value);
        self
    }
    pub fn clock(mut self, value: Arc<dyn Clock>) -> Self {
        self.clock = Some(value);
        self
    }
    pub fn clock_skew(mut self, value: u64) -> Self {
        self.clock_skew = value;
        self
    }
    pub fn build(self) -> Result<TokenVerifier, JwtError> {
        let keyring = self
            .keyring
            .unwrap_or_else(|| Arc::new(JwksKeyring::default()));
        let mut jwt = JwtVerifier::new(keyring, self.issuers)?
            .audiences(self.audiences)
            .clock_skew(self.clock_skew);
        if let Some(algorithms) = self.algorithms {
            jwt = jwt.algorithms(algorithms)?;
        }
        if let Some(clock) = self.clock {
            jwt = jwt.clock(clock);
        }
        Ok(TokenVerifier {
            jwt,
            required_scopes: self.required_scopes,
        })
    }
}
