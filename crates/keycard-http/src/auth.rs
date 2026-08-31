use std::{error::Error, fmt};

use async_trait::async_trait;
use http::{
    header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE},
    HeaderMap, HeaderValue, StatusCode,
};
use keycard::{jwks::JwksError, jwt::JwtError, AccessToken, SecretString, TokenVerifier, Url};
use serde::Serialize;

/// A framework-neutral HTTP result ready to be copied into a framework response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpOutcome {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl HttpOutcome {
    pub(crate) fn json(status: StatusCode, body: Vec<u8>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Self {
            status,
            headers,
            body,
        }
    }
}

/// Verified information to store with the request.
#[derive(Clone, Debug)]
pub struct AuthContext {
    pub access_token: AccessToken,
}

/// Stable verifier failure classes used by the HTTP policy layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VerificationError {
    /// The credential cannot authenticate the request.
    InvalidToken,
    /// The credential has expired.
    ExpiredToken,
    /// The credential's cryptographic signature is invalid.
    InvalidSignature,
    /// Discovery, JWKS, or another verification dependency is unavailable.
    TemporarilyUnavailable,
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidToken => "the bearer token is invalid",
            Self::ExpiredToken => "the bearer token has expired",
            Self::InvalidSignature => "the bearer token signature is invalid",
            Self::TemporarilyUnavailable => "token verification is temporarily unavailable",
        })
    }
}

impl Error for VerificationError {}

/// Injectable asynchronous boundary for bearer-token verification.
#[async_trait]
pub trait BearerTokenVerifier: Send + Sync {
    async fn verify(&self, token: SecretString) -> Result<AccessToken, VerificationError>;
}

#[async_trait]
impl BearerTokenVerifier for TokenVerifier {
    async fn verify(&self, token: SecretString) -> Result<AccessToken, VerificationError> {
        self.verify_token(token).await.map_err(classify_jwt_error)
    }
}

fn classify_jwt_error(error: JwtError) -> VerificationError {
    match error {
        JwtError::Jwks(
            JwksError::Discovery(_) | JwksError::Fetch(_) | JwksError::InvalidKey(_),
        )
        | JwtError::Configuration(_)
        | JwtError::Signing(_)
        | JwtError::Key(_) => VerificationError::TemporarilyUnavailable,
        JwtError::Expired => VerificationError::ExpiredToken,
        JwtError::InvalidSignature => VerificationError::InvalidSignature,
        _ => VerificationError::InvalidToken,
    }
}

/// Public authentication failure categories for logging and policy decisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AuthenticationErrorKind {
    MissingCredentials,
    MalformedHeader,
    UnsupportedScheme,
    InvalidToken,
    ExpiredToken,
    InvalidSignature,
    InsufficientScope,
    TemporarilyUnavailable,
}

/// A safe, framework-neutral authentication failure.
pub struct AuthenticationError {
    kind: AuthenticationErrorKind,
    resource_metadata: Url,
    required_scopes: Vec<String>,
}

impl AuthenticationError {
    fn new(kind: AuthenticationErrorKind, resource_metadata: Url) -> Self {
        Self {
            kind,
            resource_metadata,
            required_scopes: Vec::new(),
        }
    }

    fn insufficient_scope(resource_metadata: Url, required_scopes: Vec<String>) -> Self {
        Self {
            kind: AuthenticationErrorKind::InsufficientScope,
            resource_metadata,
            required_scopes,
        }
    }

    pub fn kind(&self) -> AuthenticationErrorKind {
        self.kind
    }

    pub fn required_scopes(&self) -> &[String] {
        &self.required_scopes
    }

    /// Builds a status, safe OAuth JSON body, and challenge (when applicable).
    pub fn into_http_outcome(self) -> HttpOutcome {
        let (status, code, description) = match self.kind {
            AuthenticationErrorKind::MissingCredentials => (
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Bearer credentials are required.",
            ),
            AuthenticationErrorKind::MalformedHeader => (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "The Authorization header is malformed.",
            ),
            AuthenticationErrorKind::UnsupportedScheme => (
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "The authorization scheme must be Bearer.",
            ),
            AuthenticationErrorKind::InvalidToken => (
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "The bearer token is invalid or expired.",
            ),
            AuthenticationErrorKind::ExpiredToken => (
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "The bearer token is invalid or expired.",
            ),
            AuthenticationErrorKind::InvalidSignature => (
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "The bearer token is invalid or expired.",
            ),
            AuthenticationErrorKind::InsufficientScope => (
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                "The bearer token does not grant the required scope.",
            ),
            AuthenticationErrorKind::TemporarilyUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "Token verification is temporarily unavailable.",
            ),
        };

        #[derive(Serialize)]
        struct OAuthBody<'a> {
            error: &'a str,
            error_description: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            scope: Option<&'a str>,
        }

        let scope = if self.required_scopes.is_empty() {
            None
        } else {
            Some(self.required_scopes.join(" "))
        };
        let body = serde_json::to_vec(&OAuthBody {
            error: code,
            error_description: description,
            scope: scope.as_deref(),
        })
        .expect("serializing static OAuth fields cannot fail");
        let mut outcome = HttpOutcome::json(status, body);
        if self.kind != AuthenticationErrorKind::TemporarilyUnavailable {
            let challenge =
                bearer_challenge(code, description, &self.resource_metadata, scope.as_deref());
            outcome.headers.insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_str(&challenge)
                    .expect("challenge contains only validated URLs and static text"),
            );
        }
        outcome
    }
}

impl fmt::Debug for AuthenticationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticationError")
            .field("kind", &self.kind)
            .field("resource_metadata", &self.resource_metadata)
            .field("required_scopes", &self.required_scopes)
            .finish()
    }
}

impl fmt::Display for AuthenticationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            AuthenticationErrorKind::MissingCredentials => "bearer credentials are missing",
            AuthenticationErrorKind::MalformedHeader => "authorization header is malformed",
            AuthenticationErrorKind::UnsupportedScheme => "authorization scheme is unsupported",
            AuthenticationErrorKind::InvalidToken => "bearer token is invalid",
            AuthenticationErrorKind::ExpiredToken => "bearer token has expired",
            AuthenticationErrorKind::InvalidSignature => "bearer token signature is invalid",
            AuthenticationErrorKind::InsufficientScope => "bearer token has insufficient scope",
            AuthenticationErrorKind::TemporarilyUnavailable => {
                "token verification is temporarily unavailable"
            }
        })
    }
}

impl Error for AuthenticationError {}

/// Parses and verifies bearer authentication independently of any web framework.
#[derive(Clone, Debug)]
pub struct BearerAuthenticator<V> {
    verifier: V,
    required_scopes: Vec<String>,
}

impl<V> BearerAuthenticator<V> {
    pub fn new(verifier: V) -> Self {
        Self {
            verifier,
            required_scopes: Vec::new(),
        }
    }

    /// Requires all listed scopes after successful cryptographic verification.
    #[must_use = "required scopes are applied to the returned authenticator"]
    pub fn required_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }
}

impl<V: BearerTokenVerifier> BearerAuthenticator<V> {
    /// Authenticates headers for `resource_url`; its path is reflected in the
    /// RFC 9728 metadata URL advertised by failures.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        resource_url: &Url,
    ) -> Result<AuthContext, AuthenticationError> {
        let metadata_url = crate::protected_resource_metadata_url(resource_url);
        let token = parse_bearer(headers)
            .map_err(|kind| AuthenticationError::new(kind, metadata_url.clone()))?;
        let access_token = self.verifier.verify(token).await.map_err(|error| {
            let kind = match error {
                VerificationError::InvalidToken => AuthenticationErrorKind::InvalidToken,
                VerificationError::ExpiredToken => AuthenticationErrorKind::ExpiredToken,
                VerificationError::InvalidSignature => AuthenticationErrorKind::InvalidSignature,
                VerificationError::TemporarilyUnavailable => {
                    AuthenticationErrorKind::TemporarilyUnavailable
                }
            };
            AuthenticationError::new(kind, metadata_url.clone())
        })?;

        if !self
            .required_scopes
            .iter()
            .all(|scope| access_token.scopes.contains(scope))
        {
            return Err(AuthenticationError::insufficient_scope(
                metadata_url,
                self.required_scopes.clone(),
            ));
        }
        Ok(AuthContext { access_token })
    }
}

fn parse_bearer(headers: &HeaderMap) -> Result<SecretString, AuthenticationErrorKind> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(AuthenticationErrorKind::MissingCredentials);
    };
    if values.next().is_some() {
        return Err(AuthenticationErrorKind::MalformedHeader);
    }
    let value = value
        .to_str()
        .map_err(|_| AuthenticationErrorKind::MalformedHeader)?;
    let Some(space) = value.find(' ') else {
        return Err(AuthenticationErrorKind::MalformedHeader);
    };
    let (scheme, credential) = value.split_at(space);
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(AuthenticationErrorKind::UnsupportedScheme);
    }
    let token = credential.trim_start_matches(' ');
    if token.is_empty()
        || token.len() == credential.len()
        || token.contains(char::is_whitespace)
        || !valid_b64token(token)
    {
        return Err(AuthenticationErrorKind::MalformedHeader);
    }
    Ok(SecretString::new(token))
}

fn valid_b64token(token: &str) -> bool {
    let core = token.trim_end_matches('=');
    !core.is_empty()
        && core.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

fn bearer_challenge(
    code: &str,
    description: &str,
    metadata_url: &Url,
    scope: Option<&str>,
) -> String {
    let mut challenge = format!(
        "Bearer error=\"{}\", error_description=\"{}\", resource_metadata=\"{}\"",
        quote(code),
        quote(description),
        quote(metadata_url.as_str())
    );
    if let Some(scope) = scope {
        challenge.push_str(&format!(", scope=\"{}\"", quote(scope)));
    }
    challenge
}

fn quote(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concrete_verifier_errors_preserve_availability_class() {
        assert_eq!(
            classify_jwt_error(JwtError::Jwks(JwksError::Discovery("secret URL".into()))),
            VerificationError::TemporarilyUnavailable
        );
        assert_eq!(
            classify_jwt_error(JwtError::Jwks(JwksError::Fetch("secret body".into()))),
            VerificationError::TemporarilyUnavailable
        );
        assert_eq!(
            classify_jwt_error(JwtError::Jwks(JwksError::KeyNotFound("secret kid".into()))),
            VerificationError::InvalidToken
        );
        assert_eq!(
            classify_jwt_error(JwtError::Jwks(JwksError::InvalidKey("secret key".into()))),
            VerificationError::TemporarilyUnavailable
        );
        assert_eq!(
            classify_jwt_error(JwtError::Expired),
            VerificationError::ExpiredToken
        );
        assert_eq!(
            classify_jwt_error(JwtError::InvalidSignature),
            VerificationError::InvalidSignature
        );
    }
}
