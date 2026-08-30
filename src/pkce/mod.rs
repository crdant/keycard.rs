//! RFC 7636 PKCE primitives and optional native-app authentication.
//!
//! The verifier, challenge, and authorization URL helpers are always
//! available. Enable `native-auth` for browser and loopback callback support.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use url::Url;

use crate::{AuthorizeRequest, Pkce, SecretString};

#[cfg(feature = "native-auth")]
mod native;
#[cfg(feature = "native-auth")]
pub use native::{
    BrowserOpener, CallbackServer, DefaultBrowserOpener, NativeAuthenticationBuilder,
    PendingCallback, DEFAULT_AUTHORIZATION_TIMEOUT, DEFAULT_REDIRECT_URI,
};

/// RFC 7636 code challenge method.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PkceMethod {
    /// SHA-256 challenge method. This is the secure default.
    #[default]
    S256,
    /// Verifier used directly as the challenge. Prefer [`Self::S256`].
    Plain,
}

impl PkceMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::S256 => "S256",
            Self::Plain => "plain",
        }
    }
}

/// Generates an RFC 7636 verifier with the maximum 128-character length.
pub fn generate_code_verifier() -> SecretString {
    let mut random = [0_u8; 96];
    rand::rngs::OsRng.fill_bytes(&mut random);
    URL_SAFE_NO_PAD.encode(random).into()
}

/// Derives an RFC 7636 S256 challenge from a verifier.
pub fn generate_code_challenge(verifier: &str) -> String {
    generate_code_challenge_with_method(verifier, PkceMethod::S256)
}

/// Derives a challenge from a verifier using the selected RFC 7636 method.
pub fn generate_code_challenge_with_method(verifier: &str, method: PkceMethod) -> String {
    match method {
        PkceMethod::S256 => URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        PkceMethod::Plain => verifier.to_owned(),
    }
}

/// Generates a cryptographically random RFC 7636 S256 verifier/challenge pair.
pub fn generate_pkce() -> Pkce {
    generate_pkce_with_method(PkceMethod::S256)
}

/// Generates an RFC 7636 verifier/challenge pair using the selected method.
pub fn generate_pkce_with_method(method: PkceMethod) -> Pkce {
    let verifier = generate_code_verifier();
    let challenge = generate_code_challenge_with_method(verifier.expose_secret(), method);
    Pkce {
        verifier,
        challenge,
    }
}

/// Builds an OAuth authorization URL using PKCE S256.
pub fn authorize_url(endpoint: &Url, request: &AuthorizeRequest) -> Url {
    authorize_url_with_method(endpoint, request, PkceMethod::S256)
}

/// Builds an OAuth authorization URL using the selected PKCE method.
pub fn authorize_url_with_method(
    endpoint: &Url,
    request: &AuthorizeRequest,
    method: PkceMethod,
) -> Url {
    let mut url = endpoint.clone();
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", &request.client_id)
            .append_pair("redirect_uri", request.redirect_uri.as_str())
            .append_pair("code_challenge", &request.code_challenge)
            .append_pair("code_challenge_method", method.as_str());
        if !request.scopes.is_empty() {
            query.append_pair("scope", &request.scopes.join(" "));
        }
        if let Some(state) = &request.state {
            query.append_pair("state", state);
        }
        if let Some(resource) = &request.resource {
            query.append_pair("resource", resource);
        }
    }
    url
}

#[cfg(feature = "native-auth")]
pub(crate) fn random_state() -> String {
    let mut random = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    URL_SAFE_NO_PAD.encode(random)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_pkce_is_url_safe_maximum_length_and_consistent() {
        let pkce = generate_pkce();
        assert_eq!(pkce.verifier.len(), 128);
        assert!(!pkce.verifier.expose_secret().contains('='));
        assert_eq!(
            pkce.challenge,
            URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.verifier.expose_secret().as_bytes()))
        );
    }

    #[test]
    fn supports_plain_only_when_selected() {
        let verifier = "a".repeat(43);
        assert_eq!(
            generate_code_challenge_with_method(&verifier, PkceMethod::Plain),
            verifier
        );
        assert_eq!(PkceMethod::default(), PkceMethod::S256);
    }

    #[test]
    fn builds_authorization_url() {
        let endpoint = Url::parse("https://issuer.example/authorize?prompt=login").unwrap();
        let request = AuthorizeRequest::new(
            "client",
            Url::parse("http://localhost:8765/callback").unwrap(),
            "challenge",
        )
        .scopes(["openid", "profile"])
        .state("state")
        .resource("https://api.example");
        let url = authorize_url(&endpoint, &request);
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query["prompt"], "login");
        assert_eq!(query["scope"], "openid profile");
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["resource"], "https://api.example");
    }
}
