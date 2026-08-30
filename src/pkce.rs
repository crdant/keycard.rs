use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use url::Url;

use crate::{AuthorizeRequest, Pkce};

/// Generates a cryptographically random RFC 7636 S256 verifier/challenge pair.
pub fn generate_pkce() -> Pkce {
    let mut random = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let verifier = URL_SAFE_NO_PAD.encode(random);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Pkce {
        verifier: verifier.into(),
        challenge,
    }
}

/// Builds an OAuth authorization URL using PKCE S256.
pub fn authorize_url(endpoint: &Url, request: &AuthorizeRequest) -> Url {
    let mut url = endpoint.clone();
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", &request.client_id)
            .append_pair("redirect_uri", request.redirect_uri.as_str())
            .append_pair("code_challenge", &request.code_challenge)
            .append_pair("code_challenge_method", "S256");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_pkce_is_url_safe_and_consistent() {
        let pkce = generate_pkce();
        assert!(pkce.verifier.len() >= 43);
        assert!(!pkce.verifier.expose_secret().contains('='));
        assert_eq!(
            pkce.challenge,
            URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.verifier.expose_secret().as_bytes()))
        );
    }

    #[test]
    fn builds_authorization_url() {
        let endpoint = Url::parse("https://issuer.example/authorize").unwrap();
        let request = AuthorizeRequest::new(
            "client",
            Url::parse("http://localhost/callback").unwrap(),
            "challenge",
        )
        .scopes(["openid", "profile"])
        .state("state")
        .resource("https://api.example");
        let url = authorize_url(&endpoint, &request);
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query["scope"], "openid profile");
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["resource"], "https://api.example");
    }
}
