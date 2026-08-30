use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value};
use url::Url;

use crate::{error::Error, AuthorizationServerMetadata, Result, TokenResponse};

pub(crate) fn discovery_url(issuer: &Url) -> Url {
    let mut url = issuer.clone();
    let issuer_path = issuer.path().trim_end_matches('/');
    let path = if issuer_path.is_empty() {
        "/.well-known/oauth-authorization-server".to_owned()
    } else {
        format!("/.well-known/oauth-authorization-server{issuer_path}")
    };
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
    url
}

pub(crate) fn validate_metadata(
    expected: &Url,
    metadata: AuthorizationServerMetadata,
) -> Result<AuthorizationServerMetadata> {
    if normalize_issuer(expected) != normalize_issuer(&metadata.issuer) {
        return Err(Error::Protocol(format!(
            "metadata issuer `{}` does not match requested issuer `{expected}`",
            metadata.issuer
        )));
    }
    Ok(metadata)
}

fn normalize_issuer(url: &Url) -> String {
    url.as_str().trim_end_matches('/').to_owned()
}

#[derive(Deserialize)]
struct OAuthErrorBody {
    error: String,
    error_description: Option<String>,
    error_uri: Option<String>,
}

pub(crate) fn response_error(status: StatusCode, body: &[u8]) -> Error {
    if let Ok(error) = serde_json::from_slice::<OAuthErrorBody>(body) {
        return Error::oauth(
            status,
            error.error,
            error.error_description,
            error.error_uri,
        );
    }
    Error::Http {
        status,
        body: String::from_utf8_lossy(body).chars().take(512).collect(),
    }
}

pub(crate) fn parse_token(body: &[u8]) -> Result<TokenResponse> {
    let mut json: Map<String, Value> = serde_json::from_slice(body).map_err(|error| {
        Error::Protocol(format!("token response is not a JSON object: {error}"))
    })?;
    let access_token = take_required_string(&mut json, "access_token")?.into();
    let token_type = take_string(&mut json, "token_type").unwrap_or_else(|| "Bearer".into());
    let expires_in = json.remove("expires_in").and_then(|value| value.as_u64());
    let refresh_token = take_string(&mut json, "refresh_token").map(Into::into);
    let id_token = take_string(&mut json, "id_token").map(Into::into);
    let issued_token_type = take_string(&mut json, "issued_token_type");
    let scope = take_string(&mut json, "scope")
        .map(|scope| scope.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    Ok(TokenResponse {
        access_token,
        token_type,
        expires_in,
        refresh_token,
        id_token,
        scope,
        issued_token_type,
        extra: json,
    })
}

fn take_required_string(json: &mut Map<String, Value>, key: &str) -> Result<String> {
    take_string(json, key)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            Error::Protocol(format!("response is missing required string field `{key}`"))
        })
}

fn take_string(json: &mut Map<String, Value>, key: &str) -> Option<String> {
    json.remove(key)?.as_str().map(str::to_owned)
}

pub(crate) fn substitute_user_token(identifier: &str) -> Result<String> {
    if identifier.is_empty() {
        return Err(Error::Configuration(
            "impersonation user identifier cannot be empty".into(),
        ));
    }
    let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"vnd.kc.su+jwt","alg":"none"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({ "sub": identifier }))
            .expect("serializing a string cannot fail"),
    );
    Ok(format!("{header}.{payload}."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserts_well_known_before_issuer_path() {
        let issuer = Url::parse("https://id.example/zone/one/").unwrap();
        assert_eq!(
            discovery_url(&issuer).as_str(),
            "https://id.example/.well-known/oauth-authorization-server/zone/one"
        );
    }

    #[test]
    fn parses_token_and_preserves_extensions() {
        let token =
            parse_token(br#"{"access_token":"secret","scope":"one two","custom":true}"#).unwrap();
        assert_eq!(token.token_type, "Bearer");
        assert_eq!(token.scope, ["one", "two"]);
        assert_eq!(token.extra["custom"], true);
    }

    #[test]
    fn parses_oauth_error_response() {
        let error = response_error(
            StatusCode::BAD_REQUEST,
            br#"{"error":"invalid_grant","error_description":"expired"}"#,
        );
        let oauth = error.as_oauth().unwrap();
        assert_eq!(oauth.status, StatusCode::BAD_REQUEST);
        assert_eq!(oauth.code, "invalid_grant");
        assert_eq!(oauth.description.as_deref(), Some("expired"));
    }

    #[test]
    fn builds_keycard_substitute_user_token() {
        let token = substitute_user_token("person@example.com").unwrap();
        let parts: Vec<_> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let payload = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&payload).unwrap()["sub"],
            "person@example.com"
        );
    }
}
