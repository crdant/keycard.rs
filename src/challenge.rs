//! RFC 9728 protected-resource challenge discovery.

use http::{header::ACCEPT, HeaderValue, Method};
use serde::Deserialize;
use serde_json::{Map, Value};
use url::Url;

use crate::{
    protocol::response_error, Error, HttpRequest, HttpTransport, ProtocolErrorKind, Result,
};

/// RFC 9728 protected-resource metadata used by native authorization.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct ProtectedResourceMetadata {
    pub resource: Option<Url>,
    #[serde(default)]
    pub authorization_servers: Vec<Url>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The authorization server selected from a protected-resource challenge.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedAuthorizationServer {
    pub issuer: Url,
    pub resource: Option<Url>,
    pub metadata_url: Url,
}

/// Extracts the RFC 9728 `resource_metadata` URL from `WWW-Authenticate`.
///
/// Quoted values (including quoted-pair escapes) and token values are accepted.
pub fn parse_resource_metadata_url(header: &str) -> Result<Url> {
    let bytes = header.as_bytes();
    let name = b"resource_metadata";
    let mut offset = 0;
    while offset + name.len() <= bytes.len() {
        let Some(relative) = header[offset..]
            .to_ascii_lowercase()
            .find("resource_metadata")
        else {
            break;
        };
        let start = offset + relative;
        let before_ok = start == 0 || !is_token(bytes[start - 1]);
        let after = start + name.len();
        let after_ok = after == bytes.len() || !is_token(bytes[after]);
        if before_ok && after_ok {
            let mut cursor = after;
            while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b'=') {
                cursor += 1;
                while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                    cursor += 1;
                }
                let value = parse_auth_value(header, cursor)?;
                let url = Url::parse(&value).map_err(|error| {
                    Error::protocol(
                        ProtocolErrorKind::InvalidChallenge,
                        format!("invalid resource_metadata URL: {error}"),
                    )
                })?;
                validate_http_url(&url, "resource_metadata")?;
                return Ok(url);
            }
        }
        offset = after;
    }
    Err(Error::protocol(
        ProtocolErrorKind::InvalidChallenge,
        "WWW-Authenticate challenge has no resource_metadata parameter",
    ))
}

/// Fetches and validates an RFC 9728 protected-resource metadata document.
pub async fn fetch_protected_resource_metadata(
    transport: &dyn HttpTransport,
    metadata_url: Url,
) -> Result<ProtectedResourceMetadata> {
    validate_http_url(&metadata_url, "resource_metadata")?;
    let mut request = HttpRequest::new(Method::GET, metadata_url);
    request
        .headers
        .insert(ACCEPT, HeaderValue::from_static("application/json"));
    let response = transport.execute(request).await?;
    if !response.status.is_success() {
        return Err(response_error(
            response.status,
            response.headers,
            &response.body,
        ));
    }
    let metadata: ProtectedResourceMetadata =
        serde_json::from_slice(&response.body).map_err(|e| {
            Error::protocol(
                ProtocolErrorKind::InvalidMetadata,
                format!("protected-resource metadata is not valid JSON: {e}"),
            )
        })?;
    if metadata.authorization_servers.is_empty() {
        return Err(Error::protocol(
            ProtocolErrorKind::MissingRequiredField,
            "protected-resource metadata has no authorization_servers",
        ));
    }
    for issuer in &metadata.authorization_servers {
        validate_http_url(issuer, "authorization server")?;
    }
    Ok(metadata)
}

/// Resolves the first authorization server advertised by an RFC 9728 challenge.
pub async fn resolve_authorization_server(
    transport: &dyn HttpTransport,
    www_authenticate: &str,
) -> Result<ResolvedAuthorizationServer> {
    let metadata_url = parse_resource_metadata_url(www_authenticate)?;
    let metadata = fetch_protected_resource_metadata(transport, metadata_url.clone()).await?;
    Ok(ResolvedAuthorizationServer {
        issuer: metadata.authorization_servers[0].clone(),
        resource: metadata.resource,
        metadata_url,
    })
}

fn parse_auth_value(header: &str, start: usize) -> Result<String> {
    let bytes = header.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        let end = bytes[start..]
            .iter()
            .position(|byte| byte.is_ascii_whitespace() || *byte == b',')
            .map_or(bytes.len(), |position| start + position);
        if start == end {
            return Err(Error::protocol(
                ProtocolErrorKind::InvalidChallenge,
                "resource_metadata value is empty",
            ));
        }
        return Ok(header[start..end].to_owned());
    }

    let mut value = String::new();
    let mut escaped = false;
    for character in header[start + 1..].chars() {
        if escaped {
            value.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            if value.is_empty() {
                return Err(Error::protocol(
                    ProtocolErrorKind::InvalidChallenge,
                    "resource_metadata value is empty",
                ));
            }
            return Ok(value);
        } else {
            value.push(character);
        }
    }
    Err(Error::protocol(
        ProtocolErrorKind::InvalidChallenge,
        "resource_metadata has an unterminated quoted value",
    ))
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn validate_http_url(url: &Url, name: &str) -> Result<()> {
    if matches!(url.scheme(), "http" | "https") && url.host_str().is_some() {
        Ok(())
    } else {
        Err(Error::protocol(
            ProtocolErrorKind::InvalidMetadata,
            format!("{name} must be an absolute HTTP(S) URL"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use http::{HeaderMap, StatusCode};

    use super::*;
    use crate::HttpResponse;

    struct Transport {
        requested: Mutex<Option<Url>>,
        response: Mutex<Option<HttpResponse>>,
    }

    #[async_trait]
    impl HttpTransport for Transport {
        async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
            *self.requested.lock().unwrap() = Some(request.url);
            Ok(self.response.lock().unwrap().take().unwrap())
        }
    }

    #[test]
    fn parses_quoted_unquoted_and_escaped_metadata_urls() {
        assert_eq!(
            parse_resource_metadata_url(
                r#"Bearer realm="api", resource_metadata = "https://api.example/.well-known/oauth-protected-resource""#
            )
            .unwrap()
            .host_str(),
            Some("api.example")
        );
        assert_eq!(
            parse_resource_metadata_url(
                "Bearer resource_metadata=https://api.example/metadata, scope=read"
            )
            .unwrap()
            .path(),
            "/metadata"
        );
        assert_eq!(
            parse_resource_metadata_url(
                r#"Bearer resource_metadata="https:\/\/api.example/escaped""#
            )
            .unwrap()
            .path(),
            "/escaped"
        );
        assert!(parse_resource_metadata_url(r#"Bearer resource_metadata="unterminated"#).is_err());
    }

    #[tokio::test]
    async fn fetches_metadata_and_selects_first_server() {
        let transport = Transport {
            requested: Mutex::new(None),
            response: Mutex::new(Some(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: br#"{"resource":"https://api.example","authorization_servers":["https://first.example","https://second.example"]}"#.to_vec(),
            })),
        };
        let resolved = resolve_authorization_server(
            &transport,
            r#"Bearer resource_metadata="https://api.example/metadata""#,
        )
        .await
        .unwrap();
        assert_eq!(resolved.issuer.as_str(), "https://first.example/");
        assert_eq!(resolved.resource.unwrap().as_str(), "https://api.example/");
        assert_eq!(
            transport
                .requested
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .as_str(),
            "https://api.example/metadata"
        );
    }
}
