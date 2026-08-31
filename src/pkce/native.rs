use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Command,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use http::StatusCode;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use url::Url;

use super::{authorize_url_with_method, generate_pkce_with_method, random_state, PkceMethod};
use crate::{
    AuthorizeRequest, Client, ConfigurationErrorKind, Error, ProtocolErrorKind, Result,
    TokenResponse,
};

/// Default native redirect URI (`localhost`, port 8765, path `/callback`).
pub const DEFAULT_REDIRECT_URI: &str = "http://localhost:8765/callback";
/// Default time to wait for an authorization callback.
pub const DEFAULT_AUTHORIZATION_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_REQUEST_SIZE: usize = 16 * 1024;

/// Opens the system browser for native authorization.
pub trait BrowserOpener: Send + Sync {
    fn open(&self, url: &Url) -> Result<()>;
}

impl<F> BrowserOpener for F
where
    F: Fn(&Url) -> Result<()> + Send + Sync,
{
    fn open(&self, url: &Url) -> Result<()> {
        self(url)
    }
}

/// The platform browser opener used by default.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultBrowserOpener;

impl BrowserOpener for DefaultBrowserOpener {
    fn open(&self, url: &Url) -> Result<()> {
        #[cfg(target_os = "windows")]
        let mut command = {
            let mut command = Command::new("cmd");
            command.args(["/C", "start", "", url.as_str()]);
            command
        };
        #[cfg(target_os = "macos")]
        let mut command = {
            let mut command = Command::new("open");
            command.arg(url.as_str());
            command
        };
        #[cfg(all(unix, not(target_os = "macos")))]
        let mut command = {
            let mut command = Command::new("xdg-open");
            command.arg(url.as_str());
            command
        };
        #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
        return Err(Error::configuration(
            ConfigurationErrorKind::Unsupported,
            "opening a browser is unsupported on this platform; provide a BrowserOpener",
        ));

        command.spawn().map_err(Error::transport)?;
        Ok(())
    }
}

/// A bound callback receiver waiting for one authorization response.
#[async_trait]
pub trait PendingCallback: Send {
    async fn wait(self: Box<Self>, expected_state: &str, timeout: Duration) -> Result<String>;
}

/// Injectable seam that binds the redirect listener before the browser opens.
#[async_trait]
pub trait CallbackServer: Send + Sync {
    async fn bind(&self, redirect_uri: &Url) -> Result<Box<dyn PendingCallback>>;
}

#[derive(Default)]
struct LoopbackCallbackServer;

#[async_trait]
impl CallbackServer for LoopbackCallbackServer {
    async fn bind(&self, redirect_uri: &Url) -> Result<Box<dyn PendingCallback>> {
        let address = loopback_address(redirect_uri)?;
        let listener = TcpListener::bind(address).await.map_err(Error::transport)?;
        Ok(Box::new(LoopbackPending {
            listener,
            callback_path: redirect_uri.path().to_owned(),
        }))
    }
}

struct LoopbackPending {
    listener: TcpListener,
    callback_path: String,
}

#[async_trait]
impl PendingCallback for LoopbackPending {
    async fn wait(self: Box<Self>, expected_state: &str, timeout: Duration) -> Result<String> {
        match tokio::time::timeout(timeout, self.receive(expected_state)).await {
            Ok(result) => result,
            Err(_) => Err(Error::protocol(
                ProtocolErrorKind::InvalidCallback,
                format!("authorization callback timed out after {timeout:?}"),
            )),
        }
    }
}

impl LoopbackPending {
    async fn receive(self, expected_state: &str) -> Result<String> {
        let (mut stream, _) = self.listener.accept().await.map_err(Error::transport)?;
        let mut request = Vec::new();
        loop {
            let mut buffer = [0_u8; 2048];
            let count = stream.read(&mut buffer).await.map_err(Error::transport)?;
            if count == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..count]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            if request.len() >= MAX_REQUEST_SIZE {
                write_response(&mut stream, StatusCode::BAD_REQUEST, "Invalid callback").await?;
                return Err(Error::protocol(
                    ProtocolErrorKind::InvalidCallback,
                    "authorization callback request is too large",
                ));
            }
        }

        let result = parse_callback_request(&request, &self.callback_path, expected_state);
        let (status, message) = if result.is_ok() {
            (
                StatusCode::OK,
                "Authentication complete. You can close this window.",
            )
        } else {
            (
                StatusCode::BAD_REQUEST,
                "Authentication failed. Return to the application.",
            )
        };
        write_response(&mut stream, status, message).await?;
        result
    }
}

/// Fluent native-browser authorization-code flow.
#[must_use = "a native-authentication request does nothing until send is called"]
pub struct NativeAuthenticationBuilder {
    client: Client,
    client_id: String,
    redirect_uri: Url,
    scopes: Vec<String>,
    resource: Option<String>,
    pkce_method: PkceMethod,
    timeout: Duration,
    browser: Arc<dyn BrowserOpener>,
    callback: Arc<dyn CallbackServer>,
}

impl NativeAuthenticationBuilder {
    pub(crate) fn new(client: Client, client_id: String) -> Self {
        Self {
            client,
            client_id,
            redirect_uri: Url::parse(DEFAULT_REDIRECT_URI).expect("default redirect URI is valid"),
            scopes: Vec::new(),
            resource: None,
            pkce_method: PkceMethod::S256,
            timeout: DEFAULT_AUTHORIZATION_TIMEOUT,
            browser: Arc::new(DefaultBrowserOpener),
            callback: Arc::new(LoopbackCallbackServer),
        }
    }

    pub fn redirect_uri(mut self, redirect_uri: Url) -> Self {
        self.redirect_uri = redirect_uri;
        self
    }

    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes.extend(scopes.into_iter().map(Into::into));
        self
    }

    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Selects the PKCE challenge method. S256 is the default and recommended.
    pub fn pkce_method(mut self, method: PkceMethod) -> Self {
        self.pkce_method = method;
        self
    }

    pub fn browser_opener(mut self, opener: impl BrowserOpener + 'static) -> Self {
        self.browser = Arc::new(opener);
        self
    }

    pub fn browser_opener_arc(mut self, opener: Arc<dyn BrowserOpener>) -> Self {
        self.browser = opener;
        self
    }

    pub fn callback_server(mut self, callback: impl CallbackServer + 'static) -> Self {
        self.callback = Arc::new(callback);
        self
    }

    pub fn callback_server_arc(mut self, callback: Arc<dyn CallbackServer>) -> Self {
        self.callback = callback;
        self
    }

    /// Discovers endpoints, opens the browser, validates the callback, and
    /// exchanges the authorization code for tokens.
    pub async fn send(self) -> Result<TokenResponse> {
        if self.client_id.is_empty() {
            return Err(Error::configuration(
                ConfigurationErrorKind::MissingRequiredValue,
                "native authentication requires a client_id",
            ));
        }
        let endpoint = self.client.authorization_endpoint().await?;
        let pkce = generate_pkce_with_method(self.pkce_method);
        let state = random_state();
        let mut request = AuthorizeRequest::new(
            self.client_id.clone(),
            self.redirect_uri.clone(),
            pkce.challenge,
        )
        .scopes(self.scopes)
        .state(state.clone());
        if let Some(resource) = &self.resource {
            request = request.resource(resource);
        }
        let authorization_url = authorize_url_with_method(&endpoint, &request, self.pkce_method);

        // Binding first avoids losing an immediate redirect from the browser.
        let pending = self.callback.bind(&self.redirect_uri).await?;
        self.browser.open(&authorization_url)?;
        let code = pending.wait(&state, self.timeout).await?;

        let mut exchange =
            self.client
                .authorization_code(code, pkce.verifier.into_inner(), self.redirect_uri);
        if let Some(resource) = self.resource {
            exchange = exchange.resource(resource);
        }
        if !self.client.has_credential() {
            exchange = exchange.client_id(self.client_id);
        }
        exchange.send().await
    }
}

impl Client {
    /// Starts a native browser/loopback authorization-code flow.
    pub fn authenticate(&self, client_id: impl Into<String>) -> NativeAuthenticationBuilder {
        NativeAuthenticationBuilder::new(self.clone(), client_id.into())
    }
}

fn loopback_address(redirect_uri: &Url) -> Result<SocketAddr> {
    if redirect_uri.scheme() != "http"
        || redirect_uri.query().is_some()
        || redirect_uri.fragment().is_some()
    {
        return Err(Error::configuration(
            ConfigurationErrorKind::InvalidUrl,
            "native redirect_uri must be an HTTP loopback URL without query or fragment",
        ));
    }
    let host = redirect_uri.host_str().ok_or_else(|| {
        Error::configuration(
            ConfigurationErrorKind::InvalidUrl,
            "native redirect_uri must have a host",
        )
    })?;
    let ip = match host {
        "localhost" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        _ => host
            .parse::<IpAddr>()
            .ok()
            .filter(IpAddr::is_loopback)
            .ok_or_else(|| {
                Error::configuration(
                    ConfigurationErrorKind::InvalidUrl,
                    "native redirect_uri host must be loopback",
                )
            })?,
    };
    let port = redirect_uri.port().ok_or_else(|| {
        Error::configuration(
            ConfigurationErrorKind::InvalidUrl,
            "native redirect_uri must include an explicit port",
        )
    })?;
    Ok(SocketAddr::new(ip, port))
}

fn parse_callback_request(request: &[u8], callback_path: &str, state: &str) -> Result<String> {
    let request = std::str::from_utf8(request).map_err(|_| {
        Error::protocol(
            ProtocolErrorKind::InvalidCallback,
            "authorization callback is not valid HTTP",
        )
    })?;
    let request_line = request.lines().next().ok_or_else(|| {
        Error::protocol(
            ProtocolErrorKind::InvalidCallback,
            "authorization callback is empty",
        )
    })?;
    let mut parts = request_line.split_whitespace();
    if parts.next() != Some("GET") {
        return Err(Error::protocol(
            ProtocolErrorKind::InvalidCallback,
            "authorization callback must use GET",
        ));
    }
    let target = parts.next().ok_or_else(|| {
        Error::protocol(
            ProtocolErrorKind::InvalidCallback,
            "authorization callback has no request target",
        )
    })?;
    let callback = Url::parse("http://localhost")
        .expect("base URL is valid")
        .join(target)
        .map_err(|error| {
            Error::protocol(
                ProtocolErrorKind::InvalidCallback,
                format!("invalid authorization callback: {error}"),
            )
        })?;
    if callback.path() != callback_path {
        return Err(Error::protocol(
            ProtocolErrorKind::InvalidCallback,
            format!(
                "authorization callback path `{}` does not match `{callback_path}`",
                callback.path()
            ),
        ));
    }
    let query: std::collections::HashMap<_, _> = callback.query_pairs().into_owned().collect();
    if query.get("state").map(String::as_str) != Some(state) {
        return Err(Error::protocol(
            ProtocolErrorKind::InvalidCallback,
            "authorization callback state does not match the request",
        ));
    }
    if let Some(code) = query.get("error") {
        return Err(Error::oauth(
            StatusCode::BAD_REQUEST,
            http::HeaderMap::new(),
            code.clone(),
            query.get("error_description").cloned(),
            query.get("error_uri").cloned(),
        ));
    }
    query
        .get("code")
        .filter(|code| !code.is_empty())
        .cloned()
        .ok_or_else(|| {
            Error::protocol(
                ProtocolErrorKind::MissingRequiredField,
                "authorization callback has no code",
            )
        })
}

async fn write_response(
    stream: &mut tokio::net::TcpStream,
    status: StatusCode,
    message: &str,
) -> Result<()> {
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>Keycard authentication</title><p>{message}</p>"
    );
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status.as_u16(),
        status.canonical_reason().unwrap_or(""),
        body.len(),
        body
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(Error::transport)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    };

    use async_trait::async_trait;
    use http::{HeaderMap, Method};

    use super::*;
    use crate::{HttpRequest, HttpResponse, HttpTransport};

    struct ScriptedTransport {
        requests: Mutex<Vec<HttpRequest>>,
    }

    #[async_trait]
    impl HttpTransport for ScriptedTransport {
        async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
            let discovery = request.method == Method::GET;
            self.requests.lock().unwrap().push(request);
            let body = if discovery {
                br#"{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/authorize","token_endpoint":"https://issuer.example/token"}"#.to_vec()
            } else {
                br#"{"access_token":"native-token","token_type":"Bearer"}"#.to_vec()
            };
            Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body,
            })
        }
    }

    struct Callback {
        bound: Arc<AtomicBool>,
    }

    #[async_trait]
    impl CallbackServer for Callback {
        async fn bind(&self, redirect_uri: &Url) -> Result<Box<dyn PendingCallback>> {
            assert_eq!(redirect_uri.as_str(), DEFAULT_REDIRECT_URI);
            self.bound.store(true, Ordering::SeqCst);
            Ok(Box::new(Pending))
        }
    }

    struct Pending;

    #[async_trait]
    impl PendingCallback for Pending {
        async fn wait(self: Box<Self>, expected_state: &str, timeout: Duration) -> Result<String> {
            assert_eq!(expected_state.len(), 43);
            assert_eq!(timeout, DEFAULT_AUTHORIZATION_TIMEOUT);
            Ok("authorization-code".into())
        }
    }

    #[tokio::test]
    async fn authenticates_with_injected_browser_callback_and_transport() {
        let transport = Arc::new(ScriptedTransport {
            requests: Mutex::new(Vec::new()),
        });
        let client = Client::builder("https://issuer.example")
            .transport_arc(transport.clone())
            .build()
            .unwrap();
        let bound = Arc::new(AtomicBool::new(false));
        let browser_bound = bound.clone();
        let opened = Arc::new(Mutex::new(None));
        let browser_opened = opened.clone();

        let token = client
            .authenticate("public-client")
            .scopes(["openid", "profile"])
            .resource("https://api.example")
            .callback_server(Callback { bound })
            .browser_opener(move |url: &Url| {
                assert!(browser_bound.load(Ordering::SeqCst));
                *browser_opened.lock().unwrap() = Some(url.clone());
                Ok(())
            })
            .send()
            .await
            .unwrap();

        assert_eq!(token.access_token, "native-token");
        let opened = opened.lock().unwrap().clone().unwrap();
        let query: std::collections::HashMap<_, _> = opened.query_pairs().into_owned().collect();
        assert_eq!(query["client_id"], "public-client");
        assert_eq!(query["redirect_uri"], DEFAULT_REDIRECT_URI);
        assert_eq!(query["scope"], "openid profile");
        assert_eq!(query["resource"], "https://api.example");
        assert_eq!(query["code_challenge_method"], "S256");

        {
            let requests = transport.requests.lock().unwrap();
            let token_request = &requests[1];
            let form: std::collections::HashMap<_, _> =
                url::form_urlencoded::parse(&token_request.body)
                    .into_owned()
                    .collect();
            assert_eq!(form["grant_type"], "authorization_code");
            assert_eq!(form["code"], "authorization-code");
            assert_eq!(form["client_id"], "public-client");
            assert_eq!(form["resource"], "https://api.example");
            assert_eq!(form["code_verifier"].len(), 128);
        }

        let client = Client::builder("https://issuer.example")
            .basic_auth("confidential-client", "secret")
            .transport_arc(transport.clone())
            .build()
            .unwrap();
        client
            .authenticate("confidential-client")
            .callback_server(Callback {
                bound: Arc::new(AtomicBool::new(false)),
            })
            .browser_opener(|_: &Url| Ok(()))
            .send()
            .await
            .unwrap();
        let requests = transport.requests.lock().unwrap();
        let token_request = &requests[3];
        let form: std::collections::HashMap<_, _> =
            url::form_urlencoded::parse(&token_request.body)
                .into_owned()
                .collect();
        assert!(!form.contains_key("client_id"));
        assert!(token_request
            .headers
            .contains_key(http::header::AUTHORIZATION));
    }

    #[test]
    fn validates_callback_state_errors_and_path() {
        let success = b"GET /callback?code=abc&state=expected HTTP/1.1\r\n\r\n";
        assert_eq!(
            parse_callback_request(success, "/callback", "expected").unwrap(),
            "abc"
        );
        assert!(parse_callback_request(success, "/other", "expected").is_err());
        assert!(parse_callback_request(success, "/callback", "wrong").is_err());

        let denied = b"GET /callback?error=access_denied&error_description=nope&state=expected HTTP/1.1\r\n\r\n";
        let error = parse_callback_request(denied, "/callback", "expected").unwrap_err();
        let oauth = error.as_oauth().unwrap();
        assert_eq!(oauth.code, "access_denied");
        assert_eq!(oauth.description.as_deref(), Some("nope"));

        let wrong_state = b"GET /callback?error=access_denied&state=wrong HTTP/1.1\r\n\r\n";
        assert!(parse_callback_request(wrong_state, "/callback", "expected")
            .unwrap_err()
            .as_oauth()
            .is_none());
    }

    #[tokio::test]
    async fn loopback_wait_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pending: Box<dyn PendingCallback> = Box::new(LoopbackPending {
            listener,
            callback_path: "/callback".into(),
        });
        let error = pending
            .wait("state", Duration::from_millis(1))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
    }
}
