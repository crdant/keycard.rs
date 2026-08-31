use std::{sync::Arc, time::Duration};

use http::{
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    HeaderValue, Method, StatusCode,
};
use keycard::{Client, HttpRequest, HttpTransport, ReqwestTransport, SecretString, Url};
use serde_json::Map;

use crate::{
    discovery::{endpoint, normalized_target},
    AgentCard, DelegationResult, Error, JsonRpcId, JsonRpcRequest, JsonRpcResponse, Message,
    MessageSendParams, MessageSendResult, Result, ServiceDiscovery, A2A_PROTOCOL_VERSION,
    A2A_PROTOCOL_VERSION_HEADER, MESSAGE_SEND_METHOD,
};

const DEFAULT_INVOCATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Framework-neutral client for Keycard-authenticated A2A delegation.
#[derive(Clone)]
pub struct DelegationClient {
    oauth: Client,
    transport: Arc<dyn HttpTransport>,
    discovery: ServiceDiscovery,
    invocation_timeout: Duration,
}

/// Builder for [`DelegationClient`].
#[must_use = "a delegation client builder does nothing until build is called"]
pub struct DelegationClientBuilder {
    oauth: Client,
    transport: Option<Arc<dyn HttpTransport>>,
    discovery: Option<ServiceDiscovery>,
    invocation_timeout: Duration,
}

impl DelegationClient {
    /// Creates a client with default HTTP transports and a 30-second timeout.
    pub fn new(oauth: Client) -> Self {
        Self::builder(oauth)
            .build()
            .expect("default delegation configuration is valid")
    }

    /// Starts configuring a delegation client around an OAuth client.
    pub fn builder(oauth: Client) -> DelegationClientBuilder {
        DelegationClientBuilder {
            oauth,
            transport: None,
            discovery: None,
            invocation_timeout: DEFAULT_INVOCATION_TIMEOUT,
        }
    }

    /// Discovers, exchanges, and invokes under one overall deadline.
    pub async fn invoke(
        &self,
        target: &Url,
        subject_token: &SecretString,
        message: Message,
    ) -> Result<DelegationResult> {
        if subject_token.is_empty() {
            return Err(Error::Configuration("subject token cannot be empty".into()));
        }
        match tokio::time::timeout(
            self.invocation_timeout,
            self.invoke_inner(target, subject_token, message),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(Error::Timeout(self.invocation_timeout)),
        }
    }

    async fn invoke_inner(
        &self,
        target: &Url,
        subject_token: &SecretString,
        message: Message,
    ) -> Result<DelegationResult> {
        let card = self.discovery.get_card(target).await?;
        let audience = normalized_target(target);
        let token = self
            .oauth
            .exchange(subject_token.expose_secret().to_owned())
            .resource(audience.clone())
            .audience(audience)
            .send()
            .await
            .map_err(|error| Error::Exchange(Box::new(error)))?;
        let endpoint = invocation_endpoint(target, &card)?;
        let response = self.send(endpoint, &token.access_token, message).await?;
        Ok(DelegationResult {
            message: response,
            agent_card: card,
        })
    }

    async fn send(
        &self,
        endpoint: Url,
        bearer: &SecretString,
        message: Message,
    ) -> Result<Message> {
        let envelope = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: JsonRpcId::String(uuid::Uuid::new_v4().to_string()),
            method: MESSAGE_SEND_METHOD.into(),
            params: MessageSendParams {
                message,
                extra: Map::new(),
            },
        };
        let mut request = HttpRequest::new(Method::POST, endpoint.clone());
        request
            .headers
            .insert(ACCEPT, HeaderValue::from_static("application/json"));
        request
            .headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        request.headers.insert(
            A2A_PROTOCOL_VERSION_HEADER,
            HeaderValue::from_static(A2A_PROTOCOL_VERSION),
        );
        let authorization = HeaderValue::from_str(&format!("Bearer {}", bearer.expose_secret()))
            .map_err(|error| Error::invocation(format!("invalid bearer token: {error}")))?;
        request.headers.insert(AUTHORIZATION, authorization);
        request.body = serde_json::to_vec(&envelope)
            .map_err(|error| Error::invocation(format!("encoding request: {error}")))?;

        let response =
            self.transport
                .execute(request)
                .await
                .map_err(|source| Error::Invocation {
                    message: format!("HTTP transport failed for {endpoint}"),
                    status: None,
                    rpc_error: None,
                    source: Some(Box::new(source)),
                })?;
        if response.status != StatusCode::OK {
            return Err(Error::Invocation {
                message: format!("{endpoint} returned HTTP {}", response.status),
                status: Some(response.status),
                rpc_error: None,
                source: None,
            });
        }
        let response: JsonRpcResponse<MessageSendResult> = serde_json::from_slice(&response.body)
            .map_err(|error| {
            Error::invocation(format!(
                "invalid JSON-RPC response from {endpoint}: {error}"
            ))
        })?;
        if let Some(rpc_error) = response.error {
            return Err(Error::Invocation {
                message: rpc_error.message.clone(),
                status: None,
                rpc_error: Some(rpc_error),
                source: None,
            });
        }
        let result = response.result.ok_or_else(|| {
            Error::invocation("JSON-RPC response carried neither `result` nor `error`")
        })?;
        if result.message.message_id.is_empty() && result.message.parts.is_empty() {
            return Err(Error::invocation(
                "JSON-RPC response carried an empty result message",
            ));
        }
        Ok(result.message)
    }
}

impl DelegationClientBuilder {
    /// Uses one shared SDK transport for invocation and default discovery.
    pub fn transport(mut self, transport: impl HttpTransport + 'static) -> Self {
        self.transport = Some(Arc::new(transport));
        self
    }

    /// Uses one shared SDK transport for invocation and default discovery.
    pub fn transport_arc(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Supplies discovery, allowing callers to share an agent-card cache.
    pub fn discovery(mut self, discovery: ServiceDiscovery) -> Self {
        self.discovery = Some(discovery);
        self
    }

    /// Sets the bounded timeout for discovery, exchange, and invocation combined.
    pub fn invocation_timeout(mut self, timeout: Duration) -> Self {
        self.invocation_timeout = timeout;
        self
    }

    /// Builds the delegation client.
    pub fn build(self) -> Result<DelegationClient> {
        if self.invocation_timeout.is_zero() {
            return Err(Error::Configuration(
                "invocation timeout must be greater than zero".into(),
            ));
        }
        let transport = self.transport.unwrap_or_else(|| {
            Arc::new(ReqwestTransport::new(reqwest::Client::new())) as Arc<dyn HttpTransport>
        });
        let discovery = self
            .discovery
            .unwrap_or_else(|| ServiceDiscovery::with_transport(transport.clone()));
        Ok(DelegationClient {
            oauth: self.oauth,
            transport,
            discovery,
            invocation_timeout: self.invocation_timeout,
        })
    }
}

fn invocation_endpoint(target: &Url, card: &AgentCard) -> Result<Url> {
    match &card.url {
        Some(url) if matches!(url.scheme(), "http" | "https") && url.host_str().is_some() => {
            Ok(url.clone())
        }
        Some(url) => Err(Error::Configuration(format!(
            "agent-card endpoint must be an absolute HTTP(S) URL: {url}"
        ))),
        None => endpoint(target, "/a2a/jsonrpc"),
    }
}
