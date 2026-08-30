use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use keycard::Url;

/// The framework-neutral subset of an A2A agent card used for delegation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCard {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_url",
        skip_serializing_if = "Option::is_none"
    )]
    pub url: Option<Url>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    /// Fields introduced by fuller or newer agent-card schemas.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A role in an A2A message.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageRole {
    User,
    Agent,
}

/// One content part in an A2A message.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct MessagePart {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Fields for non-text part kinds and protocol extensions.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl MessagePart {
    /// Creates a text message part.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            kind: "text".into(),
            text: Some(text.into()),
            extra: Map::new(),
        }
    }
}

/// An A2A protocol message.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub message_id: String,
    pub role: MessageRole,
    pub parts: Vec<MessagePart>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub metadata: Map<String, Value>,
    /// Message fields outside the framework-neutral subset.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Message {
    /// Creates a user message containing one text part and a random UUID.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            message_id: uuid::Uuid::new_v4().to_string(),
            role: MessageRole::User,
            parts: vec![MessagePart::text(text)],
            metadata: Map::new(),
            extra: Map::new(),
        }
    }
}

/// A JSON-RPC identifier accepted by A2A 0.3 implementations.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    String(String),
    Number(Number),
    Null,
}

/// A typed JSON-RPC request envelope.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct JsonRpcRequest<P> {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    pub method: String,
    pub params: P,
}

/// Parameters for the A2A `message/send` method.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct MessageSendParams {
    pub message: Message,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Result payload returned by Keycard's A2A 0.3 implementations.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct MessageSendResult {
    pub message: Message,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A JSON-RPC protocol error.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// A typed JSON-RPC response envelope.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(bound(deserialize = "R: Deserialize<'de>"))]
pub struct JsonRpcResponse<R> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jsonrpc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<JsonRpcId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<R>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// The response message and card resolved during one delegated invocation.
#[derive(Clone, Debug, PartialEq)]
pub struct DelegationResult {
    pub message: Message,
    pub agent_card: AgentCard,
}

fn deserialize_optional_url<'de, D>(deserializer: D) -> Result<Option<Url>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    value
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.parse().map_err(serde::de::Error::custom))
        .transpose()
}
