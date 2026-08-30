//! Framework-neutral Agent2Agent protocol models, discovery, and delegation.
//!
//! A [`DelegationClient`] discovers a target's [`AgentCard`], exchanges an
//! inbound subject token through [`keycard::Client`], and sends an A2A 0.3
//! `message/send` JSON-RPC request. Both discovery and invocation use the
//! foundation crate's [`keycard::HttpTransport`] boundary.

mod client;
mod discovery;
mod error;
mod models;

pub use client::{DelegationClient, DelegationClientBuilder};
pub use discovery::{ServiceDiscovery, DEFAULT_CACHE_TTL};
pub use error::{Error, Result};
pub use models::{
    AgentCard, DelegationResult, JsonRpcError, JsonRpcId, JsonRpcRequest, JsonRpcResponse, Message,
    MessagePart, MessageRole, MessageSendParams, MessageSendResult,
};

/// A2A protocol version sent by this crate.
pub const A2A_PROTOCOL_VERSION: &str = "0.3";
/// HTTP header carrying [`A2A_PROTOCOL_VERSION`].
pub const A2A_PROTOCOL_VERSION_HEADER: &str = "x-a2a-protocol-version";
/// JSON-RPC method used to send an A2A message.
pub const MESSAGE_SEND_METHOD: &str = "message/send";
