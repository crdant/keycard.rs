use keycard_rmcp::{
    authorized_streamable_http_transport,
    rmcp::{
        transport::{
            auth::OAuthState, streamable_http_client::StreamableHttpClientTransportConfig,
            AuthorizationRequest,
        },
        ServiceExt,
    },
};

async fn connect_after_browser_callback(
    callback_url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resource = "https://mcp.example.com/mcp";
    let mut oauth = OAuthState::new(resource, None).await?;

    // RMCP follows the resource's WWW-Authenticate challenge or probes its
    // RFC 9728 well-known URL, then performs authorization-server discovery,
    // DCR (when needed), and creates PKCE state.
    oauth
        .start_authorization(
            AuthorizationRequest::new("http://127.0.0.1:3000/callback")
                .with_client_name("Keycard RMCP example")
                .with_scopes(["mcp:tools"]),
        )
        .await?;

    println!("open {}", oauth.get_authorization_url().await?);

    // Feed the complete redirect URI from the browser back to RMCP. RMCP
    // validates state/issuer, exchanges the code with PKCE, stores credentials,
    // and later refreshes them through AuthClient.
    oauth.handle_callback_url(callback_url).await?;
    let manager = oauth
        .into_authorization_manager()
        .ok_or("OAuth authorization did not produce a manager")?;

    let transport = authorized_streamable_http_transport(
        manager,
        StreamableHttpClientTransportConfig::with_uri(resource),
    );
    let client = ().serve(transport).await?;
    let _tools = client.peer().list_all_tools().await?;
    client.cancel().await?;
    Ok(())
}

fn main() {
    // An application calls `connect_after_browser_callback` after receiving its
    // loopback or HTTPS OAuth callback.
    let _ = connect_after_browser_callback;
}
