use keycard::Url;
use keycard_rmcp::{protected_resource_metadata_url, MetadataBuilder};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let resource = Url::parse("https://mcp.example.com/mcp")?;
    let metadata_url = protected_resource_metadata_url(&resource);
    let metadata = MetadataBuilder::new(resource)
        .authorization_server(Url::parse("https://identity.example.com")?)
        .scopes(["mcp:tools"])
        .resource_name("Keycard-protected MCP server")
        .build();

    // Mount `metadata.http_response()?` at `metadata_url` in the server's HTTP
    // framework. RMCP's AuthorizationManager discovers and validates it.
    println!("serve {} at {}", metadata.resource, metadata_url);
    Ok(())
}
