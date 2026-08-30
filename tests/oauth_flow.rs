use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    thread,
};

fn server() -> (String, mpsc::Receiver<String>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let server_issuer = issuer.clone();
    let (requests_tx, requests_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        for index in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            let header_end = loop {
                let count = stream.read(&mut buffer).unwrap();
                request.extend_from_slice(&buffer[..count]);
                if let Some(position) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    break position + 4;
                }
            };
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            while request.len() < header_end + content_length {
                let count = stream.read(&mut buffer).unwrap();
                request.extend_from_slice(&buffer[..count]);
            }
            requests_tx
                .send(String::from_utf8(request).unwrap())
                .unwrap();

            let body = if index == 0 {
                format!(
                    r#"{{"issuer":"{server_issuer}","token_endpoint":"{server_issuer}/token"}}"#
                )
            } else {
                r#"{"access_token":"issued-token","token_type":"Bearer","scope":"read write","extension":42}"#.into()
            };
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });
    (issuer, requests_rx, handle)
}

fn assert_requests(requests: mpsc::Receiver<String>) {
    let discovery = requests.recv().unwrap();
    assert!(discovery.starts_with("GET /.well-known/oauth-authorization-server HTTP/1.1"));

    let exchange = requests.recv().unwrap();
    assert!(exchange.starts_with("POST /token HTTP/1.1"));
    assert!(exchange
        .to_ascii_lowercase()
        .contains("authorization: basic "));
    assert!(
        exchange.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange")
    );
    assert!(exchange.contains("subject_token=user-token"));
    assert!(exchange.contains("resource=https%3A%2F%2Fapi.example"));
    assert!(exchange.contains("scope=read+write"));
}

#[tokio::test]
async fn async_client_discovers_and_exchanges_token() {
    let (issuer, requests, server) = server();
    let client = keycard::Client::builder(issuer)
        .basic_auth("client", "client-secret")
        .build()
        .unwrap();

    let first_metadata = client.discover().await.unwrap();
    let second_metadata = client.discover().await.unwrap();
    assert!(std::ptr::eq(first_metadata, second_metadata));

    let token = client
        .exchange("user-token")
        .resource("https://api.example")
        .scopes(["read", "write"])
        .send()
        .await
        .unwrap();

    assert_eq!(token.access_token, "issued-token");
    assert_eq!(token.scope, ["read", "write"]);
    assert_eq!(token.extra["extension"], 42);
    server.join().unwrap();
    assert_requests(requests);
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_client_uses_the_same_fluent_api() {
    let (issuer, requests, server) = server();
    let client = keycard::blocking::Client::builder(issuer)
        .basic_auth("client", "client-secret")
        .build()
        .unwrap();

    assert_eq!(client.discover().unwrap(), client.discover().unwrap());

    let token = client
        .exchange("user-token")
        .resource("https://api.example")
        .scopes(["read", "write"])
        .send()
        .unwrap();

    assert_eq!(token.access_token, "issued-token");
    server.join().unwrap();
    assert_requests(requests);
}
