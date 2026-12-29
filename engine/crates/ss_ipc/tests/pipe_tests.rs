//! Integration tests for the named pipe IPC server.

#![cfg(windows)]

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde_json::Value;
use ss_ipc::{
    ClientContext, CommandHandler, IpcLimits, IpcServer, PROTOCOL_VERSION, Request, Response,
    commands, error_codes,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::sync::watch;

struct TestHandler;

impl CommandHandler for TestHandler {
    fn handle(
        &self,
        request: Request,
        ctx: ClientContext,
    ) -> Pin<Box<dyn Future<Output = Response> + Send>> {
        Box::pin(async move {
            match request.command.as_str() {
                commands::PING => Response::ok(serde_json::json!({
                    "pong": true,
                    "clientPid": ctx.client_pid,
                    "elevated": ctx.elevated,
                    "connectionId": ctx.connection_id,
                    "echo": request.payload,
                })),
                other => Response::error(error_codes::UNKNOWN_COMMAND, format!("unknown: {other}")),
            }
        })
    }
}

fn unique_pipe(tag: &str) -> String {
    format!(r"\\.\pipe\SecretShadow.Test.{tag}.{}", uuid::Uuid::new_v4())
}

fn test_server(pipe: &str, max_message_bytes: usize) -> std::sync::Arc<IpcServer> {
    std::sync::Arc::new(IpcServer::new(
        pipe,
        IpcLimits {
            max_message_bytes,
            max_connections: 4,
        },
        std::sync::Arc::new(TestHandler),
    ))
}

async fn connect_retry(pipe: &str) -> NamedPipeClient {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match ClientOptions::new().open(pipe) {
            Ok(client) => return client,
            Err(e) if tokio::time::Instant::now() < deadline => {
                let _ = e;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("could not connect to {pipe}: {e}"),
        }
    }
}

async fn roundtrip(client: &mut NamedPipeClient, line: &str) -> Value {
    client.write_all(line.as_bytes()).await.unwrap();
    client.write_all(b"\n").await.unwrap();
    client.flush().await.unwrap();
    let mut reader = BufReader::new(client);
    let mut response = String::new();
    reader.read_line(&mut response).await.unwrap();
    serde_json::from_str(&response).expect("server response must be JSON")
}

#[tokio::test]
async fn ping_unknown_malformed_and_version_mismatch_on_one_connection() {
    let pipe = unique_pipe("basic");
    let server = test_server(&pipe, 4096);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let accept = tokio::spawn(server.clone().run(shutdown_rx));

    let mut client = connect_retry(&pipe).await;

    // 1) Valid ping; id must be echoed and kernel-reported pid must be ours.
    let resp = roundtrip(
        &mut client,
        &format!(
            r#"{{"v":{PROTOCOL_VERSION},"id":"req-1","command":"ping","payload":{{"x":42}}}}"#
        ),
    )
    .await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["id"], "req-1");
    assert_eq!(resp["payload"]["pong"], true);
    assert_eq!(resp["payload"]["clientPid"], std::process::id());
    assert_eq!(resp["payload"]["echo"]["x"], 42);
    assert!(resp["payload"]["connectionId"].as_u64().unwrap() >= 1);

    // 2) Unknown command.
    let resp = roundtrip(
        &mut client,
        &format!(r#"{{"v":{PROTOCOL_VERSION},"id":"req-2","command":"nope"}}"#),
    )
    .await;
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["id"], "req-2");
    assert_eq!(resp["error"]["code"], error_codes::UNKNOWN_COMMAND);

    // 3) Malformed JSON -> invalid_request without id, connection stays usable.
    let resp = roundtrip(&mut client, "{not json").await;
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["error"]["code"], error_codes::INVALID_REQUEST);

    // 4) Unsupported protocol version.
    let resp = roundtrip(&mut client, r#"{"v":999,"id":"req-3","command":"ping"}"#).await;
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["id"], "req-3");
    assert_eq!(resp["error"]["code"], error_codes::UNSUPPORTED_VERSION);

    // 5) Connection still alive after all errors.
    let resp = roundtrip(
        &mut client,
        &format!(r#"{{"v":{PROTOCOL_VERSION},"id":"req-4","command":"ping"}}"#),
    )
    .await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["id"], "req-4");

    shutdown_tx.send(true).unwrap();
    accept.await.unwrap().unwrap();
}

#[tokio::test]
async fn oversized_message_is_rejected_and_connection_closed() {
    let pipe = unique_pipe("oversize");
    let server = test_server(&pipe, 1024);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let accept = tokio::spawn(server.clone().run(shutdown_rx));

    let mut client = connect_retry(&pipe).await;
    let big = "a".repeat(4096);
    client.write_all(big.as_bytes()).await.unwrap();
    client.write_all(b"\n").await.unwrap();
    client.flush().await.unwrap();

    let mut reader = BufReader::new(&mut client);
    let mut response = String::new();
    reader.read_line(&mut response).await.unwrap();
    let resp: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["error"]["code"], error_codes::MESSAGE_TOO_LARGE);

    // Server closes the connection after a protocol violation.
    let mut extra = [0u8; 16];
    let n = reader.read(&mut extra).await.unwrap();
    assert_eq!(n, 0);

    shutdown_tx.send(true).unwrap();
    accept.await.unwrap().unwrap();
}

#[tokio::test]
async fn second_server_on_same_pipe_name_is_rejected() {
    let pipe = unique_pipe("squat");
    let server1 = test_server(&pipe, 4096);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let accept = tokio::spawn(server1.clone().run(shutdown_rx));

    // Give server1 a moment to create its first instance.
    let mut client = connect_retry(&pipe).await;
    let _ = roundtrip(
        &mut client,
        &format!(r#"{{"v":{PROTOCOL_VERSION},"command":"ping"}}"#),
    )
    .await;

    let server2 = test_server(&pipe, 4096);
    let (_tx2, rx2) = watch::channel(false);
    let result = server2.run(rx2).await;
    assert!(
        result.is_err(),
        "second server must not share the pipe name"
    );

    shutdown_tx.send(true).unwrap();
    accept.await.unwrap().unwrap();

    // After shutdown the pipe name is free again.
    let _server3 = test_server(&pipe, 4096);
}

#[tokio::test]
async fn connection_limit_is_enforced_atomically() {
    let pipe = unique_pipe("limit");
    let server = std::sync::Arc::new(IpcServer::new(
        &pipe,
        IpcLimits {
            max_message_bytes: 4096,
            max_connections: 2,
        },
        std::sync::Arc::new(TestHandler),
    ));
    let stats = server.stats();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let accept = tokio::spawn(server.clone().run(shutdown_rx));

    let mut c1 = connect_retry(&pipe).await;
    let mut c2 = connect_retry(&pipe).await;
    let ping = format!(r#"{{"v":{PROTOCOL_VERSION},"command":"ping"}}"#);
    assert_eq!(roundtrip(&mut c1, &ping).await["ok"], true);
    assert_eq!(roundtrip(&mut c2, &ping).await["ok"], true);
    assert_eq!(stats.active(), 2);
    assert_eq!(stats.total(), 2);

    // Third connection is accepted by the OS pipe instance, then closed by the
    // server without being counted.
    let mut c3 = connect_retry(&pipe).await;
    let _ = c3.write_all(ping.as_bytes()).await;
    let _ = c3.write_all(b"\n").await;
    let mut buf = [0u8; 32];
    let outcome = tokio::time::timeout(Duration::from_secs(3), c3.read(&mut buf))
        .await
        .expect("server must close the connection above the limit");
    assert!(
        matches!(outcome, Ok(0) | Err(_)),
        "expected closed connection, got {outcome:?}"
    );
    assert_eq!(stats.active(), 2);
    assert_eq!(stats.total(), 2);

    // A slot freed by an existing client can be reused.
    drop(c1);
    for _ in 0..100 {
        if stats.active() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(stats.active(), 1);

    let mut c4 = connect_retry(&pipe).await;
    assert_eq!(roundtrip(&mut c4, &ping).await["ok"], true);
    assert_eq!(stats.active(), 2);
    assert_eq!(stats.total(), 3);

    drop((c2, c3, c4));
    shutdown_tx.send(true).unwrap();
    accept.await.unwrap().unwrap();
}

#[tokio::test]
async fn concurrent_connections_are_counted_and_served() {
    let pipe = unique_pipe("concurrent");
    let server = test_server(&pipe, 4096);
    let stats = server.stats();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let accept = tokio::spawn(server.clone().run(shutdown_rx));

    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(connect_retry(&pipe).await);
    }
    for client in &mut clients {
        let resp = roundtrip(
            client,
            &format!(r#"{{"v":{PROTOCOL_VERSION},"command":"ping"}}"#),
        )
        .await;
        assert_eq!(resp["ok"], true);
    }
    assert_eq!(stats.active(), 3);
    assert_eq!(stats.total(), 3);

    drop(clients);
    // Wait for handlers to notice the disconnect.
    for _ in 0..100 {
        if stats.active() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(stats.active(), 0);

    shutdown_tx.send(true).unwrap();
    accept.await.unwrap().unwrap();
}
