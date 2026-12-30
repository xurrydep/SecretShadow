//! End-to-end tests: real engine runtime + SQLite + named pipe + a raw IPC client.
//!
//! These tests talk to the engine over the actual named pipe (no mocks), the
//! same way the .NET desktop client does.

#![cfg(windows)]

use std::time::Duration;

use serde_json::{Value, json};
use ss_core::version::{ENGINE_VERSION, PROTOCOL_VERSION};
use ss_db::{Db, EventFilter};
use ss_service::runtime::{EngineOptions, run_engine};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::sync::watch;

type Reader = BufReader<ReadHalf<NamedPipeClient>>;
type Writer = WriteHalf<NamedPipeClient>;

fn unique_pipe(tag: &str) -> String {
    format!(r"\\.\pipe\SecretShadow.E2E.{tag}.{}", uuid::Uuid::new_v4())
}

fn engine_options(dir: &std::path::Path, pipe: &str) -> EngineOptions {
    EngineOptions {
        data_dir: dir.to_path_buf(),
        config_file: dir.join("config.json"),
        pipe_override: Some(pipe.to_string()),
        console_logging: false,
    }
}

async fn connect_retry(pipe: &str) -> NamedPipeClient {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match ClientOptions::new().open(pipe) {
            Ok(client) => return client,
            Err(e) if tokio::time::Instant::now() < deadline => {
                let _ = e;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(e) => panic!("could not connect to {pipe}: {e}"),
        }
    }
}

async fn request(reader: &mut Reader, writer: &mut Writer, body: Value) -> Value {
    let mut line = serde_json::to_vec(&body).unwrap();
    line.push(b'\n');
    writer.write_all(&line).await.unwrap();
    writer.flush().await.unwrap();
    loop {
        let mut response = String::new();
        reader.read_line(&mut response).await.unwrap();
        let v: Value = serde_json::from_str(&response).expect("response must be JSON");
        // Skip server-pushed event envelopes (Stage 8+); they carry "event" and no "ok".
        if v.get("event").is_some() && v.get("ok").is_none() {
            continue;
        }
        return v;
    }
}

async fn connect_split(pipe: &str) -> (Reader, Writer) {
    let client = connect_retry(pipe).await;
    let (read_half, write_half) = tokio::io::split(client);
    (BufReader::new(read_half), write_half)
}

#[tokio::test]
async fn engine_serves_ipc_records_lifecycle_and_shuts_down_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let pipe = unique_pipe("lifecycle");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(run_engine(engine_options(dir.path(), &pipe), shutdown_rx));

    let (mut reader, mut write_client) = connect_split(&pipe).await;

    // --- ping -------------------------------------------------------------
    let ping = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "p1", "command": "ping"}),
    )
    .await;
    assert_eq!(ping["ok"], true);
    assert_eq!(ping["id"], "p1");
    assert_eq!(ping["payload"]["pong"], true);
    assert_eq!(ping["payload"]["engineVersion"], ENGINE_VERSION);
    assert_eq!(ping["payload"]["protocolVersion"], PROTOCOL_VERSION);
    assert_eq!(ping["payload"]["clientPid"], std::process::id());

    // --- get_status -------------------------------------------------------
    let status = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "s1", "command": "get_status"}),
    )
    .await;
    assert_eq!(status["ok"], true);
    assert_eq!(status["id"], "s1");
    let payload = &status["payload"];
    assert_eq!(payload["state"], "running");
    assert_eq!(payload["engineVersion"], ENGINE_VERSION);
    assert_eq!(payload["protocolVersion"], PROTOCOL_VERSION);
    assert_eq!(payload["mode"], "service");
    assert_eq!(payload["ipc"]["pipeName"], pipe.as_str());
    assert!(payload["ipc"]["activeConnections"].as_u64().unwrap() >= 1);
    assert!(payload["ipc"]["totalConnections"].as_u64().unwrap() >= 1);
    assert_eq!(payload["client"]["pid"], std::process::id());
    assert_eq!(
        payload["database"]["schemaVersion"],
        payload["database"]["latestSchemaVersion"]
    );
    assert!(payload["database"]["eventCount"].as_i64().unwrap() >= 1);
    assert!(payload["database"]["sizeBytes"].as_u64().unwrap() > 0);
    assert!(payload["startedAt"].as_str().unwrap().ends_with('Z'));

    // --- list_events ------------------------------------------------------
    let events = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "e1", "command": "list_events", "payload": {"limit": 10}}),
    )
    .await;
    assert_eq!(events["ok"], true);
    assert_eq!(events["payload"]["limit"], 10);
    let items = events["payload"]["items"].as_array().unwrap();
    let started = items
        .iter()
        .find(|e| e["summary"] == "Engine started")
        .expect("engine.started event must be listed");
    assert_eq!(started["category"], "engine");
    assert_eq!(started["severity"], "info");
    assert_eq!(started["source"], "ss_service");
    assert_eq!(started["details"]["pipeName"], pipe.as_str());
    assert_eq!(started["details"]["mode"], "service");
    assert!(started["occurredAt"].as_str().unwrap().ends_with('Z'));

    // Filter: category + minSeverity=high returns nothing (startup event is info).
    let filtered = request(
        &mut reader,
        &mut write_client,
        json!({
            "v": PROTOCOL_VERSION, "id": "e2", "command": "list_events",
            "payload": {"category": "engine", "minSeverity": "high"}
        }),
    )
    .await;
    assert_eq!(filtered["ok"], true);
    assert_eq!(filtered["payload"]["total"], 0);
    assert!(filtered["payload"]["items"].as_array().unwrap().is_empty());

    // Invalid payload (unknown field) is rejected without killing the connection.
    let bad = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "e3", "command": "list_events", "payload": {"bogus": 1}}),
    )
    .await;
    assert_eq!(bad["ok"], false);
    assert_eq!(bad["id"], "e3");
    assert_eq!(bad["error"]["code"], "invalid_request");

    // Unknown command.
    let unknown = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "u1", "command": "drop_database"}),
    )
    .await;
    assert_eq!(unknown["ok"], false);
    assert_eq!(unknown["error"]["code"], "unknown_command");

    // --- shutdown ---------------------------------------------------------
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("engine must stop promptly")
        .unwrap()
        .unwrap();

    // Database persisted the full lifecycle and the audit trail.
    let db = Db::open(&dir.path().join("secretshadow.db")).unwrap();
    let page = db.list_events(&EventFilter::default()).unwrap();
    let summaries: Vec<&str> = page.items.iter().map(|e| e.summary.as_str()).collect();
    assert!(summaries.contains(&"Engine started"), "{summaries:?}");
    assert!(summaries.contains(&"Engine stopped"), "{summaries:?}");
    let stopped = page
        .items
        .iter()
        .find(|e| e.summary == "Engine stopped")
        .unwrap();
    assert!(stopped.details.get("uptimeSecs").is_some());
    assert_eq!(db.audit_count().unwrap(), 2);

    // Config file was created with defaults (the pipe override only applies at
    // runtime; it is never persisted to disk).
    let config_text = std::fs::read_to_string(dir.path().join("config.json")).unwrap();
    let config: Value = serde_json::from_str(&config_text).unwrap();
    assert_eq!(config["ipc"]["pipe_name"], r"\\.\pipe\SecretShadow.Engine");
    assert_eq!(config["database"]["file_name"], "secretshadow.db");
    assert_eq!(config["logging"]["level"], "info");
}

#[tokio::test]
async fn second_engine_on_same_pipe_fails_without_killing_the_first() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let pipe = unique_pipe("conflict");

    let (tx1, rx1) = watch::channel(false);
    let engine1 = tokio::spawn(run_engine(engine_options(dir1.path(), &pipe), rx1));

    // Wait until the first engine's pipe is actually accepting connections.
    let _client = connect_retry(&pipe).await;

    let (_tx2, rx2) = watch::channel(false);
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        run_engine(engine_options(dir2.path(), &pipe), rx2),
    )
    .await
    .expect("second engine must fail fast");
    assert!(
        result.is_err(),
        "second engine must not share the pipe name"
    );

    // The failed engine still leaves an honest trail in its own database:
    // start followed by an abnormal stop, never a dangling start.
    let db2 = Db::open(&dir2.path().join("secretshadow.db")).unwrap();
    let page2 = db2.list_events(&EventFilter::default()).unwrap();
    let failed = page2
        .items
        .iter()
        .find(|e| e.summary == "Engine stopped with error")
        .expect("failed engine must record the abnormal stop");
    assert_eq!(failed.severity.as_str(), "high");
    assert!(failed.details.get("error").is_some());
    assert!(failed.details.get("uptimeSecs").is_some());
    assert_eq!(db2.audit_count().unwrap(), 2);

    // First engine is still healthy and serving requests.
    let mut probe = connect_retry(&pipe).await;
    let mut line =
        serde_json::to_vec(&json!({"v": PROTOCOL_VERSION, "id": "x", "command": "ping"})).unwrap();
    line.push(b'\n');
    probe.write_all(&line).await.unwrap();
    let mut reader = BufReader::new(&mut probe);
    let mut response = String::new();
    reader.read_line(&mut response).await.unwrap();
    let v: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(v["ok"], true);

    tx1.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), engine1)
        .await
        .expect("engine must stop")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn engine_serves_file_analysis_commands() {
    let dir = tempfile::tempdir().unwrap();
    let file_dir = tempfile::tempdir().unwrap();
    let file_path = file_dir.path().join("hello.txt");
    std::fs::write(&file_path, b"hello stage three").unwrap();
    let abs_str = file_path.to_string_lossy().to_string();
    let pipe = unique_pipe("analysis");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(run_engine(engine_options(dir.path(), &pipe), shutdown_rx));

    let (mut reader, mut write_client) = connect_split(&pipe).await;

    // A relative path is rejected before any filesystem access.
    let bad_path = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "b1", "command": "analyze_path", "payload": {"path": "relative.txt"}}),
    )
    .await;
    assert_eq!(bad_path["ok"], false);
    assert_eq!(bad_path["error"]["code"], "invalid_request");

    // A directory is not a file.
    let dir_path = dir.path().to_string_lossy().to_string();
    let not_file = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "b2", "command": "analyze_path", "payload": {"path": dir_path}}),
    )
    .await;
    assert_eq!(not_file["ok"], false);
    assert_eq!(not_file["error"]["code"], "not_found");

    // analyze_path on the file.
    let analyze = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "a1", "command": "analyze_path", "payload": {"path": abs_str}}),
    )
    .await;
    assert_eq!(analyze["ok"], true);
    let payload = &analyze["payload"];
    assert_eq!(payload["fileName"], "hello.txt");
    assert_eq!(payload["sizeBytes"], 17);
    assert_eq!(payload["status"], "analyzed");
    assert_eq!(payload["findings"].as_array().unwrap().len(), 0);

    // get_file_analysis by path.
    let by_path = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "g1", "command": "get_file_analysis", "payload": {"path": abs_str}}),
    )
    .await;
    assert_eq!(by_path["ok"], true);
    assert_eq!(by_path["payload"]["canonicalPath"], abs_str);
    assert_eq!(by_path["payload"]["status"], "analyzed");

    // get_file_analysis for an unknown path -> not_found.
    let missing = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "g2", "command": "get_file_analysis", "payload": {"path": r"C:\definitely\not\here.txt"}}),
    )
    .await;
    assert_eq!(missing["ok"], false);
    assert_eq!(missing["error"]["code"], "not_found");

    // list_file_analyses returns the persisted analysis.
    let list = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "l1", "command": "list_file_analyses", "payload": {}}),
    )
    .await;
    assert_eq!(list["ok"], true);
    assert_eq!(list["payload"]["total"], 1);
    let item = &list["payload"]["items"][0];
    assert_eq!(item["fileName"], "hello.txt");
    assert_eq!(item["maxSeverity"], "info");

    // Stage 4: risk summary, per-file risk, assessments and correlation cases.
    let risk_summary = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "r0", "command": "get_risk_summary"}),
    )
    .await;
    assert_eq!(risk_summary["ok"], true);
    assert_eq!(risk_summary["payload"]["assessmentCount"], 1);
    assert_eq!(risk_summary["payload"]["maxScore"], 0);

    let file_risk = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "r1", "command": "get_file_risk", "payload": {"path": abs_str}}),
    )
    .await;
    assert_eq!(file_risk["ok"], true);
    assert_eq!(file_risk["payload"]["fileName"], "hello.txt");
    assert_eq!(file_risk["payload"]["score"], 0);
    assert_eq!(file_risk["payload"]["level"], "info");

    let missing_risk = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "r2", "command": "get_file_risk", "payload": {"path": r"C:\definitely\not\here.txt"}}),
    )
    .await;
    assert_eq!(missing_risk["ok"], false);
    assert_eq!(missing_risk["error"]["code"], "not_found");

    let assessments = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "r3", "command": "list_risk_assessments", "payload": {}}),
    )
    .await;
    assert_eq!(assessments["ok"], true);
    assert_eq!(assessments["payload"]["total"], 1);

    let cases = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "r4", "command": "list_correlation_cases", "payload": {}}),
    )
    .await;
    assert_eq!(cases["ok"], true);

    // Stage 5: user-mode process/session IPC commands.
    let process_summary = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "p0", "command": "get_process_summary"}),
    )
    .await;
    assert_eq!(process_summary["ok"], true);
    assert!(process_summary["payload"]["processCount"].as_i64().unwrap() >= 0);

    let process_list = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "p1", "command": "list_processes", "payload": {"limit": 10}}),
    )
    .await;
    assert_eq!(process_list["ok"], true);

    let process_events = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "p2", "command": "list_process_events", "payload": {"limit": 10}}),
    )
    .await;
    assert_eq!(process_events["ok"], true);

    let bad_proc = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "p3", "command": "list_processes", "payload": {"bogus": 1}}),
    )
    .await;
    assert_eq!(bad_proc["ok"], false);
    assert_eq!(bad_proc["error"]["code"], "invalid_request");

    // Null payload means "use defaults" for the paginated list commands.
    let proc_no_payload = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "p4", "command": "list_processes"}),
    )
    .await;
    assert_eq!(proc_no_payload["ok"], true);

    let events_no_payload = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "p5", "command": "list_process_events"}),
    )
    .await;
    assert_eq!(events_no_payload["ok"], true);

    let cases_no_payload = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "p6", "command": "list_correlation_cases"}),
    )
    .await;
    assert_eq!(cases_no_payload["ok"], true);

    // Stage 6: quarantine (move), list, restore.
    let quarantine_target = dir.path().join("to_quarantine.txt");
    std::fs::write(&quarantine_target, b"quarantine me").unwrap();
    let q_path = quarantine_target.to_string_lossy().to_string();

    let q_list0 = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "q0", "command": "list_quarantine"}),
    )
    .await;
    assert_eq!(q_list0["ok"], true);
    assert_eq!(q_list0["payload"]["total"], 0);

    let q_do = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "q1", "command": "quarantine_file", "payload": {"path": q_path, "reason": "e2e_test"}}),
    )
    .await;
    assert_eq!(q_do["ok"], true);
    assert_eq!(q_do["payload"]["reason"], "e2e_test");
    assert!(!quarantine_target.exists());
    let qid = q_do["payload"]["qId"].as_i64().unwrap();

    let q_list1 = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "q2", "command": "list_quarantine", "payload": {"limit": 10}}),
    )
    .await;
    assert_eq!(q_list1["ok"], true);
    assert_eq!(q_list1["payload"]["total"], 1);

    let q_restore = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "q3", "command": "restore_quarantine", "payload": {"quarantineId": qid}}),
    )
    .await;
    assert_eq!(q_restore["ok"], true);
    assert!(q_restore["payload"]["restoredAt"].as_str().is_some());
    assert!(quarantine_target.exists());

    let q_bad = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "q4", "command": "quarantine_file", "payload": {"path": "relative.txt"}}),
    )
    .await;
    assert_eq!(q_bad["ok"], false);
    assert_eq!(q_bad["error"]["code"], "invalid_request");

    let q_policy = request(
        &mut reader,
        &mut write_client,
        json!({"v": PROTOCOL_VERSION, "id": "q5", "command": "get_quarantine_policy"}),
    )
    .await;
    assert_eq!(q_policy["ok"], true);
    assert_eq!(q_policy["payload"]["autoQuarantine"], false);
    assert_eq!(q_policy["payload"]["requireConfirmation"], true);

    // Shutdown.
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("engine must stop promptly")
        .unwrap()
        .unwrap();
}
