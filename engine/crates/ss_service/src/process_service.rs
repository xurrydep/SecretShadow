//! Stage 5 process monitor service.
//!
//! Bridges the bounded `ss_process` polling thread into the Tokio runtime,
//! persists process snapshots/events to SQLite and refreshes process-file
//! correlation. No kernel driver, no command lines, no remediation.

use std::sync::Arc;

use serde_json::json;
use ss_core::config::ProcessMonitoringConfig;
use ss_core::model::{NewEvent, Severity, categories, now_rfc3339};
use ss_db::Db;
use ss_db::processes::{NewProcess, NewProcessEvent};
use ss_process::{ProcessError, ProcessEvent, ProcessEventKind, ProcessMonitor, SnapshotOptions};
use tokio::sync::broadcast;
use tracing::error;

use crate::risk_service::RiskService;

/// Owns the background process monitor; dropping it stops polling promptly.
pub struct ProcessService {
    monitor: Option<ProcessMonitor>,
}

impl ProcessService {
    pub fn start(
        db: Arc<Db>,
        risk: Arc<RiskService>,
        config: &ProcessMonitoringConfig,
        event_tx: Option<broadcast::Sender<String>>,
    ) -> Result<Self, ProcessError> {
        if !config.enabled {
            return Ok(Self { monitor: None });
        }
        let options = SnapshotOptions::from_config(config, std::process::id());
        let (monitor, rx) = ProcessMonitor::start(options)?;
        let (tx, mut bridge_rx) = tokio::sync::mpsc::channel::<ProcessEvent>(256);
        tokio::task::spawn_blocking(move || {
            while let Ok(event) = rx.recv() {
                if tx.blocking_send(event).is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(event) = bridge_rx.recv().await {
                let db = Arc::clone(&db);
                let risk = Arc::clone(&risk);
                let event_tx = event_tx.clone();
                match tokio::task::spawn_blocking(move || {
                    persist_event(&db, &risk, &event, event_tx.as_ref())
                })
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => error!(error = %e, "process event could not be persisted"),
                    Err(e) => error!(error = %e, "process event task failed"),
                }
            }
        });
        Ok(Self {
            monitor: Some(monitor),
        })
    }

    /// Dropped events in the bounded monitor queue.
    pub fn dropped_events(&self) -> u64 {
        self.monitor.as_ref().map_or(0, |m| m.dropped_events())
    }
}

fn publish_process_event(
    event_tx: Option<&broadcast::Sender<String>>,
    event: &ProcessEvent,
    details: &serde_json::Value,
) {
    let Some(tx) = event_tx else {
        return;
    };
    let (name, topic) = match event.kind {
        ProcessEventKind::Created => ("process.created", "process"),
        ProcessEventKind::Exited => ("process.exited", "process"),
    };
    let envelope = ss_ipc::protocol::EngineEventEnvelope {
        v: ss_ipc::protocol::PROTOCOL_VERSION,
        event: name.to_string(),
        topic: Some(topic.to_string()),
        payload: details.clone(),
        emitted_at: now_rfc3339(),
    };
    if let Ok(line) = serde_json::to_string(&envelope) {
        let _ = tx.send(line);
    }
}

fn persist_event(
    db: &Db,
    risk: &RiskService,
    event: &ProcessEvent,
    event_tx: Option<&broadcast::Sender<String>>,
) -> ss_db::Result<()> {
    let now = now_rfc3339();
    let p = &event.process;
    let details = json!({
        "pid": p.pid,
        "ppid": p.ppid,
        "sessionId": p.session_id,
        "sessionUser": p.session_user,
        "imagePath": p.image_path,
        "elevated": p.elevated,
    });
    match event.kind {
        ProcessEventKind::Created => {
            let proc_uid = db.upsert_process(&NewProcess {
                pid: p.pid,
                ppid: p.ppid,
                image_path: p.image_path.as_deref(),
                user_sid: p.user_sid.as_deref(),
                integrity: p.integrity.as_deref(),
                session_id: p.session_id,
                session_user: p.session_user.as_deref(),
                start_time: &p.start_time,
                seen_at: &now,
            })?;
            db.record_process_event(&NewProcessEvent {
                proc_uid,
                event_type: "created",
                occurred_at: &now,
                details: &details,
            })?;
            let severity = if p.elevated && is_user_writable(p.image_path.as_deref()) {
                Severity::Medium
            } else {
                Severity::Info
            };
            let name = file_name_of(p.image_path.as_deref());
            let summary = format!("Process started: {name} (PID {})", p.pid);
            let record = NewEvent::now(
                categories::PROCESS,
                severity,
                "process-monitor",
                summary,
                details.clone(),
            );
            let file_id = p
                .image_path
                .as_deref()
                .and_then(|path| db.get_file_by_path(path).ok().flatten())
                .map(|f| f.file_id);
            match file_id {
                Some(id) => {
                    db.insert_file_event(id, &record)?;
                }
                None => {
                    db.insert_event(&record)?;
                }
            }
        }
        ProcessEventKind::Exited => {
            if let Some(existing) = db.get_process_by_pid(p.pid)? {
                db.mark_process_ended(existing.proc_uid, &now)?;
                db.record_process_event(&NewProcessEvent {
                    proc_uid: existing.proc_uid,
                    event_type: "exited",
                    occurred_at: &now,
                    details: &details,
                })?;
            }
            let name = file_name_of(p.image_path.as_deref());
            let summary = format!("Process exited: {name} (PID {})", p.pid);
            let record = NewEvent::now(
                categories::PROCESS,
                Severity::Info,
                "process-monitor",
                summary,
                details.clone(),
            );
            db.insert_event(&record)?;
        }
    }
    publish_process_event(event_tx, event, &details);
    risk.refresh_correlation()?;
    Ok(())
}

fn file_name_of(path: Option<&str>) -> String {
    path.and_then(|p| std::path::Path::new(p).file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "bilinmeyen".to_string())
}

fn is_user_writable(path: Option<&str>) -> bool {
    let Some(path) = path else { return false };
    let lower = path.to_ascii_lowercase();
    [
        "\\downloads\\",
        "\\desktop\\",
        "\\temp\\",
        "\\appdata\\",
        "\\public\\",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ss_process::ProcessInfo;

    fn sample_info() -> ProcessInfo {
        ProcessInfo {
            pid: 7777,
            ppid: Some(1),
            image_path: Some(r"C:\Users\exsel\Downloads\kurulum.exe".to_string()),
            user_sid: None,
            integrity: Some("high".to_string()),
            session_id: Some(1),
            session_user: Some("exsel".to_string()),
            start_time: "2026-12-30T10:00:00.000Z".to_string(),
            elevated: true,
        }
    }

    #[test]
    fn process_events_are_persisted_and_linked_to_file_analysis() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let risk = Arc::new(RiskService::new(db.clone()));
        let info = sample_info();
        let path = info.image_path.clone().unwrap();
        let upsert = db.upsert_file(&path, Some(256), None, None).unwrap();
        let at = "2026-12-30T09:59:50.000Z";
        let findings: Vec<ss_core::analysis::Finding> = vec![ss_core::analysis::Finding::new(
            "file.extension_mismatch",
            "magic",
            Severity::Medium,
            "Extension",
            "Description",
        )];
        let details = json!({});
        let analysis_id = db
            .insert_file_analysis(&ss_db::files::NewFileAnalysis {
                file_id: upsert.file_id,
                hash_id: None,
                analyzed_at: at,
                real_type: Some("pe".to_string()),
                extension: Some("exe".to_string()),
                mime_type: Some("application/octet-stream".to_string()),
                support_level: Some(2),
                signature_status: Some("not_signed".to_string()),
                signer: None,
                entropy: Some(7.8),
                findings: &findings,
                details: &details,
                status: "analyzed",
                duration_ms: Some(2),
            })
            .unwrap();
        let rec = db.get_file_analysis(analysis_id).unwrap().unwrap();
        risk.assess_and_store(&rec).unwrap();

        persist_event(
            &db,
            &risk,
            &ProcessEvent {
                kind: ProcessEventKind::Created,
                process: info.clone(),
            },
            None,
        )
        .unwrap();
        let proc = db.get_process_by_pid(info.pid).unwrap().unwrap();
        assert_eq!(proc.integrity.as_deref(), Some("high"));
        let events = db.list_process_events(&Default::default()).unwrap();
        assert_eq!(events.total, 1);
        assert_eq!(events.items[0].event_type, "created");
        let cases = db.list_correlation_cases(&Default::default()).unwrap();
        assert!(cases.items.iter().any(|c| {
            c.rule_ids
                .iter()
                .any(|r| r == "corr.process_executed_analyzed_file")
        }));

        persist_event(
            &db,
            &risk,
            &ProcessEvent {
                kind: ProcessEventKind::Exited,
                process: info,
            },
            None,
        )
        .unwrap();
        assert!(
            db.get_process_by_pid(7777)
                .unwrap()
                .unwrap()
                .end_time
                .is_some()
        );
        assert_eq!(
            db.list_process_events(&Default::default()).unwrap().total,
            2
        );
    }
}
