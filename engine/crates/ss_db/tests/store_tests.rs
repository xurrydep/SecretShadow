//! Integration tests for the SQLite storage layer.

use serde_json::json;
use ss_core::model::{NewEvent, Severity};
use ss_db::{Db, EventFilter, MAX_EVENT_PAGE_LIMIT, migrations};

fn sample_event(category: &str, severity: Severity, summary: &str) -> NewEvent {
    NewEvent::now(category, severity, "ss_test", summary, json!({"n": 1}))
}

#[test]
fn fresh_database_is_migrated_to_latest() {
    let db = Db::open_in_memory().unwrap();
    assert_eq!(db.schema_version().unwrap(), migrations::latest_version());
    let health = db.health().unwrap();
    assert_eq!(health.event_count, 0);
    assert_eq!(health.schema_version, health.latest_schema_version);
}

#[test]
fn file_database_is_reopenable_and_persistent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested").join("events.db");
    {
        let db = Db::open(&path).unwrap();
        db.insert_event(&sample_event("engine", Severity::Info, "born"))
            .unwrap();
    }
    let db = Db::open(&path).unwrap();
    assert_eq!(db.schema_version().unwrap(), migrations::latest_version());
    assert_eq!(db.health().unwrap().event_count, 1);
    assert_eq!(
        db.list_events(&EventFilter::default()).unwrap().items.len(),
        1
    );
    assert!(db.file_size_bytes() > 0);
}

#[test]
fn events_are_listed_newest_first_with_pagination() {
    let db = Db::open_in_memory().unwrap();
    for i in 0..5 {
        db.insert_event(&sample_event("engine", Severity::Info, &format!("e{i}")))
            .unwrap();
    }

    let page = db
        .list_events(&EventFilter {
            limit: 2,
            offset: 0,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, 5);
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.items[0].summary, "e4");
    assert_eq!(page.items[1].summary, "e3");
    assert_eq!(page.items[0].details, json!({"n": 1}));

    let page2 = db
        .list_events(&EventFilter {
            limit: 2,
            offset: 2,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page2.items[0].summary, "e2");
    assert_eq!(page2.items[1].summary, "e1");
}

#[test]
fn event_filters_apply_category_and_min_severity() {
    let db = Db::open_in_memory().unwrap();
    db.insert_event(&sample_event("engine", Severity::Info, "info-engine"))
        .unwrap();
    db.insert_event(&sample_event("engine", Severity::High, "high-engine"))
        .unwrap();
    db.insert_event(&sample_event("file", Severity::Critical, "crit-file"))
        .unwrap();
    db.insert_event(&sample_event("file", Severity::Low, "low-file"))
        .unwrap();

    let high = db
        .list_events(&EventFilter {
            min_severity: Some(Severity::High),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(high.total, 2);
    assert_eq!(high.items[0].summary, "crit-file");
    assert_eq!(high.items[1].summary, "high-engine");

    let file_medium = db
        .list_events(&EventFilter {
            category: Some("file".to_string()),
            min_severity: Some(Severity::Medium),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(file_medium.total, 1);
    assert_eq!(file_medium.items[0].summary, "crit-file");

    let missing = db
        .list_events(&EventFilter {
            category: Some("nope".to_string()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(missing.total, 0);
    assert!(missing.items.is_empty());
}

#[test]
fn limit_and_offset_are_clamped() {
    let db = Db::open_in_memory().unwrap();
    drop(db);

    let db = Db::open_in_memory().unwrap();
    let page = db
        .list_events(&EventFilter {
            limit: u32::MAX,
            offset: u32::MAX,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.limit, MAX_EVENT_PAGE_LIMIT);
    assert!(page.items.is_empty());

    let zero = db
        .list_events(&EventFilter {
            limit: 0,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(zero.limit, 50);
}

#[test]
fn settings_roundtrip_and_upsert() {
    let db = Db::open_in_memory().unwrap();
    assert_eq!(db.get_setting("ui.theme").unwrap(), None);
    db.set_setting("ui.theme", "\"dark\"").unwrap();
    assert_eq!(
        db.get_setting("ui.theme").unwrap().as_deref(),
        Some("\"dark\"")
    );
    db.set_setting("ui.theme", "\"light\"").unwrap();
    assert_eq!(
        db.get_setting("ui.theme").unwrap().as_deref(),
        Some("\"light\"")
    );

    assert!(db.set_setting("", "1").is_err());
    assert!(db.set_setting("bad", "not json").is_err());
}

#[test]
fn audit_log_appends_rows() {
    let db = Db::open_in_memory().unwrap();
    db.append_audit("ss_service", "engine.start", "pipe", "ok")
        .unwrap();
    db.append_audit("ss_service", "engine.stop", "pipe", "ok")
        .unwrap();
    assert_eq!(db.audit_count().unwrap(), 2);
}
