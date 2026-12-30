//! Event-driven file system monitoring.
//!
//! Architecture (low resource use, no polling):
//!
//! ```text
//! OS watcher (notify::RecommendedWatcher, recursive)
//!        |  callback (bounded std::sync::mpsc::sync_channel, try_send)
//!        v
//! debounce thread (coalesces rapid create/modify bursts per path)
//!        |  try_send on a bounded tokio::sync::mpsc channel (drops + counts
//!        v  overflow instead of blocking the OS watcher)
//! consumer (ss_service analysis worker)
//! ```
//!
//! Dropping [`FileMonitor`] stops the OS watcher, joins the debounce thread and
//! closes the event channel, so the consumer observes `None` and can shut down.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use notify::event::{ModifyKind, RenameMode};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;

/// Default extensions that are ignored (temporary / lock / database files).
pub use ss_core::config::DEFAULT_MONITOR_IGNORE_EXTENSIONS as DEFAULT_IGNORE_EXTENSIONS;
/// Default file name prefixes that are ignored (Office lock files).
pub use ss_core::config::DEFAULT_MONITOR_IGNORE_PREFIXES as DEFAULT_IGNORE_PREFIXES;
use ss_core::config::MonitoringConfig;

const RAW_CHANNEL_CAPACITY: usize = 4096;
const STOP_POLL_MS: u64 = 50;

/// Error returned by [`FileMonitor::start`].
#[derive(Debug, thiserror::Error)]
pub enum MonitorError {
    #[error("dosya izleyici başlatılamadı: {0}")]
    Watcher(#[from] notify::Error),
    #[error("izlenecek geçerli klasör bulunamadı")]
    NoWatchedDirectories,
}

/// What happened to a watched file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileEventKind {
    Created,
    Modified,
    Removed,
}

impl FileEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            FileEventKind::Created => "created",
            FileEventKind::Modified => "modified",
            FileEventKind::Removed => "removed",
        }
    }
}

/// A debounced file event emitted to the consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEvent {
    pub kind: FileEventKind,
    pub path: PathBuf,
}

/// Options for the monitor. Built by the service from `[monitoring]` config.
#[derive(Debug, Clone)]
pub struct MonitorOptions {
    /// Directories to watch recursively. Non-existent directories are skipped.
    pub directories: Vec<PathBuf>,
    /// Path prefixes (directories/files) to ignore, e.g. the engine data dir.
    pub ignore_paths: Vec<PathBuf>,
    /// Lowercase extensions without dot to ignore.
    pub ignore_extensions: Vec<String>,
    /// Lowercase file name prefixes to ignore.
    pub ignore_prefixes: Vec<String>,
    /// Quiet period before a path's event is emitted.
    pub debounce_ms: u64,
    /// Bounded consumer queue capacity.
    pub queue_capacity: usize,
    /// Watch sub-directories recursively.
    pub recursive: bool,
}

impl Default for MonitorOptions {
    fn default() -> Self {
        Self {
            directories: Vec::new(),
            ignore_paths: Vec::new(),
            ignore_extensions: DEFAULT_IGNORE_EXTENSIONS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            ignore_prefixes: DEFAULT_IGNORE_PREFIXES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            debounce_ms: 500,
            queue_capacity: 256,
            recursive: true,
        }
    }
}

impl MonitorOptions {
    /// Builds monitor options from the `[monitoring]` config section.
    /// `ignore_paths` should contain at least the engine data directory.
    pub fn from_config(config: &MonitoringConfig, ignore_paths: Vec<PathBuf>) -> Self {
        Self {
            directories: config.resolved_directories(),
            ignore_paths,
            ignore_extensions: config
                .ignore_extensions
                .iter()
                .map(|e| e.to_ascii_lowercase())
                .collect(),
            ignore_prefixes: config
                .ignore_prefixes
                .iter()
                .map(|p| p.to_lowercase())
                .collect(),
            debounce_ms: config.debounce_ms,
            queue_capacity: config.queue_capacity,
            recursive: config.recursive,
        }
    }
}

fn normalize_path_for_match(path: &Path) -> String {
    path.to_string_lossy().to_lowercase().replace('/', "\\")
}

/// True when `path` is excluded by the ignore options.
pub fn is_ignored(path: &Path, options: &MonitorOptions) -> bool {
    let path_norm = normalize_path_for_match(path);
    for ignored in &options.ignore_paths {
        let base = normalize_path_for_match(ignored);
        let base = base.trim_end_matches('\\');
        if !base.is_empty() && (path_norm == base || path_norm.starts_with(&format!("{base}\\"))) {
            return true;
        }
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower_name = name.to_lowercase();
    if options
        .ignore_prefixes
        .iter()
        .any(|prefix| lower_name.starts_with(prefix))
    {
        return true;
    }
    if let Some(ext) = ss_magic_ext(&lower_name) {
        return options.ignore_extensions.iter().any(|e| e == ext);
    }
    false
}

fn ss_magic_ext(file_name_lower: &str) -> Option<&str> {
    let idx = file_name_lower.rfind('.')?;
    if idx == 0 || idx + 1 >= file_name_lower.len() {
        return None;
    }
    Some(&file_name_lower[idx + 1..])
}

/// Maps a raw notify event to our event kinds. Returns `None` for access-only
/// events and for the "from" side of a single-path rename `Both` event (the
/// "to" path is treated as a creation).
fn map_event_kind(kind: &EventKind, path: &Path, all_paths: &[PathBuf]) -> Option<FileEventKind> {
    match kind {
        EventKind::Create(_) => Some(FileEventKind::Created),
        EventKind::Modify(ModifyKind::Name(RenameMode::From)) => Some(FileEventKind::Removed),
        EventKind::Modify(ModifyKind::Name(RenameMode::To)) => Some(FileEventKind::Created),
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            // `paths` is (from, to); only the destination is relevant.
            if all_paths.last().is_some_and(|p| p == path) {
                Some(FileEventKind::Created)
            } else {
                None
            }
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::Any)) => Some(FileEventKind::Modified),
        EventKind::Modify(_) => Some(FileEventKind::Modified),
        EventKind::Remove(_) => Some(FileEventKind::Removed),
        EventKind::Access(_) => None,
        EventKind::Any | EventKind::Other => Some(FileEventKind::Modified),
    }
}

/// Running monitor. Keep this value alive for as long as events are wanted;
/// dropping it stops watching and joins the background thread.
pub struct FileMonitor {
    watcher: Option<RecommendedWatcher>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    dropped: Arc<AtomicU64>,
    watched_dirs: Vec<PathBuf>,
}

impl FileMonitor {
    /// Starts watching `options.directories` and returns the monitor handle and
    /// the bounded event receiver.
    pub fn start(
        options: MonitorOptions,
    ) -> Result<(Self, mpsc::Receiver<FileEvent>), MonitorError> {
        let (raw_tx, raw_rx) = sync_channel::<notify::Event>(RAW_CHANNEL_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let callback_dropped = Arc::clone(&dropped);
        let watcher =
            notify::recommended_watcher(
                move |result: notify::Result<notify::Event>| match result {
                    Ok(event) => {
                        if raw_tx.try_send(event).is_err() {
                            callback_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "dosya izleyici hatası");
                    }
                },
            )?;

        let mut watcher = watcher;
        let mut watched_dirs = Vec::new();
        let mut last_error: Option<notify::Error> = None;
        for dir in &options.directories {
            if !dir.is_dir() {
                tracing::debug!(path = %dir.display(), "izlenecek klasör yok, atlanıyor");
                continue;
            }
            let mode = if options.recursive {
                RecursiveMode::Recursive
            } else {
                RecursiveMode::NonRecursive
            };
            match watcher.watch(dir, mode) {
                Ok(()) => watched_dirs.push(dir.clone()),
                Err(err) => {
                    tracing::warn!(path = %dir.display(), error = %err, "klasör izlenemedi");
                    last_error = Some(err);
                }
            }
        }
        if watched_dirs.is_empty() {
            if let Some(err) = last_error {
                return Err(MonitorError::Watcher(err));
            }
            return Err(MonitorError::NoWatchedDirectories);
        }

        let (tx, rx) = mpsc::channel::<FileEvent>(options.queue_capacity.max(1));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let dropped_thread = Arc::clone(&dropped);
        let debounce = Duration::from_millis(options.debounce_ms);
        let thread_options = options.clone();
        let thread = std::thread::Builder::new()
            .name("ss-file-monitor".to_string())
            .spawn(move || {
                debounce_loop(
                    raw_rx,
                    tx,
                    stop_thread,
                    dropped_thread,
                    debounce,
                    &thread_options,
                );
            })
            .map_err(|e| MonitorError::Watcher(notify::Error::io(e)))?;

        tracing::info!(
            directories = watched_dirs.len(),
            debounce_ms = options.debounce_ms,
            queue_capacity = options.queue_capacity,
            "dosya izleyici başladı"
        );

        Ok((
            Self {
                watcher: Some(watcher),
                stop,
                thread: Some(thread),
                dropped,
                watched_dirs,
            },
            rx,
        ))
    }

    /// Directories that are actually being watched.
    pub fn watched_dirs(&self) -> &[PathBuf] {
        &self.watched_dirs
    }

    /// Total events dropped because the consumer queue (or the raw watcher
    /// queue) was full.
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Drop for FileMonitor {
    fn drop(&mut self) {
        // Dropping the watcher stops OS callbacks and closes the raw channel.
        self.watcher.take();
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn debounce_loop(
    raw_rx: std::sync::mpsc::Receiver<notify::Event>,
    tx: mpsc::Sender<FileEvent>,
    stop: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    debounce: Duration,
    options: &MonitorOptions,
) {
    let mut pending: HashMap<PathBuf, (FileEventKind, Instant)> = HashMap::new();
    let poll = Duration::from_millis(STOP_POLL_MS).min(debounce.max(Duration::from_millis(1)));

    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let mut disconnected = false;
        match raw_rx.recv_timeout(poll) {
            Ok(event) => {
                for path in &event.paths {
                    let Some(kind) = map_event_kind(&event.kind, path, &event.paths) else {
                        continue;
                    };
                    if is_ignored(path, options) {
                        continue;
                    }
                    let now = Instant::now();
                    pending
                        .entry(path.clone())
                        .and_modify(|(existing_kind, seen)| {
                            // Removed wins; a create followed by modify stays
                            // "created". Otherwise use the latest kind.
                            *existing_kind = if kind == FileEventKind::Removed {
                                FileEventKind::Removed
                            } else if *existing_kind == FileEventKind::Created {
                                FileEventKind::Created
                            } else {
                                kind
                            };
                            *seen = now;
                        })
                        .or_insert((kind, now));
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => disconnected = true,
        }

        let now = Instant::now();
        if !pending.is_empty() {
            let due: Vec<PathBuf> = pending
                .iter()
                .filter(|(_, (_, seen))| now.duration_since(*seen) >= debounce)
                .map(|(path, _)| path.clone())
                .collect();
            for path in due {
                let Some((kind, _)) = pending.remove(&path) else {
                    continue;
                };
                // Files can vanish or turns out to be directories before the
                // debounce expires; only existing files (or removals) matter.
                if kind != FileEventKind::Removed {
                    match std::fs::metadata(&path) {
                        Ok(meta) if meta.is_file() => {}
                        _ => continue,
                    }
                }
                match tx.try_send(FileEvent {
                    kind,
                    path: path.clone(),
                }) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        dropped.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(path = %path.display(), "dosya olay kuyruğu dolu, olay atlandı");
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                }
            }
        }

        if disconnected {
            // Watcher was dropped: exit and let the tx drop close the queue.
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use tempfile::tempdir;

    async fn next_event(rx: &mut mpsc::Receiver<FileEvent>, ms: u64) -> Option<FileEvent> {
        tokio::time::timeout(Duration::from_millis(ms), rx.recv())
            .await
            .ok()
            .flatten()
    }

    fn test_options(dir: &Path) -> MonitorOptions {
        MonitorOptions {
            directories: vec![dir.to_path_buf()],
            debounce_ms: 120,
            queue_capacity: 32,
            ..Default::default()
        }
    }

    #[test]
    fn ignore_rules_cover_paths_prefixes_and_extensions() {
        let options = MonitorOptions {
            ignore_paths: vec![PathBuf::from(r"C:\Data\SecretShadow")],
            ..Default::default()
        };
        assert!(is_ignored(
            Path::new(r"C:\Data\SecretShadow\secretshadow.db"),
            &options
        ));
        assert!(is_ignored(Path::new(r"C:\Data\SecretShadow"), &options));
        assert!(!is_ignored(
            Path::new(r"C:\Data\SecretShadowBackup\x.txt"),
            &options
        ));
        assert!(is_ignored(
            Path::new(r"C:\Users\a\Downloads\~$report.docx"),
            &options
        ));
        assert!(is_ignored(
            Path::new(r"C:\Users\a\Downloads\file.TMP"),
            &options
        ));
        assert!(is_ignored(
            Path::new(r"C:\Users\a\Downloads\a.crdownload"),
            &options
        ));
        assert!(!is_ignored(
            Path::new(r"C:\Users\a\Downloads\photo.jpg"),
            &options
        ));
        assert!(!is_ignored(
            Path::new(r"C:\Users\a\Downloads\noext"),
            &options
        ));
    }

    #[tokio::test]
    async fn create_and_modify_produce_debounced_events() {
        let dir = tempdir().unwrap();
        let (monitor, mut rx) = FileMonitor::start(test_options(dir.path())).unwrap();
        assert_eq!(monitor.watched_dirs().len(), 1);

        let path = dir.path().join("sample.txt");
        fs::write(&path, b"hello").unwrap();
        let first = next_event(&mut rx, 5000).await.expect("create event");
        assert_eq!(first.path, path);
        assert_eq!(first.kind, FileEventKind::Created);

        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b" more").unwrap();
        drop(file);
        let mut saw_modify = false;
        for _ in 0..4 {
            let Some(ev) = next_event(&mut rx, 3000).await else {
                break;
            };
            assert_eq!(ev.path, path);
            if ev.kind == FileEventKind::Modified {
                saw_modify = true;
                break;
            }
        }
        assert!(saw_modify, "expected a Modified event after appending");

        drop(monitor);
        // After dropping the monitor the channel closes.
        assert!(next_event(&mut rx, 2000).await.is_none());
    }

    #[tokio::test]
    async fn ignored_files_do_not_emit_events() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("ignored_dir");
        fs::create_dir_all(&data_dir).unwrap();
        let mut options = test_options(dir.path());
        options.ignore_paths = vec![data_dir.clone()];
        let (_monitor, mut rx) = FileMonitor::start(options).unwrap();

        fs::write(dir.path().join("~$doc.docx"), b"lock").unwrap();
        fs::write(dir.path().join("partial.tmp"), b"tmp").unwrap();
        fs::write(data_dir.join("secretshadow.db"), b"db").unwrap();
        fs::write(data_dir.join("real.txt"), b"inside ignored dir").unwrap();
        // Give the watcher time to deliver and the debounce to elapse.
        tokio::time::sleep(Duration::from_millis(450)).await;
        assert!(
            rx.try_recv().is_err(),
            "ignored files must not produce events"
        );

        let ok = dir.path().join("ok.txt");
        fs::write(&ok, b"ok").unwrap();
        let ev = next_event(&mut rx, 5000).await.expect("ok.txt event");
        assert_eq!(ev.path, ok);
    }

    #[tokio::test]
    async fn queue_overflow_drops_events_and_counts_them() {
        let dir = tempdir().unwrap();
        let mut options = test_options(dir.path());
        options.queue_capacity = 1;
        options.debounce_ms = 80;
        let (monitor, mut rx) = FileMonitor::start(options).unwrap();
        for i in 0..8 {
            fs::write(dir.path().join(format!("file{i}.txt")), b"x").unwrap();
        }
        // Do not consume: the queue can hold one event, the rest are dropped.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let mut received = 0;
        while rx.try_recv().is_ok() {
            received += 1;
        }
        assert_eq!(received, 1, "bounded queue should hold one event");
        assert!(
            monitor.dropped_events() >= 1,
            "dropped counter should increase"
        );
    }

    #[tokio::test]
    async fn removal_event_is_emitted() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("gone.txt");
        fs::write(&path, b"bye").unwrap();
        let (_monitor, mut rx) = FileMonitor::start(test_options(dir.path())).unwrap();
        // Drain the initial create/modify events for the existing file.
        tokio::time::sleep(Duration::from_millis(250)).await;
        while rx.try_recv().is_ok() {}

        fs::remove_file(&path).unwrap();
        let mut saw_removed = false;
        for _ in 0..4 {
            let Some(ev) = next_event(&mut rx, 3000).await else {
                break;
            };
            if ev.path == path && ev.kind == FileEventKind::Removed {
                saw_removed = true;
                break;
            }
        }
        assert!(saw_removed, "expected a Removed event");
    }

    #[tokio::test]
    async fn no_valid_directories_is_an_error() {
        let options = MonitorOptions {
            directories: vec![PathBuf::from(
                r"C:\this\directory\does\not\exist\secretshadow",
            )],
            ..Default::default()
        };
        let err = FileMonitor::start(options).err().expect("should fail");
        assert!(matches!(err, MonitorError::NoWatchedDirectories));
    }
}
