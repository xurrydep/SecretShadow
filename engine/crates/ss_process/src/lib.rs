//! Stage 5 user-mode process/session monitor.
//!
//! Bounded `CreateToolhelp32Snapshot` polling with deterministic delta
//! detection. No kernel driver, no command-line capture, no memory reading,
//! no network; only metadata available to the current user token.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, RecvTimeoutError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ss_core::config::ProcessMonitoringConfig;

/// Maximum retained events in the monitor's bounded queue.
pub const DEFAULT_QUEUE_CAPACITY: usize = 256;
/// System processes filtered out unless `include_system` is enabled.
const SYSTEM_NAMES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
];

/// Metadata for one observed process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub image_path: Option<String>,
    pub user_sid: Option<String>,
    /// Coarse integrity hint from `TokenElevation`: `high` or `medium`.
    pub integrity: Option<String>,
    pub session_id: Option<i64>,
    /// Session user name when `WTSQuerySessionInformationW` succeeds.
    pub session_user: Option<String>,
    /// RFC 3339 UTC process creation time.
    pub start_time: String,
    pub elevated: bool,
}

/// One lifecycle transition between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessEventKind {
    Created,
    Exited,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessEvent {
    pub kind: ProcessEventKind,
    pub process: ProcessInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSnapshot {
    pub taken_at: String,
    pub processes: Vec<ProcessInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotOptions {
    pub poll_interval_ms: u64,
    pub include_system: bool,
    pub max_processes: usize,
    pub exclude_pids: Vec<u32>,
    pub queue_capacity: usize,
}

impl SnapshotOptions {
    pub fn from_config(config: &ProcessMonitoringConfig, self_pid: u32) -> Self {
        Self {
            poll_interval_ms: config.poll_interval_ms,
            include_system: config.include_system,
            max_processes: config.max_processes,
            exclude_pids: vec![self_pid],
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
        }
    }
}

/// Pure delta between two process snapshots (keyed by `(pid, start_time)`).
pub fn diff_snapshots(previous: &[ProcessInfo], current: &[ProcessInfo]) -> Vec<ProcessEvent> {
    let prev: BTreeMap<(u32, &str), &ProcessInfo> = previous
        .iter()
        .map(|p| ((p.pid, p.start_time.as_str()), p))
        .collect();
    let curr: BTreeMap<(u32, &str), &ProcessInfo> = current
        .iter()
        .map(|p| ((p.pid, p.start_time.as_str()), p))
        .collect();
    let mut events = Vec::new();
    for (key, info) in &curr {
        if !prev.contains_key(key) {
            events.push(ProcessEvent {
                kind: ProcessEventKind::Created,
                process: (*info).clone(),
            });
        }
    }
    for (key, info) in &prev {
        if !curr.contains_key(key) {
            events.push(ProcessEvent {
                kind: ProcessEventKind::Exited,
                process: (*info).clone(),
            });
        }
    }
    events.sort_by(|a, b| {
        a.process
            .pid
            .cmp(&b.process.pid)
            .then_with(|| a.process.start_time.cmp(&b.process.start_time))
            .then_with(|| a.kind.cmp(&b.kind))
    });
    events
}

/// Applies system-process filtering, PID exclusion and the retained cap.
pub fn filter_snapshot(
    mut processes: Vec<ProcessInfo>,
    options: &SnapshotOptions,
) -> Vec<ProcessInfo> {
    let excluded: BTreeSet<u32> = options.exclude_pids.iter().copied().collect();
    let max = options.max_processes.max(1);
    processes.retain(|p| {
        if p.pid == 0 || excluded.contains(&p.pid) || p.pid == 4 && !options.include_system {
            return false;
        }
        if !options.include_system {
            let name = p
                .image_path
                .as_deref()
                .and_then(|s| s.rsplit(['\\', '/']).next())
                .unwrap_or("")
                .to_ascii_lowercase();
            if SYSTEM_NAMES.contains(&name.as_str()) {
                return false;
            }
        }
        true
    });
    processes.sort_by_key(|p| p.pid);
    processes.truncate(max);
    processes
}

/// Error returned when a Windows snapshot cannot be taken.
#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    #[error("Toolhelp32 snapshot failed: {0}")]
    Toolhelp(String),
    #[error("process monitor is not supported on this platform")]
    Unsupported,
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::ptr;

    use chrono::{DateTime, Utc};
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTSFreeMemory,
        WTSQuerySessionInformationW, WTSUserName,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    use super::{ProcessInfo, ProcessSnapshot, SnapshotOptions};

    fn to_string(wide: &[u16]) -> Option<String> {
        let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        let s = OsString::from_wide(&wide[..len]);
        let text = s.to_string_lossy().trim().to_string();
        (!text.is_empty()).then_some(text)
    }

    unsafe fn filetime_to_rfc3339(ft: FILETIME) -> Option<String> {
        let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
        const EPOCH_DIFF: u64 = 11_644_473_600_000_000;
        let unix_ticks = ticks.checked_sub(EPOCH_DIFF)?;
        let secs = (unix_ticks / 10_000_000) as i64;
        let nanos = ((unix_ticks % 10_000_000) * 100) as u32;
        DateTime::<Utc>::from_timestamp(secs, nanos).map(|dt| dt.to_rfc3339())
    }

    unsafe fn query_image_path(handle: HANDLE) -> Option<String> {
        unsafe {
            let mut buf = vec![0u16; 1024];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
            if ok == 0 || size == 0 || size as usize > buf.len() {
                return None;
            }
            to_string(&buf[..size as usize])
        }
    }

    unsafe fn query_elevated(handle: HANDLE) -> bool {
        unsafe {
            let mut token: HANDLE = ptr::null_mut();
            if OpenProcessToken(handle, TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut needed: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut TOKEN_ELEVATION as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut needed,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    unsafe fn query_session_user(
        cache: &mut std::collections::BTreeMap<i64, Option<String>>,
        session: i64,
    ) -> Option<String> {
        if let Some(v) = cache.get(&session) {
            return v.clone();
        }
        unsafe {
            let mut ptr: *mut u16 = ptr::null_mut();
            let mut bytes: u32 = 0;
            let ok = WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                session as u32,
                WTSUserName,
                &mut ptr,
                &mut bytes,
            );
            let value = if ok != 0 && !ptr.is_null() && bytes >= 2 {
                let slice = std::slice::from_raw_parts(ptr, (bytes / 2) as usize);
                to_string(slice)
            } else {
                None
            };
            if !ptr.is_null() {
                WTSFreeMemory(ptr as *mut _);
            }
            cache.insert(session, value.clone());
            value
        }
    }

    /// Takes one bounded user-mode process snapshot.
    pub fn collect_snapshot(
        options: &SnapshotOptions,
    ) -> Result<ProcessSnapshot, super::ProcessError> {
        let taken_at = Utc::now().to_rfc3339();
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(super::ProcessError::Toolhelp(format!(
                    "CreateToolhelp32Snapshot returned {}",
                    std::io::Error::last_os_error()
                )));
            }
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..std::mem::zeroed()
            };
            let mut session_users: std::collections::BTreeMap<i64, Option<String>> =
                std::collections::BTreeMap::new();
            let mut processes = Vec::new();
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    if processes.len() >= options.max_processes.max(1) * 2 {
                        break;
                    }
                    let pid = entry.th32ProcessID;
                    let exe_name = to_string(&entry.szExeFile);
                    let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    let image_path = if !handle.is_null() {
                        query_image_path(handle)
                    } else {
                        None
                    }
                    .or(exe_name);
                    let mut start_time: Option<String> = None;
                    let mut elevated = false;
                    if !handle.is_null() {
                        let mut creation = FILETIME {
                            dwLowDateTime: 0,
                            dwHighDateTime: 0,
                        };
                        let mut exit = creation;
                        let mut kernel = creation;
                        let mut user = creation;
                        if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
                            != 0
                        {
                            start_time = filetime_to_rfc3339(creation);
                        }
                        elevated = query_elevated(handle);
                        CloseHandle(handle);
                    }
                    let mut session_id = 0u32;
                    let session = if ProcessIdToSessionId(pid, &mut session_id) != 0 {
                        Some(session_id as i64)
                    } else {
                        None
                    };
                    let session_user =
                        session.and_then(|s| query_session_user(&mut session_users, s));
                    processes.push(ProcessInfo {
                        pid,
                        ppid: (entry.th32ParentProcessID != 0).then_some(entry.th32ParentProcessID),
                        image_path,
                        user_sid: None,
                        integrity: Some(if elevated { "high" } else { "medium" }.to_string()),
                        session_id: session,
                        session_user,
                        start_time: start_time.unwrap_or_else(|| taken_at.clone()),
                        elevated,
                    });
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snapshot);
            Ok(ProcessSnapshot {
                taken_at,
                processes: super::filter_snapshot(processes, options),
            })
        }
    }
}

#[cfg(windows)]
pub use windows_impl::collect_snapshot;

#[cfg(not(windows))]
pub fn collect_snapshot(_options: &SnapshotOptions) -> Result<ProcessSnapshot, ProcessError> {
    Err(ProcessError::Unsupported)
}

/// Background polling monitor with a bounded event channel.
pub struct ProcessMonitor {
    stop: Arc<Mutex<Option<mpsc::Sender<()>>>>,
    handle: Option<JoinHandle<()>>,
    dropped_events: Arc<std::sync::atomic::AtomicU64>,
}

impl ProcessMonitor {
    pub fn start(
        options: SnapshotOptions,
    ) -> Result<(Self, mpsc::Receiver<ProcessEvent>), ProcessError> {
        let initial = collect_snapshot(&options)?;
        let (tx, rx) = sync_channel::<ProcessEvent>(options.queue_capacity.max(1));
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let dropped = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let dropped_clone = Arc::clone(&dropped);
        let interval = Duration::from_millis(options.poll_interval_ms.max(1000));
        let handle = thread::Builder::new()
            .name("ss-process-monitor".to_string())
            .spawn(move || {
                let mut previous = initial.processes;
                loop {
                    match stop_rx.recv_timeout(interval) {
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                    let current = match collect_snapshot(&options) {
                        Ok(s) => s.processes,
                        Err(_) => continue,
                    };
                    for event in diff_snapshots(&previous, &current) {
                        if tx.try_send(event).is_err() {
                            dropped_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    previous = current;
                }
            })
            .map_err(|e| ProcessError::Toolhelp(e.to_string()))?;
        Ok((
            Self {
                stop: Arc::new(Mutex::new(Some(stop_tx))),
                handle: Some(handle),
                dropped_events: dropped,
            },
            rx,
        ))
    }

    /// Number of events dropped due to a full queue (backpressure counter).
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Drop for ProcessMonitor {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.stop.lock() {
            guard.take();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(pid: u32, start: &str, path: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: Some(1),
            image_path: Some(path.to_string()),
            user_sid: None,
            integrity: Some("medium".to_string()),
            session_id: Some(1),
            session_user: Some("exsel".to_string()),
            start_time: start.to_string(),
            elevated: false,
        }
    }

    #[test]
    fn snapshot_diff_is_deterministic_and_tracks_restarts() {
        let a = info(100, "2026-12-30T10:00:00Z", r"C:\Temp\a.exe");
        let b = info(101, "2026-12-30T10:00:00Z", r"C:\Temp\b.exe");
        let b2 = info(101, "2026-12-30T10:01:00Z", r"C:\Temp\b.exe");
        let first = vec![a.clone(), b.clone()];
        let second = vec![a.clone(), b2.clone()];
        let delta = diff_snapshots(&first, &second);
        assert_eq!(delta.len(), 2);
        assert!(delta.iter().any(|e| e.kind == ProcessEventKind::Exited && e.process.start_time == b.start_time));
        assert!(
            delta
                .iter()
                .any(|e| e.kind == ProcessEventKind::Created
                    && e.process.start_time == b2.start_time)
        );
        assert_eq!(delta, diff_snapshots(&first, &second));
    }

    #[test]
    fn filter_removes_system_processes_self_and_respects_cap() {
        let opts = SnapshotOptions {
            include_system: false,
            exclude_pids: vec![999],
            max_processes: 2,
            ..Default::default()
        };
        let input = vec![
            info(0, "t", "System"),
            info(4, "t", "System"),
            info(200, "t", r"C:\Windows\System32\csrss.exe"),
            info(999, "t", r"C:\App\self.exe"),
            info(300, "t", r"C:\Users\exsel\AppData\Local\Temp\x.exe"),
            info(100, "t", r"C:\App\a.exe"),
        ];
        let filtered = filter_snapshot(input, &opts);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].pid, 100);
        assert_eq!(filtered[1].pid, 300);
    }

    #[cfg(windows)]
    #[test]
    fn windows_collect_snapshot_sees_current_process() {
        let opts = SnapshotOptions {
            max_processes: 2000,
            poll_interval_ms: 1000,
            ..Default::default()
        };
        let snap = collect_snapshot(&opts).unwrap();
        assert!(!snap.processes.is_empty());
        assert!(snap.processes.iter().any(|p| p.pid == std::process::id()));
        assert!(snap.processes.iter().all(|p| !p.start_time.is_empty()));
    }
}
