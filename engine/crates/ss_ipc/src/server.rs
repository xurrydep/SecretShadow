//! Asynchronous named pipe server.
//!
//! Design notes:
//! * The first pipe instance is created with `first_pipe_instance(true)`: if
//!   another process already owns the pipe name, startup fails instead of
//!   silently sharing the name.
//! * The next instance is created immediately after a client connects, so
//!   there is always a listening instance while a connection is served.
//! * Every connection handles requests sequentially; multiple connections are
//!   served concurrently (bounded by `max_connections`).
//! * Each request line is size-limited before parsing.

use std::ffi::c_void;
use std::future::Future;
use std::os::windows::io::AsRawHandle;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{debug, info, warn};

use crate::error::IpcError;
use crate::protocol::{ClientContext, PROTOCOL_VERSION, Request, Response, error_codes};
use crate::security::{self, DEFAULT_PIPE_SDDL, SecurityDescriptor};

/// Limits applied to IPC connections.
#[derive(Debug, Clone)]
pub struct IpcLimits {
    /// Maximum size of a single request line in bytes.
    pub max_message_bytes: usize,
    /// Maximum concurrent client connections.
    pub max_connections: usize,
}

impl Default for IpcLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 1024 * 1024,
            max_connections: 8,
        }
    }
}

/// Request handler implemented by the engine.
pub trait CommandHandler: Send + Sync + 'static {
    fn handle(
        &self,
        request: Request,
        ctx: ClientContext,
    ) -> Pin<Box<dyn Future<Output = Response> + Send>>;
}

/// Shared counters for the pipe server.
#[derive(Debug, Default)]
pub struct ConnectionStats {
    active: AtomicUsize,
    total: AtomicU64,
}

impl ConnectionStats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Currently open client connections.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    /// Total connections accepted since server start.
    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
}

/// Decrements `active` when a connection handler ends.
struct ActiveConnection(Arc<ConnectionStats>);

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Named pipe IPC server.
pub struct IpcServer {
    pipe_name: String,
    limits: IpcLimits,
    sddl: String,
    handler: Arc<dyn CommandHandler>,
    stats: Arc<ConnectionStats>,
    next_connection_id: AtomicU64,
    event_tx: broadcast::Sender<String>,
}

impl IpcServer {
    /// Creates a new server with the default DACL.
    pub fn new(
        pipe_name: impl Into<String>,
        limits: IpcLimits,
        handler: Arc<dyn CommandHandler>,
    ) -> Self {
        let (event_tx, _) = broadcast::channel(256);
        Self {
            pipe_name: pipe_name.into(),
            limits,
            sddl: DEFAULT_PIPE_SDDL.to_string(),
            handler,
            stats: ConnectionStats::new(),
            next_connection_id: AtomicU64::new(1),
            event_tx,
        }
    }

    /// Overrides the pipe SDDL (tests / hardened deployments).
    pub fn with_sddl(mut self, sddl: impl Into<String>) -> Self {
        self.sddl = sddl.into();
        self
    }

    /// Shares externally created connection counters (so the request handler
    /// can report them in `get_status`).
    pub fn with_stats(mut self, stats: Arc<ConnectionStats>) -> Self {
        self.stats = stats;
        self
    }

    /// Shares an externally created event sender (so services can publish push events).
    pub fn with_event_sender(mut self, tx: broadcast::Sender<String>) -> Self {
        self.event_tx = tx;
        self
    }

    /// Shared connection statistics.
    pub fn stats(&self) -> Arc<ConnectionStats> {
        Arc::clone(&self.stats)
    }

    /// Subscribes to server-pushed event envelopes (JSON lines without trailing newline).
    pub fn subscribe_events(&self) -> broadcast::Receiver<String> {
        self.event_tx.subscribe()
    }

    /// Broadcasts a serialized event envelope to connected clients.
    /// Returns `false` when there are no subscribers or serialization fails.
    pub fn publish_event(&self, envelope: &crate::protocol::EngineEventEnvelope) -> bool {
        match serde_json::to_string(envelope) {
            Ok(line) => self.event_tx.send(line).is_ok(),
            Err(_) => false,
        }
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Runs the accept loop until `shutdown` becomes `true` (or its sender drops).
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) -> Result<(), IpcError> {
        let descriptor = SecurityDescriptor::from_sddl(&self.sddl)?;

        // First instance: fail if the pipe name is already owned by someone else.
        // (`SECURITY_ATTRIBUTES` contains a raw pointer and is not `Send`; it is
        // built inside `create_pipe` so it never lives across an await point.)
        let mut pipe = self.create_pipe(&descriptor, true)?;
        info!(pipe = %self.pipe_name, "ipc server listening");

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    // `changed` also returns when the sender is dropped.
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                connected = pipe.connect() => {
                    if let Err(e) = connected {
                        debug!(error = %e, "pipe connect cancelled or failed");
                        return Err(IpcError::Io(e));
                    }
                }
            }

            // Accept the connected instance and prepare the next one immediately.
            let next = match self.create_pipe(&descriptor, false) {
                Ok(p) => Some(p),
                Err(e) => {
                    warn!(error = %e, "failed to create next pipe instance");
                    None
                }
            };

            let server = Arc::clone(&self);
            let ctx = server.build_context(&pipe);
            tokio::spawn(async move {
                server.serve_connection(pipe, ctx).await;
            });

            match next {
                Some(p) => pipe = p,
                None => {
                    // Back off briefly and retry; the server stays alive.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    pipe = self.create_pipe(&descriptor, false)?;
                }
            }
        }

        drop(pipe);
        info!(pipe = %self.pipe_name, "ipc server stopped");
        Ok(())
    }

    fn create_pipe(
        &self,
        descriptor: &SecurityDescriptor,
        first_instance: bool,
    ) -> Result<NamedPipeServer, IpcError> {
        let mut attrs = security::security_attributes(descriptor);
        let mut options = ServerOptions::new();
        options.first_pipe_instance(first_instance);
        options.reject_remote_clients(true);
        // SAFETY: `attrs` is a valid SECURITY_ATTRIBUTES for the duration of the
        // call and references `descriptor`, which outlives this function.
        let pipe = unsafe {
            options.create_with_security_attributes_raw(
                &self.pipe_name,
                &mut attrs as *mut _ as *mut c_void,
            )?
        };
        Ok(pipe)
    }

    fn build_context(&self, pipe: &NamedPipeServer) -> ClientContext {
        let connection_id = self.next_connection_id.fetch_add(1, Ordering::Relaxed);
        let handle = pipe.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        // SAFETY: `handle` is the live server end of the just-connected pipe instance.
        let client_pid = match unsafe { security::client_process_id(handle) } {
            Ok(pid) => Some(pid),
            Err(e) => {
                debug!(connection_id, error = %e, "could not resolve client process id");
                None
            }
        };
        let elevated = client_pid
            .and_then(|pid| match security::is_process_elevated(pid) {
                Ok(flag) => Some(flag),
                Err(e) => {
                    debug!(connection_id, pid, error = %e, "could not resolve client elevation");
                    None
                }
            })
            .unwrap_or(false);
        ClientContext {
            connection_id,
            client_pid,
            elevated,
        }
    }

    async fn serve_connection(self: Arc<Self>, pipe: NamedPipeServer, ctx: ClientContext) {
        // Enforce the connection limit and count this connection atomically, so
        // concurrent handlers can never push `active` above the limit.
        let limit = self.limits.max_connections;
        let mut current = self.stats.active.load(Ordering::Acquire);
        let acquired = loop {
            if current >= limit {
                break false;
            }
            match self.stats.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break true,
                Err(actual) => current = actual,
            }
        };
        if !acquired {
            warn!(
                connection_id = ctx.connection_id,
                client_pid = ?ctx.client_pid,
                limit,
                "ipc connection limit reached; closing connection"
            );
            drop(pipe);
            return;
        }
        self.stats.total.fetch_add(1, Ordering::Relaxed);
        let _active = ActiveConnection(Arc::clone(&self.stats));

        info!(
            connection_id = ctx.connection_id,
            client_pid = ?ctx.client_pid,
            elevated = ctx.elevated,
            "ipc client connected"
        );

        let (read_half, mut write_half) = tokio::io::split(pipe);
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
        let mut event_rx = self.event_tx.subscribe();
        let out_tx_events = out_tx.clone();
        let forwarder = tokio::spawn(async move {
            loop {
                match event_rx.recv().await {
                    Ok(line) => {
                        if out_tx_events.send(line).is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        let writer = tokio::spawn(async move {
            while let Some(line) = out_rx.recv().await {
                if write_line(&mut write_half, &line).await.is_err() {
                    break;
                }
            }
        });

        let mut reader = BufReader::new(read_half);
        let mut line: Vec<u8> = Vec::with_capacity(1024);

        loop {
            line.clear();
            match read_line_limited(&mut reader, self.limits.max_message_bytes, &mut line).await {
                Ok(LineOutcome::Eof) => break,
                Ok(LineOutcome::TooLarge) => {
                    let resp = Response::error(
                        error_codes::MESSAGE_TOO_LARGE,
                        format!("message exceeds {} bytes", self.limits.max_message_bytes),
                    );
                    let _ = send_json(&out_tx, &resp);
                    break;
                }
                Ok(LineOutcome::Line) => {}
                Err(e) => {
                    debug!(connection_id = ctx.connection_id, error = %e, "ipc read error");
                    break;
                }
            }

            let text = match std::str::from_utf8(&line) {
                Ok(t) => t.trim(),
                Err(_) => {
                    let resp =
                        Response::error(error_codes::INVALID_REQUEST, "request is not valid UTF-8");
                    if send_json(&out_tx, &resp).is_err() {
                        break;
                    }
                    continue;
                }
            };
            if text.is_empty() {
                continue;
            }

            let request: Request = match serde_json::from_str(text) {
                Ok(r) => r,
                Err(e) => {
                    let resp = Response::error(
                        error_codes::INVALID_REQUEST,
                        format!("malformed request: {e}"),
                    );
                    if send_json(&out_tx, &resp).is_err() {
                        break;
                    }
                    continue;
                }
            };
            let request_id = request.id.clone();

            if request.v != PROTOCOL_VERSION {
                let resp = Response::error(
                    error_codes::UNSUPPORTED_VERSION,
                    format!(
                        "protocol version {} is not supported (engine speaks {})",
                        request.v, PROTOCOL_VERSION
                    ),
                )
                .with_id(request_id);
                if send_json(&out_tx, &resp).is_err() {
                    break;
                }
                continue;
            }

            let mut resp = self.handler.handle(request, ctx).await;
            if resp.id.is_none() {
                resp.id = request_id;
            }
            if send_json(&out_tx, &resp).is_err() {
                break;
            }
        }

        drop(out_tx);
        forwarder.abort();
        let _ = writer.await;
        info!(connection_id = ctx.connection_id, "ipc client disconnected");
    }
}

enum LineOutcome {
    Line,
    Eof,
    TooLarge,
}

/// Reads one `\n`-terminated line into `buf`, failing with `TooLarge` as soon
/// as more than `max` bytes would be buffered. Memory grows only up to `max`.
async fn read_line_limited<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max: usize,
    buf: &mut Vec<u8>,
) -> std::io::Result<LineOutcome> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(LineOutcome::Eof);
        }
        let newline_pos = available.iter().position(|b| *b == b'\n');
        let take = newline_pos.unwrap_or(available.len());
        if buf.len() + take > max {
            return Ok(LineOutcome::TooLarge);
        }
        buf.extend_from_slice(&available[..take]);
        let consumed = take + usize::from(newline_pos.is_some());
        reader.consume(consumed);
        if newline_pos.is_some() {
            return Ok(LineOutcome::Line);
        }
    }
}

fn send_json<T: serde::Serialize>(tx: &mpsc::UnboundedSender<String>, value: &T) -> Result<(), ()> {
    let line = serde_json::to_string(value).map_err(|_| ())?;
    tx.send(line).map_err(|_| ())
}

async fn write_line<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    line: &str,
) -> Result<(), std::io::Error> {
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}
