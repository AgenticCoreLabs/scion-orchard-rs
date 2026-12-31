use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use orchard_core::content;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::ledger::read_all_rows;
use orchard_core::registry::load_checked_register;
use orchard_core::rulebook::load_checked_rules;
use orchard_core::store::{Store, StoreWriteLock};
use orchard_governance::gate::limits_readers;
use orchard_governance::invite::join_ask;
use orchard_vcs::door::note_staged;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};

use crate::auth::{company_login, Login};
use crate::asker::{handout, sent_by_author, Handout, Signed};
use crate::incoming::Taking;
use crate::util::list_all_refs;

pub const MAX_CONNECTIONS: usize = 512;

fn max_connections_from_env() -> usize {
    std::env::var("ORCHARD_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|v| v.clamp(1, 8192))
        .unwrap_or(MAX_CONNECTIONS)
}

fn http_workers_from_env() -> usize {
    std::env::var("ORCHARD_HTTP_WORKERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|v| v.clamp(4, 512))
        .unwrap_or(64)
}

type HttpJob = Box<dyn FnOnce() + Send + 'static>;

struct HttpWorkerPool {
    tx: std::sync::mpsc::SyncSender<HttpJob>,
}

impl HttpWorkerPool {
    fn new(workers: usize, queue_cap: usize) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<HttpJob>(queue_cap.max(workers));
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..workers {
            let rx_c = Arc::clone(&rx);
            thread::spawn(move || loop {
                let job = match rx_c.lock() {
                    Ok(guard) => guard.recv(),
                    Err(_) => break,
                };
                match job {
                    Ok(f) => f(),
                    Err(_) => break,
                }
            });
        }
        Self { tx }
    }

    fn try_execute<F: FnOnce() + Send + 'static>(&self, f: F) -> bool {
        self.tx.try_send(Box::new(f)).is_ok()
    }
}
pub const MAX_HEADER_LINES: usize = 64;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const SOCKET_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEntry {
    pub name: String,
    pub url: String,
    pub pin: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerLimits {
    pub max_body_bytes: usize,
    pub max_log_page: usize,
    pub max_connections: usize,
    pub max_header_bytes: usize,
    pub timeout_secs: u64,
    pub protocol: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerStatus {
    pub store: String,
    pub logs: usize,
    pub objects: usize,
    pub refs: usize,
}

pub fn default_limits() -> ServerLimits {
    ServerLimits {
        max_body_bytes: 64 * 1024 * 1024,
        max_log_page: 500,
        max_connections: MAX_CONNECTIONS,
        max_header_bytes: MAX_HEADER_BYTES,
        timeout_secs: SOCKET_TIMEOUT_SECS,
        protocol: "http/1.1",
    }
}

pub fn server_limits() -> ServerLimits {
    default_limits()
}

pub fn server_status(store: &Store) -> Result<ServerStatus> {
    let logs = store.records.logs()?.len();
    let objects = store.files.list()?.len();
    let refs = list_all_refs(&store.records)?.len();
    Ok(ServerStatus {
        store: store.id.clone(),
        logs,
        objects,
        refs,
    })
}

pub fn remotes_file(store_dir: &Path) -> PathBuf {
    store_dir.join("remotes.json")
}

pub fn load_remotes(store_dir: &Path) -> Result<Vec<RemoteEntry>> {
    let p = remotes_file(store_dir);
    if !p.exists() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(&p)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let list: Vec<RemoteEntry> = serde_json::from_str(&raw).unwrap_or_default();
    Ok(list)
}

pub fn save_remotes(store_dir: &Path, list: &[RemoteEntry]) -> Result<()> {
    let raw = serde_json::to_string_pretty(list)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    std::fs::write(remotes_file(store_dir), format!("{raw}\n"))
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    Ok(())
}

/// The folder, when a store is in it.
fn must_be_store(dir: &Path) -> Result<&Path> {
    if !dir.join("store.json").is_file() {
        return fail(ErrorCode::NoStore, format!("there is no store in {}", dir.display()));
    }
    Ok(dir)
}

pub fn remote_add(
    store_dir: &Path,
    name: &str,
    url: &str,
    pin: Option<&str>,
) -> Result<RemoteEntry> {
    if name.is_empty() || url.is_empty() {
        return fail(ErrorCode::Usage, "remote name and url are required");
    }
    let mut list = load_remotes(must_be_store(store_dir)?)?;
    list.retain(|r| r.name != name);
    let entry = RemoteEntry {
        name: name.to_string(),
        url: url.to_string(),
        pin: pin.map(|s| s.to_string()),
    };
    list.push(entry.clone());
    save_remotes(store_dir, &list)?;
    Ok(entry)
}

pub fn remote_remove(store_dir: &Path, name: &str) -> Result<bool> {
    let mut list = load_remotes(must_be_store(store_dir)?)?;
    let before = list.len();
    list.retain(|r| r.name != name);
    save_remotes(store_dir, &list)?;
    Ok(list.len() < before)
}

pub fn server_status_json(store_dir: &Path) -> Result<JsonValue> {
    let store = Store::open(store_dir, true)?;
    let refs = list_all_refs(&store.records)?;
    let logs = store.records.logs()?;
    Ok(json!({
        "ok": true,
        "id": store.id,
        "name": store.genesis.name,
        "class": store.genesis.cls,
        "refs": refs.len(),
        "logs": logs,
    }))
}

/// The server of the command line. When the rule book names the login of the company, every
/// caller needs a token of it; the shared ORCHARD_SERVER_TOKEN then opens nothing.
pub fn start_server(store_dir: &Path, host: &str, port: u16, jwks: Option<PathBuf>, denylist: Option<PathBuf>) -> Result<String> {
    let store = Store::open(store_dir, true)?;
    let rules = load_checked_rules(&store.records, &store.id, &load_checked_register(&store.records, &store.id, &store.genesis.owner)?)?;
    let rule = |name: &str| rules.get(name).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let login = company_login(&rule("login.issuer"), &rule("login.audience"), jwks, denylist)?;
    serve(store_dir, host, port, None, login)
}

/// Starts a multithreaded HTTP/1.1 Orchard server with bounded concurrency, socket timeouts,
/// header size limits, log-page caps, and optional bearer-token auth (`ORCHARD_SERVER_TOKEN`).
pub fn start_http_server(
    store_dir: &Path,
    host: &str,
    port: u16,
    max_requests: Option<usize>,
) -> Result<String> {
    serve(store_dir, host, port, max_requests, None)
}

fn serve(store_dir: &Path, host: &str, port: u16, max_requests: Option<usize>, login: Option<Login>) -> Result<String> {
    let token = std::env::var("ORCHARD_SERVER_TOKEN").ok().filter(|s| !s.is_empty() && login.is_none());
    guard_host(host, token.is_some() || login.is_some())?;
    let _ = Store::open(store_dir, true)?;
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).map_err(|e| {
        orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("cannot bind {bind_addr}: {e}"))
    })?;
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);

    let active = Arc::new(AtomicUsize::new(0));
    let max_conns = max_connections_from_env();
    let pool = if max_requests.is_none() {
        Some(HttpWorkerPool::new(http_workers_from_env(), max_conns))
    } else {
        None
    };
    let mut served = 0usize;
    for stream in listener.incoming().flatten() {
        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
        if cur > max_conns {
            active.fetch_sub(1, Ordering::SeqCst);
            refuse_apart(stream, 503, json!({ "ok": false, "error": "server overloaded" }));
            continue;
        }
        let sdir = store_dir.to_path_buf();
        let act = Arc::clone(&active);
        let tok = token.clone();
        let login = login.clone();
        if let Some(ref p) = pool {
            if !p.try_execute(move || {
                let _ = handle_http_conn(stream, &sdir, tok.as_deref(), login.as_ref(), false);
                act.fetch_sub(1, Ordering::SeqCst);
            }) {
                active.fetch_sub(1, Ordering::SeqCst);
            }
        } else {
            let handle = thread::spawn(move || {
                let _ = handle_http_conn(stream, &sdir, tok.as_deref(), login.as_ref(), false);
                act.fetch_sub(1, Ordering::SeqCst);
            });
            let _ = handle.join();
        }
        served += 1;
        if let Some(limit) = max_requests {
            if served >= limit {
                break;
            }
        }
    }
    Ok(local)
}

pub fn start_server_background(
    store_dir: &Path,
    host: &str,
    port: u16,
) -> Result<(String, thread::JoinHandle<()>)> {
    start_server_background_with_token(store_dir, host, port, None)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

/// A server that asks nobody who they are listens only on this computer.
fn guard_host(host: &str, asks: bool) -> Result<()> {
    let allow_insecure = std::env::var("ORCHARD_ALLOW_INSECURE_PUBLIC").as_deref() == Ok("1");
    if is_loopback_host(host) || asks || allow_insecure {
        return Ok(());
    }
    fail(
        ErrorCode::NotAllowed,
        format!("refusing to bind non-loopback host '{host}' without a login or ORCHARD_SERVER_TOKEN (put behind TLS reverse proxy or set ORCHARD_ALLOW_INSECURE_PUBLIC=1)"),
    )
}

fn is_allowed_origin(origin: &str) -> bool {
    let o = origin.trim();
    if o.starts_with("http://127.0.0.1")
        || o.starts_with("http://localhost")
        || o.starts_with("https://127.0.0.1")
        || o.starts_with("https://localhost")
    {
        return true;
    }
    if let Ok(allowed) = std::env::var("ORCHARD_ALLOWED_ORIGINS") {
        for item in allowed.split(',') {
            if !item.trim().is_empty() && item.trim() == o {
                return true;
            }
        }
    }
    false
}

struct IpRateLimiter {
    limit_per_min: usize,
    buckets: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl IpRateLimiter {
    fn new(limit_per_min: usize) -> Self {
        Self {
            limit_per_min,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        if self.limit_per_min == 0 {
            return true;
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        let q = map.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.limit_per_min {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub fn start_server_background_with_token(
    store_dir: &Path,
    host: &str,
    port: u16,
    token: Option<String>,
) -> Result<(String, thread::JoinHandle<()>)> {
    let limit = std::env::var("ORCHARD_RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(300);
    start_server_background_with_limit(store_dir, host, port, token, limit)
}

pub fn start_server_background_with_limit(
    store_dir: &Path,
    host: &str,
    port: u16,
    token: Option<String>,
    rate_limit_per_min: usize,
) -> Result<(String, thread::JoinHandle<()>)> {
    start_server_background_with_jwt(store_dir, host, port, token, None, rate_limit_per_min, false)
}

pub fn start_server_background_with_jwt(
    store_dir: &Path,
    host: &str,
    port: u16,
    token: Option<String>,
    jwt_cfg: Option<crate::auth::JwtVerifierConfig>,
    rate_limit_per_min: usize,
    require_tls_header: bool,
) -> Result<(String, thread::JoinHandle<()>)> {
    let login = jwt_cfg.map(Login::One);
    guard_host(host, token.is_some() || login.is_some())?;
    let _ = Store::open(store_dir, true)?;
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).map_err(|e| {
        orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("cannot bind {bind_addr}: {e}"))
    })?;
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);
    let sdir = store_dir.to_path_buf();
    let active = Arc::new(AtomicUsize::new(0));
    let limiter = Arc::new(IpRateLimiter::new(rate_limit_per_min));
    let max_conns = max_connections_from_env();
    let pool = HttpWorkerPool::new(http_workers_from_env(), max_conns);
    let handle = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if let Ok(peer) = stream.peer_addr() {
                if !limiter.allow(peer.ip()) {
                    refuse_apart(stream, 429, json!({ "ok": false, "error": "rate limit exceeded" }));
                    continue;
                }
            }
            let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
            if cur > max_conns {
                active.fetch_sub(1, Ordering::SeqCst);
                refuse_apart(stream, 503, json!({ "ok": false, "error": "server overloaded" }));
                continue;
            }
            let sd = sdir.clone();
            let act = Arc::clone(&active);
            let tok = token.clone();
            let login = login.clone();
            if !pool.try_execute(move || {
                let _ = handle_http_conn(stream, &sd, tok.as_deref(), login.as_ref(), require_tls_header);
                act.fetch_sub(1, Ordering::SeqCst);
            }) {
                active.fetch_sub(1, Ordering::SeqCst);
            }
        }
    });
    Ok((local, handle))
}


/// Lock-free Prometheus-compatible HTTP server telemetry counters.
pub struct ServerMetrics {
    pub requests_total: AtomicU64,
    pub denied_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub inflight: AtomicUsize,
    pub started_at: Instant,
}

impl Default for ServerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            denied_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            inflight: AtomicUsize::new(0),
            started_at: Instant::now(),
        }
    }

    pub fn render_prometheus(&self) -> String {
        let reqs = self.requests_total.load(Ordering::Relaxed);
        let denied = self.denied_total.load(Ordering::Relaxed);
        let limited = self.rate_limited_total.load(Ordering::Relaxed);
        let inflight = self.inflight.load(Ordering::Relaxed);
        let uptime = self.started_at.elapsed().as_secs();
        format!(
            "# HELP orchard_http_requests_total Total HTTP requests handled.\n\
             # TYPE orchard_http_requests_total counter\n\
             orchard_http_requests_total {reqs}\n\
             # HELP orchard_http_denied_total Total HTTP requests rejected (401/403/426).\n\
             # TYPE orchard_http_denied_total counter\n\
             orchard_http_denied_total {denied}\n\
             # HELP orchard_http_rate_limited_total Total HTTP requests rejected with 429.\n\
             # TYPE orchard_http_rate_limited_total counter\n\
             orchard_http_rate_limited_total {limited}\n\
             # HELP orchard_http_inflight_requests Current in-flight HTTP requests.\n\
             # TYPE orchard_http_inflight_requests gauge\n\
             orchard_http_inflight_requests {inflight}\n\
             # HELP orchard_uptime_seconds Server uptime in seconds.\n\
             # TYPE orchard_uptime_seconds gauge\n\
             orchard_uptime_seconds {uptime}\n"
        )
    }
}

/// Managed server handle supporting graceful shutdown and in-flight request draining.
pub struct ServerHandle {
    pub addr: String,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<ServerMetrics>,
    join: Option<thread::JoinHandle<()>>,
}

impl ServerHandle {
    pub fn metrics(&self) -> &Arc<ServerMetrics> {
        &self.metrics
    }

    /// Signals graceful shutdown, stops accepting new connections, and drains in-flight requests
    /// up to `drain_timeout`.
    pub fn stop_and_drain(mut self, drain_timeout: Duration) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
        let deadline = Instant::now() + drain_timeout;
        while self.metrics.inflight.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn emit_siem_access_log(
    access_log_path: Option<&Path>,
    method: &str,
    path: &str,
    status: u16,
    client_ip: &str,
    elapsed_ms: u128,
    denied_reason: Option<&str>,
) {
    let env_path = std::env::var("ORCHARD_ACCESS_LOG").ok();
    let target = access_log_path
        .map(|p| p.to_path_buf())
        .or_else(|| env_path.filter(|v| !v.trim().is_empty()).map(PathBuf::from));
    let Some(log_path) = target else {
        return;
    };
    let line = json!({
        "ts_ms": orchard_core::ledger::now_ms(),
        "component": "orchard-server",
        "method": method,
        "path": path,
        "status": status,
        "client_ip": client_ip,
        "duration_ms": elapsed_ms,
        "denied_reason": denied_reason,
    });
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let _ = writeln!(f, "{line}");
    }
}

fn write_http_text(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) -> Result<()> {
    let reason = match status {
        200 => "OK",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let _ = stream.flush();
    finish_reply(stream);
    Ok(())
}

/// Starts a managed HTTP server with graceful shutdown, Prometheus `/metrics`,
/// and structured SIEM JSONL access logging.
#[allow(clippy::too_many_arguments)]
pub fn start_server_managed(
    store_dir: &Path,
    host: &str,
    port: u16,
    token: Option<String>,
    jwt_cfg: Option<crate::auth::JwtVerifierConfig>,
    rate_limit_per_min: usize,
    require_tls_header: bool,
    access_log_path: Option<PathBuf>,
) -> Result<ServerHandle> {
    let login = jwt_cfg.map(Login::One);
    guard_host(host, token.is_some() || login.is_some())?;
    let _ = Store::open(store_dir, true)?;
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).map_err(|e| {
        orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("cannot bind {bind_addr}: {e}"))
    })?;
    let _ = listener.set_nonblocking(true);
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);
    let sdir = store_dir.to_path_buf();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let metrics = Arc::new(ServerMetrics::new());
    let metrics_bg = Arc::clone(&metrics);
    let limiter = Arc::new(IpRateLimiter::new(rate_limit_per_min));
    let max_conns = max_connections_from_env();
    let pool = HttpWorkerPool::new(http_workers_from_env(), max_conns);
    let join = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let peer_ip_str = peer.ip().to_string();
                    if !limiter.allow(peer.ip()) {
                        metrics_bg.rate_limited_total.fetch_add(1, Ordering::Relaxed);
                        emit_siem_access_log(
                            access_log_path.as_deref(),
                            "?",
                            "?",
                            429,
                            &peer_ip_str,
                            0,
                            Some("rate_limit_exceeded"),
                        );
                        refuse_apart(stream, 429, json!({ "ok": false, "error": "rate limit exceeded" }));
                        continue;
                    }
                    let cur = metrics_bg.inflight.fetch_add(1, Ordering::SeqCst) + 1;
                    if cur > max_conns {
                        metrics_bg.inflight.fetch_sub(1, Ordering::SeqCst);
                        refuse_apart(stream, 503, json!({ "ok": false, "error": "server overloaded" }));
                        continue;
                    }
                    let sd = sdir.clone();
                    let met = Arc::clone(&metrics_bg);
                    let tok = token.clone();
                    let login = login.clone();
                    let logp = access_log_path.clone();
                    if !pool.try_execute(move || {
                        let _ = handle_http_conn_obs(
                            stream,
                            &sd,
                            tok.as_deref(),
                            login.as_ref(),
                            require_tls_header,
                            Some(&met),
                            logp.as_deref(),
                        );
                        met.inflight.fetch_sub(1, Ordering::SeqCst);
                    }) {
                        metrics_bg.inflight.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    });
    Ok(ServerHandle {
        addr: local,
        shutdown,
        metrics,
        join: Some(join),
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn log_debug(method: &str, path: &str, status: u16, elapsed_ms: u128) {
    if std::env::var("ORCHARD_DEBUG").as_deref() == Ok("1") {
        eprintln!(
            "{}",
            json!({
                "component": "orchard-server",
                "method": method,
                "path": path,
                "status": status,
                "ms": elapsed_ms
            })
        );
    }
}

fn handle_http_conn(
    stream: TcpStream,
    store_dir: &Path,
    expected_token: Option<&str>,
    login: Option<&Login>,
    require_tls_header: bool,
) -> Result<()> {
    handle_http_conn_obs(stream, store_dir, expected_token, login, require_tls_header, None, None)
}

fn handle_http_conn_obs(
    mut stream: TcpStream,
    store_dir: &Path,
    expected_token: Option<&str>,
    login: Option<&Login>,
    require_tls_header: bool,
    metrics: Option<&ServerMetrics>,
    access_log_path: Option<&Path>,
) -> Result<()> {
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    if let Some(m) = metrics {
        m.requests_total.fetch_add(1, Ordering::Relaxed);
    }
    let started = Instant::now();
    let timeout = Duration::from_secs(SOCKET_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?,
    );
    let mut req_line = String::new();
    let n0 = reader.read_line(&mut req_line).unwrap_or(0);
    if n0 == 0 {
        return Ok(());
    }
    if n0 > 4096 {
        log_debug("?", "?", 431, started.elapsed().as_millis());
        return write_http_json(
            &mut stream,
            431,
            &json!({ "ok": false, "error": "request line too large" }),
        );
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        log_debug("?", "?", 400, started.elapsed().as_millis());
        return write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "bad request" }));
    }
    let method = parts[0];
    let raw_target = parts[1];

    // Bounded header drain + auth, origin, and Content-Length capture
    let mut auth_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut forwarded_proto: Option<String> = None;
    let mut signed = Signed::default();
    let mut content_length: usize = 0;
    let mut header_bytes = n0;
    let mut header_lines = 0usize;
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h).unwrap_or(0);
        if n == 0 || h.trim().is_empty() {
            break;
        }
        header_lines += 1;
        header_bytes += n;
        if header_lines > MAX_HEADER_LINES || header_bytes > MAX_HEADER_BYTES {
            log_debug(method, raw_target, 431, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                431,
                &json!({ "ok": false, "error": "headers exceed server limit" }),
            );
        }
        if let Some((k, v)) = h.split_once(':') {
            let kn = k.trim();
            if kn.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
            } else if kn.eq_ignore_ascii_case("origin") {
                origin_header = Some(v.trim().to_string());
            } else if kn.eq_ignore_ascii_case("x-forwarded-proto") {
                forwarded_proto = Some(v.trim().to_ascii_lowercase());
            } else if kn.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            } else {
                signed.take(kn, v.trim());
            }
        }
    }

    if let Some(ref origin) = origin_header {
        if !is_allowed_origin(origin) {
            log_debug(method, raw_target, 403, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                403,
                &json!({ "ok": false, "error": "cross-origin request blocked" }),
            );
        }
    }

    if method != "GET" && method != "POST" {
        log_debug(method, raw_target, 405, started.elapsed().as_millis());
        return write_http_json(
            &mut stream,
            405,
            &json!({ "ok": false, "error": "method not allowed" }),
        );
    }

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };
    let qmap = parse_query(query);

    let tls_required = require_tls_header || std::env::var("ORCHARD_REQUIRE_TLS").as_deref() == Ok("1");
    if tls_required && path != "/health" && path != "/metrics" && forwarded_proto.as_deref() != Some("https") {
        if let Some(m) = metrics {
            m.denied_total.fetch_add(1, Ordering::Relaxed);
        }
        emit_siem_access_log(access_log_path, method, path, 426, &peer_ip, started.elapsed().as_millis(), Some("tls_required"));
        log_debug(method, path, 426, started.elapsed().as_millis());
        return write_http_json(
            &mut stream,
            426,
            &json!({ "ok": false, "error": "HTTPS required (missing X-Forwarded-Proto: https)" }),
        );
    }

    // Enforce bearer-token or EdDSA JWT authentication when configured (liveness /health remains open)
    if path != "/health" && (expected_token.is_some() || login.is_some()) {
        let mut ok_auth = false;
        if let Some(ref hdr) = auth_header {
            if let Some(tok) = expected_token {
                let expected_val = format!("Bearer {tok}");
                if constant_time_eq(hdr.as_bytes(), expected_val.as_bytes()) {
                    ok_auth = true;
                }
            }
            if !ok_auth {
                if let (Some(login), Some(bearer)) = (login, hdr.strip_prefix("Bearer ")) {
                    let now_secs = orchard_core::ledger::now_ms() / 1000;
                    if let Ok(claims) = login.check(bearer.trim(), now_secs) {
                        if let Some(scope) = login.missing_scope(&claims, method, path) {
                            emit_siem_access_log(access_log_path, method, path, 403, &peer_ip, started.elapsed().as_millis(), Some("scope_missing"));
                            log_debug(method, path, 403, started.elapsed().as_millis());
                            let error = format!("your login is good, and it does not hold the scope {scope} that this call needs; ask those who run the login service");
                            return write_http_json(&mut stream, 403, &json!({ "ok": false, "code": "NOT_ALLOWED", "error": error }));
                        }
                        ok_auth = true;
                    }
                }
            }
        }
        if !ok_auth {
            if let Some(m) = metrics {
                m.denied_total.fetch_add(1, Ordering::Relaxed);
            }
            emit_siem_access_log(access_log_path, method, path, 401, &peer_ip, started.elapsed().as_millis(), Some("unauthorized"));
            log_debug(method, path, 401, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                401,
                &json!({ "ok": false, "error": "unauthorized" }),
            );
        }
    }

    let limits = default_limits();
    if method == "POST" {
        // A join request proves itself: it is signed by the key of an invite and by the new
        // key, and all it may do is wait for a yes.
        let is_join = path == "/join";
        let is_write_route = is_join
            || path == "/refs"
            || path.starts_with("/content/")
            || path.starts_with("/log/");
        if !is_write_route {
            emit_siem_access_log(access_log_path, method, path, 405, &peer_ip, started.elapsed().as_millis(), None);
            log_debug(method, path, 405, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                405,
                &json!({ "ok": false, "error": "method not allowed" }),
            );
        }
        // Write endpoints ALWAYS require configured Bearer or EdDSA JWT auth (never allow anonymous
        // POST). The signature of a person comes on top: it does not stand in for the password.
        if !is_join && expected_token.is_none() && login.is_none() {
            if let Some(m) = metrics {
                m.denied_total.fetch_add(1, Ordering::Relaxed);
            }
            emit_siem_access_log(access_log_path, method, path, 401, &peer_ip, started.elapsed().as_millis(), Some("write_auth_required"));
            log_debug(method, path, 401, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                401,
                &json!({ "ok": false, "error": "POST write endpoints require server authentication" }),
            );
        }
        // Who sends it is asked before the body is read.
        let mut sender = None;
        if !is_join {
            let asked = Store::open(store_dir, true).and_then(|s| {
                let who = signed.is_there().then(|| signed.check(&s, method, raw_target)).transpose()?;
                let given = handout(&s, who.as_deref())?;
                if path.strip_prefix("/log/").is_some_and(|l| given.keeps_log(l)) {
                    return fail(ErrorCode::NotAllowed, "this log is for the owner, an admin or an auditor");
                }
                Ok(who)
            });
            match asked {
                Ok(who) => sender = who,
                Err(e) => {
                    let code = refusal(&mut stream, &e)?;
                    if let Some(m) = metrics {
                        m.denied_total.fetch_add(1, Ordering::Relaxed);
                    }
                    emit_siem_access_log(access_log_path, method, path, code, &peer_ip, started.elapsed().as_millis(), Some("not_for_this_key"));
                    log_debug(method, path, code, started.elapsed().as_millis());
                    return Ok(());
                }
            }
        }
        if content_length > if is_join { 8192 } else { limits.max_body_bytes } {
            emit_siem_access_log(access_log_path, method, path, 413, &peer_ip, started.elapsed().as_millis(), None);
            log_debug(method, path, 413, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                413,
                &json!({ "ok": false, "error": "request body exceeds max_body_bytes" }),
            );
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 && std::io::Read::read_exact(&mut reader, &mut body).is_err() {
            emit_siem_access_log(access_log_path, method, path, 400, &peer_ip, started.elapsed().as_millis(), None);
            log_debug(method, path, 400, started.elapsed().as_millis());
            return write_http_json(
                &mut stream,
                400,
                &json!({ "ok": false, "error": "incomplete request body" }),
            );
        }
        if is_join {
            let taken = StoreWriteLock::acquire_with_wait(store_dir, POST_LOCK_WAIT_MS)
                .and_then(|_guard| Store::open(store_dir, false).and_then(|s| join_ask(&s, &String::from_utf8_lossy(&body))));
            let (status, answer) = match taken {
                Ok(i) => (200, json!({ "ok": true, "invite": i.invite, "key": i.key })),
                Err(e) => (403, json!({ "ok": false, "code": e.code.info().code, "error": e.message })),
            };
            write_http_json(&mut stream, status, &answer)?;
            emit_siem_access_log(access_log_path, method, path, status, &peer_ip, started.elapsed().as_millis(), None);
            log_debug(method, path, status, started.elapsed().as_millis());
            return Ok(());
        }
        if signed.is_there() && !signed.body_is(&body) {
            emit_siem_access_log(access_log_path, method, path, 403, &peer_ip, started.elapsed().as_millis(), Some("body_not_signed"));
            log_debug(method, path, 403, started.elapsed().as_millis());
            return write_http_json(&mut stream, 403, &json!({ "ok": false, "code": "NOT_ALLOWED", "error": "the body of the request is not the one that was signed" }));
        }
        let post_status = handle_post_write(store_dir, path, &body, sender.as_deref(), &mut stream)?;
        emit_siem_access_log(access_log_path, method, path, post_status, &peer_ip, started.elapsed().as_millis(), None);
        log_debug(method, path, post_status, started.elapsed().as_millis());
        return Ok(());
    }

    // What this caller is given. These answers tell what is in the store.
    let tells = matches!(path, "/refs" | "/logs" | "/objects" | "/sent") || path.starts_with("/log/") || path.starts_with("/content/");
    let mut given = Arc::<Handout>::default();
    if tells {
        let asked = Store::open(store_dir, true).and_then(|s| {
            // While the store limits nobody, it does not matter who asks.
            let who = if limits_readers(&s)? && signed.is_there() { Some(signed.check(&s, method, raw_target)?) } else { None };
            handout(&s, who.as_deref())
        });
        match asked {
            Ok(h) => given = h,
            Err(e) => {
                let code = refusal(&mut stream, &e)?;
                if let Some(m) = metrics {
                    m.denied_total.fetch_add(1, Ordering::Relaxed);
                }
                emit_siem_access_log(access_log_path, method, path, code, &peer_ip, started.elapsed().as_millis(), Some("not_for_this_key"));
                log_debug(method, path, code, started.elapsed().as_millis());
                return Ok(());
            }
        }
    }

    let status = match path {
        "/metrics" => {
            let body = metrics
                .map(|m| m.render_prometheus())
                .unwrap_or_else(|| ServerMetrics::new().render_prometheus());
            write_http_text(&mut stream, 200, "text/plain; version=0.0.4", &body)?;
            200
        }
        "/health" | "/status" => match server_status_json(store_dir) {
            Ok(v) => {
                write_http_json(&mut stream, 200, &v)?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "/refs" => match Store::open(store_dir, true).and_then(|s| list_all_refs(&s.records)) {
            Ok(refs) => {
                write_http_json(&mut stream, 200, &json!({ "ok": true, "refs": refs }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "/logs" => match Store::open(store_dir, true).and_then(|s| s.records.logs()) {
            Ok(logs) => {
                let (kept, logs): (Vec<_>, Vec<_>) = logs.into_iter().partition(|l| given.keeps_log(l));
                write_http_json(&mut stream, 200, &json!({ "ok": true, "logs": logs, "kept": kept }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "/sent" => match Store::open(store_dir, true).and_then(|s| {
            let known = sent_by_author(&s)?.into_iter().map(|p| given.may_know(&s, &p.1).map(|yes| yes.then_some(p)));
            Ok(known.collect::<Result<Vec<_>>>()?.into_iter().flatten().collect::<Vec<_>>())
        }) {
            Ok(sent) => {
                write_http_json(&mut stream, 200, &json!({ "ok": true, "sent": sent }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "/objects" => match Store::open(store_dir, true).and_then(|s| s.files.list()) {
            Ok(objs) => {
                let ids: Vec<String> = objs.into_iter().map(|(id, _)| id).filter(|id| given.gives(id)).collect();
                write_http_json(&mut stream, 200, &json!({ "ok": true, "objects": ids }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        p if p.starts_with("/log/") => {
            let log_name = &p[5..];
            if orchard_core::records::check_name(log_name).is_err() {
                write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "invalid log name" }))?;
                log_debug(method, path, 400, started.elapsed().as_millis());
                return Ok(());
            }
            if given.keeps_log(log_name) {
                write_http_json(&mut stream, 403, &json!({ "ok": false, "code": "NOT_ALLOWED", "error": "this log is for the owner, an admin or an auditor" }))?;
                log_debug(method, path, 403, started.elapsed().as_millis());
                return Ok(());
            }
            let after = qmap
                .get("after")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let req_limit = qmap
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(limits.max_log_page)
                .clamp(1, limits.max_log_page);
            match Store::open(store_dir, true).and_then(|s| read_all_rows(&s, log_name)) {
                Ok(rows) => {
                    // With its last row and chain the other side sees in one step whether its
                    // log is the start of this one.
                    let (head, chain) = rows.last().map_or((0, [0u8; 32]), |r| (r.seq, r.chain));
                    let matching: Vec<_> = rows.into_iter().filter(|r| r.seq > after).collect();
                    let has_more = matching.len() > req_limit;
                    let page: Vec<_> = matching
                        .into_iter()
                        .take(req_limit)
                        .map(|r| {
                            json!({
                                "seq": r.seq,
                                "key": r.key,
                                "body_hex": hex::encode(&r.body),
                            })
                        })
                        .collect();
                    write_http_json(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "log": log_name,
                            "rows": page,
                            "has_more": has_more,
                            "head": head,
                            "head_chain": hex::encode(chain),
                            "limit": req_limit,
                        }),
                    )?;
                    200
                }
                Err(e) => {
                    write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                    500
                }
            }
        }
        p if p.starts_with("/content/") => {
            let cid = &p[9..];
            if !orchard_core::hash::is_id(cid, Some(orchard_core::hash::Domain::Content)) {
                write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "invalid content id" }))?;
                log_debug(method, path, 400, started.elapsed().as_millis());
                return Ok(());
            }
            // What is kept back is answered as what is not there.
            let found = if given.gives(cid) { Store::open(store_dir, true).and_then(|s| content::get_bytes(&s.files, cid)) } else { Ok(None) };
            match found {
                Ok(Some(bytes)) => {
                    if bytes.len() > limits.max_body_bytes {
                        write_http_json(
                            &mut stream,
                            413,
                            &json!({ "ok": false, "error": "content exceeds max_body_bytes" }),
                        )?;
                        413
                    } else {
                        write_http_bytes(&mut stream, 200, &bytes)?;
                        200
                    }
                }
                Ok(None) => {
                    write_http_json(&mut stream, 404, &json!({ "ok": false, "error": "not found" }))?;
                    404
                }
                Err(e) => {
                    write_http_json(&mut stream, 400, &json!({ "ok": false, "error": e.message }))?;
                    400
                }
            }
        }
        _ => {
            write_http_json(&mut stream, 404, &json!({ "ok": false, "error": "not found" }))?;
            404
        }
    };
    emit_siem_access_log(access_log_path, method, path, status, &peer_ip, started.elapsed().as_millis(), None);
    log_debug(method, path, status, started.elapsed().as_millis());
    Ok(())
}

fn parse_query(q: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "200 OK",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        426 => "426 Upgrade Required",
        429 => "429 Too Many Requests",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        409 => "409 Conflict",
        413 => "413 Payload Too Large",
        431 => "431 Request Header Fields Too Large",
        503 => "503 Service Unavailable",
        _ => "500 Internal Server Error",
    }
}

/// A refusal by the thread that accepts connections: written apart, so that it never waits.
fn refuse_apart(mut stream: TcpStream, code: u16, val: JsonValue) {
    let _ = thread::Builder::new().spawn(move || {
        let _ = write_http_json(&mut stream, code, &val);
    });
}

/// Ends a reply so that the other side always gets it. A socket that is closed while bytes of
/// the request are still unread is reset, and on Windows the reply is lost with it (a refusal
/// is sent before the body is read). So: say that nothing more comes, then read out what is
/// left, for at most FINISH_MS.
const FINISH_MS: u64 = 500;
fn finish_reply(stream: &mut TcpStream) {
    if stream.shutdown(std::net::Shutdown::Write).is_err() {
        return;
    }
    let until = Instant::now() + Duration::from_millis(FINISH_MS);
    let mut rest = [0u8; 8192];
    while let Some(left) = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
        if stream.set_read_timeout(Some(left)).is_err() {
            return;
        }
        match std::io::Read::read(stream, &mut rest) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

fn write_http_json(stream: &mut TcpStream, code: u16, val: &JsonValue) -> Result<()> {
    let body = serde_json::to_string(val)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status_text(code),
        body.len(),
        body
    );
    stream
        .write_all(resp.as_bytes())
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    finish_reply(stream);
    Ok(())
}

fn write_http_bytes(stream: &mut TcpStream, code: u16, body: &[u8]) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_text(code),
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    stream
        .write_all(body)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    finish_reply(stream);
    Ok(())
}

/// How long a write over HTTP waits for the lock of the store before it answers "busy".
const POST_LOCK_WAIT_MS: u64 = 5_000;

/// Does one write and answers it. The lock of the store is given back BEFORE the reply is
/// sent: a client that has its reply may send the next write at once. A write that fails is
/// answered too, never with a connection that just ends.
fn handle_post_write(
    store_dir: &Path,
    path: &str,
    body: &[u8],
    sender: Option<&str>,
    stream: &mut TcpStream,
) -> Result<u16> {
    let (code, val) = match post_write(store_dir, path, body, sender) {
        Ok(done) => done,
        Err(e) => {
            let code = if e.code == ErrorCode::Busy { 503 } else { 500 };
            (code, json!({ "ok": false, "error": e.message }))
        }
    };
    write_http_json(stream, code, &val)?;
    Ok(code)
}

/// A request that is not for this caller, with the reason in words.
fn refusal(stream: &mut TcpStream, e: &orchard_core::errors::OrchardError) -> Result<u16> {
    let code = if e.code == ErrorCode::NotAllowed { 403 } else { 500 };
    write_http_json(stream, code, &json!({ "ok": false, "code": e.code.info().code, "error": e.message }))?;
    Ok(code)
}

/// `sender`: the key that signed the request, if one did.
fn post_write(store_dir: &Path, path: &str, body: &[u8], sender: Option<&str>) -> Result<(u16, JsonValue)> {
    if let Some(cid) = path.strip_prefix("/content/") {
        if !orchard_core::hash::is_id(cid, Some(orchard_core::hash::Domain::Content)) {
            return Ok((400, json!({ "ok": false, "error": "invalid content id" })));
        }
        let actual = orchard_core::hash::id_of(orchard_core::hash::Domain::Content, body);
        if actual != cid {
            return Ok((400, json!({ "ok": false, "error": "content hash mismatch" })));
        }
        let _lock = StoreWriteLock::acquire_with_wait(store_dir, POST_LOCK_WAIT_MS)?;
        let mut s = Store::open(store_dir, false)?;
        if !matches!(content::state_of(&s.files, cid)?, orchard_core::packs::ObjectState::Present) {
            content::put_bytes(&mut s.files, body)?;
            s.files.flush()?;
        }
        // Who sent a file has it. A change of theirs may name it then.
        if let Some(key) = sender {
            note_staged(&s, key, std::iter::once(cid))?;
        }
        return Ok((200, json!({ "ok": true, "id": cid })));
    }

    if let Some(log_name) = path.strip_prefix("/log/") {
        if log_name == "genesis" || orchard_core::records::check_name(log_name).is_err() {
            return Ok((400, json!({ "ok": false, "error": "invalid or protected log name" })));
        }
        let parsed: JsonValue = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return Ok((400, json!({ "ok": false, "error": "invalid JSON body" })));
            }
        };
        let Some(rows) = parsed.get("rows").and_then(|v| v.as_array()) else {
            return Ok((400, json!({ "ok": false, "error": "missing rows array" })));
        };
        let _lock = StoreWriteLock::acquire_with_wait(store_dir, POST_LOCK_WAIT_MS)?;
        let s = Store::open(store_dir, false)?;
        let given = handout(&s, sender)?;
        // All rows of this call or none: they are checked as those of a sync are.
        let taken = s.records.transaction(|_| {
            let mut cursor = s.records.head(log_name)?.seq;
            let mut appended = 0usize;
            let mut taking = Taking::pushed(&s, given, sender)?;
            for r in rows {
                let seq = r.get("seq").and_then(|v| v.as_i64()).unwrap_or(cursor + 1);
                if seq <= cursor {
                    // Sent twice is fine. Another row at this place is not: somebody else was
                    // first, and leaving the row out would leave a gap nobody sees.
                    let same = s.records.at(log_name, seq)?.is_some_and(|have| {
                        r["key"].as_str() == Some(have.key.as_str()) && r["body_hex"].as_str().is_some_and(|b| b.eq_ignore_ascii_case(&hex::encode(&have.body)))
                    });
                    if same {
                        continue;
                    }
                    return fail(ErrorCode::Stale, format!("the log {log_name} of this store has another record {seq}; nothing was taken. Fetch first, then push again"));
                }
                if seq != cursor + 1 {
                    return fail(ErrorCode::Usage, format!("non-contiguous seq {seq}; expected {}", cursor + 1));
                }
                let key = r.get("key").and_then(|v| v.as_str()).unwrap_or("");
                let body_hex = r.get("body_hex").and_then(|v| v.as_str()).unwrap_or("");
                let Ok(row_bytes) = hex::decode(body_hex) else {
                    return fail(ErrorCode::Usage, "invalid row body_hex");
                };
                taking.take(log_name, seq, key, &row_bytes)?;
                cursor = seq;
                appended += 1;
            }
            let sent = std::mem::take(&mut taking.sent);
            taking.done()?;
            Ok((appended, cursor, sent))
        });
        let (appended, cursor, sent) = match taken {
            Ok(done) => done,
            Err(e) if matches!(e.code, ErrorCode::Busy | ErrorCode::Fault) => return Err(e),
            Err(e) => {
                let status = match e.code {
                    ErrorCode::Usage => 400,
                    ErrorCode::Stale => 409,
                    _ => 403,
                };
                return Ok((status, json!({ "ok": false, "code": e.code.info().code, "error": e.message })));
            }
        };
        s.records.settle()?;
        for (author, content) in &sent {
            note_staged(&s, author, std::iter::once(content.as_str()))?;
        }
        return Ok((200, json!({ "ok": true, "log": log_name, "appended": appended, "head": cursor })));
    }

    if path == "/refs" {
        let parsed: JsonValue = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => {
                return Ok((400, json!({ "ok": false, "error": "invalid JSON body" })));
            }
        };
        let Some(refs) = parsed.get("refs").and_then(|v| v.as_array()) else {
            return Ok((400, json!({ "ok": false, "error": "missing refs array" })));
        };
        // The place of a line follows from its moves, which came in with `/log/moves`. What is
        // sent here can only agree with that. It is never written.
        let s = Store::open(store_dir, true)?;
        let mut updated = 0usize;
        for r in refs {
            let Some(name) = r.get("name").and_then(|v| v.as_str()).filter(|n| !n.is_empty()) else {
                continue;
            };
            let have = s.records.get("refs", name)?.map(|(v, _)| orchard_core::refs::decode_ref(&v)).transpose()?;
            let agrees = have.is_some_and(|h| h.target.as_deref() == r["target"].as_str() && Some(h.moves) == r["moves"].as_i64());
            if !agrees {
                let e = ErrorCode::Stale;
                let why = format!("the line \"{name}\" stands at another place in this store; no line was changed. Fetch first, then push again");
                return Ok((409, json!({ "ok": false, "code": e.info().code, "error": why })));
            }
            updated += 1;
        }
        return Ok((200, json!({ "ok": true, "updated": updated })));
    }

    Ok((405, json!({ "ok": false, "error": "method not allowed" })))
}

/// Minimal HTTP/HTTPS GET client with socket timeouts and optional bearer token from `ORCHARD_SERVER_TOKEN`.
pub fn http_get(url: &str) -> Result<Vec<u8>> {
    let token = std::env::var("ORCHARD_SERVER_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    http_get_with_token(url, token.as_deref())
}

/// HTTP/HTTPS GET helper with an explicit optional bearer token.
pub fn http_get_with_token(url: &str, token: Option<&str>) -> Result<Vec<u8>> {
    let (status, body) = http_request("GET", url, token)?;
    take_answer("GET", url, status, body)
}

/// One request to the server of a store. `headers` say which person asks.
pub(crate) fn ask_server(method: &str, url: &str, token: Option<&str>, content_type: Option<&str>, body: Option<&[u8]>, headers: &[(&str, &str)]) -> Result<(u16, Vec<u8>)> {
    http_request_with_headers(method, url, token, content_type, body, headers)
}

pub(crate) fn take_answer(method: &str, url: &str, status: u16, body: Vec<u8>) -> Result<Vec<u8>> {
    if status != 200 {
        return refused(method, status, url, &body);
    }
    Ok(body)
}

/// Why a server did not do what was asked, in its own words when it gave any.
fn refused<T>(method: &str, status: u16, url: &str, answer: &[u8]) -> Result<T> {
    let said: JsonValue = serde_json::from_slice(answer).unwrap_or_default();
    let code = match status {
        403 if said["code"] == ErrorCode::BadSignature.info().code => ErrorCode::BadSignature,
        401 | 403 => ErrorCode::NotAllowed,
        400 if method == "POST" => ErrorCode::Usage,
        409 => ErrorCode::Stale,
        _ => ErrorCode::Offline,
    };
    let why = said["error"].as_str().map(|w| format!(": {w}")).unwrap_or_default();
    fail(code, format!("HTTP {status} {method} {url}{why}"))
}

/// HTTP/HTTPS JSON POST helper using `ORCHARD_SERVER_TOKEN` (or explicit token).
pub fn http_post_json(url: &str, payload: &JsonValue, token: Option<&str>) -> Result<Vec<u8>> {
    let env_tok = std::env::var("ORCHARD_SERVER_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let tok = token.or(env_tok.as_deref());
    let body = serde_json::to_vec(payload)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let (status, resp) =
        http_request_with_body("POST", url, tok, Some("application/json"), Some(&body))?;
    if status != 200 {
        return refused("POST", status, url, &resp);
    }
    Ok(resp)
}

/// HTTP/HTTPS binary POST helper using `ORCHARD_SERVER_TOKEN` (or explicit token).
pub fn http_post_bytes(url: &str, bytes: &[u8], token: Option<&str>) -> Result<Vec<u8>> {
    let env_tok = std::env::var("ORCHARD_SERVER_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let tok = token.or(env_tok.as_deref());
    let (status, resp) = http_request_with_body(
        "POST",
        url,
        tok,
        Some("application/octet-stream"),
        Some(bytes),
    )?;
    if status != 200 {
        return refused("POST", status, url, &resp);
    }
    Ok(resp)
}

/// Low-level HTTP/HTTPS request helper returning `(status_code, body_bytes)`.
pub fn http_request(method: &str, url: &str, bearer_token: Option<&str>) -> Result<(u16, Vec<u8>)> {
    http_request_with_body(method, url, bearer_token, None, None)
}

/// Low-level HTTP/HTTPS request helper supporting optional request bodies and TLS 1.2+ (`https://`).
pub fn http_request_with_body(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>)> {
    http_request_with_headers(method, url, bearer_token, content_type, body, &[])
}

/// Low-level HTTP/HTTPS request helper supporting custom headers (for LLM provider APIs),
/// optional request bodies, and TLS 1.2+ (`https://`).
pub fn http_request_with_headers(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, Vec<u8>)> {
    http_request_waiting(method, url, bearer_token, content_type, body, extra_headers, Duration::from_secs(SOCKET_TIMEOUT_SECS))
}

/// The error of a request that got no answer in time.
fn too_late(url: &str, wait: Duration) -> orchard_core::errors::OrchardError {
    let place = url.split('?').next().unwrap_or(url);
    orchard_core::errors::OrchardError::new(ErrorCode::Offline, format!("{place} did not answer within {} seconds", wait.as_secs()))
}

/// The same with a waiting time of its own: an AI model may need minutes for an answer.
pub fn http_request_waiting(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    wait: Duration,
) -> Result<(u16, Vec<u8>)> {
    if url.starts_with("https://") {
        return https_request_via_tls(method, url, bearer_token, content_type, body, extra_headers, wait);
    }
    let stripped = url.strip_prefix("http://").ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Usage,
            "only http:// and https:// URLs are supported",
        )
    })?;
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    let mut stream = TcpStream::connect(host_port).map_err(|e| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Offline,
            format!("cannot connect to {host_port}: {e}"),
        )
    })?;
    let _ = stream.set_read_timeout(Some(wait));
    let _ = stream.set_write_timeout(Some(wait));

    let auth_line = match bearer_token {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let ct_line = match content_type {
        Some(ct) => format!("Content-Type: {ct}\r\n"),
        None => String::new(),
    };
    let body_bytes = body.unwrap_or(&[]);
    let cl_line = if body.is_some() {
        format!("Content-Length: {}\r\n", body_bytes.len())
    } else {
        String::new()
    };
    let mut extra_lines = String::new();
    for (k, v) in extra_headers {
        extra_lines.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\n{auth_line}{ct_line}{cl_line}{extra_lines}Connection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Offline, e.to_string()))?;
    if !body_bytes.is_empty() {
        stream
            .write_all(body_bytes)
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Offline, e.to_string()))?;
    }

    let max_resp = (default_limits().max_body_bytes + 64 * 1024) as u64;
    let mut raw = Vec::new();
    let mut limited = std::io::Read::take(stream, max_resp + 1);
    let mut piece = [0u8; 64 * 1024];
    let mut whole = None;
    // A reply that says how long it is ends there. How the other side then closes the
    // connection does not matter any more.
    while whole.is_none_or(|end| raw.len() < end) {
        let n = match std::io::Read::read(&mut limited, &mut piece) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // (The system names a timeout one way on Windows and another way elsewhere.)
            Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => return Err(too_late(url, wait)),
            Err(e) => return fail(ErrorCode::Offline, e.to_string()),
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&piece[..n]);
        if whole.is_none() {
            whole = reply_end(&raw);
        }
    }
    if raw.len() as u64 > max_resp {
        return fail(ErrorCode::TooBig, "HTTP response exceeded max_body_bytes limit");
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Offline, "malformed HTTP response"))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status, raw[split + 4..].to_vec()))
}

/// Where a reply ends, once its head is here and names a length.
fn reply_end(raw: &[u8]) -> Option<usize> {
    let head = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let text = String::from_utf8_lossy(&raw[..head]);
    let length = text.lines().filter_map(|l| l.split_once(':')).find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))?;
    Some(length.1.trim().parse::<usize>().ok()?.saturating_add(head + 4))
}

/// Shell-free TLS 1.2+ HTTPS client delegating to system `curl` with strict certificate verification.
/// Optional custom CA bundle can be supplied via `ORCHARD_CA_CERT`.
fn https_request_via_tls(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    wait: Duration,
) -> Result<(u16, Vec<u8>)> {
    curl_request("=https", method, url, bearer_token, content_type, body, extra_headers, wait)
}

/// One line of a `curl` config file: `name = "value"`. A control character would start a new
/// line there, or a second header in the request, so it is refused. The value is never told.
fn curl_config_line(name: &str, value: &str, what: &str) -> Result<String> {
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return fail(ErrorCode::Usage, format!("{what} holds a line break or another control character"));
    }
    let quoted = value.replace('\\', "\\\\").replace('"', "\\\"").replace('\t', "\\t");
    Ok(format!("{name} = \"{quoted}\"\n"))
}

/// The body of one request in a file of the user's own temporary folder (on Linux and macOS
/// also with the mode 0600). It is removed when the request is over, also after an error.
struct BodyFile(PathBuf);

impl BodyFile {
    fn new(bytes: &[u8]) -> std::io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let name = format!("orchard-body-{}-{now}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let path = std::env::temp_dir().join(name);
        let mut file = opts.open(&path)?;
        let kept = Self(path);
        file.write_all(bytes)?;
        Ok(kept)
    }
}

impl Drop for BodyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Runs `curl` for one request. Every program of the computer can read the command line of
/// another one, so the address and all headers (the login token, the key of a model) go
/// through standard input (`-K -`). The body cannot go there as well: it goes through a file.
#[allow(clippy::too_many_arguments)]
fn curl_request(
    proto: &str,
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    wait: Duration,
) -> Result<(u16, Vec<u8>)> {
    use std::process::{Command, Stdio};

    let offline = |what: &str, e: std::io::Error| {
        orchard_core::errors::OrchardError::new(ErrorCode::Offline, format!("{what}: {e}"))
    };
    let mut config = curl_config_line("url", url, "the address")?;
    if let Some(tok) = bearer_token {
        config += &curl_config_line("header", &format!("Authorization: Bearer {tok}"), "the login token")?;
    }
    if let Some(ct) = content_type {
        config += &curl_config_line("header", &format!("Content-Type: {ct}"), "the content type")?;
    }
    for (k, v) in extra_headers {
        config += &curl_config_line("header", &format!("{k}: {v}"), &format!("the header {k:?}"))?;
    }

    let mut cmd = Command::new("curl");
    // -q comes first: no .curlrc may switch the certificate check off or write headers to a log.
    // --globoff: an address is one address, also with {a,b} or [1-9] in it.
    cmd.args([
        "-q",
        "-sS",
        "--globoff",
        "--proto",
        proto,
        "--tlsv1.2",
        "--max-time",
        &wait.as_secs().max(1).to_string(),
        "-X",
        method,
        "-w",
        "\n%{http_code}",
    ]);
    if let Ok(ca) = std::env::var("ORCHARD_CA_CERT") {
        if !ca.trim().is_empty() {
            cmd.args(["--cacert", ca.trim()]);
        }
    }
    let body_file = body.map(BodyFile::new).transpose().map_err(|e| offline("cannot keep the body of the request", e))?;
    if let Some(file) = &body_file {
        let mut from = std::ffi::OsString::from("@");
        from.push(&file.0);
        cmd.arg("--data-binary").arg(from);
    }
    cmd.args(["-K", "-"]);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| offline("failed to launch system TLS client (curl)", e))?;
    let told = child.stdin.take().map_or(Ok(()), |mut stdin| stdin.write_all(config.as_bytes()));
    let output = child.wait_with_output().map_err(|e| offline("HTTPS client I/O error", e))?;
    drop(body_file);
    // (28: the time that --max-time gives is over.)
    if output.status.code() == Some(28) {
        return Err(too_late(url, wait));
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return fail(
            ErrorCode::Offline,
            format!("HTTPS request to {url} failed: {}", stderr.trim()),
        );
    }
    // (After the exit code: when curl stops early, its own words say why.)
    told.map_err(|e| offline("cannot hand the request to curl", e))?;
    let max_resp = default_limits().max_body_bytes + 64 * 1024;
    if output.stdout.len() > max_resp {
        return fail(ErrorCode::TooBig, "HTTPS response exceeded max_body_bytes limit");
    }
    let Some(nl) = output.stdout.iter().rposition(|&b| b == b'\n') else {
        return fail(ErrorCode::Offline, "malformed HTTPS client response");
    };
    let status = std::str::from_utf8(&output.stdout[nl + 1..])
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status, output.stdout[..nl].to_vec()))
}

/// Configuration for the hierarchical multi-store node router (`--nodes-root`),
/// routing `/node/<company/dept/team/project>/<endpoint>` strictly to the authorized store cell.
pub struct NodeRouterConfig {
    pub nodes_root: PathBuf,
    pub issuer: String,
    pub audience: String,
    pub auth: Arc<crate::auth::HotReloadAuthState>,
    pub rate_limit_per_min: usize,
    pub require_tls_header: bool,
    pub access_log_path: Option<PathBuf>,
}

/// Resolves a hierarchical node path (e.g. `acme/hands/video-project`) under `nodes_root`
/// and verifies that the caller's JWT scopes authorize that exact node (or an ancestor prefix
/// `node:<prefix>/*` or `orchard:admin`). Blocks traversal and cross-branch ("Hands vs. Legs") bleed.
pub fn resolve_scoped_node_store(
    nodes_root: &Path,
    node_path: &str,
    claims: &crate::auth::JwtClaims,
) -> Result<PathBuf> {
    let segs = orchard_core::paths::split_path(node_path)?;
    if segs.is_empty() {
        return fail(ErrorCode::BadPath, "empty node path");
    }
    let normalized = segs.join("/");
    let authorized = claims.scope.split_whitespace().any(|sc| {
        if sc == "orchard:admin" {
            return true;
        }
        if let Some(target) = sc.strip_prefix("node:") {
            if target == normalized {
                return true;
            }
            if let Some(prefix) = target.strip_suffix("/*") {
                if normalized == prefix || normalized.starts_with(&format!("{prefix}/")) {
                    return true;
                }
            }
        }
        false
    });
    if !authorized {
        return fail(
            ErrorCode::NotAllowed,
            format!("token scope does not authorize node '{normalized}'"),
        );
    }
    let root_canon = std::fs::canonicalize(nodes_root).map_err(|e| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::NoStore,
            format!("invalid nodes_root: {e}"),
        )
    })?;
    let candidate = root_canon.join(&normalized);
    let cand_canon = std::fs::canonicalize(&candidate).map_err(|_| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::NoStore,
            format!("node store '{normalized}' not found"),
        )
    })?;
    if !cand_canon.starts_with(&root_canon) {
        return fail(ErrorCode::BadPath, "node store escapes nodes_root boundary");
    }
    Ok(cand_canon)
}

/// Starts a managed hierarchical node router serving multiple isolated Orchard stores under
/// `cfg.nodes_root` with hot-reloading JWKS/`jti` auth, strict branch isolation, `/metrics`,
/// SIEM JSONL access logging, and graceful shutdown.
pub fn start_node_router_managed(
    host: &str,
    port: u16,
    cfg: NodeRouterConfig,
) -> Result<ServerHandle> {
    let bind_addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&bind_addr).map_err(|e| {
        orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("cannot bind {bind_addr}: {e}"))
    })?;
    let _ = listener.set_nonblocking(true);
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let metrics = Arc::new(ServerMetrics::new());
    let metrics_bg = Arc::clone(&metrics);
    let limiter = Arc::new(IpRateLimiter::new(cfg.rate_limit_per_min));
    let cfg_arc = Arc::new(cfg);

    let max_conns = max_connections_from_env();
    let pool = HttpWorkerPool::new(http_workers_from_env(), max_conns);
    let join = thread::spawn(move || {
        while !shutdown_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let peer_ip_str = peer.ip().to_string();
                    if !limiter.allow(peer.ip()) {
                        metrics_bg.rate_limited_total.fetch_add(1, Ordering::Relaxed);
                        emit_siem_access_log(
                            cfg_arc.access_log_path.as_deref(),
                            "?",
                            "?",
                            429,
                            &peer_ip_str,
                            0,
                            Some("rate_limit_exceeded"),
                        );
                        refuse_apart(stream, 429, json!({ "ok": false, "error": "rate limit exceeded" }));
                        continue;
                    }
                    let cur = metrics_bg.inflight.fetch_add(1, Ordering::SeqCst) + 1;
                    if cur > max_conns {
                        metrics_bg.inflight.fetch_sub(1, Ordering::SeqCst);
                        refuse_apart(stream, 503, json!({ "ok": false, "error": "server overloaded" }));
                        continue;
                    }
                    let met = Arc::clone(&metrics_bg);
                    let c = Arc::clone(&cfg_arc);
                    if !pool.try_execute(move || {
                        let _ = handle_node_router_conn(stream, &c, &met);
                        met.inflight.fetch_sub(1, Ordering::SeqCst);
                    }) {
                        metrics_bg.inflight.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    });

    Ok(ServerHandle {
        addr: local,
        shutdown,
        metrics,
        join: Some(join),
    })
}

fn handle_node_router_conn(
    mut stream: TcpStream,
    cfg: &NodeRouterConfig,
    metrics: &ServerMetrics,
) -> Result<()> {
    let started = Instant::now();
    let timeout = Duration::from_secs(SOCKET_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?,
    );
    let mut req_line = String::new();
    let n0 = reader.read_line(&mut req_line).unwrap_or(0);
    if n0 == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "bad request" }));
    }
    let method = parts[0];
    let raw_target = parts[1];
    let (path, _query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    let mut auth_header: Option<String> = None;
    let mut forwarded_proto: Option<String> = None;
    let mut signed = Signed::default();
    let mut total_hdr = n0;
    for _ in 0..MAX_HEADER_LINES {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        total_hdr += n;
        if total_hdr > MAX_HEADER_BYTES {
            return write_http_json(&mut stream, 431, &json!({ "ok": false, "error": "headers too large" }));
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
            } else if k.trim().eq_ignore_ascii_case("x-forwarded-proto") {
                forwarded_proto = Some(v.trim().to_ascii_lowercase());
            } else {
                signed.take(k.trim(), v.trim());
            }
        }
    }

    if path == "/health" {
        emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 200, &peer_ip, started.elapsed().as_millis(), None);
        return write_http_json(&mut stream, 200, &json!({ "ok": true, "mode": "node-router" }));
    }
    if path == "/metrics" {
        let body = metrics.render_prometheus();
        emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 200, &peer_ip, started.elapsed().as_millis(), None);
        return write_http_text(&mut stream, 200, "text/plain; version=0.0.4", &body);
    }

    let tls_required = cfg.require_tls_header || std::env::var("ORCHARD_REQUIRE_TLS").as_deref() == Ok("1");
    if tls_required && forwarded_proto.as_deref() != Some("https") {
        metrics.denied_total.fetch_add(1, Ordering::Relaxed);
        emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 426, &peer_ip, started.elapsed().as_millis(), Some("tls_required"));
        return write_http_json(&mut stream, 426, &json!({ "ok": false, "error": "HTTPS required" }));
    }

    let bearer = auth_header
        .as_deref()
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(token) = bearer else {
        metrics.denied_total.fetch_add(1, Ordering::Relaxed);
        emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 401, &peer_ip, started.elapsed().as_millis(), Some("missing_bearer"));
        return write_http_json(&mut stream, 401, &json!({ "ok": false, "error": "unauthorized" }));
    };

    let now_secs = orchard_core::ledger::now_ms() / 1000;
    let claims = match cfg.auth.verify_bearer(token, &cfg.issuer, &cfg.audience, None, now_secs) {
        Ok(c) => c,
        Err(e) => {
            metrics.denied_total.fetch_add(1, Ordering::Relaxed);
            emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, 401, &peer_ip, started.elapsed().as_millis(), Some(&e.message));
            return write_http_json(&mut stream, 401, &json!({ "ok": false, "error": e.message }));
        }
    };

    // Expect `/node/<node_path>/<endpoint>` where `<endpoint>` is one of status|refs|logs|objects
    let Some(rest) = path.strip_prefix("/node/") else {
        return write_http_json(&mut stream, 404, &json!({ "ok": false, "error": "expected /node/<path>/<endpoint>" }));
    };
    let Some((node_path, endpoint)) = rest.rsplit_once('/') else {
        return write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "missing node endpoint" }));
    };

    let store_dir = match resolve_scoped_node_store(&cfg.nodes_root, node_path, &claims) {
        Ok(d) => d,
        Err(e) => {
            let code = match e.code {
                ErrorCode::NotAllowed => 403,
                ErrorCode::BadPath => 400,
                ErrorCode::NoStore => 404,
                _ => 403,
            };
            metrics.denied_total.fetch_add(1, Ordering::Relaxed);
            emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, code, &peer_ip, started.elapsed().as_millis(), Some(&e.message));
            return write_http_json(&mut stream, code, &json!({ "ok": false, "error": e.message }));
        }
    };

    let mut given = Arc::<Handout>::default();
    if matches!(endpoint, "refs" | "logs" | "objects") {
        let asked = Store::open(&store_dir, true).and_then(|s| {
            let who = if limits_readers(&s)? && signed.is_there() { Some(signed.check(&s, method, raw_target)?) } else { None };
            handout(&s, who.as_deref())
        });
        match asked {
            Ok(h) => given = h,
            Err(e) => {
                metrics.denied_total.fetch_add(1, Ordering::Relaxed);
                let code = refusal(&mut stream, &e)?;
                emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, code, &peer_ip, started.elapsed().as_millis(), Some("not_for_this_key"));
                return Ok(());
            }
        }
    }

    let status = match endpoint {
        "status" => match server_status_json(&store_dir) {
            Ok(v) => {
                write_http_json(&mut stream, 200, &v)?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "refs" => match Store::open(&store_dir, true).and_then(|st| list_all_refs(&st.records)) {
            Ok(refs) => {
                write_http_json(&mut stream, 200, &json!({ "ok": true, "refs": refs }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "logs" => match Store::open(&store_dir, true).and_then(|st| st.records.logs()) {
            Ok(mut logs) => {
                logs.retain(|l| !given.keeps_log(l));
                write_http_json(&mut stream, 200, &json!({ "ok": true, "logs": logs }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        "objects" => match Store::open(&store_dir, true).and_then(|st| st.files.list()) {
            Ok(objs) => {
                let ids: Vec<String> = objs.into_iter().map(|(id, _)| id).filter(|id| given.gives(id)).collect();
                write_http_json(&mut stream, 200, &json!({ "ok": true, "objects": ids }))?;
                200
            }
            Err(e) => {
                write_http_json(&mut stream, 500, &json!({ "ok": false, "error": e.message }))?;
                500
            }
        },
        _ => {
            write_http_json(&mut stream, 404, &json!({ "ok": false, "error": "unknown node endpoint" }))?;
            404
        }
    };
    emit_siem_access_log(cfg.access_log_path.as_deref(), method, path, status, &peer_ip, started.elapsed().as_millis(), None);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    const WAIT: Duration = Duration::from_secs(SOCKET_TIMEOUT_SECS);

    /// The command lines of all programs that this test program started, as the system shows
    /// them to other programs.
    fn command_lines_of_children() -> String {
        let me = std::process::id();
        let out = if cfg!(windows) {
            let ask = format!("Get-CimInstance Win32_Process -Filter 'ParentProcessId={me}' | ForEach-Object {{ $_.CommandLine }}");
            Command::new("powershell").args(["-NoProfile", "-Command", &ask]).output().unwrap()
        } else {
            Command::new("ps").args(["-axww", "-o", "ppid=,command="]).output().unwrap()
        };
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let mine = |l: &&str| cfg!(windows) || l.split_whitespace().next() == Some(me.to_string().as_str());
        text.lines().filter(mine).collect::<Vec<_>>().join("\n")
    }

    fn body_files() -> usize {
        let mine = format!("orchard-body-{}-", std::process::id());
        std::fs::read_dir(std::env::temp_dir()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with(&mine)).count()
    }

    /// The real `curl` runs against a server that keeps it waiting. Meanwhile the system is
    /// asked for its command line: no secret is in it, and the server got all of them.
    #[test]
    fn no_secret_is_on_the_command_line_of_curl() {
        let (token, key, in_url) = ("tok-7f3a \"q\" \\ end", "key-91bc{a,b}", "in-url-55d0");
        let body = [&b"{\"secret\":\"body-c2e8\"}\r\n\0"[..], &[0xff, 0xfe]].concat();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/[1-2]?key={in_url}", listener.local_addr().unwrap());
        let sent = body.clone();
        let call = thread::spawn(move || {
            curl_request("=http", "POST", &url, Some(token), Some("application/json"), Some(&sent), &[("x-api-key", key), ("anthropic-version", "2023-06-01")], WAIT)
        });

        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut got = Vec::new();
        while !got.ends_with(&body) {
            let mut part = [0u8; 4096];
            let n = std::io::Read::read(&mut stream, &mut part).unwrap();
            assert!(n > 0, "curl stopped early: {}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&part[..n]);
        }
        let shown = command_lines_of_children();
        let kept = body_files();
        stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
        drop(stream);
        assert_eq!(call.join().unwrap().unwrap(), (201, b"ok".to_vec()));

        // The line of curl was really read, and nothing secret is in it.
        assert!(shown.contains("--data-binary") && shown.contains("-K -"), "{shown}");
        for secret in ["tok-7f3a", "key-91bc", in_url, "body-c2e8", "Authorization", "x-api-key"] {
            assert!(!shown.contains(secret), "{secret} is on a command line");
        }
        // The server got every byte as it was given.
        let head = String::from_utf8_lossy(&got).to_string();
        assert!(head.starts_with(&format!("POST /v1/[1-2]?key={in_url} HTTP/1.1\r\n")), "{head}");
        for line in [format!("Authorization: Bearer {token}"), format!("x-api-key: {key}"), "anthropic-version: 2023-06-01".into(), "Content-Type: application/json".into()] {
            assert!(head.contains(&format!("\r\n{line}\r\n")), "{line} is missing in {head}");
        }
        assert_eq!((kept, body_files()), (1, 0), "the file of the body is there for the request only");
    }

    #[test]
    fn a_secret_with_a_line_break_is_refused_and_not_repeated() {
        for (token, key) in [(Some("tok-1\nurl = \"http://example.com\""), "k"), (None, "key-1\r\nX-More: 1"), (None, "key-1\0")] {
            let err = https_request_via_tls("GET", "https://127.0.0.1:1/", token, None, None, &[("x-api-key", key)], WAIT).unwrap_err();
            assert_eq!(err.code, ErrorCode::Usage);
            assert!(!err.message.contains("tok-1") && !err.message.contains("key-1"), "{}", err.message);
        }
    }

    /// A caller cannot reach a plain `http` server through the `https` way.
    #[test]
    fn the_https_way_takes_https_only() {
        let err = https_request_via_tls("GET", "http://127.0.0.1:1/", Some("tok-2"), None, None, &[], WAIT).unwrap_err();
        assert!(err.code == ErrorCode::Offline && !err.message.contains("tok-2"), "{}", err.message);
    }

    /// Both ways wait as long as they are told, and then say how long that was. What stands
    /// behind the "?" of an address is not told.
    #[test]
    fn a_request_waits_as_long_as_it_is_told() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/chat?key=in-url", listener.local_addr().unwrap());
        // It takes every call and answers the ones at /slow after 1.5 seconds, the others never.
        thread::spawn(move || {
            let mut kept = Vec::new();
            for mut stream in listener.incoming().flatten() {
                let mut part = [0u8; 4096];
                let n = std::io::Read::read(&mut stream, &mut part).unwrap_or(0);
                if part[..n].starts_with(b"GET /slow") {
                    thread::sleep(Duration::from_millis(1500));
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                }
                kept.push(stream);
            }
        });
        let slow = url.replace("/chat", "/slow");
        let (short, long) = (Duration::from_secs(1), Duration::from_secs(10));
        let plain = |url: &str, wait| http_request_waiting("GET", url, None, None, None, &[], wait);
        let curl = |url: &str, wait| curl_request("=http", "GET", url, None, None, None, &[], wait);
        for err in [plain(&url, short).unwrap_err(), curl(&url, short).unwrap_err()] {
            assert_eq!(err.code, ErrorCode::Offline);
            assert!(err.message.ends_with("/chat did not answer within 1 seconds"), "{}", err.message);
        }
        assert_eq!(plain(&slow, long).unwrap(), (200, b"ok".to_vec()));
        assert_eq!(curl(&slow, long).unwrap(), (200, b"ok".to_vec()));
    }
}
