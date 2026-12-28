//! One connection to an MCP server: a stdio child process and its JSON-RPC
//! stream, or a streamable-HTTP endpoint (`http`), and the handshake. No
//! policy here --- what to run, when to restart and what to tell the harness
//! is the manager's (`mcp.rs`).
//!
//! The framing, threads and process group below are the stdio wire's. The HTTP
//! wire has no process and no reader thread: each message is a POST on its
//! own thread, and what comes back is `dispatch`ed the same way.
//!
//! - **Framing:** newline-delimited JSON, one message per line, both ways. A
//!   line that is not JSON is noted in the stderr tail and skipped; a line
//!   longer than `LINE_LIMIT` ends the connection.
//! - **Threads:** one reads stdout and hands each response to the request
//!   waiting for it (by id), one reads stderr into a bounded ring. The
//!   server's end of the pipe closing is the connection dying: every request
//!   waiting is failed with `Closed`.
//! - **No capabilities:** a request from the server is answered with
//!   method-not-found (`ping`, which every revision allows, gets `{}`).
//!   `notifications/tools/list_changed` calls the `changed` hook; every other
//!   notification is ignored.
//! - **Revisions:** 2026-07-28 first, then the 2025 revisions (`handshake`).
//! - **Process group:** the server is the leader of its own group, so a stop
//!   reaches whatever it started.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use microprotocol::mcp::McpTool;
use microprotocol_util::signal_group;
use serde_json::{json, Value};

pub mod http;

/// the revision without a handshake
pub const SPEC_2026: &str = "2026-07-28";
/// the newest revision with an `initialize` handshake
pub const SPEC_2025: &str = "2025-11-25";
/// the `initialize` revisions this client will talk to: it uses only
/// `tools/list` and `tools/call`, which these share
const LEGACY_VERSIONS: [&str; 4] = [SPEC_2025, "2025-06-18", "2025-03-26", "2024-11-05"];

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_CLIENT: &str = "io.modelcontextprotocol/clientInfo";
/// the same key as a JSON pointer segment
const META_SERVER_POINTER: &str = "/_meta/io.modelcontextprotocol~1serverInfo";
/// a server's answer to a revision it does not speak (2026-07-28)
const UNSUPPORTED_VERSION: i64 = -32022;
const METHOD_NOT_FOUND: i64 = -32601;

/// the longest line read from a server, newline included
const LINE_LIMIT: u64 = 32 * 1024 * 1024;
/// the longest chunk of stderr read at once
const STDERR_CHUNK: u64 = 64 * 1024;
/// the stderr ring: the last lines, in at most this many bytes
const RING_LINES: usize = 40;
const RING_BYTES: usize = 8 * 1024;
const RING_LINE_CHARS: usize = 400;
/// `tools/list` bounds: pages, and tools in all
const MAX_PAGES: usize = 50;
const MAX_TOOLS: usize = 2000;
/// how long the stderr reader may take to drain once the server is gone
const STDERR_DRAIN: Duration = Duration::from_millis(300);

/// why a request got no result
#[derive(Debug, Clone)]
pub enum Failure {
    /// the server answered with a JSON-RPC error
    Rpc { code: i64, message: String, data: Value },
    /// no answer in time (the server was told to cancel)
    Timeout,
    /// the server's output closed (it exited, or could not be written to)
    Closed,
    /// cancelled by us
    Cancelled,
    /// (HTTP) the server could not be reached, or stopped answering; the
    /// text says why, without credentials
    Network(String),
    /// (HTTP) the server answered with a status that is not a JSON-RPC error,
    /// or with something that is not a response
    Http(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Rpc { code, message, .. } => write!(f, "MCP error {code}: {message}"),
            Failure::Timeout => f.write_str("timed out"),
            Failure::Closed => f.write_str("the server exited"),
            Failure::Cancelled => f.write_str("cancelled"),
            Failure::Network(why) | Failure::Http(why) => f.write_str(why),
        }
    }
}

type Reply = Result<Value, Failure>;

/// a request sent and not yet answered
pub struct Pend {
    pub id: u64,
    rx: Receiver<Reply>,
}

/// what the handshake learned
#[derive(Debug, Clone)]
pub struct Hello {
    /// the revision spoken
    pub version: String,
    /// the server says its tool list can change
    pub list_changed: bool,
    /// `name version`, when the server gave them
    pub server: Option<String>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// the last lines of a server's stderr, bounded
#[derive(Default)]
struct Ring {
    lines: VecDeque<String>,
    bytes: usize,
}

impl Ring {
    fn push(&mut self, line: &str) {
        let line = line.trim_end();
        if line.is_empty() {
            return;
        }
        let line: String = line.chars().take(RING_LINE_CHARS).collect();
        self.bytes += line.len();
        self.lines.push_back(line);
        while self.lines.len() > RING_LINES || self.bytes > RING_BYTES {
            match self.lines.pop_front() {
                Some(old) => self.bytes -= old.len(),
                None => break,
            }
        }
    }

    fn text(&self) -> Option<String> {
        (!self.lines.is_empty()).then(|| self.lines.iter().map(String::as_str).collect::<Vec<_>>().join("\n"))
    }
}

/// where messages to the server go
enum Wire {
    Stdio(Mutex<Option<ChildStdin>>),
    Http(Box<http::Http>),
}

struct Shared {
    pending: Mutex<HashMap<u64, Sender<Reply>>>,
    dead: AtomicBool,
    wire: Wire,
    ring: Mutex<Ring>,
    stderr_done: (Mutex<bool>, Condvar),
    /// the server says its tools changed
    changed: Box<dyn Fn() + Send + Sync>,
}

impl Shared {
    /// send a message. False when the wire is closed (HTTP: false only then;
    /// a POST that fails later fails the request it carried)
    fn send(self: &Arc<Self>, message: &Value) -> bool {
        match &self.wire {
            Wire::Stdio(stdin) => {
                let mut stdin = lock(stdin);
                let Some(pipe) = stdin.as_mut() else { return false };
                writeln!(pipe, "{message}").and_then(|_| pipe.flush()).is_ok()
            }
            Wire::Http(http) => http.post(self, message),
        }
    }

    /// close our end of the wire: stdio's stdin (the server then exits), or
    /// HTTP's, which has no reader to notice, so the connection dies here
    fn close_wire(&self) {
        match &self.wire {
            Wire::Stdio(stdin) => {
                lock(stdin).take();
            }
            Wire::Http(http) => {
                http.closed.store(true, Ordering::SeqCst);
                self.die();
            }
        }
    }

    /// fail one request still waiting
    fn fail(&self, id: u64, failure: Failure) {
        if let Some(tx) = lock(&self.pending).remove(&id) {
            let _ = tx.send(Err(failure));
        }
    }

    fn pending_has(&self, id: u64) -> bool {
        lock(&self.pending).contains_key(&id)
    }

    /// the connection is over: fail every request still waiting. `dead` is
    /// set first, and a request registers under the `pending` lock after
    /// checking it, so none is missed
    fn die(&self) {
        self.dead.store(true, Ordering::SeqCst);
        let waiting: Vec<_> = lock(&self.pending).drain().collect();
        for (_, tx) in waiting {
            let _ = tx.send(Err(Failure::Closed));
        }
    }

    fn dispatch(self: &Arc<Self>, message: Value) {
        let method = message.get("method").and_then(Value::as_str);
        let id = message.get("id").filter(|id| !id.is_null());
        match (method, id) {
            // a request from the server: we declare nothing it could use
            (Some(method), Some(id)) => {
                let reply = if method == "ping" {
                    json!({"jsonrpc": "2.0", "id": id, "result": {}})
                } else {
                    json!({"jsonrpc": "2.0", "id": id,
                           "error": {"code": METHOD_NOT_FOUND, "message": "method not found: this client declares no capabilities"}})
                };
                self.send(&reply);
            }
            (Some("notifications/tools/list_changed"), None) => (self.changed)(),
            (Some(_), None) => {}
            (None, Some(id)) => {
                let Some(tx) = id.as_u64().and_then(|id| lock(&self.pending).remove(&id)) else { return };
                let reply = match message.get("error") {
                    Some(error) => Err(Failure::Rpc {
                        code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
                        message: error.get("message").and_then(Value::as_str).unwrap_or("").to_string(),
                        data: error.get("data").cloned().unwrap_or(Value::Null),
                    }),
                    None => Ok(message.get("result").cloned().unwrap_or(Value::Null)),
                };
                let _ = tx.send(reply);
            }
            (None, None) => {}
        }
    }
}

fn read_stdout(shared: Arc<Shared>, out: ChildStdout) {
    let mut reader = BufReader::new(out);
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut reader).take(LINE_LIMIT).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.last() != Some(&b'\n') && line.len() as u64 >= LINE_LIMIT {
            lock(&shared.ring).push("(stdout) a line longer than the limit: the connection is closed");
            break;
        }
        match serde_json::from_slice::<Value>(&line) {
            Ok(message) if message.is_object() => shared.dispatch(message),
            // not a message: a server that prints on stdout is worth a note
            _ => lock(&shared.ring).push(&format!("(stdout) {}", String::from_utf8_lossy(&line))),
        }
    }
    shared.die();
}

fn read_stderr(shared: Arc<Shared>, err: std::process::ChildStderr) {
    let mut reader = BufReader::new(err);
    let mut chunk = Vec::new();
    loop {
        chunk.clear();
        match (&mut reader).take(STDERR_CHUNK).read_until(b'\n', &mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(_) => lock(&shared.ring).push(&String::from_utf8_lossy(&chunk)),
        }
    }
    *lock(&shared.stderr_done.0) = true;
    shared.stderr_done.1.notify_all();
}

/// the server's process (stdio only)
struct Proc {
    child: Mutex<Child>,
    pid: libc::pid_t,
}

/// the connection
pub struct Conn {
    shared: Arc<Shared>,
    proc: Option<Proc>,
    next_id: AtomicU64,
    modern: AtomicBool,
}

impl Conn {
    /// start the server: `argv` (already inside `sandbox-exec`, or not) in `cwd`
    /// with exactly `env`. `program` names the server in a failure message.
    pub fn spawn(argv: &[String], program: &str, env: &BTreeMap<String, String>, cwd: &Path,
                 changed: Box<dyn Fn() + Send + Sync>) -> Result<Arc<Conn>, String> {
        let Some((exe, args)) = argv.split_first() else { return Err("no command to run".into()) };
        let mut child = Command::new(exe)
            .args(args)
            .env_clear()
            .envs(env)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|e| crate::session::spawn_failure(&e, program))?;
        let pid = libc::pid_t::try_from(child.id()).unwrap_or(0);
        let shared = Arc::new(Shared {
            pending: Mutex::new(HashMap::new()),
            dead: AtomicBool::new(false),
            wire: Wire::Stdio(Mutex::new(child.stdin.take())),
            ring: Mutex::new(Ring::default()),
            stderr_done: (Mutex::new(false), Condvar::new()),
            changed,
        });
        if let Some(out) = child.stdout.take() {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || read_stdout(shared, out));
        } else {
            shared.die();
        }
        match child.stderr.take() {
            Some(err) => {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || read_stderr(shared, err));
            }
            None => *lock(&shared.stderr_done.0) = true,
        }
        let proc = Proc { child: Mutex::new(child), pid };
        Ok(Arc::new(Conn { shared, proc: Some(proc), next_id: AtomicU64::new(1), modern: AtomicBool::new(false) }))
    }

    /// connect to a streamable-HTTP server. Nothing is sent yet: the first
    /// message is the handshake's
    pub fn connect_http(target: &http::Target, changed: Box<dyn Fn() + Send + Sync>) -> Result<Arc<Conn>, String> {
        let shared = Arc::new(Shared {
            pending: Mutex::new(HashMap::new()),
            dead: AtomicBool::new(false),
            wire: Wire::Http(Box::new(http::Http::new(target)?)),
            ring: Mutex::new(Ring::default()),
            // no stderr to wait for
            stderr_done: (Mutex::new(true), Condvar::new()),
            changed,
        });
        Ok(Arc::new(Conn { shared, proc: None, next_id: AtomicU64::new(1), modern: AtomicBool::new(false) }))
    }

    /// (HTTP) the `Authorization` value later requests carry; no reconnect
    pub fn set_authorization(&self, value: Option<String>) {
        if let Wire::Http(http) = &self.shared.wire {
            http.set_authorization(value);
        }
    }

    /// (HTTP) a 401 or a scope 403 on the OAuth header since the last call
    pub fn take_denied(&self) -> Option<http::Denied> {
        match &self.shared.wire {
            Wire::Http(http) => http.take_denied(),
            _ => None,
        }
    }

    /// the server is over HTTP
    pub fn is_http(&self) -> bool {
        matches!(self.shared.wire, Wire::Http(_))
    }

    /// the server's output is still open
    pub fn alive(&self) -> bool {
        !self.shared.dead.load(Ordering::SeqCst)
    }

    /// the last lines the server wrote to stderr. `settle`: the server is gone
    /// or killed, so give its reader a moment to drain
    pub fn stderr_tail(&self, settle: bool) -> Option<String> {
        if settle || !self.alive() {
            let (done, signal) = &self.shared.stderr_done;
            let guard = lock(done);
            let _ = signal.wait_timeout_while(guard, STDERR_DRAIN, |done| !*done);
        }
        lock(&self.shared.ring).text()
    }

    fn meta(&self) -> Value {
        json!({META_VERSION: SPEC_2026, META_CAPABILITIES: {},
               META_CLIENT: {"name": "fx-microtoolbox", "version": env!("CARGO_PKG_VERSION")}})
    }

    /// send a request. `meta`: add the 2026-07-28 `_meta` (the probe asks for it
    /// before the revision is known)
    pub fn send_request(&self, method: &str, mut params: Value, meta: bool) -> Result<Pend, Failure> {
        if meta || self.modern.load(Ordering::SeqCst) {
            if !params.is_object() {
                params = json!({});
            }
            let mut merged = self.meta();
            if let (Some(own), Some(merged)) = (params.get("_meta").and_then(Value::as_object), merged.as_object_mut()) {
                merged.extend(own.clone());
            }
            params["_meta"] = merged;
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = channel();
        {
            let mut pending = lock(&self.shared.pending);
            if !self.alive() {
                return Err(Failure::Closed);
            }
            pending.insert(id, tx);
        }
        if !self.shared.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})) {
            lock(&self.shared.pending).remove(&id);
            return Err(Failure::Closed);
        }
        Ok(Pend { id, rx })
    }

    fn notify(&self, method: &str, params: Value) {
        self.shared.send(&json!({"jsonrpc": "2.0", "method": method, "params": params}));
    }

    /// wait for an answer. On a timeout the server is told to cancel
    pub fn wait(&self, pend: Pend, timeout: Duration) -> Reply {
        match pend.rx.recv_timeout(timeout) {
            Ok(reply) => reply,
            Err(RecvTimeoutError::Timeout) => {
                self.cancel(pend.id, "timed out");
                Err(Failure::Timeout)
            }
            Err(RecvTimeoutError::Disconnected) => Err(Failure::Closed),
        }
    }

    pub fn request(&self, method: &str, params: Value, timeout: Duration) -> Reply {
        let pend = self.send_request(method, params, false)?;
        self.wait(pend, timeout)
    }

    /// give up on a request: whoever waits for it is woken with `Cancelled`,
    /// and the server is told, so it can stop the work. Over HTTP in
    /// 2026-07-28, ending the request is the telling (and a POST in flight
    /// cannot be broken off: what it gets is dropped, see `http`)
    pub fn cancel(&self, id: u64, reason: &str) {
        if let Some(tx) = lock(&self.shared.pending).remove(&id) {
            let _ = tx.send(Err(Failure::Cancelled));
        }
        if let Wire::Http(http) = &self.shared.wire {
            http.cancel(id);
            if self.modern.load(Ordering::SeqCst) {
                return;
            }
        }
        self.notify("notifications/cancelled", json!({"requestId": id, "reason": reason}));
    }

    /// say hello: the revision to speak, and what the server offers.
    ///
    /// 2026-07-28 has no `initialize`: a client asks `server/discover`, with
    /// the revision and its capabilities in `_meta`. So that is the probe.
    /// - a result listing 2026-07-28: modern, `_meta` on every request after
    /// - `-32022` (unsupported version): the server speaks only what it lists,
    ///   and no `initialize` would help --- fail, saying which
    /// - any other error, or no answer in half the time left: a server of an
    ///   older revision (it does not know the method, or ignores what it
    ///   does not know) --- `initialize`, with `notifications/initialized`
    pub fn handshake(&self, deadline: Instant) -> Result<Hello, String> {
        let left = || deadline.saturating_duration_since(Instant::now());
        let probe = self.send_request("server/discover", json!({}), true).and_then(|pend| self.wait(pend, left() / 2));
        match probe {
            Ok(result) => match self.modern(&result) {
                Some(outcome) => outcome,
                None => self.legacy(left()),
            },
            Err(Failure::Rpc { code, data, .. }) if code == UNSUPPORTED_VERSION => {
                let supported = data.get("supported").map(|s| s.to_string()).unwrap_or_else(|| "none named".into());
                Err(format!("the server does not speak MCP {SPEC_2026} and says it supports {supported}"))
            }
            Err(Failure::Closed) => Err("the server exited before it answered".into()),
            // no server there: `initialize` would not find one either
            Err(Failure::Network(why)) => Err(why),
            Err(_) => self.legacy(left()),
        }
    }

    /// a `server/discover` result: None when it does not read as one (a
    /// server of an older revision answering whatever it is asked)
    fn modern(&self, result: &Value) -> Option<Result<Hello, String>> {
        let supported: Vec<&str> = result.get("supportedVersions")?.as_array()?.iter().filter_map(Value::as_str).collect();
        if !supported.contains(&SPEC_2026) {
            return if supported.iter().any(|v| LEGACY_VERSIONS.contains(v)) {
                None
            } else {
                Some(Err(format!("the server does not speak MCP {SPEC_2026}: it supports {supported:?}")))
            };
        }
        self.modern.store(true, Ordering::SeqCst);
        let info = result.pointer(META_SERVER_POINTER).or_else(|| result.get("serverInfo"));
        Some(Ok(Hello {
            version: SPEC_2026.into(),
            list_changed: result.pointer("/capabilities/tools/listChanged").and_then(Value::as_bool).unwrap_or(false),
            server: info.and_then(server_label),
        }))
    }

    fn legacy(&self, timeout: Duration) -> Result<Hello, String> {
        let result = self.request("initialize", json!({
            "protocolVersion": SPEC_2025,
            "capabilities": {},
            "clientInfo": {"name": "fx-microtoolbox", "version": env!("CARGO_PKG_VERSION")},
        }), timeout).map_err(|e| match e {
            Failure::Closed => "the server exited before it answered".to_string(),
            Failure::Timeout => "the server did not answer the handshake in time".to_string(),
            Failure::Network(why) => why,
            other => format!("the handshake failed: {other}"),
        })?;
        let version = result.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
        if !LEGACY_VERSIONS.contains(&version) {
            return Err(format!("the server answered with MCP revision {version:?}, which this client does not speak"));
        }
        if let Wire::Http(http) = &self.shared.wire {
            http.set_version(version);
        }
        self.notify("notifications/initialized", json!({}));
        Ok(Hello {
            version: version.into(),
            list_changed: result.pointer("/capabilities/tools/listChanged").and_then(Value::as_bool).unwrap_or(false),
            server: result.get("serverInfo").and_then(server_label),
        })
    }

    /// ask to hear of tool list changes, on a revision that only sends them to
    /// a subscriber (2026-07-28). Fire and forget: the request lives as long
    /// as the connection, and a server that does not know it may still send
    /// `list_changed`, or not, as it likes. Over HTTP the listen request is a
    /// stream of its own, kept up by a thread that lets go of the connection
    /// when it is dropped
    pub fn subscribe(self: &Arc<Self>, hello: &Hello) {
        if !(hello.list_changed && self.modern.load(Ordering::SeqCst)) {
            return;
        }
        if self.is_http() {
            let conn = Arc::downgrade(self);
            std::thread::spawn(move || listen(conn));
        } else {
            // the answer, if it ever comes, goes nowhere
            let _ = self.send_request("subscriptions/listen", LISTEN.clone(), false);
        }
    }

    /// every tool the server offers, page by page
    pub fn list_tools(&self, deadline: Instant) -> Result<Vec<McpTool>, String> {
        let mut tools: Vec<McpTool> = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = cursor.as_ref().map(|c| json!({"cursor": c})).unwrap_or_else(|| json!({}));
            let timeout = deadline.saturating_duration_since(Instant::now());
            let page = self.request("tools/list", params, timeout).map_err(|e| match e {
                Failure::Closed => "the server exited while its tools were listed".to_string(),
                Failure::Timeout => "the server did not list its tools in time".to_string(),
                other => format!("tools/list failed: {other}"),
            })?;
            if let Some(list) = page.get("tools").and_then(Value::as_array) {
                tools.extend(list.iter().filter_map(|t| serde_json::from_value::<McpTool>(t.clone()).ok()).filter(|t| !t.name.is_empty()));
            }
            if tools.len() > MAX_TOOLS {
                return Err(format!("the server offers more than {MAX_TOOLS} tools"));
            }
            match page.get("nextCursor").and_then(Value::as_str).filter(|c| !c.is_empty()) {
                Some(next) if cursor.as_deref() != Some(next) => cursor = Some(next.to_string()),
                _ => return Ok(self.accept(std::mem::take(&mut tools))),
            }
        }
        Err(format!("the server's tool list runs past {MAX_PAGES} pages"))
    }

    /// the tools this connection can call: over HTTP in 2026-07-28 a tool
    /// whose `x-mcp-header` marks break the spec's rules is left out
    fn accept(&self, tools: Vec<McpTool>) -> Vec<McpTool> {
        match &self.shared.wire {
            Wire::Http(http) if self.modern.load(Ordering::SeqCst) => http.accept_tools(tools, &self.shared.ring),
            _ => tools,
        }
    }

    /// start a `tools/call`
    pub fn call_tool(&self, tool: &str, arguments: Value) -> Result<Pend, Failure> {
        let arguments = if arguments.is_null() { json!({}) } else { arguments };
        self.send_request("tools/call", json!({"name": tool, "arguments": arguments}), false)
    }

    /// kill the server and everything in its group, and reap it (HTTP: let go
    /// of the endpoint, with no goodbye)
    pub fn kill(&self) {
        self.shared.close_wire();
        if let Some(proc) = &self.proc {
            signal_group(proc.pid, libc::SIGKILL);
            let _ = lock(&proc.child).wait();
        }
    }

    /// stop it politely: close its stdin and wait up to `grace`; then
    /// SIGTERM its group and wait again; then SIGKILL. HTTP: end the session,
    /// if the server gave one, waiting up to `grace` for the answer
    pub fn stop(&self, grace: Duration) {
        let Some(proc) = &self.proc else {
            if let Wire::Http(http) = &self.shared.wire {
                http.end_session(grace);
            }
            self.shared.close_wire();
            return;
        };
        self.shared.close_wire();
        if Self::exited_within(proc, grace) {
            return;
        }
        signal_group(proc.pid, libc::SIGTERM);
        if Self::exited_within(proc, grace) {
            return;
        }
        self.kill();
    }

    fn exited_within(proc: &Proc, wait: Duration) -> bool {
        let end = Instant::now() + wait;
        loop {
            if lock(&proc.child).try_wait().is_ok_and(|status| status.is_some()) {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Conn {
    /// a connection let go while its server runs takes the server with it
    fn drop(&mut self) {
        match &self.proc {
            Some(proc) => {
                if lock(&proc.child).try_wait().is_ok_and(|status| status.is_none()) {
                    self.kill();
                }
            }
            None => self.shared.close_wire(),
        }
    }
}

/// the request that asks for tool list changes (2026-07-28)
static LISTEN: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| json!({"notifications": {"toolsListChanged": true}}));

/// longest wait between listens
const LISTEN_BACKOFF_MAX: u64 = 30;

/// keep a `subscriptions/listen` going over HTTP, for as long as the
/// connection lives: the stream ends (the server closes it, or it breaks),
/// listen again after a growing pause. A server that answers with an error
/// (it does not know the method) is not asked again. The thread holds the
/// connection only while it sends, so a dropped connection ends it.
fn listen(conn: Weak<Conn>) {
    let mut pause = 1;
    loop {
        let started = Instant::now();
        let pend = {
            let Some(live) = conn.upgrade() else { return };
            if !live.alive() {
                return;
            }
            match live.send_request("subscriptions/listen", LISTEN.clone(), false) {
                Ok(pend) => pend,
                Err(_) => return,
            }
        };
        match pend.rx.recv() {
            Ok(Err(Failure::Rpc { .. } | Failure::Closed | Failure::Cancelled)) | Err(_) => return,
            _ => {}
        }
        if started.elapsed() > Duration::from_secs(LISTEN_BACKOFF_MAX) {
            pause = 1;
        }
        let wake = Instant::now() + Duration::from_secs(pause);
        while Instant::now() < wake {
            if conn.strong_count() == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        pause = (pause * 2).min(LISTEN_BACKOFF_MAX);
    }
}

/// `name version` of a serverInfo
fn server_label(info: &Value) -> Option<String> {
    let name = info.get("name").and_then(Value::as_str)?;
    Some(match info.get("version").and_then(Value::as_str) {
        Some(version) => format!("{name} {version}"),
        None => name.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ring_keeps_the_last_lines_in_bounds() {
        let mut ring = Ring::default();
        assert_eq!(ring.text(), None);
        for n in 0..100 {
            ring.push(&format!("line {n}\n"));
        }
        let text = ring.text().unwrap();
        assert_eq!(text.lines().count(), RING_LINES);
        assert!(text.ends_with("line 99") && text.starts_with("line 60"));
        ring.push(&"x".repeat(5000));
        assert!(ring.text().unwrap().lines().last().unwrap().len() <= RING_LINE_CHARS);
        for _ in 0..40 {
            ring.push(&"y".repeat(300));
        }
        assert!(ring.bytes <= RING_BYTES);
        // blank lines are not worth a slot
        let before = ring.lines.len();
        ring.push("\n");
        assert_eq!(ring.lines.len(), before);
    }

    #[test]
    fn a_server_label_has_a_name_and_maybe_a_version() {
        assert_eq!(server_label(&json!({"name": "a", "version": "1"})).as_deref(), Some("a 1"));
        assert_eq!(server_label(&json!({"name": "a"})).as_deref(), Some("a"));
        assert_eq!(server_label(&json!({"version": "1"})), None);
    }

    use std::sync::atomic::AtomicUsize;

    #[test]
    fn a_failure_reads_as_what_went_wrong() {
        assert_eq!(Failure::Rpc { code: -32000, message: "bad".into(), data: Value::Null }.to_string(), "MCP error -32000: bad");
        assert_eq!(Failure::Timeout.to_string(), "timed out");
        assert_eq!(Failure::Closed.to_string(), "the server exited");
        assert_eq!(Failure::Cancelled.to_string(), "cancelled");
        assert_eq!(Failure::Network("no route".into()).to_string(), "no route");
        assert_eq!(Failure::Http("status 502".into()).to_string(), "status 502");
    }

    /// a server that is a shell script: it answers `server/discover`, `initialize`, a list with a cursor and a
    /// list with none by running these commands (each may use `$id`, the request's id)
    fn script(discover: &str, initialize: &str, first_page: &str, next_page: &str) -> Vec<String> {
        let body = format!(
            r#"while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"server/discover"'*) {discover};;
    *'"initialize"'*) {initialize};;
    *'"cursor"'*) {next_page};;
    *'"tools/list"'*) {first_page};;
  esac
done"#);
        vec!["sh".into(), "-c".into(), body]
    }

    fn reply(result: &str) -> String {
        format!(r#"printf '{{"jsonrpc":"2.0","id":%s,"result":{result}}}\n' "$id""#)
    }

    fn fail(code: i64, data: &str) -> String {
        format!(r#"printf '{{"jsonrpc":"2.0","id":%s,"error":{{"code":{code},"message":"no","data":{data}}}}}\n' "$id""#)
    }

    fn start(argv: &[String]) -> (Arc<Conn>, Arc<AtomicUsize>) {
        let changed = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&changed);
        let conn = Conn::spawn(argv, "sh", &BTreeMap::new(), Path::new("/"), Box::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        })).unwrap();
        (conn, changed)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    #[test]
    fn a_server_that_asks_us_something_or_prints_on_stdout_is_answered_and_noted() {
        let body = r#"printf '{"jsonrpc":"2.0","id":9,"method":"ping"}\n'
printf '{"jsonrpc":"2.0","id":10,"method":"sampling/createMessage"}\n'
printf '{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}\n'
printf '{"jsonrpc":"2.0","method":"notifications/message"}\n'
printf '{"jsonrpc":"2.0","id":77,"result":{}}\n'
printf 'plain words\n'
read a; read b
echo "$a $b" >&2
sleep 30"#;
        let (conn, changed) = start(&["sh".to_string(), "-c".to_string(), body.to_string()]);
        let mut tail = String::new();
        for _ in 0..200 {
            tail = conn.stderr_tail(false).unwrap_or_default();
            if tail.contains("method not found") {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(tail.contains(r#""id":9,"result":{}"#) && tail.contains("this client declares no capabilities"), "{tail}");
        assert!(tail.contains("(stdout) plain words"), "{tail}");
        assert_eq!(changed.load(Ordering::SeqCst), 1);
        assert!(conn.alive() && !conn.is_http());
        conn.kill();
        assert!(!conn.alive() || conn.stderr_tail(true).is_some());
    }

    #[test]
    fn a_server_that_does_not_speak_the_new_revision_or_is_gone_fails_the_handshake_with_the_reason() {
        let (conn, _) = start(&script(&fail(-32022, r#"{"supported":["2024-01-01"]}"#), ":", ":", ":"));
        let e = conn.handshake(soon()).unwrap_err();
        assert!(e.contains("does not speak MCP 2026-07-28 and says it supports [\"2024-01-01\"]"), "{e}");
        conn.kill();
        let (conn, _) = start(&script(&fail(-32022, "null"), ":", ":", ":"));
        assert!(conn.handshake(soon()).unwrap_err().contains("none named"));
        conn.kill();
        let (conn, _) = start(&["sh".to_string(), "-c".to_string(), "exit 0".to_string()]);
        assert_eq!(conn.handshake(soon()).unwrap_err(), "the server exited before it answered");
        // a dead connection takes no requests
        assert!(matches!(conn.send_request("tools/list", json!({}), false), Err(Failure::Closed)));
        assert!(matches!(conn.request("tools/list", json!({}), Duration::from_secs(1)), Err(Failure::Closed)));
    }

    #[test]
    fn a_new_revision_server_is_spoken_to_with_meta_and_asked_to_listen() {
        let discover = reply(r#"{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"new","version":"2"}}"#);
        let (conn, _) = start(&script(&discover, ":", ":", ":"));
        let hello = conn.handshake(soon()).unwrap();
        assert_eq!((hello.version.as_str(), hello.list_changed, hello.server.as_deref()), ("2026-07-28", true, Some("new 2")));
        conn.subscribe(&hello);
        // a server that lists 2026-07-28 not at all, nor any older revision: refused by name
        let (conn2, _) = start(&script(&reply(r#"{"supportedVersions":["1999-01-01"]}"#), ":", ":", ":"));
        let e = conn2.handshake(soon()).unwrap_err();
        assert!(e.contains("does not speak MCP 2026-07-28: it supports"), "{e}");
        conn.kill();
        conn2.kill();
    }

    #[test]
    fn an_older_server_is_asked_to_initialize_and_its_tools_are_listed_page_by_page() {
        let initialize = reply(r#"{"protocolVersion":"2025-11-25","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"old"}}"#);
        let first = reply(r#"{"tools":[{"name":"a","description":"d","inputSchema":{"type":"object"}},{"name":""}],"nextCursor":"c2"}"#);
        let next = reply(r#"{"tools":[{"name":"b"}]}"#);
        let (conn, _) = start(&script(&fail(-32601, "null"), &initialize, &first, &next));
        let hello = conn.handshake(soon()).unwrap();
        assert_eq!((hello.version.as_str(), hello.list_changed, hello.server.as_deref()), ("2025-11-25", true, Some("old")));
        // not a revision with a listen to ask for
        conn.subscribe(&hello);
        let tools = conn.list_tools(soon()).unwrap();
        assert_eq!(tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        conn.kill();
    }

    #[test]
    fn a_server_that_answers_an_unknown_revision_or_never_lists_its_tools_is_failed_with_the_reason() {
        let wrong = reply(r#"{"protocolVersion":"1999-01-01"}"#);
        let (conn, _) = start(&script(&fail(-32601, "null"), &wrong, ":", ":"));
        assert!(conn.handshake(soon()).unwrap_err().contains("which this client does not speak"));
        conn.kill();
        let (conn, _) = start(&script(":", ":", ":", ":"));
        // no answer: the list times out, and the call is told to the server as cancelled
        let e = conn.list_tools(Instant::now() + Duration::from_millis(100)).unwrap_err();
        assert_eq!(e, "the server did not list its tools in time");
        let pend = conn.call_tool("a", Value::Null).unwrap();
        assert!(matches!(conn.wait(pend, Duration::from_millis(50)), Err(Failure::Timeout)));
        let pend = conn.call_tool("a", json!({"x": 1})).unwrap();
        conn.cancel(pend.id, "test");
        assert!(matches!(conn.wait(pend, Duration::from_secs(1)), Err(Failure::Cancelled)));
        // a server that ends while its tools are asked for
        let (gone, _) = start(&["sh".to_string(), "-c".to_string(), "read x; exit 0".to_string()]);
        let e = gone.list_tools(soon()).unwrap_err();
        assert_eq!(e, "the server exited while its tools were listed");
        conn.kill();
    }

    #[test]
    fn a_server_is_stopped_politely_and_a_dropped_connection_takes_it_along() {
        let (conn, _) = start(&script(":", ":", ":", ":"));
        // it ends when its stdin does
        conn.stop(Duration::from_secs(5));
        assert!(!conn.alive() || conn.stderr_tail(true).is_none());
        let (conn, _) = start(&["sh".to_string(), "-c".to_string(), "sleep 30".to_string()]);
        let pid = conn.proc.as_ref().unwrap().pid;
        drop(conn);
        std::thread::sleep(Duration::from_millis(100));
        // SAFETY: signal 0 only tests that the process exists
        assert!(unsafe { libc::kill(pid, 0) } != 0, "the server was killed with its connection");
    }

    #[test]
    fn a_server_that_will_not_end_is_terminated_then_killed() {
        // ignores a closed stdin and SIGTERM: only the kill ends it
        let body = "trap '' TERM; sleep 30 & wait";
        let (conn, _) = start(&["sh".to_string(), "-c".to_string(), body.to_string()]);
        conn.stop(Duration::from_millis(100));
        assert!(conn.proc.as_ref().is_some_and(|p| lock(&p.child).try_wait().unwrap().is_some()));
        // no command, no server
        assert!(Conn::spawn(&[], "none", &BTreeMap::new(), Path::new("/"), Box::new(|| {})).err().unwrap().contains("no command"));
    }

    // ---- over HTTP, through a proxy that is the server

    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};

    struct Canned {
        status: u16,
        content_type: &'static str,
        body: String,
        headers: Vec<(&'static str, &'static str)>,
    }

    fn canned(status: u16, content_type: &'static str, body: impl Into<String>) -> Canned {
        Canned { status, content_type, body: body.into(), headers: Vec::new() }
    }

    type Seen = Arc<Mutex<Vec<String>>>;

    /// a server on a port of its own, answering each request as `answer` says from its head and its JSON body;
    /// the client reaches it as its proxy. Returns the proxy's URL and what the server was sent
    fn http_server(answer: impl Fn(&str, &Value) -> Canned + Send + Sync + 'static) -> (String, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let answer = Arc::new(answer);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (log, answer) = (Arc::clone(&log), Arc::clone(&answer));
                std::thread::spawn(move || serve_one(stream, &*answer, &log));
            }
        });
        (format!("http://127.0.0.1:{port}"), seen)
    }

    fn serve_one(mut stream: TcpStream, answer: &dyn Fn(&str, &Value) -> Canned, log: &Mutex<Vec<String>>) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let (mut head, mut length) = (String::new(), 0usize);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap_or(0);
            }
            head.push_str(&line);
        }
        let mut body = vec![0u8; length];
        let _ = reader.read_exact(&mut body);
        let body = String::from_utf8_lossy(&body).into_owned();
        lock(log).push(format!("{head}\n{body}"));
        let reply = answer(&head, &serde_json::from_str(&body).unwrap_or(Value::Null));
        let mut out = format!("HTTP/1.1 {} Reply\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                              reply.status, reply.content_type, reply.body.len());
        for (name, value) in &reply.headers {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        out.push_str("\r\n");
        out.push_str(&reply.body);
        let _ = stream.write_all(out.as_bytes());
    }

    fn http_conn(proxy: &str, url: &str) -> Arc<Conn> {
        let headers = BTreeMap::from([("X-Key".to_string(), "v".to_string())]);
        let target = http::Target { url, headers: &headers, proxy, connect: Duration::from_secs(5), read: Duration::from_secs(5) };
        Conn::connect_http(&target, Box::new(|| {})).unwrap()
    }

    fn outcome(conn: &Conn, tool: &str) -> Reply {
        let pend = conn.call_tool(tool, json!({})).unwrap();
        conn.wait(pend, Duration::from_secs(10))
    }

    #[test]
    fn outside_what_a_server_answers_over_http_is_the_result_or_why_not() {
        let (proxy, seen) = http_server(|_, msg| {
            let id = msg["id"].clone();
            let rpc = |result: Value| json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string();
            match msg["params"]["name"].as_str().unwrap_or("") {
                "json" => canned(200, "application/json", rpc(json!({"ok": 1}))),
                "batch" => canned(200, "application/json", format!("[{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}},{}]", rpc(json!({"ok": 3})))),
                "sse" => canned(200, "text/event-stream", format!(": hello\n\nid: 1\ndata: not json\n\ndata: {}\n\n", rpc(json!({"ok": 2})))),
                "sse-ends" => canned(200, "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n"),
                "plain" => canned(200, "text/plain", "hi"),
                "redirect" => Canned { headers: vec![("Location", "http://elsewhere.test/")], ..canned(302, "text/plain", "") },
                "accepted" => canned(202, "text/plain", ""),
                "not-json" => canned(200, "application/json", "{nope"),
                "no-answer" => canned(200, "application/json", "{\"jsonrpc\":\"2.0\",\"method\":\"x\"}"),
                "rpc-error" => canned(400, "application/json", json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": "bad params"}}).to_string()),
                "denied" => canned(401, "text/plain", "\n  no key here\nmore"),
                "proxy" => canned(403, "text/plain", "blocked"),
                _ => canned(500, "text/plain", ""),
            }
        });
        let conn = http_conn(&proxy, "http://mcp.test/mcp?token=secret");
        assert!(conn.is_http());
        assert_eq!(outcome(&conn, "json").unwrap(), json!({"ok": 1}));
        assert_eq!(outcome(&conn, "batch").unwrap(), json!({"ok": 3}));
        assert_eq!(outcome(&conn, "sse").unwrap(), json!({"ok": 2}));
        let text = |tool: &str| outcome(&conn, tool).unwrap_err().to_string();
        assert!(text("sse-ends").contains("stream ended before it answered"));
        assert!(text("plain").contains("content type \"text/plain\""));
        assert!(text("redirect").contains("redirected the request (HTTP 302)"));
        assert!(text("accepted").contains("answered 202, with no body"));
        assert!(text("not-json").contains("not JSON"));
        assert!(text("no-answer").contains("held no response"));
        assert_eq!(text("rpc-error"), "MCP error -32602: bad params");
        let denied = text("denied");
        assert!(denied.contains("HTTP 401: no key here") && denied.contains("check the server's headers"), "{denied}");
        assert!(text("proxy").contains("HTTP 403: blocked"));
        assert_eq!(text("other"), "the server answered HTTP 500");
        // the client's own header and the call's name are sent
        let sent = lock(&seen).iter().find(|r| r.contains("\"name\":\"json\"")).cloned().unwrap();
        assert!(sent.to_ascii_lowercase().contains("x-key: v"), "{sent}");
        conn.kill();
        assert!(conn.call_tool("json", json!({})).is_err(), "a closed wire sends nothing");
    }

    #[test]
    fn a_server_that_is_not_there_is_a_network_failure_and_a_bad_header_is_refused() {
        let conn = http_conn("http://127.0.0.1:1", "http://mcp.test/mcp");
        let e = outcome(&conn, "x").unwrap_err();
        assert!(matches!(e, Failure::Network(_)) && e.to_string().contains("could not reach the server"), "{e}");
        let headers = BTreeMap::from([("bad name".to_string(), "v".to_string())]);
        let target = http::Target { url: "http://mcp.test/mcp", headers: &headers, proxy: "http://127.0.0.1:1", connect: Duration::from_secs(1), read: Duration::from_secs(1) };
        assert!(Conn::connect_http(&target, Box::new(|| {})).err().unwrap().contains("not a valid HTTP header"));
    }

    #[test]
    fn outside_a_2025_server_gives_a_session_that_a_stop_ends_and_a_404_on_it_ends_the_connection() {
        let (proxy, seen) = http_server(|head, msg| {
            let id = msg["id"].clone();
            match msg["method"].as_str().unwrap_or("") {
                "server/discover" => canned(404, "text/plain", "no such method"),
                "initialize" => Canned {
                    headers: vec![("Mcp-Session-Id", "s1")],
                    ..canned(200, "application/json", json!({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}}).to_string())
                },
                "tools/call" => canned(404, "text/plain", "session gone"),
                _ if head.starts_with("DELETE") => canned(200, "text/plain", ""),
                _ => canned(202, "text/plain", ""),
            }
        });
        let conn = http_conn(&proxy, "http://mcp.test/mcp");
        let hello = conn.handshake(soon()).unwrap();
        assert_eq!(hello.version, "2025-11-25");
        let e = outcome(&conn, "x").unwrap_err().to_string();
        assert!(e.contains("the server ended the session (404)"), "{e}");
        assert!(!conn.alive());
        // a fresh connection that is stopped ends its session with a DELETE
        let again = http_conn(&proxy, "http://mcp.test/mcp");
        again.handshake(soon()).unwrap();
        again.stop(Duration::from_secs(5));
        let log = lock(&seen).iter().map(|r| r.to_ascii_lowercase()).collect::<Vec<_>>();
        assert!(log.iter().any(|r| r.starts_with("delete") && r.contains("mcp-session-id: s1")), "{log:?}");
    }
}
