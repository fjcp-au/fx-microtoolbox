//! The toolbox's MCP client: the connections to external MCP servers
//! (docs/mcp-client-design.md). The harness owns what a server is called, who
//! may use it and what the model sees of it; the toolbox runs the server and
//! speaks to it. This module is the connection manager, `mcp/conn.rs` one
//! connection.
//!
//! - **Start:** `mcp_servers` (once) starts every server in parallel, each
//!   with `Limits::start` for its spawn, handshake and tool list together.
//!   One that connects gets `mcp_tools` and then `mcp_status` `started`; one
//!   that does not, a `failed` status with the reason and the last lines of
//!   its stderr, and no tools. The harness waits for each to settle.
//! - **Sandbox:** a stdio server runs inside the seatbelt by default, under
//!   the session's policy; `trust = "host"` runs it unsandboxed. The server's
//!   own `rules` go ahead of the session's (the config chain is
//!   first-match-wins), for that process alone: the one place a server's
//!   configuration can allow what the session's rules deny, and so user-tier
//!   only, which the harness enforces. The network is the session proxy's.
//! - **Calls:** `mcp_call` runs on its own thread, answered with `mcp_result`.
//!   A call to a tool the server's `tools` list does not allow is refused here,
//!   whatever the harness sent. `mcp_cancel` tells the server and answers
//!   `aborted`.
//! - **Crash:** a server that exits stays in the list. The next call restarts
//!   it (`restarted`), after a backoff that doubles with each attempt in a
//!   row; a run of `MAX_RESTARTS` attempts that did not hold ends in `down`,
//!   and calls then fail at once, until the session restarts. An attempt in a
//!   row ends at the next call that gets an answer.
//! - **Tool list:** a server that says its tools changed is listed again; the
//!   whole narrowed list goes up when it differs from the one sent before.
//!   Each list's digest goes up with it, and the digest of the session before
//!   (kept under the state directory, per microspace and server), for the
//!   harness's "tools changed" notice. Nothing is blocked.
//! - **Results:** text and images; any other content becomes a note naming
//!   its type. Text is cut at `TEXT_CAP` characters and images at `IMAGE_CAP`
//!   bytes of base64 in all, and the result says it was cut.
//! - **Shutdown:** `shutdown` stops every server together: close its stdin,
//!   wait, SIGTERM its process group, wait, SIGKILL (HTTP: end the session, if
//!   there is one).
//! - **HTTP:** a streamable-HTTP server has no process and no sandbox: its
//!   requests go through the session's enforcing proxy whatever its `trust`
//!   says (the network rules decide where it may go), and a session with no
//!   proxy cannot start one. A "restart" is a new connection, after the
//!   server ended the session; a network failure only fails the call.
//!
//! The timeouts and the backoff are `Limits`; the environment overrides them
//! (milliseconds) for tests.

mod conn;

/// how long past a call's limit a read waits for an HTTP server, so the
/// call's own timeout is what ends it
const HTTP_READ_SLACK: Duration = Duration::from_secs(30);

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use microprotocol::mcp::{dropped_content_note, server_down_result, McpContent, McpSaved, McpServerSpec, McpState, McpTool, McpTransportSpec, McpUp, Trust};
use microprotocol_sandbox as tps;
use microprotocol_util as tpu;
use microprotocol_util::mcp_policy::tool_allowed;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::session::{self, SessionPolicy};
use conn::http::Denied;
use conn::{Conn, Failure, Hello};

/// restarts in a row before a server is down
const MAX_RESTARTS: u32 = 3;
/// the longest text in one result, in characters
const TEXT_CAP: usize = 50_000;
/// the most image data in one result, in bytes of base64
const IMAGE_CAP: usize = 4 * 1024 * 1024;
/// the lines of a dead server's stderr a failed call quotes
const STDERR_QUOTED: usize = 5;

pub const START_ENV: &str = "MICA_TEST_TOOLBOX_MCP_START_MS";
pub const CALL_ENV: &str = "MICA_TEST_TOOLBOX_MCP_CALL_MS";
pub const BACKOFF_ENV: &str = "MICA_TEST_TOOLBOX_MCP_BACKOFF_MS";
pub const GRACE_ENV: &str = "MICA_TEST_TOOLBOX_MCP_GRACE_MS";
pub const AUTH_WAIT_ENV: &str = "MICA_TEST_TOOLBOX_MCP_AUTH_WAIT_MS";

/// where the manager's lines go: the control channel
pub type Sink = Arc<dyn Fn(McpUp) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct Limits {
    /// a server's spawn, handshake and tool list
    pub start: Duration,
    /// one call
    pub call: Duration,
    /// a server's stop: each of the waits before SIGTERM and SIGKILL
    pub grace: Duration,
    /// the first restart's backoff; each attempt in a row doubles it
    pub backoff: Duration,
    /// how long a call refused with a 401 waits for a new `mcp_auth`
    pub auth_wait: Duration,
}

impl Limits {
    pub fn from_env() -> Limits {
        let ms = |var: &str, default: Duration| {
            std::env::var(var).ok().and_then(|v| v.parse().ok()).map(Duration::from_millis).unwrap_or(default)
        };
        Limits {
            start: ms(START_ENV, Duration::from_secs(30)),
            call: ms(CALL_ENV, Duration::from_secs(300)),
            grace: ms(GRACE_ENV, Duration::from_secs(2)),
            backoff: ms(BACKOFF_ENV, Duration::from_millis(500)),
            auth_wait: ms(AUTH_WAIT_ENV, Duration::from_secs(30)),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Default)]
enum Phase {
    /// not yet settled
    #[default]
    Starting,
    Up,
    /// never connected: calls fail with this
    Failed(String),
    /// restarts used up: calls fail with this
    Down(String),
    /// an OAuth server with no header, or one that refused it: held until `mcp_auth` brings one
    SignedOut,
}

/// the OAuth `Authorization` value of a server: a secret, never logged or shown
#[derive(Default)]
struct AuthSlot {
    header: Option<String>,
    /// counts every `mcp_auth`, so a call can tell a header came while it ran
    generation: u64,
    /// the generation whose header a call found refused and waited out: calls fail at once until a newer one
    refused: Option<u64>,
}

#[derive(Default)]
struct State {
    conn: Option<Arc<Conn>>,
    phase: Phase,
    /// restart attempts in a row
    restarts: u32,
    /// the narrowed tool list last sent, serialized
    sent: Option<String>,
    /// the digest of the offered tools last sent
    hash: Option<String>,
}

struct Entry {
    spec: McpServerSpec,
    /// held while the server starts or restarts
    starting: Mutex<()>,
    /// held while its tool list is fetched again
    refreshing: Mutex<()>,
    state: Mutex<State>,
    auth: Mutex<AuthSlot>,
    /// signalled when `auth` changes
    auth_signal: Condvar,
}

impl Entry {
    fn oauth(&self) -> bool {
        self.spec.auth.as_deref() == Some(microprotocol::mcp::AUTH_OAUTH)
    }
}

/// a call in flight
#[derive(Default)]
struct Active {
    cancelled: AtomicBool,
    /// the connection and request id, once the request is sent
    wire: Mutex<Option<(Arc<Conn>, u64)>>,
}

/// what a server's process needs to start
struct Launch {
    argv: Vec<String>,
    program: String,
    env: std::collections::BTreeMap<String, String>,
    cwd: PathBuf,
}

struct StartFailure {
    detail: String,
    stderr: Option<String>,
    /// the server refused the OAuth header
    denied: Option<Denied>,
}

pub struct Manager {
    policy: SessionPolicy,
    sink: Sink,
    limits: Limits,
    servers: Mutex<HashMap<String, Arc<Entry>>>,
    calls: Mutex<HashMap<u64, Arc<Active>>>,
    started: AtomicBool,
    stopping: AtomicBool,
}

impl Manager {
    pub fn new(policy: SessionPolicy, sink: Sink, limits: Limits) -> Arc<Manager> {
        Arc::new(Manager {
            policy,
            sink,
            limits,
            servers: Mutex::new(HashMap::new()),
            calls: Mutex::new(HashMap::new()),
            started: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
        })
    }

    fn send(&self, up: McpUp) {
        (self.sink)(up);
    }

    fn status(&self, server: &str, state: McpState, detail: Option<String>, stderr: Option<String>, spec: Option<String>) {
        self.send(McpUp::McpStatus { server: server.into(), state, detail, stderr, spec, scope: None });
    }

    /// the status a refused OAuth header comes to
    fn denied_status(&self, server: &str, denied: &Denied) {
        let (state, detail, scope) = match denied {
            Denied::Unauthorized => (McpState::Unauthorized, "the server refused the sign-in (401)".to_string(), None),
            Denied::Scope(scope) => (McpState::InsufficientScope, "the server wants more permissions (403)".to_string(), scope.clone()),
        };
        self.send(McpUp::McpStatus { server: server.into(), state, detail: Some(detail), stderr: None, spec: None, scope });
    }

    /// start the servers of `mcp_servers`: the first such line only. A spec
    /// that does not read is reported `failed` under its name, if it has one
    pub fn start(self: &Arc<Self>, servers: &[Value]) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        for value in servers {
            match serde_json::from_value::<McpServerSpec>(value.clone()) {
                Ok(spec) => self.add(spec),
                Err(e) => {
                    if let Some(name) = value.get("name").and_then(Value::as_str) {
                        self.status(name, McpState::Failed, Some(format!("the server's spec could not be read: {e}")), None, None);
                    }
                }
            }
        }
    }

    fn add(self: &Arc<Self>, spec: McpServerSpec) {
        let name = spec.name.clone();
        let entry = Arc::new(Entry {
            spec,
            starting: Mutex::new(()),
            refreshing: Mutex::new(()),
            state: Mutex::new(State::default()),
            auth: Mutex::new(AuthSlot::default()),
            auth_signal: Condvar::new(),
        });
        match lock(&self.servers).entry(name) {
            // the harness sends each name once
            std::collections::hash_map::Entry::Occupied(_) => return,
            std::collections::hash_map::Entry::Vacant(slot) => slot.insert(Arc::clone(&entry)),
        };
        if entry.oauth() {
            // not connected until its header comes
            lock(&entry.state).phase = Phase::SignedOut;
            self.status(&entry.spec.name, McpState::NeedsSignIn, Some("waiting for the human to sign in".into()), None, None);
            return;
        }
        let me = Arc::clone(self);
        std::thread::spawn(move || me.first_start(&entry));
    }

    /// `mcp_auth`: the `Authorization` value of an OAuth server. On a server waiting for it, it connects the
    /// server; on a connected one it goes on later requests, with no reconnect; none signs the server out
    pub fn auth(self: &Arc<Self>, server: &str, authorization: Option<String>) {
        let Some(entry) = lock(&self.servers).get(server).cloned() else { return };
        if !entry.oauth() {
            return;
        }
        {
            let mut slot = lock(&entry.auth);
            slot.header = authorization.clone();
            slot.generation += 1;
        }
        entry.auth_signal.notify_all();
        match authorization {
            Some(header) => {
                let (conn, signed_out) = {
                    let mut state = lock(&entry.state);
                    let signed_out = matches!(state.phase, Phase::SignedOut);
                    if signed_out {
                        state.phase = Phase::Starting;
                        state.restarts = 0;
                    }
                    (state.conn.clone().filter(|c| c.alive()), signed_out)
                };
                match conn {
                    Some(conn) => conn.set_authorization(Some(header)),
                    None if signed_out => {
                        let me = Arc::clone(self);
                        std::thread::spawn(move || me.first_start(&entry));
                    }
                    // a connection that ended: the next call reconnects with the header
                    None => {}
                }
            }
            None => {
                let conn = {
                    let mut state = lock(&entry.state);
                    state.phase = Phase::SignedOut;
                    state.conn.take()
                };
                if let Some(conn) = conn {
                    let grace = self.limits.grace;
                    std::thread::spawn(move || conn.stop(grace));
                }
                self.status(server, McpState::NeedsSignIn, Some("signed out".into()), None, None);
            }
        }
    }

    /// hold a refused call until a header newer than `seen` arrives: true if one did
    fn wait_for_auth(&self, entry: &Entry, seen: u64, active: &Active) -> bool {
        let deadline = Instant::now() + self.limits.auth_wait;
        let mut slot = lock(&entry.auth);
        loop {
            if slot.generation != seen && slot.header.is_some() {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || active.cancelled.load(Ordering::SeqCst) || self.stopping.load(Ordering::SeqCst) {
                return false;
            }
            // in slices: a cancel does not signal
            let slice = left.min(Duration::from_millis(100));
            slot = entry.auth_signal.wait_timeout(slot, slice).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    fn first_start(self: &Arc<Self>, entry: &Arc<Entry>) {
        let _starting = lock(&entry.starting);
        let name = &entry.spec.name;
        match self.connect(entry) {
            Ok((conn, hello, tools)) => {
                {
                    let mut state = lock(&entry.state);
                    state.conn = Some(conn);
                    state.phase = Phase::Up;
                }
                self.publish_tools(entry, &tools);
                self.status(name, McpState::Started, Some(started_detail(&hello)), None, Some(hello.version));
            }
            Err(StartFailure { denied: Some(denied), .. }) => {
                lock(&entry.state).phase = Phase::SignedOut;
                self.denied_status(name, &denied);
            }
            Err(failure) => {
                lock(&entry.state).phase = Phase::Failed(failure.detail.clone());
                self.status(name, McpState::Failed, Some(failure.detail), failure.stderr, None);
            }
        }
    }

    /// what the server's process is run as
    fn launch(&self, spec: &McpServerSpec) -> Result<Launch, String> {
        let McpTransportSpec::Stdio { command, args, cwd, env } = &spec.transport else {
            return Err("this server is not a command".into());
        };
        let sandboxed = spec.trust == Trust::Sandbox;
        let mut environment = session::child_env(&self.policy, sandboxed);
        environment.extend(env.clone());
        let mut command_line = vec![command.clone()];
        command_line.extend(args.iter().cloned());
        let argv = if sandboxed {
            let mut policy = self.policy.clone();
            let extra = tps::policy::rules_from_json(&Value::Array(spec.rules.clone()).to_string())
                .map_err(|e| format!("the server's sandbox rules are not valid: {e}"))?;
            // first match wins: the server's own rules go ahead of the session's
            policy.rules = extra.into_iter().chain(policy.rules).collect();
            let profile = session::seatbelt_profile(&policy).map_err(|e| e.trim_start_matches("error: ").to_string())?;
            session::sandbox_argv(&profile, command_line)
        } else {
            command_line
        };
        let cwd = PathBuf::from(cwd.clone().filter(|c| !c.is_empty()).unwrap_or_else(|| self.policy.microspace.clone()));
        Ok(Launch { argv, program: command.clone(), env: environment, cwd })
    }

    /// spawn a server and bring it to where its tools are known. On a
    /// failure the process is gone
    fn connect(self: &Arc<Self>, entry: &Arc<Entry>) -> Result<(Arc<Conn>, Hello, Vec<McpTool>), StartFailure> {
        let plain = |detail: String| StartFailure { detail, stderr: None, denied: None };
        let hook: Box<dyn Fn() + Send + Sync> = {
            let (me, entry) = (Arc::downgrade(self), Arc::downgrade(entry));
            Box::new(move || {
                if let (Some(me), Some(entry)) = (me.upgrade(), entry.upgrade()) {
                    // not on the reader thread: a refresh waits for that thread's answers
                    std::thread::spawn(move || me.refresh(&entry));
                }
            })
        };
        let conn = match &entry.spec.transport {
            McpTransportSpec::Http { url, headers } => {
                // the enforcing proxy, never the open one, whatever the trust
                let Some(port) = self.policy.proxy_port.filter(|p| *p != 0) else {
                    return Err(plain("no session proxy is running, so the network rules cannot be applied to an HTTP server".into()));
                };
                let proxy = format!("http://127.0.0.1:{port}");
                let target = conn::http::Target { url, headers, proxy: &proxy, connect: self.limits.start, read: self.limits.call + HTTP_READ_SLACK };
                let conn = Conn::connect_http(&target, hook).map_err(plain)?;
                conn.set_authorization(lock(&entry.auth).header.clone());
                conn
            }
            McpTransportSpec::Stdio { .. } => {
                let launch = self.launch(&entry.spec).map_err(plain)?;
                Conn::spawn(&launch.argv, &launch.program, &launch.env, &launch.cwd, hook).map_err(plain)?
            }
        };
        let deadline = Instant::now() + self.limits.start;
        let attempt = conn.handshake(deadline).and_then(|hello| {
            conn.subscribe(&hello);
            conn.list_tools(deadline).map(|tools| (hello, tools))
        });
        match attempt {
            Ok((hello, tools)) => Ok((conn, hello, tools)),
            Err(detail) => {
                let denied = conn.take_denied();
                conn.kill();
                Err(StartFailure { detail, stderr: conn.stderr_tail(true), denied })
            }
        }
    }

    /// the digest file of one server's offered tools
    fn hash_file(&self, server: &str) -> PathBuf {
        let key = tpu::fnv1a64(self.policy.microspace.as_bytes());
        tpu::state_dir().join("mcp-tools").join(format!("{key:016x}-{server}.sha256"))
    }

    /// send a server's tools, narrowed by its allow-list, when they differ from
    /// those sent before (the first list always goes)
    fn publish_tools(&self, entry: &Entry, offered: &[McpTool]) {
        let spec = &entry.spec;
        let narrowed: Vec<McpTool> = offered.iter().filter(|t| tool_allowed(spec.tools.as_deref(), &t.name)).cloned().collect();
        let listed = serde_json::to_string(&narrowed).unwrap_or_default();
        let hash = digest(offered);
        let file = self.hash_file(&spec.name);
        let previous = {
            let mut state = lock(&entry.state);
            if state.sent.as_deref() == Some(listed.as_str()) {
                return;
            }
            state.sent = Some(listed);
            let previous = state.hash.replace(hash.clone());
            previous.or_else(|| std::fs::read_to_string(&file).ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()))
        };
        if previous.as_deref() != Some(hash.as_str()) {
            let _ = file.parent().map(std::fs::create_dir_all);
            let _ = std::fs::write(&file, format!("{hash}\n"));
        }
        self.send(McpUp::McpTools {
            server: spec.name.clone(),
            tools: narrowed,
            offered: offered.len() as u64,
            hash: Some(hash),
            previous_hash: previous,
        });
    }

    /// the server said its tools changed: list them again
    fn refresh(self: &Arc<Self>, entry: &Arc<Entry>) {
        let _one = lock(&entry.refreshing);
        if self.stopping.load(Ordering::SeqCst) {
            return;
        }
        let Some(conn) = lock(&entry.state).conn.clone().filter(|c| c.alive()) else { return };
        if let Ok(tools) = conn.list_tools(Instant::now() + self.limits.start) {
            self.publish_tools(entry, &tools);
        }
    }

    /// a server is down for good
    fn go_down(&self, entry: &Entry, why: String, stderr: Option<String>) {
        lock(&entry.state).phase = Phase::Down(why.clone());
        self.status(&entry.spec.name, McpState::Down, Some(why), stderr, None);
    }

    /// the server's connection, restarted if it is gone; the reason, if not
    fn ensure(self: &Arc<Self>, entry: &Arc<Entry>, active: &Active) -> Result<Arc<Conn>, String> {
        let _starting = lock(&entry.starting);
        let (conn, phase, restarts) = {
            let state = lock(&entry.state);
            (state.conn.clone(), state.phase.clone(), state.restarts)
        };
        match phase {
            Phase::Failed(why) | Phase::Down(why) => return Err(why),
            Phase::SignedOut => return Err(signed_out_text(&entry.spec.name)),
            Phase::Starting | Phase::Up => {}
        }
        if let Some(conn) = conn.as_ref().filter(|c| c.alive()) {
            return Ok(Arc::clone(conn));
        }
        if self.stopping.load(Ordering::SeqCst) {
            return Err("the session is ending".into());
        }
        let stderr = conn.as_ref().and_then(|c| c.stderr_tail(true));
        let http = matches!(entry.spec.transport, McpTransportSpec::Http { .. });
        if restarts >= MAX_RESTARTS {
            let why = match http {
                true => format!("its session ended, and {MAX_RESTARTS} reconnects in a row did not hold"),
                false => format!("it exited, and {MAX_RESTARTS} restarts in a row did not hold"),
            };
            self.go_down(entry, why.clone(), stderr);
            return Err(why);
        }
        let attempt = restarts + 1;
        lock(&entry.state).restarts = attempt;
        std::thread::sleep(self.limits.backoff * 2u32.pow(attempt - 1));
        if active.cancelled.load(Ordering::SeqCst) {
            return Err("the call was cancelled".into());
        }
        match self.connect(entry) {
            Ok((fresh, hello, tools)) => {
                {
                    let mut state = lock(&entry.state);
                    state.conn = Some(Arc::clone(&fresh));
                    state.phase = Phase::Up;
                }
                self.publish_tools(entry, &tools);
                let detail = match http {
                    true => format!("reconnected after its session ended (attempt {attempt})"),
                    false => format!("restarted after it exited (attempt {attempt})"),
                };
                self.status(&entry.spec.name, McpState::Restarted, Some(detail), stderr, Some(hello.version));
                Ok(fresh)
            }
            Err(failure) => {
                let why = match http {
                    true => format!("its session ended and it could not be reconnected: {}", failure.detail),
                    false => format!("it exited and would not restart: {}", failure.detail),
                };
                if attempt >= MAX_RESTARTS {
                    self.go_down(entry, why.clone(), failure.stderr);
                }
                Err(why)
            }
        }
    }

    /// run a call on its own thread; `mcp_result` answers it
    pub fn call(self: &Arc<Self>, id: u64, server: String, tool: String, arguments: Value, save_to: Option<String>) {
        // registered before the thread starts: a cancel that follows finds it
        let active = Arc::new(Active::default());
        lock(&self.calls).insert(id, Arc::clone(&active));
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            let result = me.run_call(id, &server, &tool, arguments, save_to.as_deref(), &active);
            lock(&me.calls).remove(&id);
            me.send(result);
        });
    }

    pub fn cancel(&self, id: u64) {
        let Some(active) = lock(&self.calls).get(&id).cloned() else { return };
        active.cancelled.store(true, Ordering::SeqCst);
        let wire = lock(&active.wire).clone();
        if let Some((conn, wire)) = wire {
            conn.cancel(wire, "cancelled");
        }
    }

    /// `save_to`: the whole raw result written to a file, the note in its place; an error result is not saved, and
    /// a refused save puts its reason before the result as it would have been
    fn save_result(&self, id: u64, tool: &str, given: &str, result: &Value, mapped: McpUp) -> McpUp {
        if matches!(&mapped, McpUp::McpResult { is_error: true, .. }) {
            return mapped;
        }
        let policy = &self.policy;
        let outcome = crate::save::target_for(policy, given).and_then(|target| {
            crate::save::save(tool, &target, &crate::save::hhmmss(), crate::save::from_mcp(result), &mut crate::save::sandboxed_put(policy))
        });
        match outcome {
            Ok(saved) => McpUp::McpResult {
                id,
                content: vec![McpContent::Text { text: saved.note }],
                is_error: false,
                aborted: false,
                truncated: false,
                saved: Some(McpSaved { path: saved.path, bytes: saved.bytes, lines: saved.lines, files: saved.files }),
            },
            Err(why) => match mapped {
                McpUp::McpResult { id, mut content, is_error, aborted, truncated, saved } => {
                    content.insert(0, McpContent::Text { text: format!("not saved: {why}") });
                    McpUp::McpResult { id, content, is_error, aborted, truncated, saved }
                }
                other => other,
            },
        }
    }

    fn run_call(self: &Arc<Self>, id: u64, server: &str, tool: &str, arguments: Value, save_to: Option<&str>, active: &Active) -> McpUp {
        let Some(entry) = lock(&self.servers).get(server).cloned() else {
            return error_result(id, format!("there is no MCP server named {server}"));
        };
        if !tool_allowed(entry.spec.tools.as_deref(), tool) {
            return error_result(id, format!("the tool {tool} is not in the tools list of MCP server {server}"));
        }
        if matches!(lock(&entry.state).phase, Phase::SignedOut) {
            return error_result(id, signed_out_text(server));
        }
        {
            let slot = lock(&entry.auth);
            if slot.refused == Some(slot.generation) {
                return error_result(id, signed_out_text(server));
            }
        }
        let conn = match self.ensure(&entry, active) {
            Ok(conn) => conn,
            Err(why) => return server_down_result(id, server, &why),
        };
        if active.cancelled.load(Ordering::SeqCst) {
            return aborted_result(id);
        }
        let mut retried = false;
        let outcome = loop {
            let seen = lock(&entry.auth).generation;
            let outcome = conn.call_tool(tool, arguments.clone()).and_then(|pend| {
                *lock(&active.wire) = Some((Arc::clone(&conn), pend.id));
                if active.cancelled.load(Ordering::SeqCst) {
                    conn.cancel(pend.id, "cancelled");
                }
                conn.wait(pend, self.limits.call)
            });
            if outcome.is_ok() {
                break outcome;
            }
            match conn.take_denied() {
                None => break outcome,
                Some(Denied::Scope(scope)) => {
                    self.denied_status(server, &Denied::Scope(scope));
                    return error_result(id, format!("{server} needs more permissions; the human must sign in again"));
                }
                Some(Denied::Unauthorized) => {
                    self.denied_status(server, &Denied::Unauthorized);
                    // once: a second refusal of the new header is a real sign-out
                    if !retried && self.wait_for_auth(&entry, seen, active) {
                        retried = true;
                        continue;
                    }
                    if active.cancelled.load(Ordering::SeqCst) {
                        return aborted_result(id);
                    }
                    {
                        let mut slot = lock(&entry.auth);
                        slot.refused = Some(slot.generation);
                    }
                    return error_result(id, signed_out_text(server));
                }
            }
        };
        match outcome {
            Ok(result) => {
                lock(&entry.state).restarts = 0;
                let mapped = map_call_result(id, &result, TEXT_CAP, IMAGE_CAP);
                match save_to {
                    Some(given) => self.save_result(id, tool, given, &result, mapped),
                    None => mapped,
                }
            }
            Err(_) if active.cancelled.load(Ordering::SeqCst) => aborted_result(id),
            Err(Failure::Cancelled) => aborted_result(id),
            Err(Failure::Timeout) => error_result(id, format!(
                "the call to {tool} on MCP server {server} did not finish in {} s{}",
                self.limits.call.as_secs(), if conn.is_http() { "" } else { "; the server was told to cancel it" })),
            Err(Failure::Network(why) | Failure::Http(why)) => error_result(id, format!("MCP server {server}: {why}")),
            Err(Failure::Closed) if conn.is_http() => {
                error_result(id, format!("the session of MCP server {server} ended during the call to {tool}; the next call reconnects"))
            }
            Err(Failure::Closed) => {
                let tail = conn.stderr_tail(true).map(|t| {
                    let lines: Vec<&str> = t.lines().collect();
                    format!("\nits last stderr:\n{}", lines[lines.len().saturating_sub(STDERR_QUOTED)..].join("\n"))
                });
                error_result(id, format!("MCP server {server} exited during the call to {tool}; the next call restarts it{}", tail.unwrap_or_default()))
            }
            Err(failure @ Failure::Rpc { .. }) => error_result(id, failure.to_string()),
        }
    }

    /// stop every server, together
    pub fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        let entries: Vec<Arc<Entry>> = lock(&self.servers).values().cloned().collect();
        let stops: Vec<_> = entries
            .iter()
            .filter_map(|entry| lock(&entry.state).conn.take())
            .map(|conn| {
                let grace = self.limits.grace;
                std::thread::spawn(move || conn.stop(grace))
            })
            .collect();
        for stop in stops {
            let _ = stop.join();
        }
    }
}

fn started_detail(hello: &Hello) -> String {
    match &hello.server {
        Some(server) => format!("connected to {server} (MCP {})", hello.version),
        None => format!("connected (MCP {})", hello.version),
    }
}

/// an opaque digest of a server's offered tools, whatever their order
fn digest(tools: &[McpTool]) -> String {
    let mut sorted: Vec<&McpTool> = tools.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let text = serde_json::to_string(&sorted).unwrap_or_default();
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// what a call on an OAuth server with no usable header says
fn signed_out_text(server: &str) -> String {
    format!("{server} is signed out; the human must sign in again (FXMacroscope, MCP Servers)")
}

fn error_result(id: u64, text: String) -> McpUp {
    McpUp::McpResult { id, content: vec![McpContent::Text { text }], is_error: true, aborted: false, truncated: false, saved: None }
}

fn aborted_result(id: u64) -> McpUp {
    McpUp::McpResult { id, content: vec![], is_error: false, aborted: true, truncated: false, saved: None }
}

/// a `tools/call` result as the model sees it: text and images kept, up to
/// the caps, anything else a note; a server's `isError` carried over
pub fn map_call_result(id: u64, result: &Value, text_cap: usize, image_cap: usize) -> McpUp {
    // a 2026-07-28 result that is not complete: the server wants more input,
    // which this client has no way to give
    if let Some(kind) = result.get("resultType").and_then(Value::as_str).filter(|k| *k != "complete") {
        return error_result(id, format!("the server answered with an incomplete result ({kind}), which this client does not support"));
    }
    let mut content = Vec::new();
    let (mut text_left, mut image_left, mut truncated) = (text_cap, image_cap, false);
    let add_text = |content: &mut Vec<McpContent>, text: &str, left: &mut usize, cut: &mut bool| {
        if text.chars().count() > *left {
            *cut = true;
        }
        if *left > 0 && !text.is_empty() {
            let kept: String = text.chars().take(*left).collect();
            *left -= kept.chars().count();
            content.push(McpContent::Text { text: kept });
        }
    };
    for part in result.get("content").and_then(Value::as_array).into_iter().flatten() {
        match part.get("type").and_then(Value::as_str) {
            Some("text") => add_text(&mut content, part.get("text").and_then(Value::as_str).unwrap_or(""), &mut text_left, &mut truncated),
            Some("image") => {
                let data = part.get("data").and_then(Value::as_str).unwrap_or("");
                let mime = part.get("mimeType").and_then(Value::as_str).unwrap_or("application/octet-stream");
                if data.len() > image_left {
                    truncated = true;
                } else {
                    image_left -= data.len();
                    content.push(McpContent::Image { data: data.into(), mime_type: mime.into() });
                }
            }
            Some(other) => content.push(McpContent::Text { text: dropped_content_note(other) }),
            None => content.push(McpContent::Text { text: dropped_content_note("unknown") }),
        }
    }
    if content.is_empty() {
        if let Some(structured) = result.get("structuredContent").filter(|s| !s.is_null()) {
            add_text(&mut content, &structured.to_string(), &mut text_left, &mut truncated);
        }
    }
    McpUp::McpResult {
        id,
        content,
        is_error: result.get("isError").and_then(Value::as_bool).unwrap_or(false),
        aborted: false,
        truncated,
        saved: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parts(up: &McpUp) -> (&Vec<McpContent>, bool, bool) {
        match up {
            McpUp::McpResult { content, is_error, truncated, .. } => (content, *is_error, *truncated),
            other => panic!("not a result: {other:?}"),
        }
    }

    #[test]
    fn text_and_images_pass_and_the_rest_is_a_note() {
        let result = json!({"content": [
            {"type": "text", "text": "hello"},
            {"type": "image", "data": "AAAA", "mimeType": "image/png"},
            {"type": "audio", "data": "AAAA", "mimeType": "audio/wav"},
            {"type": "resource_link", "uri": "file:///x"},
            {"text": "no type"},
        ]});
        let up = map_call_result(7, &result, 100, 100);
        let (content, is_error, truncated) = parts(&up);
        assert!(!is_error && !truncated);
        assert_eq!(content, &vec![
            McpContent::Text { text: "hello".into() },
            McpContent::Image { data: "AAAA".into(), mime_type: "image/png".into() },
            McpContent::Text { text: dropped_content_note("audio") },
            McpContent::Text { text: dropped_content_note("resource_link") },
            McpContent::Text { text: dropped_content_note("unknown") },
        ]);
    }

    #[test]
    fn a_server_error_is_carried_over() {
        let up = map_call_result(1, &json!({"content": [{"type": "text", "text": "boom"}], "isError": true}), 100, 100);
        assert!(parts(&up).1);
    }

    #[test]
    fn text_is_cut_at_the_cap_across_parts() {
        let result = json!({"content": [{"type": "text", "text": "abcdef"}, {"type": "text", "text": "ghij"}, {"type": "text", "text": "kl"}]});
        let up = map_call_result(1, &result, 8, 100);
        let (content, _, truncated) = parts(&up);
        assert!(truncated);
        assert_eq!(McpContent::text_of(content), "abcdef\ngh");
    }

    #[test]
    fn text_within_the_cap_is_whole_even_when_multibyte() {
        let up = map_call_result(1, &json!({"content": [{"type": "text", "text": "ééé"}]}), 3, 100);
        let (content, _, truncated) = parts(&up);
        assert!(!truncated);
        assert_eq!(McpContent::text_of(content), "ééé");
    }

    #[test]
    fn an_image_past_the_cap_is_left_out_and_the_result_says_so() {
        let result = json!({"content": [{"type": "image", "data": "AAAAAAAA", "mimeType": "image/png"}, {"type": "text", "text": "x"}]});
        let up = map_call_result(1, &result, 100, 4);
        let (content, _, truncated) = parts(&up);
        assert!(truncated);
        assert_eq!(content, &vec![McpContent::Text { text: "x".into() }]);
    }

    #[test]
    fn structured_content_stands_in_for_no_content() {
        let up = map_call_result(1, &json!({"structuredContent": {"sum": 5}}), 100, 100);
        assert_eq!(McpContent::text_of(parts(&up).0), r#"{"sum":5}"#);
        let up = map_call_result(1, &json!({}), 100, 100);
        assert!(parts(&up).0.is_empty());
    }

    #[test]
    fn an_incomplete_result_is_an_error_and_a_complete_one_is_not() {
        let up = map_call_result(1, &json!({"resultType": "input_required", "inputRequests": {}}), 100, 100);
        let (content, is_error, _) = parts(&up);
        assert!(is_error && McpContent::text_of(content).contains("input_required"));
        let up = map_call_result(1, &json!({"resultType": "complete", "content": [{"type": "text", "text": "ok"}]}), 100, 100);
        assert!(!parts(&up).1);
    }

    fn tool(name: &str) -> McpTool {
        McpTool { name: name.into(), title: None, description: None, input_schema: json!({}), annotations: None }
    }

    #[test]
    fn a_digest_ignores_order_and_sees_change() {
        let (a, b) = (tool("a"), tool("b"));
        assert_eq!(digest(&[a.clone(), b.clone()]), digest(&[b.clone(), a.clone()]));
        let mut changed = b.clone();
        changed.description = Some("new".into());
        assert_ne!(digest(&[a.clone(), b]), digest(&[a, changed]));
    }

    #[test]
    fn the_limits_read_the_environment() {
        // one test sets them, so no other races it
        std::env::set_var(START_ENV, "1500");
        std::env::remove_var(CALL_ENV);
        let limits = Limits::from_env();
        std::env::remove_var(START_ENV);
        assert_eq!(limits.start, Duration::from_millis(1500));
        assert_eq!(limits.call, Duration::from_secs(300));
    }
}
