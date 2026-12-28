//! The long-lived toolbox: one per session, spawned by the harness.
//!
//! `fx-microtoolbox --serve --socket PATH <policy params>`, with the session
//! token in MICA_TOOLBOX_TOKEN. The session proxy is not its business: the
//! harness runs it (`fx-microproxy`, a sibling process) and passes its ports
//! as `--proxy-port` (sandboxed children's route) and `--open-proxy-port`
//! (unsandboxed children's). Two faces:
//!
//! - **control** on stdio, with the harness (JSONL, one object per line).
//!   The harness owns tools' human side --- banners, gates, credentials ---
//!   so every MCP call is forwarded to it, and it answers with the result.
//!   Its executor requests come back here: the toolbox still spawns every
//!   tool process, sandboxed or not.
//! - **MCP** on a Unix socket, for the core (directly, or through
//!   fx-nanomcp). A connection's first line must be `{"token": ...}`, at
//!   most `HELLO_LIMIT` bytes; the token is compared in constant time. A
//!   refused hello is hung up on with no JSON-RPC error (nothing goes on the
//!   wire before auth), and its reason goes to the harness as a `log` line
//!   (fx-microharness writes it to its own log, miha's: the toolbox has no
//!   log of the conversation).
//!
//! ```text
//! toolbox -> harness   {"type": "ready", "protocol": 12}
//!                      {"type": "list_tools", "id": N}
//!                      {"type": "call", "id": N, "tool": T, "args": {...}, "call_id": C}
//!                      {"type": "cancel", "id": N}
//!                      {"type": "exec_output", "id": E, "stream": "stdout", "text": "...", "dropped": B}
//!                      {"type": "exec_result", "id": E, "response": {...runner reply...}}
//!                      {"type": "log", "message": "..."}   lands in miha's log
//!                      {"type": "mcp_tools", "server": S, "tools": [...], "offered": N, "hash": H, "previous_hash": P}
//!                      {"type": "mcp_status", "server": S, "state": "started"|"failed"|"restarted"|"down", "detail": D, "stderr": E, "spec": V}
//!                      {"type": "mcp_result", "id": M, "content": [...], "is_error": false, "aborted": false, "truncated": false}
//! harness -> toolbox   {"type": "tools", "id": N, "tools": [...MCP tool definitions...]}
//!                      {"type": "tools", "tools": [...]}   unasked: the manifest changed
//!                      {"type": "result", "id": N, "content": [...MCP content...], "attachments": [names],
//!                       "is_error": false}
//!                      {"type": "exec", "id": E, "request": {...runner request...}, "stream": true, "call": N,
//!                       "home": "/abs/path", "agent": "NAME"}
//!                      {"type": "exec_cancel", "id": E}
//!                      {"type": "shells_identity", "agent": A, "home": H, "tmp": T, "package": "/abs/agent.agent", "agent_shells": true}   at start, and again on a rename or a move: the agent's identity (for every later shell command) and package, and whether `run-shell`, `shell-wait` and `shell-interrupt` run on its own shells (holder.rs)
//!                      {"type": "busy_shells", "id": S}   which shells run a command: answered by `busy_shells` (below)
//! toolbox -> harness   {"type": "busy_shells", "id": S, "shells": [{"shell": "1", "label": L, "command": C, "resume": true}]}
//!                      {"type": "shells_resumed", "shells": [{"label": L, "command": C}]}   the shells of `shells.json`, rerun at start
//!                      {"type": "mcp_servers", "servers": [...]}   once: the external MCP servers to start (mcp.rs)
//!                      {"type": "mcp_call", "id": M, "server": S, "tool": T, "arguments": {...}, "call": N}
//!                      {"type": "mcp_cancel", "id": M}
//!                      {"type": "mcp_auth", "server": S, "authorization": "..."|null}   an OAuth server's header (a secret)
//!                      {"type": "file_moved", "from": P, "to": Q}   a file session's file, moved elsewhere
//!                      {"type": "ask", "call_id": C, "kind": K, "body": {...}}   protocol 12: a tool's ask, from fd 3 (ask.rs)
//! harness -> toolbox   {"type": "answer", "call_id": C, "ok": true, "body": ...}   protocol 12: the answer to an ask
//!                      {"type": "commands", "commands": [...]}   protocol 12: the command table the tools may ask for
//! ```
//!
//! A file session's toolbox (`--file PATH`, file_mode.rs) keeps the files its
//! conversation may write: its own and those it made. Each exec's runner gets
//! them as they are now (`--file`, `--file-made`); a runner's reply that
//! carries `file_mode` (a primitive made or moved a file) replaces them, and
//! its `file_moved` (its own file, renamed) goes on to the harness in the
//! reply. The harness's `file_moved` is a move from elsewhere (a rename it
//! followed, a relink): the file, or one it made, is at `to` from then on.
//!
//! An `exec` with `"stream": true` runs its runner on protocol 2 with
//! `stream`, and relays each `output` frame as an `exec_output` (`dropped`
//! only when the runner dropped some), all before its `exec_result`: display
//! only, the reply is unchanged. Its optional `call` names the forwarded
//! `call` it serves, so that call's progress heartbeat can quote its output.
//!
//! An `exec`'s optional `home` (an absolute path) and `agent` are the runner's
//! `MICA_HOME` and `MICA_AGENT` for that call, ahead of the environment the
//! toolbox was spawned with, which the harness reads once and which lags a
//! `/home` or an agent switch (`exec_identity`). Absent, empty, or a `home`
//! that is not absolute, the spawn environment shows through as before.
//!
//! A `tools/call` that carries `_meta.progressToken` gets
//! `notifications/progress` while it waits, as a heartbeat: one every
//! `PROGRESS_EVERY` (`MICA_TEST_TOOLBOX_PROGRESS_MS` overrides it, for tests),
//! its `message` the last line of output, if any. Never in the last
//! `PROGRESS_QUIET` before the result: a result that comes sooner waits.
//!
//! The MCP side declares `tools.listChanged`. Every `tools` list the harness
//! sends --- an answer, or unasked (no `id`) --- is compared byte for byte
//! with the one before it; on a real change each initialized client (but the
//! one the answer went to) gets `notifications/tools/list_changed`, and its
//! next `tools/list` fetches the new list from the harness as usual. Only a
//! real change: a client's tool cache sits ahead of its system prompt.
//!
//! Tool search: each tool's `_meta` goes to the client as the harness sent it
//! (unknown keys included). A client whose `initialize` `clientInfo.name`
//! holds "claude" (Claude Code, which defers the tools that lack
//! `_meta["anthropic/alwaysLoad"]`) gets that key set to `true` on every tool
//! without `mica/defer`, and on no other, and `anthropic/maxResultSizeChars` set
//! to 200,000 on every tool, deferred ones too, so the instruction set the harness
//! re-sends on a result is not dropped as too long; any other client's list is the
//! harness's bytes. The `initialize` result's `instructions` is the
//! catalogue: one `name: when` line per deferred tool of the last list the
//! harness sent, in list order, and no `instructions` key when none is
//! deferred, so a session without tool search answers `initialize` as it
//! always did. An `initialize` that comes before any list was recorded asks
//! the harness for one first (a `list_tools`, answered by an ordinary `tools`
//! line, recorded like any other) and waits up to `INIT_LIST_WAIT` for it;
//! no answer in time is no catalogue, not a failed `initialize`.
//!
//! Each `exec` runs in its own one-shot runner, a child of this process
//! (`fx-microtoolbox <policy params>`, the request on its stdin, the reply on
//! its stdout), and its `exec_cancel` is a SIGTERM to exactly that child: the
//! runner's abort path kills its tool's process group and exits. So execs
//! that overlap can neither cancel each other nor swallow each other's
//! cancel, which a process-wide abort flag could not promise.
//!
//! EOF on stdin is the shutdown: a harness that dies takes the toolbox with it.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use microprotocol as tp;
use microprotocol_util as tpu;
use microprotocol_util::pyfmt::dumps;
use serde_json::{json, Value};

use crate::file_mode::{self, FileMode};
use crate::holder::Holder;
use crate::mcp::{self, Manager};
use crate::session::SessionPolicy;
use crate::stream::STREAM_PROTOCOL;

/// the control protocol's version (12: the tools that ask the harness: the ask channel on fd 3, `answer` and
/// `commands` come down, the agent, pacing, human, macro-line and command tools run here; the number is
/// microprotocol's `TOOLBOX_TOOLS_PROTOCOL`. 11: the agent's own shells: `shells_identity`, `busy_shells` and
/// `shells_resumed`, and `run-shell`, `shell-wait` and `shell-interrupt` execs held by the toolbox; the number
/// is microprotocol's `TOOLBOX_SHELLS_PROTOCOL`. 2: the proxy left; no ports, no `net`.
/// 3: run-shell starts in an exec request's `cwd` and reports its final
/// directory. 4: the built-in tools anchor a relative `path` at it too. 5: an
/// unasked `tools` list is taken, and a changed list is announced to the MCP
/// clients. 6: a curated script's credentials come in the request's own
/// `injected` field and go on its stdin --- a harness reads the number to learn
/// which of these its toolbox honours. 7: an exec may ask for `stream`, and
/// its output comes as `exec_output`. 8: a file session's toolbox, `--file`:
/// an exec's reply may carry `file_mode` and `file_moved`, and the harness's
/// `file_moved` moves its file. 9: external MCP servers: `mcp_servers`,
/// `mcp_call` and `mcp_cancel` come down, `mcp_tools`, `mcp_status` and
/// `mcp_result` go up; the number is microprotocol's `TOOLBOX_MCP_PROTOCOL`)
pub const CONTROL_PROTOCOL: i64 = tp::tool_ask::TOOLBOX_TOOLS_PROTOCOL;
/// a waiting call's heartbeat interval: inside Claude Code's 30-minute idle
/// timeout for a stdio server, with room to spare
const PROGRESS_EVERY: Duration = Duration::from_secs(30);
/// overrides `PROGRESS_EVERY`, in milliseconds (tests)
const PROGRESS_ENV: &str = "MICA_TEST_TOOLBOX_PROGRESS_MS";
/// no heartbeat this close before a result: Claude Code has been seen to
/// reject a progress notification written just before the result (stdio)
const PROGRESS_QUIET: Duration = Duration::from_secs(1);
/// the longest heartbeat message, in characters
const PROGRESS_LINE: usize = 200;
/// the MCP revision answered when the client asks for one we don't know
const MCP_VERSION: &str = "2025-06-18";
/// the longest token line read, newline included: room for any real token,
/// and no unbounded read before auth
const HELLO_LIMIT: usize = 4096;

/// where one forwarded MCP request's answer goes
struct Pending {
    conn: Arc<Mutex<UnixStream>>,
    conn_id: u64,
    mcp_id: Value,
    /// the heartbeat, when the client sent a progress token
    progress: Option<Progress>,
    /// the core's id for the call (a `tools/call`'s `_meta`), which the runner of its `exec` is told
    /// (`report::CALL_ID_ENV`) so a curated script's audit entry carries it
    call_id: Option<String>,
}

/// one waiting call's heartbeat
struct Progress {
    token: Value,
    /// heartbeats sent
    count: u64,
    /// the call's arrival, or its last heartbeat
    since: Instant,
    /// when the last heartbeat went
    sent: Option<Instant>,
    /// the last line of its output, for the message
    line: String,
}

/// one exec's runner: the child until it is reaped, and whether it was cancelled
#[derive(Default)]
struct Exec {
    /// a `run-shell` on the agent's own shells: no runner child, and a cancel answers it at once
    held: bool,
    /// the tool of a held exec, for its refusals (none: `run-shell`)
    tool: Option<&'static str>,
    /// a `run-shell` with `resume`: its shell is dropped from `shells.json` if the command ends inside the call
    resume: bool,
    child: Option<Child>,
    cancelled: bool,
}

struct Server {
    /// the policy params, passed on to each exec's runner as they came (but
    /// a file session's files: `file_mode`)
    policy_argv: Vec<String>,
    /// the session's policy, parsed: the sandbox the MCP servers run in
    policy: SessionPolicy,
    /// a file session's files, as they are now
    file_mode: Mutex<Option<FileMode>>,
    /// the files this session has read or made, for a sha error's note
    reads: crate::reads::Reads,
    token: String,
    /// the execs in flight, by the harness's id
    execs: Mutex<HashMap<u64, Exec>>,
    /// the control channel up to the harness: stdout ([`Server::new`]'s caller, `main`); a test reads its own
    out: Mutex<Box<dyn Write + Send>>,
    /// the program each runner and shell process runs: none, the toolbox itself; a test gives a fake one
    exe: Option<std::path::PathBuf>,
    pending: Mutex<HashMap<u64, Pending>>,
    next_id: Mutex<u64>,
    /// the initialized MCP clients, by connection: who hears of a list change
    clients: Mutex<HashMap<u64, Arc<Mutex<UnixStream>>>>,
    /// the connections whose client is Claude Code: their lists carry `anthropic/alwaysLoad` and `anthropic/maxResultSizeChars`
    claude: Mutex<HashSet<u64>>,
    /// the `initialize`s waiting for the harness's first list, by the id of their `list_tools`
    list_waits: Mutex<HashMap<u64, mpsc::Sender<()>>>,
    /// the last tool list the harness sent, serialized
    listed: Mutex<Option<String>>,
    /// the external MCP servers' connections, made when the first `mcp_servers` comes
    mcp: OnceLock<Arc<Manager>>,
    /// the agent's own shells, made on the first `run-shell` that uses them
    holder: OnceLock<Arc<Holder>>,
    /// the harness said `run-shell` runs on the agent's own shells
    agent_shells: std::sync::atomic::AtomicBool,
    /// the agent's package, where `shells.json` and `stopped.json` live
    package: Mutex<Option<std::path::PathBuf>>,
    /// a note for the result of an exec whose `resume` could not be kept, by the exec's id
    resume_notes: Mutex<HashMap<u64, String>>,
    /// `shells.json` was rerun (once per toolbox)
    reopened: std::sync::atomic::AtomicBool,
    /// the link to maha, made from `MICA_SHELLS_FD` at start (its reset frame goes at once); the holder gets it
    link: Option<crate::link::Link>,
    /// the ask channels of the calls in flight (`ask.rs`)
    asks: crate::ask::Asks,
    /// the slash commands the harness offers as tools (`commands`): which tools may ask
    commands: Mutex<Vec<tp::tool_ask::CommandEntry>>,
}

/// record a tool list; true when it differs from the one recorded before it
/// (the first list is no change: whoever wanted one has just fetched it)
fn note_tools(listed: &mut Option<String>, tools: &Value) -> bool {
    if !tools.is_array() {
        return false;
    }
    let text = dumps(tools);
    let changed = listed.as_ref().is_some_and(|last| *last != text);
    *listed = Some(text);
    changed
}

/// how long an `initialize` waits for the harness's first tool list, to build the catalogue
const INIT_LIST_WAIT: Duration = Duration::from_secs(5);

/// the `_meta` key Claude Code reads to load a tool up front, not defer it
const ALWAYS_LOAD: &str = "anthropic/alwaysLoad";

/// the `_meta` key Claude Code reads for the most characters a tool result may hold (its "MCP output limits and warnings"); without it a result over its default cap is dropped, and the instruction set the harness re-sends on a result with it
const MAX_RESULT_SIZE_CHARS: &str = "anthropic/maxResultSizeChars";

/// the limit mito asks Claude Code to accept on every tool (the human's yes, 2026-12-16 15:39+08:00)
const MAX_RESULT_CHARS: u64 = 200_000;

/// is this `clientInfo.name` Claude Code's?
fn is_claude(client_name: &str) -> bool {
    client_name.to_ascii_lowercase().contains("claude")
}

/// the tools that get no `direct_output` option: they only change something or ask something, so their
/// result is not output for the human to read
const NO_DIRECT_OUTPUT: &[&str] = &[
    "edit-file", "write-file", "mail-send", "mail-reply", "git-commit", "ask-human", "ask-yes-no", "start-agent", "schedule-prompt",
    "read-binary", "set-progress", "end-agent", "cancel-prompt", "reminder-set", "reminder-cancel",
    "mail-check", "mail-archive", "mail-keep", "git-push", "git-switch",
];

const DIRECT_OUTPUT: &str = "direct_output";

const DIRECT_OUTPUT_DESCRIPTION: &str = "true: the output goes straight to the human; you get a copy next turn.";

/// did `with_direct_output` give this tool the option? Not when it is left off, nor when the tool has a
/// `direct_output` of its own (in the last list; a tool not in it counts as given the option unless left off)
fn takes_direct_output(listed: Option<&str>, name: &str) -> bool {
    if NO_DIRECT_OUTPUT.contains(&name) {
        return false;
    }
    let tools: Option<Value> = listed.and_then(|l| serde_json::from_str(l).ok());
    let own = tools.as_ref().and_then(Value::as_array).into_iter().flatten()
        .find(|t| t["name"].as_str() == Some(name))
        .is_some_and(|t| t["inputSchema"]["properties"].get(DIRECT_OUTPUT).is_some());
    !own
}

/// take `direct_output` off a call's arguments, for a tool that got the option (`takes`); the arguments of any
/// other tool are untouched. An error text when the value is not a boolean, or comes with `save_to`
fn take_direct_output(args: &mut Value, takes: bool) -> Result<bool, String> {
    if !takes {
        return Ok(false);
    }
    let Some(value) = args.as_object_mut().and_then(|a| a.remove(DIRECT_OUTPUT)) else { return Ok(false) };
    let Some(direct) = value.as_bool() else {
        return Err("error: direct_output must be true or false".into());
    };
    if direct && args.get("save_to").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
        return Err("error: direct_output and save_to cannot be used together: save_to writes the result to a file, \
                    direct_output sends it to the transcript; use one".into());
    }
    Ok(direct)
}

/// a tool list with the optional boolean `direct_output` on each tool's schema, but the left-off tools and any
/// tool that has a `direct_output` of its own (its meaning stays); everything else as it was
fn with_direct_output(tools: &Value) -> Value {
    let mut tools = tools.clone();
    for tool in tools.as_array_mut().into_iter().flatten() {
        let Some(map) = tool.as_object_mut() else { continue };
        if map.get("name").and_then(Value::as_str).is_some_and(|n| NO_DIRECT_OUTPUT.contains(&n)) {
            continue;
        }
        let schema = map.entry("inputSchema").or_insert_with(|| json!({"type": "object"}));
        let Some(schema) = schema.as_object_mut() else { continue };
        let Some(properties) = schema.entry("properties").or_insert_with(|| json!({})).as_object_mut() else { continue };
        properties.entry(DIRECT_OUTPUT).or_insert_with(|| json!({"type": "boolean", "description": DIRECT_OUTPUT_DESCRIPTION}));
    }
    tools
}

/// a tool list for Claude Code: `anthropic/maxResultSizeChars` on every tool, and
/// `anthropic/alwaysLoad` on each tool that is not deferred (a `_meta` that is not an
/// object is left alone); everything else as it was
fn for_claude(tools: &Value) -> Value {
    let mut tools = tools.clone();
    for tool in tools.as_array_mut().into_iter().flatten() {
        let deferred = tp::mcp::search_meta_of(tool).0;
        let Some(map) = tool.as_object_mut() else { continue };
        if let Some(meta) = map.entry("_meta").or_insert_with(|| json!({})).as_object_mut() {
            if !deferred {
                meta.insert(ALWAYS_LOAD.into(), Value::Bool(true));
            }
            meta.insert(MAX_RESULT_SIZE_CHARS.into(), json!(MAX_RESULT_CHARS));
        }
    }
    tools
}

/// the catalogue: a `name: when` line (just `name` without a when) for each deferred
/// tool of the recorded list, in its order; None when nothing is deferred
fn catalogue(listed: Option<&str>) -> Option<String> {
    let tools: Value = serde_json::from_str(listed?).ok()?;
    let lines: Vec<String> = tools.as_array()?.iter().filter_map(|tool| {
        let (defer, when) = tp::mcp::search_meta_of(tool);
        let name = tool["name"].as_str()?;
        defer.then(|| if when.is_empty() { name.to_string() } else { format!("{name}: {when}") })
    }).collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

impl Server {
    /// a server for the policy params `rest` (parsed as `policy`), its control lines going to `out`, its
    /// children running `exe` (none: the toolbox itself) and its shells linked to maha by `link`
    fn new(rest: &[String], policy: SessionPolicy, token: String, out: Box<dyn Write + Send>, exe: Option<std::path::PathBuf>,
           link: Option<crate::link::Link>) -> Arc<Server> {
        Arc::new(Server {
            policy_argv: without_file_mode(rest),
            file_mode: Mutex::new(policy.file_mode.clone()),
            reads: crate::reads::Reads::default(),
            policy,
            token,
            execs: Mutex::new(HashMap::new()),
            out: Mutex::new(out),
            exe,
            pending: Mutex::new(HashMap::new()),
            next_id: Mutex::new(0),
            clients: Mutex::new(HashMap::new()),
            claude: Mutex::new(HashSet::new()),
            list_waits: Mutex::new(HashMap::new()),
            listed: Mutex::new(None),
            mcp: OnceLock::new(),
            holder: OnceLock::new(),
            agent_shells: std::sync::atomic::AtomicBool::new(false),
            package: Mutex::new(None),
            resume_notes: Mutex::new(HashMap::new()),
            reopened: std::sync::atomic::AtomicBool::new(false),
            link,
            asks: crate::ask::Asks::default(),
            commands: Mutex::new(Vec::new()),
        })
    }

    /// the program a child runs: the fake a test gave, or this one
    fn exe(&self) -> std::io::Result<std::path::PathBuf> {
        self.exe.clone().map_or_else(std::env::current_exe, Ok)
    }

    fn control(&self, message: &Value) {
        let mut out = self.out.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writeln!(out, "{}", dumps(message));
        let _ = out.flush();
    }

    fn next(&self) -> u64 {
        let mut id = self.next_id.lock().unwrap_or_else(|e| e.into_inner());
        *id += 1;
        *id
    }
}

fn send(conn: &Mutex<UnixStream>, message: &Value) {
    let mut stream = conn.lock().unwrap_or_else(|e| e.into_inner());
    let _ = writeln!(stream, "{}", dumps(message));
    let _ = stream.flush();
}

pub fn main(argv: &[String]) -> i32 {
    let mut socket = None;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == "--socket" {
            socket = argv.get(i + 1).cloned();
            i += 2;
        } else {
            rest.push(argv[i].clone());
            i += 1;
        }
    }
    let fail = |message: String| -> i32 {
        // the last line before the exit: the toolbox cannot start
        microprotocol_log::critical!(target: "serve", "cannot start: {message}");
        2
    };
    let Some(socket) = socket else { return fail("--serve needs --socket PATH".into()) };
    // checked here, so a bad policy fails the session's start, not each exec
    let policy = match SessionPolicy::from_argv(&rest) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let token = match std::env::var(tp::TOOLBOX_TOKEN_ENV) {
        Ok(t) if !t.is_empty() => t,
        _ => return fail(format!("{} is not set", tp::TOOLBOX_TOKEN_ENV)),
    };
    tpu::freeze_microspace(Some(&policy.microspace));
    crate::logging::move_in_old_logs();
    tracing::info!(target: "serve", "starting: {} {}, microspace {}, socket {socket}", tp::TOOLBOX_BIN, env!("CARGO_PKG_VERSION"), policy.microspace);
    let _ = std::fs::remove_file(&socket);
    let listener = match UnixListener::bind(&socket) {
        Ok(l) => l,
        Err(e) => return fail(format!("cannot listen on {socket}: {e}")),
    };
    let link = take_shells_fd().and_then(crate::link::Link::from_fd);
    // after the shells fd is taken: fd 3 stays occupied, so no spawn's own pipe lands on it
    crate::ask::reserve_ask_fd();
    let server = Server::new(&rest, policy, token, Box::new(std::io::stdout()), None, link);
    // the link down: maha's frames reach the holder (made when the first one comes, if no exec made it)
    if let Some(link) = &server.link {
        let handling = Arc::clone(&server);
        link.listen(move |down| shell_holder(&handling).on_down(down));
    }
    let accepting = Arc::clone(&server);
    std::thread::spawn(move || {
        for (n, stream) in listener.incoming().flatten().enumerate() {
            let conn_id = n as u64 + 1;
            let server = Arc::clone(&accepting);
            std::thread::spawn(move || serve_connection(server, stream, conn_id));
        }
    });
    let every = std::env::var(PROGRESS_ENV).ok().and_then(|ms| ms.parse().ok()).map(Duration::from_millis)
        .unwrap_or(PROGRESS_EVERY);
    let beating = Arc::clone(&server);
    std::thread::spawn(move || heartbeats(&beating, every));
    server.control(&json!({"type": "ready", "protocol": CONTROL_PROTOCOL}));
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if let Ok(message) = serde_json::from_str::<Value>(&line) {
            handle_control(&server, message);
        }
    }
    // a harness that died (killed, not asked) cancels nothing, so SIGTERM every runner in flight
    // before the MCP shutdown's grace: each kills its tool's group and exits while that waits
    // an exec whose runner is not spawned yet is marked too: run_runner ends a cancelled one as it spawns it
    for exec in server.execs.lock().unwrap_or_else(|e| e.into_inner()).values_mut() {
        exec.cancelled = true;
        if let Some(child) = &exec.child {
            terminate(child);
        }
    }
    // the agent's shells end with the session; the ones that were running are recorded for the next start
    if let Some(holder) = server.holder.get() {
        let stopped = holder.stop_all();
        let package = server.package.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(store) = package.and_then(|p| crate::shell_store::Store::open(&p).ok()) {
            let _ = store.set_stopped(&stopped);
        }
    }
    if let Some(mcp) = server.mcp.get() {
        mcp.shutdown();
    }
    let _ = std::fs::remove_file(&socket);
    tracing::info!(target: "serve", "stopped: the harness closed the control channel");
    0
}

/// the agent's shells, made on first use; each answer goes up the control channel as an `exec_result`
fn shell_holder(server: &Arc<Server>) -> &Arc<Holder> {
    server.holder.get_or_init(|| {
        let weak = Arc::downgrade(server);
        let sink: crate::holder::Sink = Arc::new(move |line| {
            let (Some(server), Ok(line)) = (weak.upgrade(), serde_json::from_str::<Value>(&line)) else { return };
            let id = line["call"].as_str().and_then(|c| c.strip_prefix("exec-")).and_then(|n| n.parse::<u64>().ok());
            let note = id.and_then(|id| server.resume_notes.lock().unwrap_or_else(|e| e.into_inner()).remove(&id));
            let tool = id.and_then(|id| server.execs.lock().unwrap_or_else(|e| e.into_inner()).get(&id)?.tool).unwrap_or("run-shell");
            let Some((id, response)) = crate::shell_run::answer_of(&line, note.as_deref(), tool) else { return };
            // answered once: a cancelled exec has been answered already
            let exec = server.execs.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            // a command that is over inside its call is not rerun at the next start
            let package = server.package.lock().unwrap_or_else(|e| e.into_inner()).clone();
            drop_if_ended(package.as_deref(), exec.as_ref(), &line);
            if exec.is_some() {
                server.control(&json!({"type": "exec_result", "id": id, "response": response}));
            }
        });
        let holder = Holder::with_exe(server.exe(), server.policy_argv.clone(), server.policy.microspace.clone(), sink);
        if let Some(link) = &server.link {
            holder.set_link(link.clone());
        }
        // a `resume` command that ends, whoever waits for it (or none does), is over: not rerun at the next start
        let weak = Arc::downgrade(server);
        holder.set_on_end(Arc::new(move |label| {
            let Some(server) = weak.upgrade() else { return };
            let package = server.package.lock().unwrap_or_else(|e| e.into_inner()).clone();
            forget_ended_shell(package.as_deref(), label);
        }));
        holder
    })
}

/// stop keeping the shell `label` in `shells.json`: its `resume` command ended
fn forget_ended_shell(package: Option<&std::path::Path>, label: &str) {
    let Some(store) = package.and_then(|p| crate::shell_store::Store::open(p).ok()) else { return };
    if let Ok(true) = store.forget(label) {
        crate::holder::note("forget", &format!("shell {label}: its command ended, so it is not kept to resume"));
    }
}

/// a `resume` exec's answer `line` that says its command is done: its shell is no longer kept in
/// `shells.json`, so a command that is over is not rerun at the next start. Any other exec (one without
/// `resume`, or none: a cancelled wait) leaves the records as they are
fn drop_if_ended(package: Option<&std::path::Path>, exec: Option<&Exec>, line: &Value) {
    if !exec.is_some_and(|exec| exec.resume) {
        return;
    }
    let Some(store) = package.and_then(|p| crate::shell_store::Store::open(p).ok()) else { return };
    if let Ok(true) = store.forget_ended(line) {
        crate::holder::note("forget", &format!("shell {}: its command ended inside the call", line["label"].as_str().unwrap_or("?")));
    }
}

/// the link fd, read once
static SHELLS_FD: std::sync::OnceLock<Option<i32>> = std::sync::OnceLock::new();

/// take `MICA_SHELLS_FD` from the environment (so no child inherits the name) and set close-on-exec on the fd
/// it holds (so no child inherits the fd). `main` calls it first thing, before any thread starts: removing a
/// variable is not safe while another thread reads the environment. Later calls give the same fd
pub fn take_shells_fd() -> Option<i32> {
    *SHELLS_FD.get_or_init(|| {
        let fd = std::env::var(tp::shell_link::SHELLS_FD_ENV).ok()?.trim().parse::<i32>().ok().filter(|fd| *fd > 2);
        std::env::remove_var(tp::shell_link::SHELLS_FD_ENV);
        let fd = fd?;
        // SAFETY: fcntl on an fd number is memory-safe; a bad number fails with EBADF
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return None;
        }
        Some(fd)
    })
}

/// a `shell-wait` or `shell-interrupt` exec on the agent's own shells: the answer comes through the sink
fn wait_on_holder(server: &Arc<Server>, id: u64, request: &Value, tool: &'static str) {
    let default = if tool == "shell-wait" { 60 } else { tp::shell::INTERRUPT_WAIT_SECS as i64 };
    match crate::shell_run::wait_args(request, tool, default) {
        Err(error) => {
            server.control(&json!({"type": "exec_result", "id": id, "response": {"ok": false, "error": error}}));
        }
        Ok((shell, timeout)) => {
            server.execs.lock().unwrap_or_else(|e| e.into_inner()).insert(id, Exec { held: true, tool: Some(tool), ..Exec::default() });
            let call = format!("exec-{id}");
            let holder = shell_holder(server);
            if tool == "shell-wait" {
                holder.wait(&call, &shell, timeout);
            } else {
                holder.interrupt(&call, &shell, timeout);
            }
        }
    }
}

/// the agent's identity, from `shells_identity`: for every command sent from now on. The first one with
/// `agent_shells` also reruns `shells.json` and tells MICA what came back
fn take_identity(server: &Arc<Server>, message: &Value) {
    use std::sync::atomic::Ordering;
    if let Some(package) = message["package"].as_str().filter(|p| !p.is_empty()) {
        *server.package.lock().unwrap_or_else(|e| e.into_inner()) = Some(package.into());
    }
    let on = message["agent_shells"].as_bool().unwrap_or(false);
    server.agent_shells.store(on, Ordering::SeqCst);
    if !on {
        return;
    }
    let text = |key: &str| message[key].as_str().unwrap_or("");
    let holder = shell_holder(server);
    holder.set_identity(text("agent"), text("home"), text("tmp"), text("package"));
    if server.reopened.swap(true, Ordering::SeqCst) {
        return;
    }
    let package = server.package.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(package) = package else { return };
    let mut notes = Vec::new();
    let remembered = match crate::shell_store::Store::open(&package).and_then(|store| store.resume_shells()) {
        Ok((shells, note)) => {
            notes.extend(note);
            shells
        }
        Err(e) => {
            notes.push(format!("shells.json could not be read: {e}"));
            Vec::new()
        }
    };
    let (resumed, lost) = holder.reopen(&remembered);
    notes.extend(lost);
    for note in &notes {
        crate::holder::note("resume", note);
    }
    if !resumed.is_empty() {
        if let Ok(line) = serde_json::to_value(tp::shell_link::ShellsUp::ShellsResumed { shells: resumed }) {
            server.control(&line);
        }
    }
}

/// `busy_shells`: the shells that run a command, for the agent's own restart
fn answer_busy(server: &Arc<Server>, message: &Value) {
    let id = message["id"].as_str().map(str::to_owned).unwrap_or_else(|| message["id"].to_string());
    let shells = server.holder.get().map(|holder| holder.busy()).unwrap_or_default();
    if let Ok(line) = serde_json::to_value(tp::shell_link::ShellsUp::BusyShells { id, shells }) {
        server.control(&line);
    }
}

/// a `run-shell`, `shell-wait` or `shell-interrupt` exec on the agent's own shells, when the harness asked
/// for that; true when it took the exec
fn run_on_holder(server: &Arc<Server>, id: u64, message: &Value) -> bool {
    use std::sync::atomic::Ordering;
    let request = &message["request"];
    let tool = request["tool"].as_str().and_then(|t| crate::shell_run::TOOLS.iter().find(|known| **known == t).copied());
    let Some(tool) = tool.filter(|_| server.agent_shells.load(Ordering::SeqCst)) else {
        return false;
    };
    if tool != "run-shell" {
        wait_on_holder(server, id, request, tool);
        return true;
    }
    let fail = |error: String| {
        server.control(&json!({"type": "exec_result", "id": id, "response": {"ok": false, "error": error}}));
    };
    let job = match crate::shell_run::job(request, &format!("exec-{id}")) {
        Ok(job) => job,
        Err(e) => {
            fail(e);
            return true;
        }
    };
    let (resume, command) = (job.resume, job.command.clone());
    // registered like any exec, so an `exec_cancel` finds it (it cancels the wait, not the shell)
    server.execs.lock().unwrap_or_else(|e| e.into_inner()).insert(id, Exec { held: true, resume, ..Exec::default() });
    // the shell is kept before its command is sent, so a failure's note is there when the result comes
    let keep = |started: &crate::holder::Started| {
        if !resume {
            return;
        }
        let package = server.package.lock().unwrap_or_else(|e| e.into_inner()).clone();
        // the workdir form (relative to the microspace root) survives a move of the microspace;
        // a directory outside it is kept absolute
        let cwd = match crate::holder::place(&server.policy.microspace, &started.cwd) {
            (Some(inside), _) => inside,
            (None, _) => started.cwd.clone(),
        };
        let shown = command.clone();
        let kept = match (package, started.label.clone()) {
            (Some(package), Some(label)) => crate::shell_store::Store::open(&package).and_then(|store| {
                store.keep(crate::shell_store::ResumeShell { label, cwd, command })
            }),
            (None, _) => Err("no agent package is known to keep it in".into()),
            (_, None) => Err("a resumed shell needs a label".into()),
        };
        match kept {
            Ok(()) => crate::holder::note("keep", &format!("shell {}: kept to resume, in {}: {}", started.label.as_deref().unwrap_or("?"), started.cwd, shown)),
            Err(e) => {
                server.resume_notes.lock().unwrap_or_else(|e| e.into_inner()).insert(id, format!("not kept to resume: {e}"));
            }
        }
    };
    if let Err(refused) = shell_holder(server).run(job, keep) {
        // answered once: a cancel may have answered it already
        if server.execs.lock().unwrap_or_else(|e| e.into_inner()).remove(&id).is_some() {
            let line = json!({"reason": refused.reason, "detail": refused.detail});
            server.control(&json!({"type": "exec_result", "id": id, "response": crate::shell_run::refusal(&line)}));
        }
    }
    true
}

/// an `exec_cancel` of a holder exec: its call stops waiting (the command runs on, as after a timeout)
/// and the exec is answered at once, aborted
fn cancel_held(server: &Arc<Server>, id: u64) {
    if server.execs.lock().unwrap_or_else(|e| e.into_inner()).remove(&id).is_none() {
        return;
    }
    if let Some(holder) = server.holder.get() {
        holder.abandon(&format!("exec-{id}"));
    }
    server.resume_notes.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    server.control(&json!({"type": "exec_result", "id": id, "response": {"ok": false, "aborted": true, "error": "aborted"}}));
}

/// the MCP manager, made on first use; its lines go up the control channel
fn mcp_manager(server: &Arc<Server>) -> &Arc<Manager> {
    server.mcp.get_or_init(|| {
        let weak = Arc::downgrade(server);
        let sink: mcp::Sink = Arc::new(move |up| {
            if let (Some(server), Ok(line)) = (weak.upgrade(), serde_json::to_value(&up)) {
                server.control(&line);
            }
        });
        Manager::new(server.policy.clone(), sink, mcp::Limits::from_env())
    })
}

/// one line from the harness
fn handle_control(server: &Arc<Server>, message: Value) {
    let id = message["id"].as_u64().unwrap_or(0);
    match message["type"].as_str().unwrap_or("") {
        "tools" => {
            let changed = note_tools(&mut server.listed.lock().unwrap_or_else(|e| e.into_inner()), &message["tools"]);
            // an `initialize` that asked for this list: recorded above, so it can read it now
            if let Some(waiting) = server.list_waits.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
                let _ = waiting.send(());
            }
            let answered = server.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id).map(|p| {
                let claude = server.claude.lock().unwrap_or_else(|e| e.into_inner()).contains(&p.conn_id);
                let tools = with_direct_output(&message["tools"]);
                let tools = if claude { for_claude(&tools) } else { tools };
                send(&p.conn, &json!({"jsonrpc": "2.0", "id": p.mcp_id, "result": {"tools": tools}}));
                p.conn_id
            });
            if changed {
                let clients: Vec<Arc<Mutex<UnixStream>>> = server.clients.lock().unwrap_or_else(|e| e.into_inner())
                    .iter().filter(|(conn_id, _)| Some(**conn_id) != answered).map(|(_, c)| Arc::clone(c)).collect();
                for client in clients {
                    send(&client, &json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}));
                }
            }
        }
        "result" => {
            // out of pending first: no heartbeat can follow it
            let pending = server.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            if let Some(p) = pending {
                let result = mcp_result(&message);
                let reply = json!({"jsonrpc": "2.0", "id": p.mcp_id, "result": result});
                // a heartbeat just sent: the result waits out the quiet time
                let wait = p.progress.and_then(|g| g.sent).map(|sent| PROGRESS_QUIET.saturating_sub(sent.elapsed()));
                match wait.filter(|w| !w.is_zero()) {
                    None => send(&p.conn, &reply),
                    Some(wait) => {
                        std::thread::spawn(move || {
                            std::thread::sleep(wait);
                            send(&p.conn, &reply);
                        });
                    }
                }
            }
        }
        "shells_identity" => take_identity(server, &message),
        "busy_shells" => answer_busy(server, &message),
        // the harness's answer to a built-in's ask, and the slash commands it offers as tools
        "answer" => {
            let body = message.get("body").cloned().unwrap_or(Value::Null);
            let call_id = message["call_id"].as_u64().unwrap_or(0);
            server.asks.answer(call_id, message["ok"].as_bool().unwrap_or(false), &body);
        }
        "commands" => {
            if let Ok(tp::tool_ask::ToolsDown::Commands { commands }) = serde_json::from_value(message.clone()) {
                *server.commands.lock().unwrap_or_else(|e| e.into_inner()) = commands;
            }
        }
        "exec" if run_on_holder(server, id, &message) => {}
        "exec" => {
            // registered before the thread starts: a cancel that comes before
            // the runner is spawned still finds it
            server.execs.lock().unwrap_or_else(|e| e.into_inner()).insert(id, Exec::default());
            let server = Arc::clone(server);
            let mut request = message["request"].clone();
            let stream = message["stream"].as_bool().unwrap_or(false) && request.is_object();
            if stream {
                request["protocol"] = json!(STREAM_PROTOCOL);
                request["stream"] = json!(true);
            }
            let call = message["call"].as_u64();
            let identity = exec_identity(&message);
            std::thread::spawn(move || {
                let response = execute(&server, id, &request, call, &identity);
                server.control(&json!({"type": "exec_result", "id": id, "response": response}));
            });
        }
        "file_moved" => {
            let (from, to) = (message["from"].as_str().unwrap_or(""), message["to"].as_str().unwrap_or(""));
            if let (Some(mode), false) = (server.file_mode.lock().unwrap_or_else(|e| e.into_inner()).as_mut(), to.is_empty()) {
                mode.moved(from, to);
            }
        }
        "exec_cancel" if server.execs.lock().unwrap_or_else(|e| e.into_inner()).get(&id).is_some_and(|e| e.held) => {
            cancel_held(server, id);
        }
        "exec_cancel" => {
            if let Some(exec) = server.execs.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&id) {
                exec.cancelled = true;
                if let Some(child) = &exec.child {
                    terminate(child);
                }
            }
        }
        "mcp_servers" => {
            let servers = message["servers"].as_array().cloned().unwrap_or_default();
            mcp_manager(server).start(&servers);
        }
        "mcp_call" => {
            let (name, tool) = (message["server"].as_str().unwrap_or(""), message["tool"].as_str().unwrap_or(""));
            let arguments = message.get("arguments").cloned().filter(|a| !a.is_null()).unwrap_or_else(|| json!({}));
            let save_to = message.get("save_to").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
            mcp_manager(server).call(id, name.to_string(), tool.to_string(), arguments, save_to);
        }
        "mcp_cancel" => mcp_manager(server).cancel(id),
        // the header is a secret: it goes to the manager and nowhere else
        "mcp_auth" => {
            let name = message["server"].as_str().unwrap_or("");
            mcp_manager(server).auth(name, auth_header(&message));
        }
        _ => {}
    }
}

/// the `authorization` of an `mcp_auth` line: none for null, absent, or an empty string, which sign the server out
fn auth_header(message: &Value) -> Option<String> {
    message.get("authorization").and_then(Value::as_str).filter(|h| !h.is_empty()).map(String::from)
}

/// SIGTERM a runner: its abort path kills its tool's group and exits. Called
/// with the execs lock held and the child not yet reaped, so the pid is
/// still this runner's
fn terminate(child: &Child) {
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: a plain syscall on our own unreaped child
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
}

/// one executor request, run by its own one-shot runner and answered in its
/// wire shape
fn execute(server: &Arc<Server>, id: u64, request: &Value, call: Option<u64>, identity: &[(&'static str, String)]) -> Value {
    let response = run_exec(server, id, request, call, identity);
    let exec = server.execs.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    match response {
        Some(response) => response,
        // no reply: the runner died of the cancel (or exited 143 after its abort path)
        None if exec.is_some_and(|e| e.cancelled) => json!({"ok": false, "aborted": true, "error": "aborted"}),
        None => json!({"ok": false, "error": "runner: the runner exited without a reply"}),
    }
}

/// spawn the runner, feed it the request, reap it; its reply, if it gave one.
/// Its output frames go up as they come, and the last line goes to `call`'s
/// heartbeat
fn run_exec(server: &Arc<Server>, id: u64, request: &Value, call: Option<u64>, identity: &[(&'static str, String)]) -> Option<Value> {
    let mut reply = run_runner(server, id, request, call, identity);
    if let Some(reply) = reply.as_mut() {
        server.reads.observe(&server.policy, request, reply);
    }
    // a primitive made or moved a file: the session's files now
    if let Some(now) = reply.as_ref().and_then(|r| r.get("file_mode")).and_then(FileMode::from_json) {
        if let Some(mode) = server.file_mode.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            *mode = now;
        }
    }
    reply
}

/// the policy params without a file session's files (serve passes them on
/// as they are at each exec)
fn without_file_mode(argv: &[String]) -> Vec<String> {
    let mut kept = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            file_mode::FILE_PARAM | file_mode::MADE_PARAM => i += 2,
            _ => {
                kept.push(argv[i].clone());
                i += 1;
            }
        }
    }
    kept
}

/// the agent's identity an `exec` message carries, as the runner's environment: `home` (an absolute
/// path) as `MICA_HOME` and `agent` as `MICA_AGENT` (and the old `MICA_CONVERSATION`). The agent's tmp
/// variables are not on the wire, so they keep the spawn's. Each is optional: absent, empty, or (for `home`)
/// not absolute, it is left out, and the runner keeps what the toolbox's own environment gave it. The
/// toolbox host reads that environment once, at spawn, so it lags a `/home` or an agent switch; these
/// come with every call and win over it
fn exec_identity(message: &Value) -> Vec<(&'static str, String)> {
    let field = |name: &str| message[name].as_str().filter(|v| !v.is_empty() && !v.contains('\0'));
    let mut identity = Vec::new();
    if let Some(home) = field("home").filter(|h| h.starts_with('/')) {
        identity.push((crate::shell::HOME_ENV_VAR, home.to_string()));
    }
    if let Some(agent) = field("agent") {
        identity.push((tpu::AGENT_ENV_VAR, agent.to_string()));
        // the old name, the same value, so a tool that reads it does not see the previous agent's
        identity.push((tpu::CONVERSATION_ENV_VAR, agent.to_string()));
    }
    identity
}

fn run_runner(server: &Arc<Server>, id: u64, request: &Value, call: Option<u64>, identity: &[(&'static str, String)]) -> Option<Value> {
    let mut argv = server.policy_argv.clone();
    if let Some(mode) = server.file_mode.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        argv.extend(mode.argv());
    }
    // a tool's parent is its runner, which ends with the call: the session's own pid is named, so the
    // Chrome broker can tell when the session is over (`chrome::owner_pid`)
    // the id of the call it serves is named too (a curated script's audit entry carries it); a runner
    // with no call to name gets none, whatever this process inherited
    let call_id = call.and_then(|call| server.pending.lock().unwrap_or_else(|e| e.into_inner()).get(&call)?.call_id.clone());
    // a call of a command tool runs the `harness-command` built-in, with the tool's name as its `command`
    let commands = server.commands.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let rewritten = match crate::ask::command_request(request, &commands) {
        Some(Err(why)) => return Some(json!({"ok": false, "error": why})),
        Some(Ok(rewritten)) => Some(rewritten),
        None => None,
    };
    let request = rewritten.as_ref().unwrap_or(request);
    let tool = request["tool"].as_str().unwrap_or("");
    // a tool that may ask gets the ask channel: its socket is the runner's fd 3, which the built-in inherits
    let ask_fd = call.filter(|_| crate::ask::may_ask(tool, &commands)).and_then(|call| {
        let up = Arc::clone(server);
        server.asks.open(call, move |frame| up.control(&frame)).ok()
    });
    let spawned = server.exe().and_then(|exe| {
        let mut command = Command::new(exe);
        if let Some(fd) = &ask_fd {
            use std::os::fd::AsRawFd;
            use std::os::unix::process::CommandExt;
            let theirs = fd.as_raw_fd();
            // SAFETY: between fork and exec only dup2 runs, which is async-signal-safe
            unsafe {
                command.pre_exec(move || {
                    if theirs == crate::ask::ASK_FD {
                        // already fd 3, so dup2 would do nothing and the close-on-exec flag would stay: clear it
                        let flags = libc::fcntl(theirs, libc::F_GETFD);
                        if flags < 0 || libc::fcntl(theirs, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    } else if libc::dup2(theirs, crate::ask::ASK_FD) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        command.args(&argv).args([crate::runner::OWNER_PID_FLAG, &std::process::id().to_string()]);
        // the runner logs at the toolbox's level, for the same agent (to stderr: this process logs each call for it)
        command.args(crate::logging::child_flags());
        command.envs(identity.iter().map(|(name, value)| (name, value)));
        // the package a rename moved: the one `shells_identity` last named, not the one the toolbox started with
        if let Some(package) = server.package.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            command.env(tpu::locations::MICROAGENT_CONFIG_ENV_VAR, package);
        }
        if let Some(call_id) = &call_id {
            command.args([crate::runner::CALL_ID_FLAG, call_id]);
        }
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn()
    });
    // our copy of the runner's end is not needed once it is spawned
    drop(ask_fd);
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            call.inspect(|call| server.asks.close(*call));
            return Some(json!({"ok": false, "error": format!("runner: OSError: cannot start the runner: {e}")}));
        }
    };
    let runner_pid = child.id();
    tracing::debug!(target: "serve", "worker started: runner {runner_pid} for exec {id}: {tool}");
    let stdin = child.stdin.take();
    let stdout = child.stdout.take()?;
    {
        let mut execs = server.execs.lock().unwrap_or_else(|e| e.into_inner());
        let exec = execs.entry(id).or_default();
        if exec.cancelled {
            terminate(&child);
        }
        exec.child = Some(child);
    }
    // the runner reads its stdin to EOF before it acts, so a blocking write is fine
    let relaying = Arc::clone(server);
    let reader = std::thread::spawn(move || {
        let mut reply = None;
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            match serde_json::from_str::<Value>(line.trim()) {
                Ok(frame) if frame["type"] == "output" => relay_output(&relaying, id, call, &frame),
                Ok(other) if other.is_object() => reply = Some(other),
                _ => {}
            }
        }
        reply
    });
    if let Some(mut stdin) = stdin {
        let _ = writeln!(stdin, "{}", dumps(request));
    }
    // reaped under the lock, so a cancel never signals a pid that has been reused
    loop {
        {
            let mut execs = server.execs.lock().unwrap_or_else(|e| e.into_inner());
            let exec = execs.get_mut(&id)?;
            // gone, or past asking (an error from try_wait): either way, done
            if !matches!(exec.child.as_mut().map(Child::try_wait), Some(Ok(None))) {
                exec.child = None;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let reply = reader.join().unwrap_or_default();
    call.inspect(|call| server.asks.close(*call));
    tracing::debug!(target: "serve", "worker ended: runner {runner_pid} for exec {id}: {tool}");
    log_call(id, tool, &reply);
    reply
}

/// what the toolbox says of one call a runner served, which the runner (a one-shot child) cannot log itself:
/// the call at debug (no arguments: they are contents), and each sandbox denial in the reply as a warning
pub(crate) fn log_call(id: u64, tool: &str, reply: &Option<Value>) {
    let Some(reply) = reply else {
        // a cancelled call ends so, as well as a runner that died
        tracing::debug!(target: "serve", "exec {id}: {tool}: the runner gave no reply");
        return;
    };
    if reply["ok"] == false {
        let error = reply["error"].as_str().unwrap_or("");
        tracing::debug!(target: "serve", "exec {id}: {tool}: failed: {}", tpu::pyfmt::take_chars(error, 200));
    } else {
        tracing::debug!(target: "serve", "exec {id}: {tool}: done");
    }
    crate::logging::log_denials(tool, reply);
}

/// one runner output frame, up to the harness as `exec_output`; its last
/// line becomes the heartbeat message of the call it serves
fn relay_output(server: &Server, id: u64, call: Option<u64>, frame: &Value) {
    let mut output = json!({"type": "exec_output", "id": id, "stream": frame["stream"], "text": frame["text"]});
    if frame["dropped"].as_u64().is_some_and(|n| n > 0) {
        output["dropped"] = frame["dropped"].clone();
    }
    server.control(&output);
    let line = last_line(frame["text"].as_str().unwrap_or(""));
    if let (Some(call), Some(line)) = (call, line) {
        let mut pending = server.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(progress) = pending.get_mut(&call).and_then(|p| p.progress.as_mut()) {
            progress.line = tpu::pyfmt::take_chars(line, PROGRESS_LINE).to_string();
        }
    }
}

/// the last line of some output with anything on it, trimmed (`\r` ends a
/// line too: a progress bar's latest state)
fn last_line(text: &str) -> Option<&str> {
    text.rsplit(['\n', '\r']).map(str::trim).find(|l| !l.is_empty())
}

/// the heartbeats of every waiting call that asked for them, each `every`
fn heartbeats(server: &Server, every: Duration) {
    let tick = (every / 10).clamp(Duration::from_millis(10), Duration::from_secs(1));
    loop {
        std::thread::sleep(tick);
        let now = Instant::now();
        let mut pending = server.pending.lock().unwrap_or_else(|e| e.into_inner());
        for p in pending.values_mut() {
            let Some(progress) = p.progress.as_mut().filter(|g| now.duration_since(g.since) >= every) else { continue };
            progress.count += 1;
            progress.since = now;
            progress.sent = Some(now);
            let mut params = json!({"progressToken": progress.token, "progress": progress.count});
            if !progress.line.is_empty() {
                params["message"] = json!(progress.line);
            }
            // under the pending lock: a result, taken out of pending first, never precedes it
            send(&p.conn, &json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": params}));
        }
    }
}

/// equal secrets, in time that depends on their lengths only, never on
/// where they first differ
fn same_secret(given: &[u8], expected: &[u8]) -> bool {
    let mut diff = given.len() ^ expected.len();
    for i in 0..given.len().max(expected.len()) {
        let (a, b) = (given.get(i).copied().unwrap_or(0), expected.get(i).copied().unwrap_or(0));
        diff |= std::hint::black_box(usize::from(a ^ b));
    }
    diff == 0
}

/// read and check the token line: at most `HELLO_LIMIT` bytes; Err is why it
/// was refused (never the token itself)
fn check_hello(reader: &mut impl BufRead, token: &str) -> Result<(), String> {
    let mut line = Vec::new();
    let limit = u64::try_from(HELLO_LIMIT).unwrap_or(u64::MAX);
    reader.by_ref().take(limit).read_until(b'\n', &mut line).map_err(|e| format!("the token line could not be read: {e}"))?;
    if line.is_empty() {
        return Err("it hung up before sending a token line".into());
    }
    if line.last() != Some(&b'\n') && line.len() >= HELLO_LIMIT {
        return Err(format!("its token line is longer than {HELLO_LIMIT} bytes"));
    }
    let hello: Value = serde_json::from_slice(&line).map_err(|_| "its token line is not JSON".to_string())?;
    let given = hello["token"].as_str().ok_or("its token line has no token")?;
    if same_secret(given.as_bytes(), token.as_bytes()) { Ok(()) } else { Err("the token is wrong".into()) }
}

/// one MCP client: the token line, then JSON-RPC until it hangs up
fn serve_connection(server: Arc<Server>, stream: UnixStream, conn_id: u64) {
    let Ok(read_half) = stream.try_clone() else { return };
    let conn = Arc::new(Mutex::new(stream));
    let mut reader = BufReader::new(read_half);
    if let Err(why) = check_hello(&mut reader, &server.token) {
        // hung up on, no JSON-RPC error before auth; miha's log says why (the harness writes every `log` message there)
        server.control(&json!({"type": "log", "message": format!("{}: refused MCP connection {conn_id}: {why}", tp::TOOLBOX_BIN)}));
        return;
    }
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else { continue };
        handle_mcp(&server, &conn, conn_id, message);
    }
    server.clients.lock().unwrap_or_else(|e| e.into_inner()).remove(&conn_id);
    server.claude.lock().unwrap_or_else(|e| e.into_inner()).remove(&conn_id);
    // the client is gone: whatever it was waiting for is cancelled
    let orphaned: Vec<u64> = {
        let mut pending = server.pending.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<u64> = pending.iter().filter(|(_, p)| p.conn_id == conn_id).map(|(id, _)| *id).collect();
        ids.iter().for_each(|id| { pending.remove(id); });
        ids
    };
    for id in orphaned {
        server.control(&json!({"type": "cancel", "id": id}));
    }
}

/// with no tool list recorded yet, ask the harness for one and wait for it (at most
/// `INIT_LIST_WAIT`), so the first `initialize` can carry the catalogue too
fn ensure_listed(server: &Arc<Server>) {
    if server.listed.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
        return;
    }
    let id = server.next();
    let (tx, rx) = mpsc::channel();
    server.list_waits.lock().unwrap_or_else(|e| e.into_inner()).insert(id, tx);
    server.control(&json!({"type": "list_tools", "id": id}));
    if rx.recv_timeout(INIT_LIST_WAIT).is_err() {
        server.list_waits.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    }
}

fn handle_mcp(server: &Arc<Server>, conn: &Arc<Mutex<UnixStream>>, conn_id: u64, message: Value) {
    let method = message["method"].as_str().unwrap_or("");
    let mcp_id = message.get("id").cloned();
    let pend = |mcp_id: Value, progress: Option<Progress>, call_id: Option<String>| -> u64 {
        let id = server.next();
        server.pending.lock().unwrap_or_else(|e| e.into_inner())
            .insert(id, Pending { conn: Arc::clone(conn), conn_id, mcp_id, progress, call_id });
        id
    };
    match (method, mcp_id) {
        ("initialize", Some(mcp_id)) => {
            let version = message["params"]["protocolVersion"].as_str().unwrap_or(MCP_VERSION).to_string();
            ensure_listed(server);
            // registered before the reply: no change can fall between the two
            server.clients.lock().unwrap_or_else(|e| e.into_inner()).insert(conn_id, Arc::clone(conn));
            if message["params"]["clientInfo"]["name"].as_str().is_some_and(is_claude) {
                server.claude.lock().unwrap_or_else(|e| e.into_inner()).insert(conn_id);
            }
            let mut result = json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": true}},
                "serverInfo": {"name": tp::TOOLBOX_BIN, "version": env!("CARGO_PKG_VERSION")},
            });
            let listed = server.listed.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(instructions) = catalogue(listed.as_deref()) {
                result["instructions"] = Value::String(instructions);
            }
            send(conn, &json!({"jsonrpc": "2.0", "id": mcp_id, "result": result}));
        }
        ("tools/list", Some(mcp_id)) => {
            let id = pend(mcp_id, None, None);
            server.control(&json!({"type": "list_tools", "id": id}));
        }
        ("tools/call", Some(mcp_id)) => {
            let params = &message["params"];
            // a heartbeat only for a client that asked (MCP: a string or a number)
            let token = Some(&params["_meta"]["progressToken"]).filter(|t| t.is_string() || t.is_number());
            let progress = token.map(|token| Progress {
                token: token.clone(), count: 0, since: Instant::now(), sent: None, line: String::new(),
            });
            // the core's id for the call: the micro core's, or Claude's
            let call_id = [&params["_meta"]["mica/callId"], &params["_meta"]["claudecode/toolUseId"]].into_iter()
                .find(|id| id.is_string()).cloned().unwrap_or(Value::Null);
            let mut args = if params["arguments"].is_object() { params["arguments"].clone() } else { json!({}) };
            // `direct_output` is the model's option, not the tool's: it comes off the arguments and rides on the call
            let takes = {
                let listed = server.listed.lock().unwrap_or_else(|e| e.into_inner());
                takes_direct_output(listed.as_deref(), params["name"].as_str().unwrap_or(""))
            };
            let direct = match take_direct_output(&mut args, takes) {
                Ok(direct) => direct,
                Err(text) => {
                    send(conn, &json!({"jsonrpc": "2.0", "id": mcp_id,
                                       "result": {"content": [{"type": "text", "text": text}], "isError": true}}));
                    return;
                }
            };
            let id = pend(mcp_id, progress, call_id.as_str().map(str::to_string));
            let mut call = json!({"type": "call", "id": id, "tool": params["name"], "args": args, "call_id": call_id});
            if direct {
                call["direct"] = Value::Bool(true);
            }
            server.control(&call);
        }
        ("notifications/cancelled", None) => {
            let request = &message["params"]["requestId"];
            let found = {
                let mut pending = server.pending.lock().unwrap_or_else(|e| e.into_inner());
                let id = pending.iter().find(|(_, p)| p.conn_id == conn_id && &p.mcp_id == request).map(|(id, _)| *id);
                id.inspect(|id| { pending.remove(id); })
            };
            if let Some(id) = found {
                server.control(&json!({"type": "cancel", "id": id}));
            }
        }
        ("ping", Some(mcp_id)) => send(conn, &json!({"jsonrpc": "2.0", "id": mcp_id, "result": {}})),
        (_, Some(mcp_id)) => send(conn, &json!({"jsonrpc": "2.0", "id": mcp_id,
                                                "error": {"code": -32601, "message": format!("method not found: {method}")}})),
        (_, None) => {} // other notifications need no answer
    }
}

/// the MCP result of miha's `result` message: its content, and in `_meta` the names the agent filed
/// the attachments under (the micro core stores them); not written when there are none. A `show` card
/// is not passed on: miha attaches it to the entry itself
fn mcp_result(message: &Value) -> Value {
    let is_error = message["is_error"].as_bool().unwrap_or(false);
    let mut result = json!({"content": message["content"], "isError": is_error});
    let mut meta = serde_json::Map::new();
    if message["attachments"].as_array().is_some_and(|a| !a.is_empty()) {
        meta.insert(tp::mcp::META_ATTACHMENTS.into(), message["attachments"].clone());
    }
    if !meta.is_empty() {
        result["_meta"] = Value::Object(meta);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept_package() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let package = dir.path().join("engineer-agent");
        std::fs::create_dir(&package).unwrap();
        std::fs::write(package.join("agent.json"), r#"{"format":"fx-agent","version":1,"stamp":"2026-12-03-225134+0800","name":"engineer"}"#).unwrap();
        let shell = crate::shell_store::ResumeShell { label: "watch".into(), cwd: ".".into(), command: "uv run x".into() };
        crate::shell_store::Store::open(&package).unwrap().keep(shell).unwrap();
        (dir, package)
    }

    fn labels(package: &std::path::Path) -> Vec<String> {
        let store = crate::shell_store::Store::open(package).unwrap();
        store.resume_shells().unwrap().0.into_iter().map(|s| s.label).collect()
    }

    fn answer(state: &str) -> Value {
        json!({"type": "shell-result", "label": "watch", "state": state, "status": 2})
    }

    #[test]
    fn a_resume_run_that_failed_inside_its_call_is_not_rerun_at_the_next_start() {
        let (_dir, package) = kept_package();
        let exec = Exec { held: true, resume: true, ..Exec::default() };
        drop_if_ended(Some(&package), Some(&exec), &answer("done"));
        assert!(labels(&package).is_empty());
    }

    #[test]
    fn a_resume_run_that_runs_on_a_run_without_resume_and_a_cancelled_wait_leave_the_record() {
        let (_dir, package) = kept_package();
        let resume = Exec { held: true, resume: true, ..Exec::default() };
        let plain = Exec { held: true, ..Exec::default() };
        drop_if_ended(Some(&package), Some(&resume), &answer("running"));
        drop_if_ended(Some(&package), Some(&plain), &answer("done"));
        drop_if_ended(Some(&package), None, &answer("done"));
        drop_if_ended(None, Some(&resume), &answer("done"));
        assert_eq!(labels(&package), vec!["watch".to_string()]);
    }

    #[test]
    fn a_shell_whose_command_ended_is_forgotten_and_the_others_are_kept() {
        let (_dir, package) = kept_package();
        let other = crate::shell_store::ResumeShell { label: "other".into(), cwd: ".".into(), command: "x".into() };
        crate::shell_store::Store::open(&package).unwrap().keep(other).unwrap();
        forget_ended_shell(None, "watch");
        forget_ended_shell(Some(&package), "no-such");
        assert_eq!(labels(&package).len(), 2);
        forget_ended_shell(Some(&package), "watch");
        assert_eq!(labels(&package), vec!["other".to_string()]);
    }

    #[test]
    fn a_result_keeps_its_attachments_in_meta_and_leaves_a_show_to_miha() {
        let show = json!({"format": "markdown", "text": "# t\n", "base": "$/"});
        let both = mcp_result(&json!({"content": [], "attachments": ["a.png"], "show": show}));
        assert_eq!(both["_meta"], json!({"mica/attachments": ["a.png"]}));
        let only = mcp_result(&json!({"content": [], "show": show}));
        assert!(only.get("_meta").is_none());
        let none = mcp_result(&json!({"content": [], "attachments": []}));
        assert!(none.get("_meta").is_none());
    }

    #[test]
    fn direct_output_text_is_short_and_keeps_its_meaning() {
        let d = DIRECT_OUTPUT_DESCRIPTION;
        assert!(d.len() <= 100, "{} chars", d.len());
        assert!(d.contains("human"), "{d}");
        assert!(d.contains("copy") && d.contains("next turn"), "{d}");
    }

    #[test]
    fn bookkeeping_tools_get_no_direct_output() {
        for name in ["mail-check", "mail-archive", "mail-keep", "git-push", "git-switch"] {
            let out = with_direct_output(&json!([{"name": name, "inputSchema": {"type": "object", "properties": {}}}]));
            assert!(out[0]["inputSchema"]["properties"].get("direct_output").is_none(), "{name}");
            assert!(!takes_direct_output(None, name), "{name}");
        }
    }

    #[test]
    fn direct_output_is_added_to_every_tool_but_the_left_off_and_those_with_their_own() {
        let tools = json!([
            {"name": "run-shell", "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}}},
            {"name": "edit-file", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "mine", "inputSchema": {"type": "object", "properties": {"direct_output": {"type": "string"}}}},
            {"name": "bare"},
        ]);
        let out = with_direct_output(&tools);
        assert_eq!(out[0]["inputSchema"]["properties"]["direct_output"]["type"], "boolean");
        assert!(out[0]["inputSchema"]["properties"]["command"].is_object());
        assert!(out[1]["inputSchema"]["properties"].get("direct_output").is_none());
        assert_eq!(out[2]["inputSchema"]["properties"]["direct_output"]["type"], "string");
        assert_eq!(out[3]["inputSchema"]["properties"]["direct_output"]["type"], "boolean");
    }

    #[test]
    fn the_option_comes_off_the_arguments_of_a_tool_that_got_it_and_sets_direct() {
        let mut args = json!({"command": "ls", "direct_output": true});
        assert_eq!(take_direct_output(&mut args, true), Ok(true));
        assert_eq!(args, json!({"command": "ls"}));
        let mut off = json!({"command": "ls", "direct_output": false});
        assert_eq!(take_direct_output(&mut off, true), Ok(false));
        assert_eq!(off, json!({"command": "ls"}));
        let mut none = json!({"command": "ls"});
        assert_eq!(take_direct_output(&mut none, true), Ok(false));
    }

    #[test]
    fn a_tool_without_the_option_keeps_its_arguments_and_is_never_direct() {
        let mut args = json!({"path": "a", "direct_output": true});
        assert_eq!(take_direct_output(&mut args, false), Ok(false));
        assert_eq!(args, json!({"path": "a", "direct_output": true}));
        let listed = json!([
            {"name": "mine", "inputSchema": {"properties": {"direct_output": {"type": "string"}}}},
            {"name": "run-shell", "inputSchema": {"properties": {}}},
        ]).to_string();
        assert!(!takes_direct_output(Some(&listed), "edit-file"));
        assert!(!takes_direct_output(Some(&listed), "mine"));
        assert!(takes_direct_output(Some(&listed), "run-shell"));
        assert!(takes_direct_output(None, "run-shell"));
    }

    #[test]
    fn the_reminder_tools_are_offered_no_direct_output() {
        let tools = json!([
            {"name": "reminder-set", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "reminder-cancel", "inputSchema": {"type": "object", "properties": {}}},
        ]);
        let out = with_direct_output(&tools);
        for i in 0..2 {
            assert!(out[i]["inputSchema"]["properties"].get("direct_output").is_none());
        }
        assert!(!takes_direct_output(None, "reminder-set"));
        assert!(!takes_direct_output(None, "reminder-cancel"));
    }

    #[test]
    fn direct_output_is_refused_beside_save_to_and_when_not_a_boolean() {
        let mut both = json!({"url": "u", "direct_output": true, "save_to": "x.md"});
        assert!(take_direct_output(&mut both, true).unwrap_err().contains("save_to"));
        let mut empty = json!({"direct_output": true, "save_to": ""});
        assert_eq!(take_direct_output(&mut empty, true), Ok(true));
        let mut off = json!({"direct_output": false, "save_to": "x.md"});
        assert_eq!(take_direct_output(&mut off, true), Ok(false));
        let mut text = json!({"direct_output": "yes"});
        assert!(take_direct_output(&mut text, true).is_err());
    }

    #[test]
    fn an_empty_null_or_missing_authorization_signs_the_server_out() {
        assert_eq!(auth_header(&json!({"authorization": "Bearer t"})).as_deref(), Some("Bearer t"));
        assert_eq!(auth_header(&json!({"authorization": ""})), None);
        assert_eq!(auth_header(&json!({"authorization": null})), None);
        assert_eq!(auth_header(&json!({})), None);
    }

    #[test]
    fn only_a_real_change_of_the_tool_list_counts() {
        let mut listed = None;
        let one = json!([{"name": "a", "description": "d"}]);
        assert!(!note_tools(&mut listed, &one), "the first list is no change");
        assert!(!note_tools(&mut listed, &one.clone()));
        let reordered = json!([{"description": "d", "name": "a"}]);
        assert!(note_tools(&mut listed, &reordered), "byte for byte: key order is a change");
        assert!(!note_tools(&mut listed, &Value::Null), "no list is nothing to record");
        assert!(!note_tools(&mut listed, &reordered));
        assert!(note_tools(&mut listed, &json!([])));
    }

    #[test]
    fn a_heartbeat_quotes_the_last_line_with_anything_on_it() {
        assert_eq!(last_line("one\ntwo\n"), Some("two"));
        assert_eq!(last_line("  40%\r  80% \r"), Some("80%"));
        assert_eq!(last_line("a\n\n  \n"), Some("a"));
        assert_eq!(last_line("\n \r"), None);
        assert_eq!(last_line(""), None);
    }

    #[test]
    fn an_exec_carries_its_home_and_agent_as_the_runners_identity() {
        let identity = |m: Value| exec_identity(&m);
        assert_eq!(identity(json!({"type": "exec", "home": "/a/b", "agent": "2026-x"})),
                   vec![("MICA_HOME", "/a/b".to_string()), ("MICA_AGENT", "2026-x".to_string()), ("MICA_CONVERSATION", "2026-x".to_string())]);
        // absent: nothing, the runner behaves as before
        assert!(identity(json!({"type": "exec"})).is_empty());
        // an empty or relative home is ignored, an empty agent too; a good one beside it still counts
        assert_eq!(identity(json!({"home": "", "agent": "a1"})), vec![("MICA_AGENT", "a1".to_string()), ("MICA_CONVERSATION", "a1".to_string())]);
        // a NUL byte cannot be an environment value
        assert!(identity(json!({"home": "/a\u{0}b", "agent": "x\u{0}y"})).is_empty());
        assert_eq!(identity(json!({"home": "rel/dir", "agent": ""})), Vec::<(&str, String)>::new());
        assert!(identity(json!({"home": 5, "agent": null})).is_empty());
    }

    #[test]
    fn secrets_match_only_when_equal() {
        assert!(same_secret(b"abc", b"abc"));
        assert!(same_secret(b"", b""));
        assert!(!same_secret(b"abd", b"abc"));
        assert!(!same_secret(b"ab", b"abc"), "a prefix is not a match");
        assert!(!same_secret(b"abcd", b"abc"));
        assert!(!same_secret(b"", b"abc"));
    }

    #[test]
    fn a_hello_is_checked_and_a_refusal_says_why() {
        let check = |input: &[u8]| check_hello(&mut std::io::Cursor::new(input.to_vec()), "secret");
        assert_eq!(check(b"{\"token\": \"secret\"}\n"), Ok(()));
        assert_eq!(check(b"{\"token\": \"secret\"}"), Ok(()), "no newline before EOF is still a line");
        assert_eq!(check(b"{\"token\": \"wrong\"}\n"), Err("the token is wrong".into()));
        assert_eq!(check(b"{\"token\": \"secre\"}\n"), Err("the token is wrong".into()));
        assert_eq!(check(b"{\"other\": 1}\n"), Err("its token line has no token".into()));
        assert_eq!(check(b"not json\n"), Err("its token line is not JSON".into()));
        assert_eq!(check(b""), Err("it hung up before sending a token line".into()));
        let long = format!("{{\"token\": \"{}\"}}\n", "x".repeat(HELLO_LIMIT));
        assert_eq!(check(long.as_bytes()), Err(format!("its token line is longer than {HELLO_LIMIT} bytes")));
        // the limit includes the newline: a line of exactly HELLO_LIMIT bytes is read whole
        let pad = HELLO_LIMIT - "{\"token\": \"secret\"}\n".len();
        let exact = format!("{{\"token\": \"secret\"}}{}\n", " ".repeat(pad));
        assert_eq!(exact.len(), HELLO_LIMIT);
        assert_eq!(check(exact.as_bytes()), Ok(()));
    }

    #[test]
    fn the_rest_of_the_stream_survives_the_hello() {
        let mut reader = BufReader::new(std::io::Cursor::new(b"{\"token\": \"t\"}\nnext\n".to_vec()));
        assert_eq!(check_hello(&mut reader, "t"), Ok(()));
        assert_eq!(reader.lines().next().unwrap().unwrap(), "next");
    }

    // the control loop in this process: the server `main` makes (`Server::new`, with the spawn parameters of the
    // outside tests in tests/serve.rs), its control lines read back here, its runners and shells a fake program,
    // its MCP clients on socket pairs. Every wait is on a line, with a deadline

    /// how long a test waits for a line before it fails
    const DEADLINE: Duration = Duration::from_secs(20);
    const TOKEN: &str = "test-token";

    /// a fake `fx-microtoolbox`: a shell process (the holder's fake shell, beside it) or a one-shot runner. The
    /// runner reads its request and answers by its tool: `hang` writes a line of output and waits for its SIGTERM,
    /// `silent` exits with no reply, any other writes two lines of output and replies with its home and parameters
    const FAKE_TOOLBOX: &str = r#"#!/bin/sh
if [ "$1" != --rules ]; then exec "$(dirname "$0")/fake-shell" "$@"; fi
IFS= read -r request
case $request in
  *'"hang"'*)
    trap 'kill $!; exit 143' TERM
    sleep 30 >/dev/null 2>&1 &
    printf '%s\n' '{"type": "output", "stream": "stdout", "text": "waiting\n"}'
    wait
    exit 0 ;;
  *'"silent"'*) exit 1 ;;
esac
printf '%s\n' '{"type": "output", "stream": "stdout", "text": "one\ntwo\n", "dropped": 3}'
printf '{"ok": true, "result": "ran", "home": "%s", "package": "%s", "argv": "%s"}\n' "$MICA_HOME" "$MICA_MICROAGENT_CONFIG" "$*"
"#;

    /// the control lines, each sent on as it is written
    struct Up {
        partial: Vec<u8>,
        tx: mpsc::Sender<Value>,
    }

    impl Write for Up {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.partial.extend_from_slice(bytes);
            while let Some(end) = self.partial.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.partial.drain(..=end).collect();
                let _ = self.tx.send(serde_json::from_slice(&line).expect("a control line is JSON"));
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// an MCP client, on our end of a socket pair
    struct Client {
        stream: UnixStream,
        lines: std::io::Lines<BufReader<UnixStream>>,
    }

    impl Client {
        fn send(&mut self, message: Value) {
            writeln!(self.stream, "{message}").unwrap();
        }

        fn next(&mut self) -> Value {
            let line = self.lines.next().expect("the toolbox hung up").expect("a line in time");
            serde_json::from_str(&line).unwrap()
        }

        fn hang_up(&self) {
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
        }
    }

    /// the toolbox's server in this process, its children running the fake toolbox, in a microspace of its own
    struct InProcess {
        server: Arc<Server>,
        up: mpsc::Receiver<Value>,
        /// the shells' link frames, as maha would get them
        frames: mpsc::Receiver<microprotocol::shell_link::LinkUp>,
        _root: tempfile::TempDir,
    }

    impl InProcess {
        fn new() -> InProcess {
            InProcess::with_exe(None)
        }

        /// `exe`: the program its children run; none: the fake toolbox
        fn with_exe(exe: Option<std::path::PathBuf>) -> InProcess {
            use std::os::unix::fs::PermissionsExt as _;
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().canonicalize().unwrap();
            for (name, text) in [("fake-toolbox", FAKE_TOOLBOX), ("fake-shell", crate::holder::tests::FAKE_SHELL)] {
                std::fs::write(dir.join(name), text).unwrap();
                std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            // the outside tests' spawn parameters: an all-deny chain
            let microspace = dir.to_string_lossy().into_owned();
            let rest: Vec<String> = ["--rules", "[]", "--env", "{}", "--shell", "/bin/sh", "--microspace", &microspace]
                .map(String::from).into();
            let policy = SessionPolicy::from_argv(&rest).unwrap();
            let (tx, up) = mpsc::channel();
            let exe = exe.unwrap_or_else(|| dir.join("fake-toolbox"));
            let (frame_tx, frames) = mpsc::channel();
            let link = crate::link::Link::to_writer(crate::holder::tests::FrameWriter::new(frame_tx));
            let server = Server::new(&rest, policy, TOKEN.into(), Box::new(Up { partial: Vec::new(), tx }), Some(exe), Some(link));
            InProcess { server, up, frames, _root: root }
        }

        /// one line from the harness
        fn control(&self, message: Value) {
            handle_control(&self.server, message);
        }

        fn next_up(&self) -> Value {
            self.up.recv_timeout(DEADLINE).unwrap_or_else(|e| panic!("no control line: {e}"))
        }

        /// the control lines up to and with the first of type `kind`
        fn until(&self, kind: &str) -> Vec<Value> {
            let mut seen = Vec::new();
            loop {
                let line = self.up.recv_timeout(DEADLINE).unwrap_or_else(|e| panic!("{e}: the lines so far: {seen:?}"));
                let found = line["type"] == kind;
                seen.push(line);
                if found {
                    return seen;
                }
            }
        }

        /// a client that says `token`, served as connection `conn_id` on a thread of its own
        fn connect(&self, token: &str, conn_id: u64) -> (Client, std::thread::JoinHandle<()>) {
            let (ours, theirs) = UnixStream::pair().unwrap();
            ours.set_read_timeout(Some(DEADLINE)).unwrap();
            let server = Arc::clone(&self.server);
            let serving = std::thread::spawn(move || serve_connection(server, theirs, conn_id));
            let mut client = Client { lines: BufReader::new(ours.try_clone().unwrap()).lines(), stream: ours };
            client.send(json!({"token": token}));
            (client, serving)
        }
    }

    impl Drop for InProcess {
        fn drop(&mut self) {
            if let Some(holder) = self.server.holder.get() {
                holder.stop_all();
            }
        }
    }

    fn exec(id: u64, tool: &str, args: Value) -> Value {
        json!({"type": "exec", "id": id, "request": {"tool": tool, "args": args}})
    }

    #[test]
    fn an_exec_runs_its_runner_relays_its_output_and_answers_with_its_reply() {
        let tb = InProcess::new();
        let mut message = exec(7, "echo", json!({}));
        message["stream"] = json!(true);
        message["home"] = json!("/home/x");
        tb.control(message);
        let lines = tb.until("exec_result");
        assert_eq!(lines[0], json!({"type": "exec_output", "id": 7, "stream": "stdout", "text": "one\ntwo\n", "dropped": 3}));
        let result = lines.last().unwrap();
        assert_eq!((&result["id"], &result["response"]["ok"], &result["response"]["home"]), (&json!(7), &json!(true), &json!("/home/x")));
        let argv = result["response"]["argv"].as_str().unwrap();
        assert!(argv.contains(crate::runner::OWNER_PID_FLAG), "{argv}");
        assert!(!argv.contains(crate::runner::CALL_ID_FLAG), "no call, no call id: {argv}");
        assert!(tb.server.execs.lock().unwrap().is_empty());
    }

    #[test]
    fn a_cancelled_exec_is_answered_aborted_and_a_runner_with_no_reply_says_so() {
        let tb = InProcess::new();
        tb.control(exec(1, "hang", json!({})));
        let output = tb.next_up();
        assert_eq!((&output["type"], &output["text"]), (&json!("exec_output"), &json!("waiting\n")), "{output}");
        tb.control(json!({"type": "exec_cancel", "id": 1}));
        let result = tb.next_up();
        assert_eq!(result["response"], json!({"ok": false, "aborted": true, "error": "aborted"}), "{result}");
        tb.control(exec(2, "silent", json!({})));
        let result = tb.next_up();
        assert_eq!(result["response"]["error"], "runner: the runner exited without a reply", "{result}");
    }

    #[test]
    fn a_runner_or_a_shell_that_cannot_start_is_an_error_reply() {
        let missing = std::env::temp_dir().join("no-such-dir-120616").join("fx-microtoolbox");
        let tb = InProcess::with_exe(Some(missing));
        tb.control(exec(1, "echo", json!({})));
        let result = tb.next_up();
        assert!(result["response"]["error"].as_str().unwrap().starts_with("runner: OSError: cannot start the runner"), "{result}");
        tb.control(json!({"type": "shells_identity", "agent": "a", "home": "/h", "tmp": "/t", "agent_shells": true}));
        tb.control(exec(2, "run-shell", json!({"command": "ls"})));
        let result = tb.next_up();
        assert_eq!((&result["id"], &result["response"]["ok"]), (&json!(2), &json!(false)), "{result}");
        assert!(result["response"]["error"].as_str().unwrap().starts_with("run-shell: "), "{result}");
        assert!(tb.server.execs.lock().unwrap().is_empty());
    }

    #[test]
    fn the_lines_that_need_no_runner_are_taken_in_place() {
        let tb = InProcess::new();
        for line in [
            json!({"type": "answer", "call_id": 99, "ok": true, "body": {}}),
            json!({"type": "commands", "commands": []}),
            json!({"type": "file_moved", "from": "a.md", "to": "b.md"}),
            json!({"type": "exec_cancel", "id": 99}),
            json!({"type": "result", "id": 99, "content": []}),
            json!({"type": "no-such-line"}),
            json!({"type": "busy_shells", "id": "b1"}),
        ] {
            tb.control(line);
        }
        assert_eq!(tb.next_up(), json!({"type": "busy_shells", "id": "b1", "shells": []}));
        assert!(tb.up.try_recv().is_err(), "nothing else goes up");
    }

    #[test]
    fn a_runner_gets_the_package_the_harness_last_named() {
        let tb = InProcess::new();
        tb.control(json!({"type": "shells_identity", "agent": "a", "home": "/h", "tmp": "/t", "package": "/p/new.agent", "agent_shells": false}));
        tb.control(exec(8, "echo", json!({})));
        let result = tb.until("exec_result").pop().unwrap();
        assert_eq!(result["response"]["package"], "/p/new.agent", "{result}");
    }

    #[test]
    fn run_shell_execs_go_to_the_agents_own_shells_once_the_harness_says_so() {
        let tb = InProcess::new();
        let (_dir, package) = kept_package();
        tb.control(json!({"type": "shells_identity", "agent": "a", "home": "/h", "tmp": "/t",
                          "package": package.to_string_lossy(), "agent_shells": true}));
        // the first identity reruns shells.json: `watch` comes back
        let resumed = tb.next_up();
        assert_eq!((&resumed["type"], &resumed["shells"][0]["label"]), (&json!("shells_resumed"), &json!("watch")), "{resumed}");
        // a `resume` run that ends inside its call is kept while it runs, then dropped
        tb.control(exec(11, "run-shell", json!({"command": "echo hi", "shell": "build", "resume": true})));
        let result = tb.next_up();
        assert_eq!((&result["type"], &result["id"], &result["response"]["ok"]), (&json!("exec_result"), &json!(11), &json!(true)), "{result}");
        assert!(result["response"]["result"].as_str().unwrap().contains("hi"), "{result}");
        assert!(!labels(&package).contains(&"build".to_string()));
        // a cancelled run stops waiting at once, and its command runs on
        tb.control(exec(12, "run-shell", json!({"command": "hang", "shell": "work"})));
        // a ^C goes only to a command its shell has started
        crate::holder::tests::frames_until(&tb.frames, |frame| {
            matches!(frame, microprotocol::shell_link::LinkUp::Command { command, .. } if command == "hang")
        });
        tb.control(json!({"type": "exec_cancel", "id": 12}));
        let result = tb.next_up();
        assert_eq!((&result["id"], &result["response"]["aborted"]), (&json!(12), &json!(true)), "{result}");
        tb.control(json!({"type": "busy_shells", "id": "b2"}));
        let busy = tb.next_up();
        let work: Vec<&Value> = busy["shells"].as_array().unwrap().iter().filter(|s| s["label"] == "work").collect();
        assert_eq!(work.len(), 1, "{busy}");
        assert_eq!(work[0]["command"], "hang", "{busy}");
        // shell-interrupt stops it and collects it
        tb.control(exec(13, "shell-interrupt", json!({"shell": "work"})));
        let result = tb.next_up();
        assert_eq!(result["id"], 13, "{result}");
        assert!(result["response"]["result"].as_str().unwrap().contains("exit status 130"), "{result}");
        // bad arguments are refused before any shell sees them
        tb.control(exec(14, "shell-wait", json!({})));
        assert_eq!(tb.next_up()["response"]["error"], "shell-wait needs a shell: its id or its name");
        tb.control(exec(15, "run-shell", json!({"command": " "})));
        assert_eq!(tb.next_up()["response"]["error"], "run-shell needs a command");
        assert!(tb.server.execs.lock().unwrap().is_empty());
    }

    #[test]
    fn an_mcp_client_on_a_socket_pair_is_served_from_its_hello_to_its_hang_up() {
        let tb = InProcess::new();
        let tools = json!([{"name": "run-shell", "inputSchema": {"type": "object", "properties": {}}}]);
        let (mut client, serving) = tb.connect(TOKEN, 1);
        // the first initialize asks the harness for a list
        client.send(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "claude-code"}}}));
        let ask = tb.next_up();
        assert_eq!(ask["type"], "list_tools", "{ask}");
        tb.control(json!({"type": "tools", "id": ask["id"], "tools": tools}));
        let init = client.next();
        assert_eq!(init["result"]["capabilities"]["tools"]["listChanged"], true, "{init}");
        // a list: Claude's has alwaysLoad, and every list has direct_output
        client.send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
        let ask = tb.next_up();
        tb.control(json!({"type": "tools", "id": ask["id"], "tools": tools}));
        let list = client.next();
        assert_eq!(list["id"], 2);
        assert_eq!(list["result"]["tools"][0]["_meta"]["anthropic/alwaysLoad"], true, "{list}");
        assert_eq!(list["result"]["tools"][0]["_meta"]["anthropic/maxResultSizeChars"], 200_000, "{list}");
        assert_eq!(list["result"]["tools"][0]["inputSchema"]["properties"]["direct_output"]["type"], "boolean", "{list}");
        // a call: direct_output comes off its arguments, and its exec's runner is told the call's id
        client.send(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run-shell",
            "arguments": {"command": "ls", "direct_output": true}, "_meta": {"progressToken": "p", "mica/callId": "c-9"}}}));
        let call = tb.next_up();
        assert_eq!((&call["type"], &call["args"], &call["direct"], &call["call_id"]),
                   (&json!("call"), &json!({"command": "ls"}), &json!(true), &json!("c-9")), "{call}");
        let call_id = call["id"].as_u64().unwrap();
        let mut message = exec(5, "echo", json!({}));
        message["call"] = json!(call_id);
        tb.control(message);
        let result = tb.until("exec_result").pop().unwrap();
        let argv = result["response"]["argv"].as_str().unwrap();
        assert!(argv.contains(&format!("{} c-9", crate::runner::CALL_ID_FLAG)), "{argv}");
        // its output's last line is the heartbeat's message
        assert_eq!(tb.server.pending.lock().unwrap()[&call_id].progress.as_ref().unwrap().line, "two");
        tb.control(json!({"type": "result", "id": call_id, "content": [{"type": "text", "text": "done"}], "attachments": ["a.png"]}));
        let reply = client.next();
        assert_eq!((&reply["id"], &reply["result"]["content"][0]["text"]), (&json!(3), &json!("done")), "{reply}");
        assert_eq!(reply["result"]["_meta"]["mica/attachments"], json!(["a.png"]), "{reply}");
        // a bad direct_output is refused without a call
        client.send(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "run-shell", "arguments": {"direct_output": "yes"}}}));
        assert_eq!(client.next()["result"]["isError"], true);
        client.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        client.send(json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}));
        assert_eq!(client.next(), json!({"jsonrpc": "2.0", "id": 5, "result": {}}));
        client.send(json!({"jsonrpc": "2.0", "id": 6, "method": "nope"}));
        assert_eq!(client.next()["error"]["code"], -32601);
        // a cancelled call is cancelled with the harness
        client.send(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "x"}}));
        let call = tb.next_up();
        client.send(json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}}));
        assert_eq!(tb.next_up(), json!({"type": "cancel", "id": call["id"]}));
        // a real change of the list is announced to every client
        let (mut other, other_serving) = tb.connect(TOKEN, 2);
        other.send(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}));
        assert_eq!(other.next()["id"], 1);
        tb.control(json!({"type": "tools", "tools": []}));
        let changed = json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"});
        assert_eq!(client.next(), changed);
        assert_eq!(other.next(), changed);
        // a client that hangs up with a call waiting: the call is cancelled
        client.send(json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "x"}}));
        let call = tb.next_up();
        client.hang_up();
        serving.join().unwrap();
        assert_eq!(tb.next_up(), json!({"type": "cancel", "id": call["id"]}));
        assert!(!tb.server.clients.lock().unwrap().contains_key(&1));
        other.hang_up();
        other_serving.join().unwrap();
    }

    #[test]
    fn a_client_with_a_wrong_token_is_hung_up_on_and_logged() {
        let tb = InProcess::new();
        let (mut client, serving) = tb.connect("wrong", 1);
        serving.join().unwrap();
        let log = tb.next_up();
        assert_eq!(log["type"], "log", "{log}");
        assert!(log["message"].as_str().unwrap().ends_with("refused MCP connection 1: the token is wrong"), "{log}");
        assert!(client.lines.next().is_none(), "hung up on, with nothing said");
    }
}
