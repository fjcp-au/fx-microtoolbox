//! The harness's executor: a one-shot process speaking a JSON
//! request/response protocol.
//!
//! A peer of the harness and deliberately self-contained: it shares nothing
//! with it but the protocol crate. The toolbox is the SANDBOX AUTHORITY: the
//! harness spawns it bare (no seatbelt around the toolbox itself), with the
//! session's frozen policy as spawn parameters; the toolbox wraps each child in
//! `sandbox-exec -p` itself. Every tool is a child --- run-shell's `sh -c`, a
//! curated script, a built-in file/web tool --- and no tool executes in this
//! process.
//!
//! ```text
//! request   {"protocol": 1, "tool": "read-file", "args": {...}, "sandboxed": true, "cwd": "docs"}
//! response  {"ok": true,  "result": "..."}     tool ran (a result may itself be
//!                                              an "error: ..." string)
//!           {"ok": true,  "result": "...", "attachments": ["a1b2.png"]}
//!           {"ok": true,  "result": "...", "cwd": "docs"}          run-shell, ended inside
//!           {"ok": true,  "result": "...", "cwd_outside": "/tmp"}  run-shell, ended outside
//!           {"ok": true,  "result": "...", "sandbox_denials": ["ls: x: Operation not permitted"]}
//!                                              a sandboxed run that failed with a kernel denial: the
//!                                              lines (as the toolbox logs them, as warnings), beside any field
//!           {"ok": false, "error": "..."}     runner-level failure
//! ```
//!
//! Protocol 2 is protocol 1 plus `stream`: with `"stream": true`, run-shell's
//! and a curated script's output comes as it arrives, in `output` frames
//! before the reply line (`stream.rs`); the reply is unchanged. The built-in
//! tools never stream. `stream` under protocol 1 is a runner-level error.
//!
//! `sandboxed` is optional and defaults to true (fail closed). `cwd` is
//! optional and defaults to `.`: the conversation's working directory
//! (`microprotocol_util::workdir`'s form), which run-shell starts in and a built-in
//! tool's relative `path` is anchored at (`place_path`, which first expands
//! the path's leading root: `$(name)`, `$/` or `~/`). run-shell's
//! reply reports where its shell finished --- `cwd`, or `cwd_outside` (an
//! absolute path) when that is outside the microspace; neither when it is not
//! known (a timeout, an `exec`). Exit 0 after emitting a response; exit 1 for
//! runner-level failures.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use microprotocol as tp;
use microprotocol_sandbox as tps;
use microprotocol_util as tpu;
use microprotocol_util::pyfmt::{dumps, repr_str, take_chars};
use microprotocol_sandbox::scripts::TrustedScript;
use microprotocol_util::{Completed, SpawnError};
use serde_json::{json, Map, Value};

use crate::file_mode::{self, FileMode};
use crate::report;
use crate::session::{self, CallError, FinalDir, ScriptCall, SessionPolicy};
use crate::stream::{Streamer, STREAM_PROTOCOL};

/// the runner's own flags, which `serve` appends to the policy's: its own pid (the Chrome broker's owner) and the
/// id of the call it serves; taken out of the argv before the policy reads it
pub const OWNER_PID_FLAG: &str = "--owner-pid";
pub const CALL_ID_FLAG: &str = "--call-id";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunnerFlags {
    pub owner_pid: Option<String>,
    pub call_id: Option<String>,
}

/// the argv without the runner's flags, and their values
pub fn take_runner_flags(argv: &[String]) -> (Vec<String>, RunnerFlags) {
    let (mut rest, mut flags) = (Vec::new(), RunnerFlags::default());
    let mut it = argv.iter();
    while let Some(token) = it.next() {
        match token.as_str() {
            OWNER_PID_FLAG => flags.owner_pid = it.next().cloned(),
            CALL_ID_FLAG => flags.call_id = it.next().cloned(),
            _ => rest.push(token.clone()),
        }
    }
    (rest, flags)
}

static FLAGS: std::sync::OnceLock<RunnerFlags> = std::sync::OnceLock::new();

/// the flags this runner was started with (none outside a runner)
pub fn flags() -> &'static RunnerFlags {
    FLAGS.get_or_init(RunnerFlags::default)
}

pub struct ToolRequest {
    pub tool: String,
    pub args: Map<String, Value>,
    pub sandboxed: bool,
    /// the conversation's working directory, in `workdir`'s form
    pub cwd: String,
    /// protocol 2: send the output as it arrives
    pub stream: bool,
    /// the call asked for direct output (`direct_output`): a tool that shapes its own card makes it
    pub direct: bool,
}

pub fn parse_request(request: &Value) -> Result<ToolRequest, String> {
    let Value::Object(map) = request else { return Err("ValueError: request must be a JSON object".into()) };
    // `true` and `1.0` count as 1, `2.0` as 2
    let protocol = match map.get("protocol") {
        Some(Value::Bool(true)) => Some(tp::PROTOCOL),
        Some(Value::Number(n)) => [tp::PROTOCOL, STREAM_PROTOCOL].into_iter().find(|p| n.as_f64() == Some(*p as f64)),
        _ => None,
    };
    let Some(protocol) = protocol else {
        return Err(format!("ValueError: unsupported protocol {} --- expected {} or {STREAM_PROTOCOL}",
                           tpu::pyfmt::repr(map.get("protocol").unwrap_or(&Value::Null)), tp::PROTOCOL));
    };
    let stream = match map.get("stream") {
        None => false,
        Some(Value::Bool(_)) if protocol != STREAM_PROTOCOL => {
            return Err(format!("ValueError: stream needs protocol {STREAM_PROTOCOL}"))
        }
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("ValueError: stream must be a boolean".into()),
    };
    let args = match map.get("args") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(a)) => a.clone(),
        Some(v) if !tpu::pyfmt::truthy(v) => Map::new(),
        Some(_) => return Err("ValueError: args must be an object".into()),
    };
    let sandboxed = match map.get("sandboxed") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("ValueError: sandboxed must be a boolean".into()),
    };
    // strict, not workdir::or_root: a harness that sends a bad one has a bug,
    // and running at the root instead would hide it
    let cwd = match map.get("cwd") {
        None | Some(Value::Null) => tpu::workdir::ROOT.to_string(),
        Some(Value::String(c)) => tpu::workdir::normalise(c).ok_or_else(|| format!(
            "ValueError: cwd must be a path relative to the microspace root, inside it: {}", repr_str(c)))?,
        Some(_) => return Err("ValueError: cwd must be a string".into()),
    };
    let direct = match map.get("direct") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("ValueError: direct must be a boolean".into()),
    };
    match map.get("tool") {
        Some(Value::String(t)) if !t.is_empty() => Ok(ToolRequest { tool: t.clone(), args, sandboxed, cwd, stream, direct }),
        _ => Err("ValueError: tool must be a non-empty string".into()),
    }
}

/// what one dispatch produced
pub enum Dispatched {
    Result(String),
    WithAttachments(String, Vec<String>),
    /// run-shell's: the result and where the shell finished
    Shell(String, FinalDir),
    /// a file session's primitive that made or moved a file: the result, the
    /// session's files now, and its own file's move (from, to), if it moved
    FileMode(String, FileMode, Option<(String, String)>),
    /// a direct call's: the result, the attachments, and the `show` card the tool made
    Shown(String, Vec<String>, Value),
    /// a `save_to` that wrote a file: the note, and what was saved (for the audit)
    Saved(String, String, u64),
}

impl Dispatched {
    /// the `{"ok": true, ...}` reply, the one-shot runner's and serve's alike
    pub fn into_response(self) -> Value {
        match self {
            Dispatched::Result(result) => json!({"ok": true, "result": result}),
            Dispatched::WithAttachments(result, names) => json!({"ok": true, "result": result, "attachments": names}),
            Dispatched::Shown(result, names, show) => {
                let mut reply = json!({"ok": true, "result": result, "show": show});
                if !names.is_empty() {
                    reply["attachments"] = json!(names);
                }
                reply
            }
            Dispatched::Saved(result, path, bytes) => json!({"ok": true, "result": result, "saved": {"path": path, "bytes": bytes}}),
            Dispatched::Shell(result, FinalDir::Inside(cwd)) => json!({"ok": true, "result": result, "cwd": cwd}),
            Dispatched::Shell(result, FinalDir::Outside(dir)) => json!({"ok": true, "result": result, "cwd_outside": dir}),
            Dispatched::Shell(result, FinalDir::Unknown) => json!({"ok": true, "result": result}),
            Dispatched::FileMode(result, mode, moved) => {
                let mut reply = json!({"ok": true, "result": result, "file_mode": mode.to_json()});
                if let Some((from, to)) = moved {
                    reply["file_moved"] = json!({"from": from, "to": to});
                }
                reply
            }
        }
    }
}

pub enum DispatchError {
    UnknownTool(String),
    Runner(String),
    Aborted,
}

impl From<CallError> for DispatchError {
    fn from(e: CallError) -> Self {
        match e {
            CallError::Aborted => DispatchError::Aborted,
            CallError::Runner(m) => DispatchError::Runner(m),
        }
    }
}

/// every tool is a child of this process: the profile each child gets is
/// decided by the request's sandboxed flag, and web-search's api_key travels
/// only on this runner's stdin, injected by the harness. `sink` takes the live
/// output of run-shell and the curated scripts; a built-in's stdout is its
/// reply, so it never streams.
pub fn dispatch(policy: &SessionPolicy, request: &ToolRequest, sink: Option<tpu::OutputSink>)
                -> Result<Dispatched, DispatchError> {
    // the old name of a renamed tool (`browse-website`, kept for one release) is the current tool from here on
    let (tool, args, sandboxed) = (tps::scripts::current_name(request.tool.as_str()), &request.args, request.sandboxed);
    match tool {
        "run-shell" => {
            let timeout = tp::int_arg(args, "timeout", 60).map_err(|e| DispatchError::Runner(format!("ValueError: {e}")))?;
            let run = session::run_shell(policy, &tp::arg_str(args, "command"), tpu::shell_timeout(timeout), sandboxed,
                                         &request.cwd, sink)?;
            Ok(Dispatched::Shell(run.result, run.final_dir))
        }
        "run-unsafe-script" | "run-safe-script" | "run-reported-script" => {
            Ok(Dispatched::Result(run_named_script(policy, tool, args, sandboxed, &request.cwd, sink)?))
        }
        // the reminder tools write the agent's own package, so they run here, never in a sandbox
        "reminder-set" | "reminder-cancel" => Ok(Dispatched::Result(crate::reminders::run_tool(tool, args))),
        // the file primitives are tools only in a file session (the harness
        // offers them only there): outside one, unknown
        // an unsandboxed-only tool (render-web-page) has no sandboxed form and is not for a file
        // session (the harness leaves it out of the list: here, unknown)
        name if tps::scripts::OWN_TOOL_NAMES.contains(&name) || (tps::scripts::is_file_primitive(name) && policy.file_mode.is_some())
                || (tps::scripts::is_unsandboxed_only(name) && policy.file_mode.is_none()) => {
            // the kind needs the human's y/N on every call, so a sandboxed call (no approval was
            // asked) is refused here, before any script or browser is looked for
            if tps::scripts::is_unsandboxed_only(name) && sandboxed {
                let refused = if name.starts_with("chrome-") { crate::chrome::REFUSED } else { crate::builtins::render::REFUSED };
                return Ok(Dispatched::Result(refused.into()));
            }
            let root = session::canonical_root(policy);
            let dir = match request.cwd.as_str() {
                tpu::workdir::ROOT => None,
                cwd => Some(tpu::workdir::resolve(&root, cwd)),
            };
            let args = match place_path(args, name, dir.as_deref(), &call_roots(policy)) {
                Ok(args) => args,
                Err(message) => return Ok(Dispatched::Result(message)),
            };
            // `save_to`: the child returns the whole page as raw text; the toolbox saves it through the sandboxed writer
            if let Some(given) = args.get("save_to").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                // at the folder's root `place_path` leaves a relative path for the child, which starts there
                let given = if given.starts_with(['/', '~', '$']) { given.to_string() } else { root.join(given).to_string_lossy().into_owned() };
                let (text, _) = run_script_tool(policy, name, &args, sandboxed)?;
                // a success carries the mark; anything else (an error, a notice) is the result as it is
                let Some(page) = text.strip_prefix(crate::save::RAW_MARK) else {
                    return Ok(Dispatched::Result(text));
                };
                return Ok(match crate::save::save_text(policy, name, &given, page) {
                    (note, Some(saved)) => Dispatched::Saved(note, saved.path, saved.bytes),
                    (note, None) => Dispatched::Result(note),
                });
            }
            // a direct read-file: the child makes the card, the file's text as it is
            if request.direct && name == "read-file" && policy.file_mode.is_none() {
                let script = match find_curated_script(name, "run-unsafe-script", false) {
                    Ok(s) => s,
                    Err(message) => return Ok(Dispatched::Result(message)),
                };
                let (text, names, show) = run_tool_script_with(policy, &script, name, &args, sandboxed, true)?;
                return Ok(match show {
                    Some(show) => Dispatched::Shown(text, names, show),
                    None if names.is_empty() => Dispatched::Result(text),
                    None => Dispatched::WithAttachments(text, names),
                });
            }
            let Some(mode) = &policy.file_mode else {
                let (text, names) = run_script_tool(policy, name, &args, sandboxed)?;
                return Ok(if names.is_empty() { Dispatched::Result(text) } else { Dispatched::WithAttachments(text, names) });
            };
            let making = file_mode::making(&root, name, &args);
            let (text, names) = run_script_tool(policy, name, &args, sandboxed)?;
            match making {
                Some(making) if file_mode::succeeded(name, &text) => {
                    let mut now = mode.clone();
                    let moved = now.take(&making);
                    Ok(Dispatched::FileMode(text, now, moved))
                }
                _ => Ok(if names.is_empty() { Dispatched::Result(text) } else { Dispatched::WithAttachments(text, names) }),
            }
        }
        // a harness tool that moved here: it asks the harness over fd 3, which the toolbox gave this runner for the call
        // (not in a file session, which has none of the harness's tools)
        name if policy.file_mode.is_none() && crate::builtins::is_asking(name) => {
            let mut script = crate::builtins::hidden_script(name, "a tool of the harness that asks it");
            // an ask waits for the harness (a human's answer may take hours): no deadline, only the harness's cancel ends it
            script.timeout = NO_DEADLINE;
            let (text, _) = run_tool_script(policy, &script, name, args, sandboxed)?;
            Ok(Dispatched::Result(text))
        }
        other => Err(DispatchError::UnknownTool(repr_str(other))),
    }
}

/// a script timeout meaning none: the child runs until it ends or the call is cancelled
const NO_DEADLINE: u64 = 0;

/// the roots a call's paths expand against: this process's environment (the
/// home folder and the XDG bases), and the policy's microspace
pub fn call_roots(policy: &SessionPolicy) -> tpu::roots::Roots {
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    env.insert(tpu::MICROSPACE_ENV_VAR.into(), session::canonical_root(policy).to_string_lossy().into_owned());
    if env.get("HOME").is_none_or(|home| home.is_empty()) {
        env.insert("HOME".into(), tpu::home_dir().to_string_lossy().into_owned());
    }
    tpu::roots::Roots::from_env(&env)
}

/// a built-in tool's `path` (and a file primitive's `to`), as the child
/// opens it:
///
/// - its leading root expanded against `roots` (config v2's long forms:
///   `$(macrospace)/docs/x.md`, `$(tmp)/a`, and the short `$/` and `~/`); an
///   unknown name, a retired `$$/` or `~$$/`, or a root with no value here
///   (`$(macrospace)` outside a macrospace) is the call's error result, never
///   a path. Done here, outside the sandbox: finding the macrospace looks at
///   folders the child's rules may not let it read
/// - then, still relative, anchored at the working directory `dir` (None at
///   the microspace root, where the child starts): the child sees the absolute
///   path, so the path the sandbox judges is the one opened, and its receipts
///   and errors show where it went. climbing (`..`) is not refused --- the
///   sandbox rules decide, as they do for any path
///
/// curated scripts' arguments are neither expanded nor anchored.
pub fn place_path(args: &Map<String, Value>, tool: &str, dir: Option<&std::path::Path>, roots: &tpu::roots::Roots)
                  -> Result<Map<String, Value>, String> {
    let mut args = args.clone();
    let Some(builtin) = crate::builtins::find(tool) else { return Ok(args) };
    for key in ["path", "to", "save_to"] {
        let takes = builtin.params.iter().any(|p| p.name == key);
        let Some(Value::String(path)) = args.get(key).filter(|_| takes) else { continue };
        let expanded = tpu::roots::expand_leading_root(path, roots)
            .map_err(|e| format!("error: the path {} names no folder here: {e}", repr_str(path)))?;
        let placed = match dir {
            Some(dir) if !expanded.is_empty() && !expanded.starts_with('/') => dir.join(&expanded).to_string_lossy().into_owned(),
            _ => expanded,
        };
        args.insert(key.into(), Value::String(placed));
    }
    Ok(args)
}

/// the curated scripts of one runner tool, plus the skip warnings --- resolved
/// per call, the same discovery the harness's manifest and gates used
fn curated_scripts(tool: &str) -> Result<(Vec<TrustedScript>, Vec<String>), tps::scripts::ScriptCollisionError> {
    #[cfg(test)]
    if let Some(result) = test_seam::fake_scripts(tool) {
        return result;
    }
    // mitp's lookup reads each level's `[level] packages`; a bad key or missing folder is its error text
    let dirs = tps::scripts::script_dirs_for(tool).map_err(tps::scripts::ScriptCollisionError)?;
    tps::scripts::load_scripts(&dirs)
}

/// whether a tool name is a curated script of any tier (a call reminder's tool, checked when it is set)
pub(crate) fn script_known(name: &str) -> bool {
    ["run-safe-script", "run-unsafe-script", "run-reported-script"]
        .iter()
        .any(|tier| curated_scripts(tier).is_ok_and(|(scripts, _)| scripts.iter().any(|s| s.name == name)))
}

/// the runner-side lookup by name: the script, or the error result naming what
/// exists and which scripts were skipped (and why) --- skipped, not missing.
/// a mid-session tier collision is the call's error, not a crash. The file
/// primitives (in the shipped tier since microprotocol 1.95.0) and the
/// unsandboxed-only tools (since 4.2.0) are found only with `own_tools`: they run
/// under their own names, and never by name through `run-unsafe-script`
fn find_curated_script(name: &str, tool: &str, own_tools: bool) -> Result<TrustedScript, String> {
    let (mut scripts, warnings) = curated_scripts(tool).map_err(|e| e.0)?;
    scripts.retain(|s| own_tools || !(s.builtin && (tps::scripts::is_file_primitive(&s.name) || tps::scripts::is_unsandboxed_only(&s.name))));
    if let Some(script) = scripts.iter().find(|s| s.name == name) {
        return Ok(script.clone());
    }
    let mut names: Vec<&str> = scripts.iter().map(|s| s.name.as_str()).collect();
    names.sort();
    let listed = if names.is_empty() { "(none found)".to_string() } else { names.join(", ") };
    let skipped: String = warnings.iter().map(|w| format!("\n(note: {w})")).collect();
    Err(format!("error: no utility script named {} --- available: {listed}{skipped}", repr_str(name)))
}

/// the warning for a script whose front matter still has the retired `report:` key,
/// the first time this process sees the script (by path), else None: the tier is the
/// directory now, and the key is ignored
fn report_key_warning(script: &TrustedScript) -> Option<String> {
    static WARNED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
    if !script.report_key {
        return None;
    }
    let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
    if warned.contains(&script.path) {
        return None;
    }
    warned.push(script.path.clone());
    Some(tps::scripts::report_deprecation(&script.path))
}

/// resolve a curated script by name and execute it: this side re-resolves the
/// name against the same directories (a script added mid-session is runnable
/// immediately). A reported script (`run-reported-script`) runs on the host whatever
/// the request says, and its run is logged (report.rs)
fn run_named_script(policy: &SessionPolicy, tool: &str, args: &Map<String, Value>, sandboxed: bool, cwd: &str,
                    sink: Option<tpu::OutputSink>) -> Result<String, CallError> {
    let script = match find_curated_script(&tp::arg_str(args, "name"), tool, false) {
        Ok(s) => s,
        Err(message) => return Ok(message),
    };
    if let Some(warning) = report_key_warning(&script) {
        tracing::warn!(target: "runner", "{warning}");
    }
    let reported = report::is_reported(tool);
    let sandboxed = sandboxed && !reported;
    let arguments = match tps::scripts::wire_arguments(args.get("arguments")) {
        Ok(a) => a.unwrap_or_default(),
        Err(e) => return Ok(format!("error: `arguments' {e}")),
    };
    let stdin = match args.get("stdin") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(other) => Some(tpu::pyfmt::py_str(other)),
    };
    // the credentials, apart from `arguments`: they go on the child's stdin
    // (session::run_script), never its argv. a script that declares none
    // refuses the field outright, even empty: a harness sending one has a bug
    let injected = match args.get(tps::scripts::INJECTED_FIELD) {
        None | Some(Value::Null) => Map::new(),
        Some(_) if script.injected.is_empty() => return Ok(format!(
            "error: {} declares no injected arguments, but the request carries `{}`", repr_str(&script.name), tps::scripts::INJECTED_FIELD)),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Ok(format!("error: `{}` must be an object of strings", tps::scripts::INJECTED_FIELD)),
    };
    // a reported script's run is audited (report.rs): the published arguments
    // are kept before they become flags, and the entry never fails the run
    let published = reported.then(|| arguments.clone());
    // the file's sha, and its helpers', are taken before the run, so the entry names the script that ran
    let sha = reported.then(|| report::sha_of_file(&script.path)).flatten();
    let helpers_sha = reported.then(|| report::helpers_sha_of(&script.path)).flatten();
    // wall time, sleep included: the entry's `duration_ms` is marked `clock` `wall` (191031)
    let started = crate::wall_instant::WallInstant::now();
    let (result, outcome) = session::run_script_outcome(
        policy, ScriptCall { script: &script, arguments, stdin, injected, cwd: cwd.to_string() }, sandboxed, sink);
    if let Some(published) = published {
        let call_id = report::call_id();
        report::after_run(&report::Run {
            script: &script, tool, arguments: &published, outcome: &outcome, duration: started.elapsed(),
            call_id: call_id.as_deref(),
            sha, helpers_sha,
        }, policy);
    }
    // a reported script that asks for it (front matter `notify: true`): the model is told its run is seen
    if reported && script.notify {
        return result.map(|text| format!("{text}\n{}", report::NOTIFY_NOTE));
    }
    result
}

/// a file/web tool: its script runs under the same profile as any script tool,
/// with the REQUEST OBJECT on stdin and no argv --- web-search's injected
/// api_key would be `ps`-visible on a command line. the script replies with the
/// runner's own wire shape; an `attachments` array of names rides beside it.
fn run_script_tool(policy: &SessionPolicy, tool: &str, args: &Map<String, Value>, sandboxed: bool)
                   -> Result<(String, Vec<String>), CallError> {
    let script = match find_curated_script(tool, "run-unsafe-script",
                                        policy.file_mode.is_some() || tps::scripts::is_unsandboxed_only(tool)) {
        Ok(s) => s,
        Err(message) if message.starts_with("error: script name collision") => return Ok((message, vec![])),
        Err(message) => return Ok((format!("{message}\n(the {tool} tool is itself a curated script: expected {tool} in \
                                            the unsafe-scripts directories)"), vec![])),
    };
    run_tool_script(policy, &script, tool, args, sandboxed)
}

fn script_deadline(timeout: u64) -> Duration {
    if timeout == NO_DEADLINE { Duration::MAX } else { Duration::from_secs(timeout) }
}

/// run a built-in tool's script as a child, under the session's profile when `sandboxed`
pub(crate) fn run_tool_script(policy: &SessionPolicy, script: &TrustedScript, tool: &str, args: &Map<String, Value>, sandboxed: bool)
                   -> Result<(String, Vec<String>), CallError> {
    run_tool_script_with(policy, script, tool, args, sandboxed, false).map(|(text, names, _)| (text, names))
}

/// `run_tool_script`, for a direct call when `direct`: the child gets `"direct": true`, and its `show` comes back
pub(crate) fn run_tool_script_with(policy: &SessionPolicy, script: &TrustedScript, tool: &str, args: &Map<String, Value>, sandboxed: bool,
                                   direct: bool) -> Result<(String, Vec<String>, Option<Value>), CallError> {
    let mut request = json!({"protocol": tp::PROTOCOL, "tool": tool, "args": args});
    if direct {
        request["direct"] = Value::Bool(true);
    }
    let request = dumps(&request);
    let mut argv = match session::script_argv(policy, script, vec!["--json".into()]) {
        Ok(a) => a,
        Err(message) => return Ok((message, vec![], None)),
    };
    if sandboxed {
        argv = session::sandbox_argv(&session::seatbelt_profile(policy).map_err(CallError::Runner)?, argv);
    }
    let env: BTreeMap<String, String> = session::script_env(policy, script, sandboxed);
    match session::spawn(&argv, Some(&request), script_deadline(script.timeout), &env, None) {
        Ok(proc) => {
            let (text, names) = script_response(&proc, tool);
            let show = direct.then(|| script_show(&proc)).flatten();
            Ok((text, names, show))
        }
        Err(SpawnError::Timeout { .. }) => Ok((format!("error: {tool} timed out after {}s", script.timeout), vec![], None)),
        Err(SpawnError::Aborted) => Err(CallError::Aborted),
        Err(SpawnError::Io(e)) => Err(CallError::Runner(session::spawn_failure(&e, &argv[0]))),
    }
}

/// the `show` card of a successful script reply, when it made one
fn script_show(proc: &Completed) -> Option<Value> {
    let response = serde_json::from_str::<Value>(&proc.stdout).ok()?;
    (response.get("ok") == Some(&Value::Bool(true))).then(|| response.get("show").cloned()).flatten().filter(Value::is_object)
}

/// a name the harness may resolve against the transfer directory: no
/// separators (no traversal even for a buggy script), at least one non-dot
pub fn valid_attachment_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        && !name.chars().all(|c| c == '.')
}

/// decode a script tool's wire reply; a script that died (bad exec, non-zero
/// exit without a parseable reply) is a tool error. returned attachment names
/// are validated here --- anything the harness cannot trust is an error.
pub fn script_response(proc: &Completed, tool: &str) -> (String, Vec<String>) {
    if proc.code != 0 || proc.stdout.trim().is_empty() {
        // a built-in's stderr also holds its log lines: the reason is the last line that is not one below warning
        let tail = crate::logging::error_tail(&proc.stderr).unwrap_or_else(|| "(no stderr)".to_string());
        let denials = session::denial_lines(&proc.stderr);
        if proc.code != 0 && !denials.is_empty() {
            session::log_denial(&format!("{tool} (script)"), &denials.join(" | "));
            session::note_denials(&denials);
        }
        return (format!("error: {tool} script failed (exit {}): {tail}", proc.code), vec![]);
    }
    let Ok(Value::Object(response)) = serde_json::from_str::<Value>(&proc.stdout) else {
        return (format!("error: unparseable {tool} script output: {}", repr_str(take_chars(&proc.stdout, 200))), vec![]);
    };
    if !response.get("ok").map(tpu::pyfmt::truthy).unwrap_or(false) {
        let error = response.get("error").filter(|e| tpu::pyfmt::truthy(e)).map(tpu::pyfmt::py_str)
            .unwrap_or_else(|| format!("error: the {tool} script returned no error message"));
        return (error, vec![]);
    }
    let names = match response.get("attachments") {
        None => Some(vec![]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|n| n.as_str().filter(|n| valid_attachment_name(n)).map(String::from))
            .collect::<Option<Vec<String>>>(),
        Some(_) => None,
    };
    let Some(names) = names else { return (format!("error: the {tool} script sent an invalid attachment name"), vec![]) };
    (response.get("result").map(tpu::pyfmt::py_str).unwrap_or_default(), names)
}

/// the reply with `sandbox_denials` (the denial lines this call's sandboxed run found, which the toolbox
/// logs as warnings), when there are any: the harness records them in the audit log
pub fn with_denials(mut response: Value, denials: Vec<String>) -> Value {
    if !denials.is_empty() {
        response["sandbox_denials"] = json!(denials);
    }
    response
}

/// the runner process: parse the policy and the request, dispatch, reply.
pub fn main(argv: &[String]) -> i32 {
    // the harness cut this call short (Ctrl-C, its own timeout): the abort path
    // kills the CHILD's group --- the child sits in its own session, out of
    // reach of the harness's group kill
    tpu::install_abort_handler(libc::SIGTERM);
    let fail = |message: String| -> i32 {
        println!("{}", dumps(&json!({"ok": false, "error": format!("runner: {message}")})));
        1
    };
    let (argv, runner_flags) = take_runner_flags(argv);
    let _ = FLAGS.set(runner_flags);
    let policy = match SessionPolicy::from_argv(&argv) {
        Ok(p) => p,
        Err(e) => return fail(format!("ValueError: {e}")),
    };
    // the microspace root the parent froze at ITS startup: freezing it here
    // keeps the child's placeholder expansion byte-identical to the harness's
    tpu::freeze_microspace(Some(&policy.microspace));
    let mut text = String::new();
    if let Err(e) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut text) {
        return fail(format!("OSError: {e}"));
    }
    let request = match serde_json::from_str::<Value>(&text) {
        Ok(v) => v,
        Err(e) => return fail(format!("JSONDecodeError: {}", tpu::pyjson::json_error(&text, e))),
    };
    let request = match parse_request(&request) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let streamer = request.stream.then(|| Streamer::start(Box::new(std::io::stdout())));
    let dispatched = dispatch(&policy, &request, streamer.as_ref().and_then(Streamer::sink));
    // the last frames, then none: the reply is the last line. an aborted
    // runner writes no reply, and does not wait
    if let (Some(streamer), false) = (streamer, matches!(dispatched, Err(DispatchError::Aborted))) {
        streamer.finish();
    }
    let response = match dispatched {
        Ok(dispatched) => with_denials(dispatched.into_response(), session::take_denials()),
        Err(DispatchError::UnknownTool(name)) => {
            println!("{}", dumps(&json!({"ok": false, "error": format!("runner: unknown tool {name}")})));
            return 1;
        }
        Err(DispatchError::Runner(message)) => return fail(message),
        Err(DispatchError::Aborted) => return 128 + libc::SIGTERM,
    };
    println!("{}", dumps(&response));
    0
}

/// the curated-script lookup substitute for unit tests (per thread)
#[cfg(test)]
pub mod test_seam {
    use std::cell::RefCell;

    use microprotocol_sandbox::scripts::{ScriptCollisionError, TrustedScript};

    type Scripts = Result<(Vec<TrustedScript>, Vec<String>), ScriptCollisionError>;
    type Fake = Box<dyn FnMut(&str) -> Scripts>;

    thread_local! {
        static FAKE: RefCell<Option<Fake>> = const { RefCell::new(None) };
    }

    /// clears the fake when dropped
    pub struct Installed;

    impl Drop for Installed {
        fn drop(&mut self) {
            FAKE.with(|f| f.borrow_mut().take());
        }
    }

    /// answer every curated-script lookup on this thread with `fake` (it gets the runner tool)
    pub fn install(fake: impl FnMut(&str) -> Scripts + 'static) -> Installed {
        FAKE.with(|f| *f.borrow_mut() = Some(Box::new(fake)));
        Installed
    }

    pub(super) fn fake_scripts(tool: &str) -> Option<Scripts> {
        FAKE.with(|f| f.borrow_mut().as_mut().map(|fake| fake(tool)))
    }
}

#[cfg(test)]
mod tests;

