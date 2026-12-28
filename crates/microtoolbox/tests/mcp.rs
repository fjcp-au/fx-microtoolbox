//! The toolbox's MCP client (src/mcp.rs): `mcp_servers`, `mcp_call` and
//! `mcp_cancel` on the control channel, against microprotocol-testkit's
//! `mcp-fixture-server`. This test plays the harness.
//!
//! The fixture is a binary of a crate this one depends on only as a library,
//! so it is built here, once, from the local fx-microprotocol checkout, into
//! `tmp/fixture-target/`; `MCP_FIXTURE_SERVER` names one already built.
//! Servers run on the host (`trust = "host"`): the seatbelt is not what these
//! test, bar the one that checks a sandboxed server is held to the session's
//! rules.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use microprotocol::mcp::{McpServerSpec, McpTransportSpec, Trust};
use microprotocol_util::mcp_policy::Approval;
use serde_json::{json, Value};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");
const TOKEN: &str = "test-token";
const WAIT: Duration = Duration::from_secs(20);
const SPECS: [&str; 2] = ["2025-11-25", "2026-07-28"];
/// the fixture's tools: its twelve fixed ones and `weird.name`
const FIXTURE_TOOLS: usize = 13;

/// the fixture server's path, built if need be
fn fixture() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Ok(path) = std::env::var("MCP_FIXTURE_SERVER") {
            return path;
        }
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        // fx-microprotocol sits beside the repo, or beside the main checkout when this is a worktree
        let manifest = here.ancestors().map(|dir| dir.join("fx-microprotocol/Cargo.toml")).find(|path| path.is_file())
            .expect("an fx-microprotocol checkout beside the repo (or beside the main checkout, in a worktree)");
        let target = here.join("../../tmp/fixture-target");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let status = Command::new(cargo)
            .args(["build", "--quiet", "--manifest-path"]).arg(&manifest)
            .args(["-p", "microprotocol-testkit", "--bin", "mcp-fixture-server", "--target-dir"]).arg(&target)
            .status().expect("cargo runs");
        assert!(status.success(), "the fixture server did not build");
        target.join("debug/mcp-fixture-server").canonicalize().unwrap().to_string_lossy().into_owned()
    })
}

/// a host-run stdio server of the fixture, with its arguments
fn spec(name: &str, args: &[&str]) -> McpServerSpec {
    command_spec(name, fixture(), args)
}

fn command_spec(name: &str, command: &str, args: &[&str]) -> McpServerSpec {
    McpServerSpec {
        name: name.into(),
        transport: McpTransportSpec::Stdio {
            command: command.into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            cwd: None,
            env: BTreeMap::new(),
        },
        trust: Trust::Host,
        approval: Approval::Never,
        tools: None,
        rules: vec![],
        always: false,
        defer: false,
        auth: None,
    }
}

fn with_spec(name: &str, revision: &str, extra: &[&str]) -> McpServerSpec {
    let mut args = vec!["--spec", revision];
    args.extend_from_slice(extra);
    spec(name, &args)
}

struct Harness {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Value>,
    seen: Vec<Value>,
    next_call: u64,
    _own: Option<tempfile::TempDir>,
}

impl Harness {
    fn start() -> Harness {
        Harness::start_env(&[])
    }

    /// `env`: more environment for the toolbox (the timeouts)
    fn start_env(env: &[(&str, &str)]) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = Harness::start_in(dir.path(), env);
        harness._own = Some(dir);
        harness
    }

    /// the microspace, and the state directory under it, are `root`
    fn start_in(root: &Path, env: &[(&str, &str)]) -> Harness {
        Harness::start_with(root, env, &[])
    }

    /// as `start_proxied`, with more environment for the toolbox
    fn start_proxied_env(port: u16, env: &[(&str, &str)]) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = Harness::start_with(dir.path(), env, &["--proxy-port", &port.to_string()]);
        harness._own = Some(dir);
        harness
    }

    /// a toolbox whose session proxy is `port` (the HTTP servers' route)
    fn start_proxied(port: u16) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let mut harness = Harness::start_with(dir.path(), &[], &["--proxy-port", &port.to_string()]);
        harness._own = Some(dir);
        harness
    }

    /// `args`: more arguments for the toolbox
    fn start_with(root: &Path, env: &[(&str, &str)], args: &[&str]) -> Harness {
        Harness::start_ruled(root, env, args, "[]")
    }

    /// `rules`: the session's sandbox rules, as JSON
    fn start_ruled(root: &Path, env: &[(&str, &str)], args: &[&str], rules: &str) -> Harness {
        std::fs::create_dir_all(root.join(".microspace/transfer")).unwrap();
        let mut command = Command::new(EXE);
        command
            .args(["--serve", "--socket", &root.join("t.sock").to_string_lossy(), "--rules", rules, "--env", "{}", "--shell", "/bin/sh",
                   "--microspace", &root.to_string_lossy()])
            .args(args)
            .env("MICA_TOOLBOX_TOKEN", TOKEN)
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_CONFIG_HOME", root.join("xdg"))
            // quick restarts and a quick stop
            .env("MICA_TEST_TOOLBOX_MCP_BACKOFF_MS", "20")
            .env("MICA_TEST_TOOLBOX_MCP_GRACE_MS", "500")
            .current_dir(root)
            .stdin(Stdio::piped()).stdout(Stdio::piped());
        for (key, _) in std::env::vars().filter(|(k, _)| k.starts_with("MICA_") && !k.starts_with("MICA_TOOLBOX_TOKEN")) {
            command.env_remove(key);
        }
        command.envs(env.iter().copied());
        let mut child = command.spawn().unwrap();
        let stdin = child.stdin.take();
        let out = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                if let Ok(value) = serde_json::from_str::<Value>(&line) {
                    if tx.send(value).is_err() {
                        break;
                    }
                }
            }
        });
        let mut harness = Harness { child, stdin, lines, seen: vec![], next_call: 100, _own: None };
        let ready = harness.wait_for("ready", |m| m["type"] == "ready");
        assert_eq!(ready["protocol"], 12);
        harness
    }

    fn send(&mut self, message: Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{message}").unwrap();
    }

    /// the first line, seen or to come, that `pred` takes; it is consumed
    fn wait_within(&mut self, what: &str, within: Duration, pred: impl Fn(&Value) -> bool) -> Value {
        if let Some(at) = self.seen.iter().position(&pred) {
            return self.seen.remove(at);
        }
        let deadline = Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(message) if pred(&message) => return message,
                Ok(message) => self.seen.push(message),
                Err(_) => panic!("no {what} within {within:?}; the other lines: {:#?}", self.seen),
            }
        }
    }

    fn wait_for(&mut self, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        self.wait_within(what, WAIT, pred)
    }

    fn servers(&mut self, specs: &[McpServerSpec]) {
        self.send(json!({"type": "mcp_servers", "servers": specs}));
    }

    /// start the servers and wait for each to settle: the statuses, by server
    fn start_servers(&mut self, specs: &[McpServerSpec]) -> BTreeMap<String, Value> {
        self.servers(specs);
        specs.iter().map(|s| {
            let name = s.name.clone();
            let status = self.wait_for(&format!("a status of {name}"), |m| {
                m["type"] == "mcp_status" && m["server"] == name.as_str() && m["state"] != "restarted"
            });
            (name, status)
        }).collect()
    }

    /// the tools lines of a server seen so far, oldest first
    fn tools_of(&mut self, server: &str) -> Value {
        self.wait_for(&format!("tools of {server}"), |m| m["type"] == "mcp_tools" && m["server"] == server)
    }

    fn call_id(&mut self) -> u64 {
        self.next_call += 1;
        self.next_call
    }

    fn send_call(&mut self, server: &str, tool: &str, arguments: Value) -> u64 {
        let id = self.call_id();
        self.send(json!({"type": "mcp_call", "id": id, "server": server, "tool": tool, "arguments": arguments}));
        id
    }

    /// a call whose whole result is to be saved at `save_to`
    fn call_saving(&mut self, server: &str, tool: &str, arguments: Value, save_to: &str) -> Value {
        let id = self.call_id();
        self.send(json!({"type": "mcp_call", "id": id, "server": server, "tool": tool, "arguments": arguments, "save_to": save_to}));
        self.result_of(id)
    }

    fn result_of(&mut self, id: u64) -> Value {
        self.wait_for(&format!("the result of {id}"), |m| m["type"] == "mcp_result" && m["id"] == id)
    }

    fn call(&mut self, server: &str, tool: &str, arguments: Value) -> Value {
        let id = self.send_call(server, tool, arguments);
        self.result_of(id)
    }

    /// close the control channel and wait for the toolbox to go
    fn finish(mut self) -> bool {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if self.child.try_wait().unwrap().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        drop(self.stdin.take());
        for _ in 0..100 {
            if self.child.try_wait().is_ok_and(|s| s.is_some()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn text(result: &Value) -> String {
    result["content"].as_array().into_iter().flatten()
        .filter(|p| p["type"] == "text").filter_map(|p| p["text"].as_str()).collect::<Vec<_>>().join("\n")
}

fn flag(value: &Value, name: &str) -> bool {
    value[name].as_bool().unwrap_or(false)
}

fn names(tools: &Value) -> Vec<String> {
    tools["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
}

#[test]
fn a_server_starts_on_either_revision_and_its_tools_come_before_its_status() {
    for revision in SPECS {
        let mut toolbox = Harness::start();
        let status = toolbox.start_servers(&[with_spec("fixture", revision, &[])]).remove("fixture").unwrap();
        assert_eq!(status["state"], "started", "{revision}: {status}");
        assert_eq!(status["spec"], revision);
        assert!(status["detail"].as_str().unwrap().contains("fixture"), "{status}");
        // the status came after the tools: they are already waiting
        let tools = toolbox.tools_of("fixture");
        assert_eq!(names(&tools).len(), FIXTURE_TOOLS, "{revision}");
        assert_eq!(tools["offered"], FIXTURE_TOOLS);
        assert!(tools["hash"].as_str().is_some_and(|h| h.len() == 64), "{tools}");
        assert!(tools["previous_hash"].is_null(), "{tools}");
        assert!(tools["tools"][0]["inputSchema"].is_object(), "{tools}");
    }
}

#[test]
fn a_tool_call_returns_its_text_and_a_server_error_is_marked() {
    for revision in SPECS {
        let mut toolbox = Harness::start();
        toolbox.start_servers(&[with_spec("fixture", revision, &[])]);
        let echo = toolbox.call("fixture", "echo", json!({"text": "hello"}));
        assert_eq!(text(&echo), "hello", "{revision}");
        assert!(!flag(&echo, "is_error") && !flag(&echo, "aborted") && !flag(&echo, "truncated"), "{echo}");
        assert_eq!(text(&toolbox.call("fixture", "add", json!({"a": 2, "b": 3.5}))), "5.5");
        assert!(flag(&toolbox.call("fixture", "fail", json!({})), "is_error"));
        // a call the server answers with a JSON-RPC error
        let bad = toolbox.call("fixture", "nope", json!({}));
        assert!(flag(&bad, "is_error") && text(&bad).contains("-32602"), "{bad}");
        let weird = toolbox.call("fixture", "weird.name", json!({}));
        assert_eq!(text(&weird), "ran weird.name");
    }
}

#[test]
fn images_pass_and_other_content_is_a_note() {
    let mut toolbox = Harness::start();
    toolbox.start_servers(&[spec("fixture", &[])]);
    let image = toolbox.call("fixture", "image", json!({}));
    let parts = image["content"].as_array().unwrap();
    let png = parts.iter().find(|p| p["type"] == "image").unwrap_or_else(|| panic!("{image}"));
    assert_eq!(png["mime_type"], "image/png");
    assert!(png["data"].as_str().unwrap().starts_with("iVBOR"));
    let audio = toolbox.call("fixture", "audio", json!({}));
    assert!(audio["content"].as_array().unwrap().iter().all(|p| p["type"] == "text"), "{audio}");
    assert!(text(&audio).contains("audio"), "the note names the type: {audio}");
}

#[test]
fn a_big_result_is_cut_and_says_so() {
    let mut toolbox = Harness::start();
    toolbox.start_servers(&[spec("fixture", &[])]);
    let big = toolbox.call("fixture", "big", json!({"bytes": 120_000}));
    assert!(flag(&big, "truncated"), "{}", text(&big).len());
    assert_eq!(text(&big).chars().count(), 50_000);
    let small = toolbox.call("fixture", "big", json!({"bytes": 100}));
    assert!(!flag(&small, "truncated"));
    assert_eq!(text(&small).len(), 100);
}

#[test]
fn the_allow_list_narrows_the_tools_and_refuses_the_rest() {
    let mut toolbox = Harness::start();
    let mut narrow = spec("fixture", &[]);
    narrow.tools = Some(vec!["echo".into(), "ad*".into()]);
    toolbox.start_servers(&[narrow]);
    let tools = toolbox.tools_of("fixture");
    let mut listed = names(&tools);
    listed.sort();
    assert_eq!(listed, ["add", "add_tool", "echo"]);
    assert_eq!(tools["offered"], FIXTURE_TOOLS, "offered counts what the server has");
    assert_eq!(text(&toolbox.call("fixture", "echo", json!({"text": "x"}))), "x");
    let refused = toolbox.call("fixture", "fail", json!({}));
    assert!(flag(&refused, "is_error") && text(&refused).contains("not in the tools list"), "{refused}");
}

#[test]
fn a_call_to_a_server_there_is_not_is_an_error() {
    let mut toolbox = Harness::start();
    let none = toolbox.call("ghost", "echo", json!({}));
    assert!(flag(&none, "is_error") && text(&none).contains("ghost"), "{none}");
    toolbox.start_servers(&[spec("fixture", &[])]);
    let other = toolbox.call("ghost", "echo", json!({}));
    assert!(flag(&other, "is_error"));
}

#[test]
fn a_server_gets_its_own_env_and_not_the_toolbox_token() {
    let mut toolbox = Harness::start();
    let mut with_env = spec("fixture", &[]);
    if let McpTransportSpec::Stdio { env, .. } = &mut with_env.transport {
        env.insert("FIXTURE_VAR".into(), "from the spec".into());
    }
    toolbox.start_servers(&[with_env]);
    assert_eq!(text(&toolbox.call("fixture", "env", json!({"name": "FIXTURE_VAR"}))), "from the spec");
    assert_eq!(text(&toolbox.call("fixture", "env", json!({"name": "MICA_TOOLBOX_TOKEN"}))), "<unset>");
}

#[test]
fn a_server_that_will_not_start_is_failed_with_its_stderr_and_the_others_start() {
    let mut toolbox = Harness::start();
    let broken = command_spec("broken", "/bin/sh", &["-c", "echo first >&2; echo oops was here >&2; exit 3"]);
    let missing = command_spec("missing", "/nonexistent/server", &[]);
    let http = McpServerSpec {
        transport: McpTransportSpec::Http { url: "https://example.invalid/mcp".into(), headers: BTreeMap::new() },
        ..spec("web", &[])
    };
    let status = toolbox.start_servers(&[broken, missing, http, spec("fixture", &[])]);
    assert_eq!(status["fixture"]["state"], "started");
    assert_eq!(status["broken"]["state"], "failed");
    assert!(status["broken"]["stderr"].as_str().unwrap().contains("oops was here"), "{}", status["broken"]);
    assert_eq!(status["missing"]["state"], "failed");
    assert!(status["missing"]["detail"].as_str().unwrap().contains("/nonexistent/server"), "{}", status["missing"]);
    assert_eq!(status["web"]["state"], "failed");
    assert!(status["web"]["detail"].as_str().unwrap().contains("no session proxy"), "{}", status["web"]);
    // a failed server lists no tools, and a call to it says why
    let call = toolbox.call("broken", "echo", json!({}));
    assert!(flag(&call, "is_error") && text(&call).contains("is down"), "{call}");
    assert!(toolbox.seen.iter().all(|m| !(m["type"] == "mcp_tools" && m["server"] != "fixture")), "{:?}", toolbox.seen);
}

#[test]
fn a_spec_that_cannot_be_read_is_failed_under_its_name() {
    let mut toolbox = Harness::start();
    toolbox.send(json!({"type": "mcp_servers", "servers": [{"name": "odd", "transport": {"type": "carrier-pigeon"}}, 7]}));
    let status = toolbox.wait_for("a status", |m| m["type"] == "mcp_status");
    assert_eq!((status["server"].as_str(), status["state"].as_str()), (Some("odd"), Some("failed")), "{status}");
}

#[test]
fn a_server_that_never_answers_fails_at_the_start_timeout_and_is_killed() {
    let mut toolbox = Harness::start_env(&[("MICA_TEST_TOOLBOX_MCP_START_MS", "600")]);
    let started = Instant::now();
    let status = toolbox.start_servers(&[spec("hung", &["--hang"]), spec("fixture", &[])]);
    assert_eq!(status["hung"]["state"], "failed");
    assert_eq!(status["fixture"]["state"], "started");
    assert!(started.elapsed() < Duration::from_secs(15));
}

#[test]
fn a_server_that_exits_is_restarted_by_the_next_call() {
    for revision in SPECS {
        let mut toolbox = Harness::start();
        toolbox.start_servers(&[with_spec("fixture", revision, &[])]);
        let crashed = toolbox.call("fixture", "crash", json!({}));
        assert!(flag(&crashed, "is_error") && text(&crashed).contains("exited"), "{crashed}");
        let again = toolbox.call("fixture", "echo", json!({"text": "back"}));
        assert_eq!(text(&again), "back", "{revision}");
        let restarted = toolbox.wait_for("a restarted status", |m| m["type"] == "mcp_status" && m["state"] == "restarted");
        assert_eq!(restarted["server"], "fixture");
        assert_eq!(restarted["spec"], revision);
    }
}

#[test]
fn a_server_that_keeps_dying_goes_down_and_calls_then_fail_at_once() {
    let mut toolbox = Harness::start();
    // dies after its handshake, every time
    toolbox.start_servers(&[spec("flaky", &["--die-after", "3"])]);
    // each call finds the server dead, restarts it and loses it again, until the cap
    let mut last = Value::Null;
    for _ in 0..8 {
        last = toolbox.call("flaky", "echo", json!({"text": "x"}));
        assert!(flag(&last, "is_error"), "{last}");
        if text(&last).contains("is down") {
            break;
        }
    }
    assert!(text(&last).contains("MCP server flaky is down"), "{last}");
    let down = toolbox.wait_for("a down status", |m| m["type"] == "mcp_status" && m["state"] == "down");
    assert_eq!(down["server"], "flaky");
    let started = Instant::now();
    let fast = toolbox.call("flaky", "echo", json!({}));
    assert!(text(&fast).contains("is down") && started.elapsed() < Duration::from_secs(2), "{fast}");
}

#[test]
fn a_call_that_works_forgives_the_restarts_before_it() {
    let mut toolbox = Harness::start();
    toolbox.start_servers(&[spec("fixture", &[])]);
    // more crashes than the cap, each followed by a good call: never down
    for _ in 0..5 {
        assert!(flag(&toolbox.call("fixture", "crash", json!({})), "is_error"));
        assert_eq!(text(&toolbox.call("fixture", "echo", json!({"text": "ok"}))), "ok");
    }
    assert!(toolbox.seen.iter().all(|m| m["state"] != "down"), "{:?}", toolbox.seen);
}

#[test]
fn a_cancelled_call_answers_aborted_and_the_server_goes_on() {
    for revision in SPECS {
        let mut toolbox = Harness::start();
        toolbox.start_servers(&[with_spec("fixture", revision, &[])]);
        let id = toolbox.send_call("fixture", "slow", json!({"ms": 30_000}));
        std::thread::sleep(Duration::from_millis(300));
        toolbox.send(json!({"type": "mcp_cancel", "id": id}));
        let started = Instant::now();
        let result = toolbox.result_of(id);
        assert!(flag(&result, "aborted"), "{revision}: {result}");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(text(&toolbox.call("fixture", "echo", json!({"text": "after"}))), "after");
    }
}

#[test]
fn a_cancel_of_a_call_that_is_over_or_unknown_is_ignored() {
    let mut toolbox = Harness::start();
    toolbox.start_servers(&[spec("fixture", &[])]);
    toolbox.send(json!({"type": "mcp_cancel", "id": 9999}));
    let done = toolbox.call("fixture", "echo", json!({"text": "x"}));
    assert_eq!(text(&done), "x");
}

#[test]
fn a_call_that_takes_too_long_is_an_error_and_is_cancelled() {
    let mut toolbox = Harness::start_env(&[("MICA_TEST_TOOLBOX_MCP_CALL_MS", "500")]);
    toolbox.start_servers(&[spec("fixture", &[])]);
    let slow = toolbox.call("fixture", "slow", json!({"ms": 30_000}));
    assert!(flag(&slow, "is_error") && text(&slow).contains("did not finish"), "{slow}");
    assert_eq!(text(&toolbox.call("fixture", "echo", json!({"text": "still here"}))), "still here");
}

#[test]
fn calls_overlap_on_one_server() {
    let mut toolbox = Harness::start();
    toolbox.start_servers(&[spec("fixture", &[])]);
    let slow = toolbox.send_call("fixture", "slow", json!({"ms": 1500}));
    let quick = toolbox.send_call("fixture", "echo", json!({"text": "quick"}));
    let first = toolbox.wait_for("a result", |m| m["type"] == "mcp_result");
    assert_eq!(first["id"], quick, "the quick call is not held up by the slow one");
    assert_eq!(text(&toolbox.result_of(slow)), "slept 1500 ms");
}

#[test]
fn a_changed_tool_list_is_sent_again_on_either_revision() {
    for revision in SPECS {
        let mut toolbox = Harness::start();
        toolbox.start_servers(&[with_spec("fixture", revision, &[])]);
        let first = toolbox.tools_of("fixture");
        assert_eq!(text(&toolbox.call("fixture", "add_tool", json!({"name": "later"}))), "added later");
        let second = toolbox.wait_for("a longer tool list", |m| {
            m["type"] == "mcp_tools" && m["tools"].as_array().is_some_and(|t| t.iter().any(|t| t["name"] == "later"))
        });
        assert_eq!(second["offered"], FIXTURE_TOOLS + 1, "{revision}");
        assert_ne!(second["hash"], first["hash"]);
        assert_eq!(second["previous_hash"], first["hash"], "{revision}");
    }
}

#[test]
fn the_tools_digest_is_remembered_between_sessions_and_a_change_shows() {
    let root = tempfile::tempdir().unwrap();
    let first = {
        let mut toolbox = Harness::start_in(root.path(), &[]);
        toolbox.start_servers(&[spec("fixture", &[])]);
        toolbox.tools_of("fixture")
    };
    assert!(first["previous_hash"].is_null());
    let mut toolbox = Harness::start_in(root.path(), &[]);
    toolbox.start_servers(&[spec("fixture", &[])]);
    let second = toolbox.tools_of("fixture");
    assert_eq!(second["hash"], first["hash"]);
    assert_eq!(second["previous_hash"], first["hash"], "a new session says what the last one saw");
    // the order the server lists them in does not change the digest
    drop(toolbox);
    let mut toolbox = Harness::start_in(root.path(), &[]);
    toolbox.start_servers(&[spec("fixture", &["--reverse"])]);
    assert_eq!(toolbox.tools_of("fixture")["hash"], first["hash"]);
}

#[test]
fn a_server_is_stopped_when_the_toolbox_ends() {
    let root = tempfile::tempdir().unwrap();
    let pid_file = root.path().join("server.pid");
    // the shell's pid is the server's, after the exec
    let script = format!("echo $$ > {}; exec {} --spec 2025-11-25", pid_file.display(), fixture());
    let mut toolbox = Harness::start_in(root.path(), &[]);
    let status = toolbox.start_servers(&[command_spec("fixture", "/bin/sh", &["-c", &script])]);
    assert_eq!(status["fixture"]["state"], "started");
    let pid: i32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
    assert_eq!(unsafe { libc::kill(pid, 0) }, 0, "the server runs");
    assert!(toolbox.finish(), "the toolbox did not end");
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "the server is gone with it");
}

/// the toolbox ends with a server that `extra` makes stubborn: the server must
/// be gone, and the end must have waited out `waits` grace periods (the
/// harness's grace is 500 ms), one per step of the escalation
fn a_stubborn_server_is_stopped(revision: &str, extra: &[&str], waits: u32) {
    let root = tempfile::tempdir().unwrap();
    let pid_file = root.path().join("server.pid");
    let script = format!("echo $$ > {}; exec {} --spec {revision} {}", pid_file.display(), fixture(), extra.join(" "));
    let mut toolbox = Harness::start_in(root.path(), &[]);
    let status = toolbox.start_servers(&[command_spec("fixture", "/bin/sh", &["-c", &script])]);
    assert_eq!(status["fixture"]["state"], "started", "{revision} {extra:?}");
    let pid: i32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
    assert_eq!(unsafe { libc::kill(pid, 0) }, 0, "the server runs");
    let begun = std::time::Instant::now();
    assert!(toolbox.finish(), "the toolbox did not end: {revision} {extra:?}");
    let took = begun.elapsed();
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "the server is gone with it: {revision} {extra:?}");
    let floor = Duration::from_millis(500) * waits;
    assert!(took >= floor, "the stop gave up too soon ({took:?}, wanted {floor:?}): {revision} {extra:?}");
}

#[test]
fn a_server_that_ignores_its_stdin_closing_is_ended_by_sigterm() {
    for revision in SPECS {
        a_stubborn_server_is_stopped(revision, &["--ignore-eof"], 1);
    }
}

#[test]
fn a_server_that_ignores_sigterm_too_is_ended_by_sigkill() {
    for revision in SPECS {
        a_stubborn_server_is_stopped(revision, &["--ignore-eof", "--ignore-sigterm"], 2);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_sandboxed_server_is_held_to_the_sessions_rules() {
    let mut toolbox = Harness::start();
    // the session's rules (none) allow no write outside the sandbox's own places
    let probe = std::path::PathBuf::from(std::env::var("HOME").unwrap()).join(".mcp-sandbox-probe");
    let _ = std::fs::remove_file(&probe);
    let script = format!("echo x > {} && exec {} --spec 2025-11-25", probe.display(), fixture());
    let mut sandboxed = command_spec("fixture", "/bin/sh", &["-c", &script]);
    sandboxed.trust = Trust::Sandbox;
    let status = toolbox.start_servers(&[sandboxed]).remove("fixture").unwrap();
    let wrote = probe.exists();
    let _ = std::fs::remove_file(&probe);
    assert!(!wrote, "the sandboxed server wrote outside the rules");
    assert_eq!(status["state"], "failed", "{status}");
}

// ---- streamable HTTP: the toolbox's session proxy is also the server ----
//
// The toolbox sends an HTTP server's traffic through the session proxy it is
// given (`--proxy-port`): for an http:// URL, requests to the absolute URI
// (a CONNECT is for https). The bridge is such a proxy and the server too: it
// forwards each JSON-RPC body to a fixture server over stdio and returns its
// answer. A CONNECT is taken too, for a tunnel it then serves the same way.

/// the secret header of the specs below; it must never show in a status
const SECRET: &str = "Bearer s3cret-token";

/// what the bridge plays besides a plain server
#[derive(Clone, Copy, Default)]
struct Mode {
    /// the proxy refuses every request and CONNECT (403)
    refuse: bool,
    /// every answer is an event stream, with a notice before the response
    sse: bool,
    /// a 2025-11-25 session: an id given at `initialize`
    sessions: bool,
}

/// one request the bridge took, its header names in lower case
#[derive(Clone)]
struct Seen {
    method: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

impl Seen {
    fn rpc(&self) -> &str {
        self.body["method"].as_str().unwrap_or("")
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

struct Upstream {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
}

impl Upstream {
    fn spawn(revision: &str) -> Upstream {
        let mut child = Command::new(fixture())
            .args(["--spec", revision])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
            .spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Upstream { child, stdin, out }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

enum Answer {
    Whole(Vec<u8>),
    /// an event stream that stays open: the events to send first
    Stream(Vec<u8>),
}

struct BridgeState {
    mode: Mode,
    revision: String,
    upstream: Mutex<Option<Upstream>>,
    seen: Mutex<Vec<Seen>>,
    targets: Mutex<Vec<String>>,
    sessions: AtomicUsize,
    expire: AtomicBool,
    /// when set, a request whose `Authorization` differs is refused with a 401
    accept: Mutex<Option<String>>,
    /// when set, every request is refused with a 403 challenging this scope
    scope_403: Mutex<Option<String>>,
}

struct Bridge {
    port: u16,
    state: Arc<BridgeState>,
}

fn reply(status: u16, extra: &[(&str, String)], content_type: &str, body: &str) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n", body.len());
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body.as_bytes());
    bytes
}

impl Bridge {
    fn start(revision: &str, mode: Mode) -> Bridge {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(BridgeState {
            mode,
            revision: revision.into(),
            upstream: Mutex::new(None),
            seen: Mutex::new(vec![]),
            targets: Mutex::new(vec![]),
            sessions: AtomicUsize::new(0),
            expire: AtomicBool::new(false),
            accept: Mutex::new(None),
            scope_403: Mutex::new(None),
        });
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let state = shared.clone();
                std::thread::spawn(move || state.serve(stream));
            }
        });
        Bridge { port, state }
    }

    fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    /// the request target of each request, first to last
    fn targets(&self) -> Vec<String> {
        self.state.targets.lock().unwrap().clone()
    }

    /// the server forgets its session: the next request that has one gets a 404
    /// from now on only this `Authorization` is taken; others get a 401
    fn accept_only(&self, value: &str) {
        *self.state.accept.lock().unwrap() = Some(value.into());
    }

    /// from now on every request is refused: 403, `insufficient_scope`, this scope
    fn demand_scope(&self, scope: &str) {
        *self.state.scope_403.lock().unwrap() = Some(scope.into());
    }

    fn expire_session(&self) {
        self.state.expire.store(true, Ordering::SeqCst);
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        *self.state.upstream.lock().unwrap() = None;
    }
}

impl BridgeState {
    /// one connection: a CONNECT, then requests on the tunnel until it closes
    fn serve(&self, stream: TcpStream) {
        let Ok(clone) = stream.try_clone() else { return };
        let mut reader = BufReader::new(clone);
        let mut out = stream;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let mut parts = line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let mut headers = BTreeMap::new();
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 {
                    return;
                }
                let header = header.trim_end();
                if header.is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    headers.insert(name.trim().to_lowercase(), value.trim().to_string());
                }
            }
            let length: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
            let mut body = vec![0; length];
            if reader.read_exact(&mut body).is_err() {
                return;
            }
            self.targets.lock().unwrap().push(target);
            if self.mode.refuse {
                let _ = out.write_all(&reply(403, &[], "text/plain", "refused by the test proxy"));
                return;
            }
            if method == "CONNECT" {
                if out.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").is_err() {
                    return;
                }
                continue;
            }
            match self.answer(&method, headers, &body) {
                Answer::Whole(bytes) => {
                    if out.write_all(&bytes).is_err() {
                        return;
                    }
                }
                Answer::Stream(first) => {
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                    if out.write_all(head.as_bytes()).is_err() || out.write_all(&first).is_err() {
                        return;
                    }
                    // open until the toolbox hangs up
                    while out.write_all(b": keep\n\n").is_ok() && out.flush().is_ok() {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    return;
                }
            }
        }
    }

    fn answer(&self, method: &str, headers: BTreeMap<String, String>, body: &[u8]) -> Answer {
        let message: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let name = message["method"].as_str().unwrap_or("").to_string();
        let has_session = headers.contains_key("mcp-session-id");
        let authorization = headers.get("authorization").cloned();
        self.seen.lock().unwrap().push(Seen { method: method.into(), headers, body: message.clone() });
        if let Some(scope) = self.scope_403.lock().unwrap().clone() {
            let challenge = format!("Bearer error=\"insufficient_scope\", scope=\"{scope}\"");
            return Answer::Whole(reply(403, &[("WWW-Authenticate", challenge)], "text/plain", "forbidden"));
        }
        if let Some(want) = self.accept.lock().unwrap().clone() {
            if authorization.as_deref() != Some(want.as_str()) {
                return Answer::Whole(reply(401, &[("WWW-Authenticate", "Bearer error=\"invalid_token\"".into())], "text/plain", "unauthorized"));
            }
        }
        if method == "DELETE" {
            return Answer::Whole(reply(204, &[], "text/plain", ""));
        }
        if self.mode.sessions && has_session && name != "initialize" && self.expire.swap(false, Ordering::SeqCst) {
            *self.upstream.lock().unwrap() = None;
            return Answer::Whole(reply(404, &[], "text/plain", "unknown session"));
        }
        let id = message.get("id").filter(|v| !v.is_null()).cloned();
        if name == "subscriptions/listen" {
            let ack = json!({"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
                             "params": {"notifications": {"toolsListChanged": true}}});
            return Answer::Stream(format!("data: {ack}\n\n").into_bytes());
        }
        let mut guard = self.upstream.lock().unwrap();
        if name == "initialize" || guard.is_none() {
            *guard = Some(Upstream::spawn(&self.revision));
        }
        let upstream = guard.as_mut().unwrap();
        if writeln!(upstream.stdin, "{message}").is_err() {
            return Answer::Whole(reply(502, &[], "text/plain", "the upstream is gone"));
        }
        let Some(id) = id else {
            return Answer::Whole(reply(202, &[], "text/plain", ""));
        };
        let mut events = vec![];
        if self.mode.sse {
            events.push(json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": "on its way"}}));
        }
        loop {
            let mut line = String::new();
            if upstream.out.read_line(&mut line).unwrap_or(0) == 0 {
                return Answer::Whole(reply(502, &[], "text/plain", "the upstream is gone"));
            }
            let Ok(value) = serde_json::from_str::<Value>(&line) else { continue };
            let done = value["id"] == id && (value.get("result").is_some() || value.get("error").is_some());
            events.push(value);
            if done {
                break;
            }
        }
        let mut extra = vec![];
        if self.mode.sessions && name == "initialize" {
            extra.push(("Mcp-Session-Id", format!("sess-{}", self.sessions.fetch_add(1, Ordering::SeqCst) + 1)));
        }
        if self.mode.sse || events.len() > 1 {
            let stream: String = events.iter().map(|e| format!("data: {e}\n\n")).collect();
            Answer::Whole(reply(200, &extra, "text/event-stream", &stream))
        } else {
            Answer::Whole(reply(200, &extra, "application/json", &events[0].to_string()))
        }
    }
}

fn http_spec(name: &str, headers: &[(&str, &str)]) -> McpServerSpec {
    McpServerSpec {
        transport: McpTransportSpec::Http {
            url: "http://mcp.test/mcp".into(),
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        },
        ..spec(name, &[])
    }
}

#[test]
fn outside_an_http_server_lists_and_is_called_through_the_proxy_on_either_revision() {
    for revision in SPECS {
        let bridge = Bridge::start(revision, Mode { sessions: true, ..Mode::default() });
        let mut toolbox = Harness::start_proxied(bridge.port);
        let status = toolbox.start_servers(&[http_spec("web", &[("Authorization", SECRET)])]).remove("web").unwrap();
        assert_eq!(status["state"], "started", "{revision}: {status}");
        assert_eq!(status["spec"], revision);
        assert!(!status.to_string().contains("s3cret"), "{status}");
        assert_eq!(names(&toolbox.tools_of("web")).len(), FIXTURE_TOOLS, "{revision}");
        assert_eq!(text(&toolbox.call("web", "echo", json!({"text": "hello"}))), "hello", "{revision}");
        assert!(flag(&toolbox.call("web", "fail", json!({})), "is_error"));
        let bad = toolbox.call("web", "nope", json!({}));
        assert!(flag(&bad, "is_error") && text(&bad).contains("-32602"), "{revision}: {bad}");
        assert!(toolbox.finish(), "the toolbox did not end");

        assert!(bridge.targets().iter().all(|t| t == "http://mcp.test/mcp"), "{:?}", bridge.targets());
        let seen = bridge.seen();
        let posts: Vec<&Seen> = seen.iter().filter(|r| r.method == "POST").collect();
        assert!(!posts.is_empty());
        for request in &posts {
            assert_eq!(request.header("authorization"), Some(SECRET), "{revision}: {}", request.body);
            assert!(request.header("content-type").is_some_and(|v| v.starts_with("application/json")));
            assert!(request.header("accept").is_some_and(|v| v.contains("text/event-stream")));
        }
        let echo = posts.iter().find(|r| r.rpc() == "tools/call" && r.body["params"]["name"] == "echo").unwrap();
        assert_eq!(echo.header("mcp-protocol-version"), Some(revision), "{revision}");
        if revision == "2026-07-28" {
            assert_eq!(echo.header("mcp-method"), Some("tools/call"));
            assert_eq!(echo.header("mcp-name"), Some("echo"));
            assert!(echo.header("mcp-session-id").is_none());
        } else {
            let initialize = posts.iter().find(|r| r.rpc() == "initialize").unwrap();
            assert!(initialize.header("mcp-session-id").is_none());
            assert_eq!(echo.header("mcp-session-id"), Some("sess-1"));
            let ended = seen.iter().find(|r| r.method == "DELETE").expect("the session is ended with a DELETE");
            assert_eq!(ended.header("mcp-session-id"), Some("sess-1"));
        }
    }
}

#[test]
fn outside_an_event_stream_answer_is_read_up_to_its_response() {
    for revision in SPECS {
        let bridge = Bridge::start(revision, Mode { sse: true, ..Mode::default() });
        let mut toolbox = Harness::start_proxied(bridge.port);
        let status = toolbox.start_servers(&[http_spec("web", &[])]).remove("web").unwrap();
        assert_eq!(status["state"], "started", "{revision}: {status}");
        assert_eq!(names(&toolbox.tools_of("web")).len(), FIXTURE_TOOLS, "{revision}");
        assert_eq!(text(&toolbox.call("web", "echo", json!({"text": "streamed"}))), "streamed", "{revision}");
    }
}

#[test]
fn outside_a_proxy_that_refuses_the_request_fails_the_server_with_the_rule_note() {
    let bridge = Bridge::start("2026-07-28", Mode { refuse: true, ..Mode::default() });
    let mut toolbox = Harness::start_proxied(bridge.port);
    let status = toolbox.start_servers(&[http_spec("web", &[("Authorization", SECRET)])]).remove("web").unwrap();
    assert_eq!(status["state"], "failed", "{status}");
    let detail = status["detail"].as_str().unwrap();
    assert!(detail.contains("network rules"), "{detail}");
    assert!(!status.to_string().contains("s3cret"), "{status}");
    // the probe and the fallback to `initialize` both tried it
    assert!(bridge.targets().iter().all(|t| t == "http://mcp.test/mcp"), "{:?}", bridge.targets());
    assert!(!bridge.targets().is_empty());
    let call = toolbox.call("web", "echo", json!({}));
    assert!(flag(&call, "is_error"), "{call}");
}

#[test]
fn an_http_server_does_not_start_without_a_session_proxy() {
    let mut toolbox = Harness::start();
    let status = toolbox.start_servers(&[http_spec("web", &[("Authorization", SECRET)])]).remove("web").unwrap();
    assert_eq!(status["state"], "failed", "{status}");
    assert!(status["detail"].as_str().unwrap().contains("no session proxy"), "{status}");
    assert!(!status.to_string().contains("s3cret"), "{status}");
}

#[test]
fn outside_a_session_the_server_forgot_ends_the_call_and_the_next_call_reconnects() {
    let bridge = Bridge::start("2025-11-25", Mode { sessions: true, ..Mode::default() });
    let mut toolbox = Harness::start_proxied(bridge.port);
    toolbox.start_servers(&[http_spec("web", &[])]);
    assert_eq!(text(&toolbox.call("web", "echo", json!({"text": "one"}))), "one");
    bridge.expire_session();
    let ended = toolbox.call("web", "echo", json!({"text": "two"}));
    assert!(flag(&ended, "is_error") && text(&ended).contains("session"), "{ended}");
    assert_eq!(text(&toolbox.call("web", "echo", json!({"text": "three"}))), "three");
    let restarted = toolbox.wait_for("a restarted status", |m| m["type"] == "mcp_status" && m["state"] == "restarted");
    assert_eq!(restarted["server"], "web");
    assert!(bridge.seen().iter().any(|r| r.header("mcp-session-id") == Some("sess-2")), "the new session is used");
}

// --- save_to: the whole result written through the sandboxed writer --------------------------------
//
// Outside the sandbox: the writer is a nested sandbox, which the sandbox cannot start.

/// a microspace with these folders, under rules that allow writes in `allowed` of them only
fn saving_space(folders: &[&str], allowed: &[&str]) -> (tempfile::TempDir, std::path::PathBuf, String) {
    use microprotocol_sandbox::policy::SandboxRule;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("space");
    for folder in folders {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    let rules: Vec<SandboxRule> = allowed.iter().map(|folder| {
        let path = format!("{}/{folder}/", root.display());
        SandboxRule::new("allow", "files-*").with_path(&path).with_resolved(path.trim_end_matches('/'))
    }).collect();
    let json = microprotocol_sandbox::policy::rules_to_json(&rules);
    (dir, root, json)
}

#[test]
fn outside_a_big_result_is_saved_whole_and_the_note_replaces_it() {
    let (_dir, root, rules) = saving_space(&["out"], &["out"]);
    let mut toolbox = Harness::start_ruled(&root, &[], &[], &rules);
    toolbox.start_servers(&[spec("fixture", &[])]);
    let target = root.join("out/big.txt");
    let reply = toolbox.call_saving("fixture", "big", json!({"bytes": 200_000}), &target.to_string_lossy());
    // all of it is in the file, which today's cap of 50,000 characters would have cut
    assert_eq!(std::fs::metadata(&target).unwrap().len(), 200_000, "{reply}");
    assert_eq!(reply["saved"]["bytes"], json!(200_000), "{reply}");
    assert_eq!(reply["saved"]["path"], json!(target.to_string_lossy()), "{reply}");
    assert!(text(&reply).starts_with("saved to "), "{reply}");
    assert!(text(&reply).len() < 4_000, "the note, not the result: {}", text(&reply).len());
    assert!(!flag(&reply, "truncated"), "{reply}");
    // a named file that exists is refused, and the result comes back as today
    let again = toolbox.call_saving("fixture", "big", json!({"bytes": 100}), &target.to_string_lossy());
    assert!(again["saved"].is_null() && text(&again).starts_with("not saved: "), "{again}");
    assert!(text(&again).len() >= 100, "{again}");
    assert_eq!(std::fs::metadata(&target).unwrap().len(), 200_000, "never overwritten");
}

#[test]
fn outside_a_path_the_rules_do_not_allow_is_refused_and_nothing_is_written() {
    let (_dir, root, rules) = saving_space(&["out", "denied"], &["out"]);
    let mut toolbox = Harness::start_ruled(&root, &[], &[], &rules);
    toolbox.start_servers(&[spec("fixture", &[])]);
    let target = root.join("denied/x.txt");
    let reply = toolbox.call_saving("fixture", "big", json!({"bytes": 100}), &target.to_string_lossy());
    assert!(reply["saved"].is_null(), "{reply}");
    assert!(text(&reply).starts_with("not saved: "), "{reply}");
    assert!(text(&reply).len() >= 100, "the result still comes back: {reply}");
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(root.join("denied")).unwrap().count(), 0);
}

#[test]
fn outside_a_folder_that_links_out_of_the_allowed_tree_is_refused_and_nothing_lands_at_its_target() {
    let (_dir, root, rules) = saving_space(&["out", "elsewhere"], &["out"]);
    std::os::unix::fs::symlink(root.join("elsewhere"), root.join("out/link")).unwrap();
    let mut toolbox = Harness::start_ruled(&root, &[], &[], &rules);
    toolbox.start_servers(&[spec("fixture", &[])]);
    let reply = toolbox.call_saving("fixture", "big", json!({"bytes": 100}), &root.join("out/link/x.txt").to_string_lossy());
    assert!(reply["saved"].is_null() && text(&reply).starts_with("not saved: "), "{reply}");
    assert!(!root.join("elsewhere/x.txt").exists(), "nothing was written through the link");
    // a link at the file's own name is not written through either
    std::os::unix::fs::symlink(root.join("elsewhere/target.txt"), root.join("out/named.txt")).unwrap();
    let named = toolbox.call_saving("fixture", "big", json!({"bytes": 100}), &root.join("out/named.txt").to_string_lossy());
    assert!(named["saved"].is_null(), "{named}");
    assert!(!root.join("elsewhere/target.txt").exists());
}

// --- OAuth: a server held until its header comes, a 401 held and retried once, a 403 for scope ------
//
// Outside the sandbox, as the other HTTP tests: the bridge is a proxy on a TCP port.

fn oauth_spec(name: &str) -> McpServerSpec {
    McpServerSpec { auth: Some("oauth".into()), ..http_spec(name, &[]) }
}

impl Harness {
    fn auth(&mut self, server: &str, authorization: Option<&str>) {
        self.send(json!({"type": "mcp_auth", "server": server, "authorization": authorization}));
    }

    fn status_of(&mut self, server: &str, state: &str) -> Value {
        self.wait_for(&format!("{server} {state}"), |m| m["type"] == "mcp_status" && m["server"] == server && m["state"] == state)
    }
}

#[test]
fn outside_an_oauth_server_waits_for_its_header_and_a_new_one_needs_no_reconnect() {
    let bridge = Bridge::start("2026-07-28", Mode::default());
    let mut toolbox = Harness::start_proxied(bridge.port);
    toolbox.servers(&[oauth_spec("web")]);
    let waiting = toolbox.status_of("web", "needs_sign_in");
    assert!(!waiting.to_string().contains("Bearer"), "{waiting}");
    assert!(bridge.seen().is_empty(), "nothing is sent before the header: {:?}", bridge.targets());
    let refused = toolbox.call("web", "echo", json!({"text": "early"}));
    assert!(flag(&refused, "is_error") && text(&refused).contains("signed out"), "{refused}");

    toolbox.auth("web", Some("Bearer one"));
    assert_eq!(toolbox.status_of("web", "started")["server"], "web");
    assert_eq!(text(&toolbox.call("web", "echo", json!({"text": "hello"}))), "hello");
    toolbox.auth("web", Some("Bearer two"));
    assert_eq!(text(&toolbox.call("web", "echo", json!({"text": "again"}))), "again");

    let seen = bridge.seen();
    let posts: Vec<&Seen> = seen.iter().filter(|r| r.method == "POST").collect();
    assert!(posts.iter().all(|r| r.header("authorization").is_some()), "every request carries a header");
    assert_eq!(posts.last().unwrap().header("authorization"), Some("Bearer two"));
    assert_eq!(posts.iter().filter(|r| r.rpc() == "server/discover" || r.rpc() == "initialize").count(), 1, "no reconnect");

    toolbox.auth("web", None);
    toolbox.status_of("web", "needs_sign_in");
    let out = toolbox.call("web", "echo", json!({"text": "late"}));
    assert!(flag(&out, "is_error") && text(&out).contains("signed out"), "{out}");
}

#[test]
fn outside_a_401_holds_the_call_and_retries_it_once_with_the_new_header() {
    let bridge = Bridge::start("2026-07-28", Mode::default());
    let mut toolbox = Harness::start_proxied(bridge.port);
    toolbox.servers(&[oauth_spec("web")]);
    toolbox.auth("web", Some("Bearer one"));
    toolbox.status_of("web", "started");
    bridge.accept_only("Bearer two");
    let id = toolbox.send_call("web", "echo", json!({"text": "held"}));
    toolbox.status_of("web", "unauthorized");
    toolbox.auth("web", Some("Bearer two"));
    assert_eq!(text(&toolbox.result_of(id)), "held");
    let seen = bridge.seen();
    let calls: Vec<&Seen> = seen.iter().filter(|r| r.rpc() == "tools/call").collect();
    assert_eq!(calls.len(), 2, "one refused, one retried");
    assert_eq!(calls[1].header("authorization"), Some("Bearer two"));
}

#[test]
fn outside_a_401_with_no_new_header_fails_the_call_and_a_second_401_is_final() {
    let bridge = Bridge::start("2026-07-28", Mode::default());
    let mut toolbox = Harness::start_proxied_env(bridge.port, &[("MICA_TEST_TOOLBOX_MCP_AUTH_WAIT_MS", "300")]);
    toolbox.servers(&[oauth_spec("web")]);
    toolbox.auth("web", Some("Bearer one"));
    toolbox.status_of("web", "started");
    bridge.accept_only("Bearer never");
    let out = toolbox.call("web", "echo", json!({"text": "x"}));
    assert!(flag(&out, "is_error") && text(&out).contains("web is signed out; the human must sign in again"), "{out}");
    assert!(!out.to_string().contains("Bearer one"), "{out}");
    toolbox.status_of("web", "unauthorized");

    // the refused header is kept: a later call fails at once, and never reaches the server
    let out = toolbox.call("web", "echo", json!({"text": "again"}));
    assert!(flag(&out, "is_error") && text(&out).contains("signed out"), "{out}");
    assert_eq!(bridge.seen().iter().filter(|r| r.rpc() == "tools/call").count(), 1);

    // a newer header that is refused too: the call is held, retried once with the next header, then fails
    toolbox.auth("web", Some("Bearer still-wrong"));
    let id = toolbox.send_call("web", "echo", json!({"text": "y"}));
    toolbox.status_of("web", "unauthorized");
    toolbox.auth("web", Some("Bearer wrong-too"));
    let out = toolbox.result_of(id);
    assert!(flag(&out, "is_error") && text(&out).contains("signed out"), "{out}");
    let calls = bridge.seen().iter().filter(|r| r.rpc() == "tools/call").count();
    assert_eq!(calls, 3, "the first call once, the call on the newer header twice");
}

#[test]
fn outside_a_403_for_scope_is_reported_with_its_scope_and_fails_the_call() {
    let bridge = Bridge::start("2026-07-28", Mode::default());
    let mut toolbox = Harness::start_proxied(bridge.port);
    toolbox.servers(&[oauth_spec("web")]);
    toolbox.auth("web", Some("Bearer one"));
    toolbox.status_of("web", "started");
    bridge.demand_scope("repo:write");
    let out = toolbox.call("web", "echo", json!({"text": "x"}));
    assert!(flag(&out, "is_error") && text(&out).contains("web needs more permissions; the human must sign in again"), "{out}");
    let status = toolbox.status_of("web", "insufficient_scope");
    assert_eq!(status["scope"], "repo:write");
}
