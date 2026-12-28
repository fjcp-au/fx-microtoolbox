//! The long-lived toolbox (`--serve`): control on stdio, MCP on a Unix socket.
//! This test plays both the harness (control) and the core (MCP client).
//! Unsandboxed execs only --- sandbox-exec is macOS's, and these run anywhere.

use std::io::{BufRead, BufReader, Lines, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");
const TOKEN: &str = "test-token";

struct Toolbox {
    child: Child,
    control_in: Option<ChildStdin>,
    control_out: Lines<BufReader<ChildStdout>>,
    socket: std::path::PathBuf,
    _dir: tempfile::TempDir,
    /// the harness has answered a tool list (the toolbox asks for one at the first `initialize`)
    listed: bool,
}

impl Toolbox {
    /// an all-deny chain, no session proxy
    fn start() -> Self {
        Self::start_with(&[])
    }

    /// `extra`: more spawn parameters (the session proxy's ports)
    fn start_with(extra: &[&str]) -> Self {
        Self::start_env(extra, &[])
    }

    /// `env`: more environment for the toolbox
    fn start_env(extra: &[&str], env: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".microspace/transfer")).unwrap();
        Self::start_in(dir, extra, env)
    }

    /// `dir`: a microspace the caller has already filled (a config, say)
    fn start_in(dir: tempfile::TempDir, extra: &[&str], env: &[(&str, &str)]) -> Self {
        let socket = dir.path().join("t.sock");
        let mut child = Command::new(EXE)
            .args(["--serve", "--socket", &socket.to_string_lossy(), "--rules", "[]", "--env", "{}", "--shell", "/bin/sh",
                   "--microspace", &dir.path().to_string_lossy()])
            .args(extra)
            .env("MICA_TOOLBOX_TOKEN", TOKEN)
            // a harness's own proxy env (these tests may run under one) would
            // read as the user's proxy, which unsandboxed children keep
            .env_remove("HTTP_PROXY").env_remove("HTTPS_PROXY").env_remove("ALL_PROXY")
            .env_remove("http_proxy").env_remove("https_proxy").env_remove("all_proxy")
            .env("XDG_CONFIG_HOME", dir.path().join("xdg"))
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .envs(env.iter().copied())
            .current_dir(dir.path())
            .stdin(Stdio::piped()).stdout(Stdio::piped())
            .spawn().unwrap();
        let control_in = child.stdin.take().unwrap();
        let mut control_out = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready: Value = serde_json::from_str(&control_out.next().unwrap().unwrap()).unwrap();
        // the session proxy is the harness's: no ports here; 4 honours an exec's cwd (run-shell and the file tools);
        // 5 takes an unasked tool list and announces a changed one; 6 takes a script's credentials in `injected`;
        // 7 streams an exec's output when asked; 8 is a file session's toolbox (--file, file_moved);
        // 9 runs external MCP servers (mcp_servers, mcp_call, mcp_cancel; see tests/mcp.rs);
        // 11 is the agent's own shells; 12 is the tools that ask over fd 3
        assert_eq!(ready, json!({"type": "ready", "protocol": 12}));
        Toolbox { child, control_in: Some(control_in), control_out, socket, _dir: dir, listed: false }
    }

    /// `initialize` a client; while the toolbox has no list yet it asks the harness for one
    /// first, and this answers with `tools`. Returns the `initialize` result
    fn initialize(&mut self, client: &mut Client, id: u64, params: Value, tools: &Value) -> Value {
        client.send(json!({"jsonrpc": "2.0", "id": id, "method": "initialize", "params": params}));
        if !self.listed {
            let ask = self.next_control();
            assert_eq!(ask["type"], "list_tools", "the first initialize asks for a list: {ask}");
            self.control(json!({"type": "tools", "id": ask["id"], "tools": tools}));
            self.listed = true;
        }
        let reply = client.next().unwrap();
        assert_eq!(reply["id"], id);
        reply["result"].clone()
    }

    fn control(&mut self, message: Value) {
        writeln!(self.control_in.as_mut().unwrap(), "{message}").unwrap();
    }

    fn next_control(&mut self) -> Value {
        serde_json::from_str(&self.control_out.next().unwrap().unwrap()).unwrap()
    }

    fn connect(&self, token: &str) -> Client {
        let stream = UnixStream::connect(&self.socket).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut client = Client { lines: BufReader::new(stream.try_clone().unwrap()).lines(), stream };
        client.send(json!({"token": token}));
        client
    }
}

impl Drop for Toolbox {
    fn drop(&mut self) {
        // the graceful shutdown is EOF on the control stdin (the harness
        // dying): the child exits cleanly, which a coverage-instrumented
        // child needs to write its profile --- kill only if it hangs
        drop(self.control_in.take());
        for _ in 0..50 {
            if self.child.try_wait().is_ok_and(|status| status.is_some()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Client {
    stream: UnixStream,
    lines: Lines<BufReader<UnixStream>>,
}

impl Client {
    fn send(&mut self, message: Value) {
        self.try_send(message).unwrap();
    }

    fn try_send(&mut self, message: Value) -> std::io::Result<()> {
        writeln!(self.stream, "{message}")
    }

    fn next(&mut self) -> Option<Value> {
        self.lines.next().and_then(Result::ok).map(|l| serde_json::from_str(&l).unwrap())
    }
}

/// an unsandboxed child's proxy env, as `run-shell` sees it
fn unsandboxed_proxy_env(toolbox: &mut Toolbox) -> String {
    toolbox.control(json!({"type": "exec", "id": 4, "request": {"protocol": 1, "tool": "run-shell",
                                                                "args": {"command": "echo \"[$HTTPS_PROXY]\""}, "sandboxed": false}}));
    toolbox.next_control()["response"]["result"].as_str().unwrap().to_string()
}

/// a start under a current config, as the harness starts it (`--serve --socket S` then the policy, from
/// fx-microharness's crates/microharness-core/src/cores/toolhost.rs:195): ready, one exec, and still alive after
/// a quiet window. The fixture header comes from the pinned microprotocol-sandbox constants, so a pin move
/// that changes the config's version changes the fixture
#[test]
fn a_started_toolbox_serves_a_microspace_with_a_current_config_and_stays_up() {
    use microprotocol_sandbox::config_tiers::{CONFIG_VERSION, HEADER_KEYS, LEVEL_TABLE, MICROSPACE_FORMAT, PACKAGES_KEY};
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".microspace/transfer")).unwrap();
    let [format_key, version_key] = HEADER_KEYS;
    std::fs::write(dir.path().join(".microspace/config.toml"),
                   format!("{format_key} = \"{MICROSPACE_FORMAT}\"\n{version_key} = {CONFIG_VERSION}\n\n[{LEVEL_TABLE}]\n{PACKAGES_KEY} = []\n")).unwrap();
    let mut toolbox = Toolbox::start_in(dir, &[], &[]);
    toolbox.control(json!({"type": "exec", "id": 1, "request": {"protocol": 1, "tool": "run-shell",
                                                                "args": {"command": "echo up"}, "sandboxed": false}}));
    let reply = toolbox.next_control();
    assert!(reply["response"]["result"].as_str().is_some_and(|r| r.contains("up")), "{reply}");
    std::thread::sleep(Duration::from_secs(5));
    let status = toolbox.child.try_wait().unwrap();
    assert!(status.is_none(), "fx-microtoolbox exited after its first exec: {status:?}");
}

#[test]
fn unsandboxed_children_go_through_the_open_listener_it_was_given() {
    // the harness passes the session proxy's ports; the toolbox only points children at them
    let mut toolbox = Toolbox::start_with(&["--proxy-port", "7001", "--open-proxy-port", "7002"]);
    let result = unsandboxed_proxy_env(&mut toolbox);
    assert!(result.contains("[http://127.0.0.1:7002]"), "{result}");
    // no open listener given: unsandboxed children go direct
    let mut direct = Toolbox::start();
    let result = unsandboxed_proxy_env(&mut direct);
    assert!(result.contains("[]"), "{result}");
}

#[test]
fn mcp_calls_round_trip_through_the_harness() {
    let mut toolbox = Toolbox::start();
    let mut client = toolbox.connect(TOKEN);
    let tools = json!([{"name": "run-shell", "description": "d", "inputSchema": {"type": "object"}}]);
    let init = toolbox.initialize(&mut client, 1, json!({"protocolVersion": "2025-11-25"}), &tools);
    assert_eq!(init["protocolVersion"], "2025-11-25");
    assert_eq!(init["capabilities"], json!({"tools": {"listChanged": true}}));
    assert!(init.get("instructions").is_none(), "nothing is deferred: {init}");

    // the tool list is the harness's
    client.send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let ask = toolbox.next_control();
    assert_eq!(ask["type"], "list_tools");
    toolbox.control(json!({"type": "tools", "id": ask["id"], "tools": tools}));
    // the harness's list, each tool given the direct_output option
    let listed = client.next().unwrap();
    let mut listed_tool = listed["result"]["tools"][0].clone();
    assert_eq!(listed_tool["inputSchema"]["properties"]["direct_output"]["type"], "boolean", "{listed}");
    listed_tool["inputSchema"].as_object_mut().unwrap().remove("properties");
    assert_eq!(listed["id"], 2);
    assert_eq!(listed_tool, tools[0]);

    // a call goes to the harness, whose exec comes back here to run
    client.send(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                       "params": {"name": "run-shell", "arguments": {"command": "echo hi"}, "_meta": {"claudecode/toolUseId": "toolu_1"}}}));
    let call = toolbox.next_control();
    assert_eq!((call["type"].as_str(), call["tool"].as_str(), call["call_id"].as_str()), (Some("call"), Some("run-shell"), Some("toolu_1")));
    assert_eq!(call["args"], json!({"command": "echo hi"}));
    toolbox.control(json!({"type": "exec", "id": 7, "request": {"protocol": 1, "tool": "run-shell",
                                                                "args": {"command": "echo hi"}, "sandboxed": false}}));
    let exec = toolbox.next_control();
    assert_eq!((exec["type"].as_str(), exec["id"].as_u64()), (Some("exec_result"), Some(7)));
    let result = exec["response"]["result"].as_str().unwrap();
    assert!(result.contains("exit code: 0\n--- stdout ---\nhi"), "{result}");
    toolbox.control(json!({"type": "result", "id": call["id"], "content": [{"type": "text", "text": result}], "is_error": false}));
    let reply = client.next().unwrap();
    assert_eq!(reply["id"], 3);
    assert_eq!(reply["result"]["content"][0]["text"], result);
    assert_eq!(reply["result"]["isError"], false);
}

#[test]
fn a_changed_tool_list_is_announced_to_the_other_clients_only_on_a_real_change() {
    let mut toolbox = Toolbox::start();
    let (mut claude, mut nano) = (toolbox.connect(TOKEN), toolbox.connect(TOKEN));
    let one = json!([{"name": "write-file", "description": "d", "inputSchema": {"type": "object"}}]);
    for (client, id) in [(&mut claude, 1), (&mut nano, 2)] {
        toolbox.initialize(client, id, json!({}), &one);
    }
    let two = json!([{"name": "write-file", "description": "d", "inputSchema": {"type": "object"}},
                     {"name": "mail-send", "description": "n", "inputSchema": {"type": "object"}}]);
    let changed = json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"});

    // the first list, as an answer to claude: nothing to announce
    claude.send(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}));
    let ask = toolbox.next_control();
    toolbox.control(json!({"type": "tools", "id": ask["id"], "tools": one}));
    assert_eq!(claude.next().unwrap()["result"]["tools"], one);
    // an unasked list that is the same: still nothing; then a changed one: both hear of it
    toolbox.control(json!({"type": "tools", "tools": one}));
    toolbox.control(json!({"type": "tools", "tools": two}));
    assert_eq!(claude.next().unwrap(), changed, "the unchanged list must not have been announced first");
    assert_eq!(nano.next().unwrap(), changed);
    // claude re-fetches: the answer goes to it, and nano, already told, hears nothing new
    claude.send(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}));
    let ask = toolbox.next_control();
    toolbox.control(json!({"type": "tools", "id": ask["id"], "tools": two}));
    assert_eq!(claude.next().unwrap(), json!({"jsonrpc": "2.0", "id": 4, "result": {"tools": two}}));
    // a list that changes in answer to nano's own fetch is news to claude only
    nano.send(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}));
    let ask = toolbox.next_control();
    toolbox.control(json!({"type": "tools", "id": ask["id"], "tools": one}));
    assert_eq!(nano.next().unwrap()["id"], 5);
    assert_eq!(claude.next().unwrap(), changed);
    // a client that has gone does not stop the others hearing of a change
    drop(nano);
    std::thread::sleep(Duration::from_millis(200));
    toolbox.control(json!({"type": "tools", "tools": two}));
    assert_eq!(claude.next().unwrap(), changed);
}

/// a tool list with every kind of `_meta`: unknown keys, a deferred tool, one with no `_meta`
fn searchable_tools() -> Value {
    json!([
        {"name": "write-file", "description": "d", "inputSchema": {"type": "object"}},
        {"name": "read-binary", "description": "r", "inputSchema": {"type": "object"},
         "_meta": {"mica/when": "never deferred", "vendor/unknown": {"a": [1, 2]}}},
        {"name": "git-commit", "description": "g", "inputSchema": {"type": "object"},
         "_meta": {"mica/defer": true, "mica/when": "you are cutting a release", "vendor/unknown": "kept"}},
        {"name": "mail-send", "description": "o", "inputSchema": {"type": "object"}, "_meta": "not an object"},
        {"name": "mail-reply", "description": "b", "inputSchema": {"type": "object"}, "_meta": {"mica/defer": true}},
    ])
}

/// initialize a client with this `clientInfo` (none: no params at all), then fetch the list
/// as the harness answers it; returns the initialize result and the tools
fn init_and_list(toolbox: &mut Toolbox, name: Option<&str>, tools: &Value) -> (Value, Value) {
    let mut client = toolbox.connect(TOKEN);
    let params = name.map_or_else(|| json!({}), |n| json!({"clientInfo": {"name": n, "version": "1"}}));
    let init = toolbox.initialize(&mut client, 1, params, tools);
    client.send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let ask = toolbox.next_control();
    toolbox.control(json!({"type": "tools", "id": ask["id"], "tools": tools}));
    (init, client.next().unwrap()["result"]["tools"].clone())
}

#[test]
fn a_tools_meta_is_relayed_unchanged_to_a_client_that_is_not_claude() {
    let mut toolbox = Toolbox::start();
    let tools = searchable_tools();
    for name in [None, Some("fx-microloop"), Some("fx-nanomcp")] {
        let (init, listed) = init_and_list(&mut toolbox, name, &tools);
        assert_eq!(listed, tools, "{name:?}: unknown keys survive and nothing is added");
        assert!(!listed.to_string().contains("alwaysLoad") && !listed.to_string().contains("maxResultSizeChars"), "{name:?}");
        assert_eq!(init["capabilities"], json!({"tools": {"listChanged": true}}));
    }
}

#[test]
fn claude_gets_always_load_on_every_tool_that_is_not_deferred_and_the_result_limit_on_every_tool() {
    let mut toolbox = Toolbox::start();
    let tools = searchable_tools();
    let (_, listed) = init_and_list(&mut toolbox, Some("Claude-Code"), &tools);
    let mut expected = tools.clone();
    expected[0]["_meta"] = json!({"anthropic/alwaysLoad": true, "anthropic/maxResultSizeChars": 200_000});
    expected[1]["_meta"]["anthropic/alwaysLoad"] = json!(true);
    expected[1]["_meta"]["anthropic/maxResultSizeChars"] = json!(200_000);
    // a deferred tool gets the limit and no alwaysLoad
    expected[2]["_meta"]["anthropic/maxResultSizeChars"] = json!(200_000);
    expected[4]["_meta"]["anthropic/maxResultSizeChars"] = json!(200_000);
    assert_eq!(listed, expected, "a `_meta` that is no object is left as it was");
    assert!(listed[2]["_meta"].get("anthropic/alwaysLoad").is_none() && listed[4]["_meta"].get("anthropic/alwaysLoad").is_none());
    assert_eq!(listed[1]["_meta"]["vendor/unknown"], json!({"a": [1, 2]}));
    assert_eq!(listed[3], tools[3]);

    // the same list gives the same bytes, and claude's tweak is not a change to announce
    let (_, again) = init_and_list(&mut toolbox, Some("claude-code"), &tools);
    assert_eq!(again.to_string(), listed.to_string());
    // a client that is not claude, on the same toolbox, still gets the harness's bytes
    let (_, plain) = init_and_list(&mut toolbox, Some("fx-microloop"), &tools);
    assert_eq!(plain, tools);
}

#[test]
fn initialize_carries_the_catalogue_of_the_deferred_tools_once_a_list_is_known() {
    let plain = json!([{"name": "run-shell", "description": "d", "inputSchema": {}}]);
    let mut toolbox = Toolbox::start();
    // nothing deferred: no `instructions` key at all
    let (first, _) = init_and_list(&mut toolbox, None, &plain);
    assert!(first.get("instructions").is_none(), "{first}");
    let (second, _) = init_and_list(&mut toolbox, Some("claude-code"), &plain);
    assert!(second.get("instructions").is_none(), "{second}");
    // a list with deferred tools has been sent: the next initialize names them, in list order
    let (_, _) = init_and_list(&mut toolbox, None, &searchable_tools());
    let (third, _) = init_and_list(&mut toolbox, Some("claude-code"), &searchable_tools());
    assert_eq!(third["instructions"], "git-commit: you are cutting a release\nmail-reply");
    assert_eq!(third["serverInfo"]["name"], "fx-microtoolbox");
    let (fourth, _) = init_and_list(&mut toolbox, Some("fx-microloop"), &searchable_tools());
    assert_eq!(fourth["instructions"], third["instructions"], "the same list gives the same bytes");
}

#[test]
fn the_first_initialize_asks_the_harness_for_a_list_and_carries_its_catalogue() {
    let mut toolbox = Toolbox::start();
    // no list recorded yet: the toolbox asks, and answers `initialize` once the harness has
    let (first, listed) = init_and_list(&mut toolbox, Some("claude-code"), &searchable_tools());
    assert_eq!(first["instructions"], "git-commit: you are cutting a release\nmail-reply");
    // every tool is given the `direct_output` option (below); without it the tool is the harness's
    let mut third = listed[2].clone();
    if let Some(p) = third["inputSchema"].get_mut("properties").and_then(|p| p.as_object_mut()) { p.remove("direct_output"); }
    if third["inputSchema"].get("properties").and_then(|p| p.as_object()).is_some_and(|p| p.is_empty()) {
        third["inputSchema"].as_object_mut().unwrap().remove("properties");
    }
    // and Claude's result limit, which a deferred tool gets too
    assert_eq!(third["_meta"]["anthropic/maxResultSizeChars"], 200_000);
    third["_meta"].as_object_mut().unwrap().remove("anthropic/maxResultSizeChars");
    assert_eq!(third, searchable_tools()[2], "the answer to tools/list is still the harness's, tweaked for claude only");
    // a list is recorded now: the next initialize asks nobody (initialize answers with no control line between)
    let mut client = toolbox.connect(TOKEN);
    client.send(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}));
    assert_eq!(client.next().unwrap()["result"]["instructions"], first["instructions"]);
}

#[test]
fn an_initialize_the_harness_never_lists_for_is_answered_without_a_catalogue() {
    let mut toolbox = Toolbox::start();
    let mut client = toolbox.connect(TOKEN);
    client.send(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}));
    assert_eq!(toolbox.next_control()["type"], "list_tools");
    // no answer: the toolbox gives up after its wait, and `initialize` still succeeds
    let reply = client.next().unwrap();
    assert_eq!(reply["id"], 1);
    assert!(reply["result"].get("instructions").is_none(), "{reply}");
    assert_eq!(reply["result"]["protocolVersion"], "2025-06-18");
}

#[test]
fn an_exec_runs_in_its_cwd_and_reports_the_final_one() {
    let mut toolbox = Toolbox::start();
    let root = std::fs::canonicalize(toolbox._dir.path()).unwrap();
    std::fs::create_dir_all(root.join("docs/fixtures")).unwrap();
    let mut exec = |id: u64, command: &str, cwd: Value| -> Value {
        toolbox.control(json!({"type": "exec", "id": id, "request": {"protocol": 1, "tool": "run-shell",
                                                                     "args": {"command": command}, "sandboxed": false, "cwd": cwd}}));
        toolbox.next_control()["response"].clone()
    };
    let response = exec(1, "pwd -P\ncd fixtures", json!("docs"));
    assert!(response["result"].as_str().unwrap().contains(&format!("--- stdout ---\n{}", root.join("docs").display())), "{response}");
    assert_eq!(response["cwd"], "docs/fixtures", "{response}");
    // none (the harness sends none at the root): the root
    assert_eq!(exec(2, "true", Value::Null)["cwd"], ".");
    let outside = exec(3, "cd /", json!("."));
    assert_eq!((outside.get("cwd"), outside["cwd_outside"].as_str()), (None, Some("/")), "{outside}");
    let bad = exec(4, "true", json!("../up"));
    assert_eq!(bad["ok"], false, "{bad}");
    assert!(bad["error"].as_str().unwrap().starts_with("runner: ValueError: cwd must be a path relative"), "{bad}");
}

/// an exec's `home` and `agent` are the runner's `MICA_HOME` and `MICA_AGENT` for that call, ahead of the
/// environment the toolbox was spawned with; absent (or a `home` that is empty or not absolute) the spawn
/// environment shows through, as before
#[test]
fn an_exec_takes_home_and_agent_ahead_of_the_spawn_environment() {
    let mut toolbox = Toolbox::start_env(&[], &[("MICA_HOME", "/spawn/home"), ("MICA_AGENT", "spawn-agent"), ("MICA_CONVERSATION", "spawn-agent")]);
    let mut run = |id: u64, extra: Value| -> String {
        let mut message = json!({"type": "exec", "id": id, "request": {"protocol": 1, "tool": "run-shell",
            "args": {"command": "echo \"[$MICA_HOME][$MICA_AGENT][$MICA_CONVERSATION]\""}, "sandboxed": false}});
        for (key, value) in extra.as_object().unwrap() {
            message[key] = value.clone();
        }
        toolbox.control(message);
        let response = toolbox.next_control()["response"].clone();
        response["result"].as_str().unwrap().trim_end().rsplit('\n').next().unwrap().to_string()
    };
    assert_eq!(run(1, json!({})), "[/spawn/home][spawn-agent][spawn-agent]");
    // the old name follows the agent, so a tool reading it does not see the previous agent
    assert_eq!(run(2, json!({"home": "/new/home", "agent": "new-agent"})), "[/new/home][new-agent][new-agent]");
    // the next call sees its own, not the last one's
    assert_eq!(run(3, json!({"home": "/other"})), "[/other][spawn-agent][spawn-agent]");
    assert_eq!(run(4, json!({"home": "", "agent": ""})), "[/spawn/home][spawn-agent][spawn-agent]");
    assert_eq!(run(5, json!({"home": "relative/dir"})), "[/spawn/home][spawn-agent][spawn-agent]");
}

/// the Chrome broker's owner is the serve process, named to the runner by `--owner-pid` and to a built-in alone:
/// a shell command sees no `FX_TOOLBOX_OWNER_PID`, even one the toolbox inherited
#[test]
fn outside_a_shell_command_is_not_told_the_owner_pid() {
    let mut toolbox = Toolbox::start_env(&[], &[("FX_TOOLBOX_OWNER_PID", "inherited")]);
    toolbox.control(json!({"type": "exec", "id": 1, "request": {"protocol": 1, "tool": "run-shell",
                                                                 "args": {"command": "echo owner=[$FX_TOOLBOX_OWNER_PID]"}, "sandboxed": true}}));
    let response = toolbox.next_control()["response"].clone();
    assert!(response["result"].as_str().unwrap().contains("owner=[]\n"), "{response}");
}

#[test]
fn a_wrong_token_is_hung_up_on_and_logged() {
    let mut toolbox = Toolbox::start();
    let mut client = toolbox.connect("wrong");
    // the hang-up may beat this write: a broken pipe is itself evidence of it
    if let Err(e) = client.try_send(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    assert_eq!(client.next(), None, "no JSON-RPC error before auth");
    // the harness hears why, for miha's log --- never the token
    assert_eq!(toolbox.next_control(), json!({"type": "log", "message": "fx-microtoolbox: refused MCP connection 1: the token is wrong"}));
}

#[test]
fn an_overlong_token_line_is_refused_unread() {
    let mut toolbox = Toolbox::start();
    let stream = UnixStream::connect(&toolbox.socket).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut client = Client { lines: BufReader::new(stream.try_clone().unwrap()).lines(), stream };
    // more than the socket buffer: the hang-up may cut this write short
    let _ = client.try_send(json!({"token": "x".repeat(100_000)}));
    // the toolbox hangs up with the rest unread: a reset is as good as EOF here
    assert_eq!(client.next(), None);
    assert_eq!(toolbox.next_control(),
               json!({"type": "log", "message": "fx-microtoolbox: refused MCP connection 1: its token line is longer than 4096 bytes"}));
}

#[test]
fn overlapping_execs_are_cancelled_one_by_one() {
    let mut toolbox = Toolbox::start();
    let shell = |command: &str| json!({"protocol": 1, "tool": "run-shell", "args": {"command": command, "timeout": 60}, "sandboxed": false});
    // two long execs in flight at once
    toolbox.control(json!({"type": "exec", "id": 1, "request": shell("sleep 30")}));
    toolbox.control(json!({"type": "exec", "id": 2, "request": shell("sleep 2; echo survived")}));
    std::thread::sleep(Duration::from_millis(300));
    // cancelling one leaves the other running
    toolbox.control(json!({"type": "exec_cancel", "id": 1}));
    let first = toolbox.next_control();
    assert_eq!((first["id"].as_u64(), first["response"]["aborted"].as_bool()), (Some(1), Some(true)), "{first}");
    let second = toolbox.next_control();
    assert_eq!(second["id"], 2, "{second}");
    assert!(second["response"]["result"].as_str().unwrap().contains("survived"), "{second}");

    // a cancel for an exec already answered is swallowed by no one: the next exec runs whole
    toolbox.control(json!({"type": "exec_cancel", "id": 2}));
    toolbox.control(json!({"type": "exec", "id": 3, "request": shell("sleep 0.5; echo whole")}));
    let third = toolbox.next_control();
    assert_eq!(third["id"], 3, "{third}");
    assert!(third["response"]["result"].as_str().unwrap().contains("whole"), "{third}");

    // a cancel that arrives with its exec, before the runner has started, still lands
    toolbox.control(json!({"type": "exec", "id": 4, "request": shell("sleep 30")}));
    toolbox.control(json!({"type": "exec_cancel", "id": 4}));
    let fourth = toolbox.next_control();
    assert_eq!((fourth["id"].as_u64(), fourth["response"]["aborted"].as_bool()), (Some(4), Some(true)), "{fourth}");
}

/// a streamed exec's control lines, up to and including its exec_result
fn until_result(toolbox: &mut Toolbox) -> Vec<Value> {
    let mut lines = vec![];
    loop {
        let line = toolbox.next_control();
        let done = line["type"] == "exec_result";
        lines.push(line);
        if done {
            return lines;
        }
    }
}

fn shell_request(command: &str) -> Value {
    json!({"protocol": 1, "tool": "run-shell", "args": {"command": command}, "sandboxed": false})
}

#[test]
fn a_streamed_exec_relays_its_output_before_the_same_result() {
    let mut toolbox = Toolbox::start();
    let command = "echo one\nsleep 0.3\necho two >&2";
    toolbox.control(json!({"type": "exec", "id": 1, "request": shell_request(command), "stream": true}));
    let lines = until_result(&mut toolbox);
    let (result, outputs) = lines.split_last().unwrap();
    assert_eq!(outputs.len(), 2, "{lines:?}");
    assert_eq!(outputs[0], json!({"type": "exec_output", "id": 1, "stream": "stdout", "text": "one\n"}));
    assert_eq!(outputs[1], json!({"type": "exec_output", "id": 1, "stream": "stderr", "text": "two\n"}));
    // without stream: no output, and the same result
    toolbox.control(json!({"type": "exec", "id": 2, "request": shell_request(command)}));
    let plain = toolbox.next_control();
    assert_eq!(plain["type"], "exec_result");
    assert_eq!(plain["response"], result["response"]);
    // a built-in never streams
    toolbox.control(json!({"type": "exec", "id": 3, "stream": true, "request": {"protocol": 1, "tool": "read-file",
                           "args": {"path": "nope", "offset": 1, "limit": 5}, "sandboxed": false}}));
    assert_eq!(toolbox.next_control()["type"], "exec_result");
}

#[test]
fn overlapping_streamed_execs_keep_their_output_apart() {
    let mut toolbox = Toolbox::start();
    for id in 1..=2 {
        let command = format!("for n in 1 2 3; do echo exec{id}-$n; sleep 0.1; done");
        toolbox.control(json!({"type": "exec", "id": id, "request": shell_request(&command), "stream": true}));
    }
    let mut text = [String::new(), String::new()];
    let mut results = 0;
    while results < 2 {
        let line = toolbox.next_control();
        let id = line["id"].as_u64().unwrap() as usize;
        match line["type"].as_str().unwrap() {
            "exec_output" => text[id - 1].push_str(line["text"].as_str().unwrap()),
            _ => results += 1,
        }
    }
    assert_eq!(text, ["exec1-1\nexec1-2\nexec1-3\n", "exec2-1\nexec2-2\nexec2-3\n"]);
}

#[test]
fn a_waiting_call_with_a_progress_token_gets_heartbeats_but_none_just_before_its_result() {
    let mut toolbox = Toolbox::start_env(&[], &[("MICA_TEST_TOOLBOX_PROGRESS_MS", "300")]);
    let mut client = toolbox.connect(TOKEN);
    client.send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "run-shell", "arguments": {}, "_meta": {"progressToken": "tok"}}}));
    let call = toolbox.next_control();
    // the client's messages, timed as they arrive, up to the result
    let listener = std::thread::spawn(move || {
        let mut beats = vec![];
        loop {
            let message = client.next().unwrap();
            if message["method"] == "notifications/progress" {
                beats.push((Instant::now(), message));
            } else {
                return (client, beats, (Instant::now(), message));
            }
        }
    });
    // the exec names the call it serves: its output becomes the heartbeat's message
    toolbox.control(json!({"type": "exec", "id": 5, "call": call["id"], "stream": true,
                           "request": shell_request("printf 'step 1\\nstep 2\\r'\nsleep 1")}));
    let lines = until_result(&mut toolbox);
    // the result comes back while a heartbeat has only just gone
    std::thread::sleep(Duration::from_millis(250));
    toolbox.control(json!({"type": "result", "id": call["id"], "content": [{"type": "text", "text": "r"}], "is_error": false}));
    let (mut client, beats, reply) = listener.join().unwrap();
    assert_eq!(reply.1["id"], 1);
    assert!(beats.len() >= 3, "{beats:?} {lines:?}");
    for (n, (_, beat)) in beats.iter().enumerate() {
        assert_eq!(beat["params"]["progressToken"], "tok");
        assert_eq!(beat["params"]["progress"], n as u64 + 1);
    }
    assert_eq!(beats.last().unwrap().1["params"]["message"], "step 2", "{beats:?}");
    let quiet = reply.0.duration_since(beats.last().unwrap().0);
    assert!(quiet >= Duration::from_millis(900), "the result came {quiet:?} after a heartbeat");

    // no token, no heartbeat
    client.send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run-shell", "arguments": {}}}));
    let call = toolbox.next_control();
    std::thread::sleep(Duration::from_millis(700));
    toolbox.control(json!({"type": "result", "id": call["id"], "content": [], "is_error": false}));
    assert_eq!(client.next().unwrap()["id"], 2, "the result, with no heartbeat before it");
}

#[test]
fn cancellation_reaches_the_harness_and_the_child() {
    let mut toolbox = Toolbox::start();
    let mut client = toolbox.connect(TOKEN);
    client.send(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "run-shell", "arguments": {}}}));
    let call = toolbox.next_control();
    client.send(json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 5}}));
    assert_eq!(toolbox.next_control(), json!({"type": "cancel", "id": call["id"]}));

    // an exec the harness cancels is killed, and still answered
    toolbox.control(json!({"type": "exec", "id": 9, "request": {"protocol": 1, "tool": "run-shell",
                                                                "args": {"command": "sleep 30", "timeout": 60}, "sandboxed": false}}));
    std::thread::sleep(Duration::from_millis(300));
    toolbox.control(json!({"type": "exec_cancel", "id": 9}));
    let exec = toolbox.next_control();
    assert_eq!(exec["response"]["aborted"], true, "{exec}");

    // a client that hangs up cancels what it was waiting for
    client.send(json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "run-shell", "arguments": {}}}));
    let call = toolbox.next_control();
    drop(client);
    assert_eq!(toolbox.next_control(), json!({"type": "cancel", "id": call["id"]}));
}

/// a harness that dies mid-call (its stdin closes with an exec in flight) takes the runner and its tool with it
#[test]
fn a_harness_that_dies_mid_call_leaves_no_runner_or_tool_running() {
    let mut toolbox = Toolbox::start();
    let pidfile = toolbox._dir.path().join("tool.pid");
    let command = format!("echo $$ > {}; exec sleep 60", pidfile.display());
    toolbox.control(json!({"type": "exec", "id": 1, "request": {"protocol": 1, "tool": "run-shell", "args": {"command": command, "timeout": 60}, "sandboxed": false}}));
    let started = Instant::now();
    let pid = loop {
        if let Some(pid) = std::fs::read_to_string(&pidfile).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
            break pid;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "the tool never started");
        std::thread::sleep(Duration::from_millis(50));
    };
    let alive = |pid: u32| Command::new("kill").args(["-0", &pid.to_string()]).stderr(Stdio::null()).status().unwrap().success();
    assert!(alive(pid));
    drop(toolbox.control_in.take());
    let waited = Instant::now();
    while toolbox.child.try_wait().unwrap().is_none() {
        assert!(waited.elapsed() < Duration::from_secs(20), "the toolbox did not exit on EOF");
        std::thread::sleep(Duration::from_millis(50));
    }
    while alive(pid) {
        assert!(waited.elapsed() < Duration::from_secs(20), "the tool {pid} outlived the toolbox");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// the runner of an exec is told the id of the call it serves (`--call-id`, no longer a variable), so a curated
/// script's audit entry can carry it: the core's own (Claude's tool-use id, or the micro core's `mica/callId`).
/// A shell command sees none
#[test]
fn an_execs_runner_is_told_the_id_of_the_call_it_serves() {
    // an unsandboxed shell has the toolbox's whole environment, so the variable is emptied in it
    let mut toolbox = Toolbox::start_env(&[], &[("FX_TOOLBOX_CALL_ID", "")]);
    let mut client = toolbox.connect(TOKEN);
    let tools = json!([{"name": "run-shell", "description": "d", "inputSchema": {"type": "object"}}]);
    toolbox.initialize(&mut client, 1, json!({}), &tools);
    let echo = json!({"protocol": 1, "tool": "run-shell", "args": {"command": "echo \"[$FX_TOOLBOX_CALL_ID]\""}, "sandboxed": false});

    for (id, meta, expected) in [(2, json!({"claudecode/toolUseId": "toolu_claude"}), "[]"),
                                 (3, json!({"mica/callId": "call_micro"}), "[]"),
                                 (4, json!({"mica/callId": "call_micro", "claudecode/toolUseId": "toolu_claude"}), "[]")] {
        client.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                           "params": {"name": "run-shell", "arguments": {"command": "x"}, "_meta": meta}}));
        let call = toolbox.next_control();
        assert_eq!(call["type"], "call");
        toolbox.control(json!({"type": "exec", "id": 100 + id, "request": echo, "call": call["id"]}));
        let exec = toolbox.next_control();
        assert_eq!(exec["type"], "exec_result");
        let result = exec["response"]["result"].as_str().unwrap();
        assert!(result.contains(expected), "{result}");
        toolbox.control(json!({"type": "result", "id": call["id"], "content": [{"type": "text", "text": "done"}], "is_error": false}));
        assert_eq!(client.next().unwrap()["id"], id);
    }

    // an exec with no call, and a call that named no id: no id, not the inherited one
    toolbox.control(json!({"type": "exec", "id": 200, "request": echo}));
    let result = toolbox.next_control()["response"]["result"].as_str().unwrap().to_string();
    assert!(result.contains("[]") && !result.contains("inherited"), "{result}");
    client.send(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "run-shell", "arguments": {"command": "x"}}}));
    let call = toolbox.next_control();
    toolbox.control(json!({"type": "exec", "id": 201, "request": echo, "call": call["id"]}));
    let result = toolbox.next_control()["response"]["result"].as_str().unwrap().to_string();
    assert!(result.contains("[]") && !result.contains("inherited"), "{result}");
}

/// a sha error on a file the session never read says so; once it has read the file (or made it) the plain error stays
#[test]
fn a_sha_error_on_a_file_never_read_says_so() {
    let mut toolbox = Toolbox::start();
    let root = std::fs::canonicalize(toolbox._dir.path()).unwrap();
    std::fs::write(root.join("a.txt"), "one\ntwo\n").unwrap();
    let mut exec = |id: u64, tool: &str, args: Value| -> String {
        toolbox.control(json!({"type": "exec", "id": id, "request": {"protocol": 1, "tool": tool, "args": args,
                                                                     "sandboxed": false, "cwd": "."}}));
        toolbox.next_control()["response"]["result"].as_str().unwrap().to_string()
    };
    let edit = |sha: &str| json!({"path": "a.txt", "old_string": "one", "new_string": "1", "expected_sha": sha});
    let wrong = "0".repeat(12);
    let first = exec(1, "edit-file", edit(&wrong));
    assert!(first.starts_with("error: sha mismatch"), "{first}");
    assert!(first.contains("no record of reading this file"), "{first}");
    let read = exec(2, "read-file", json!({"path": "a.txt"}));
    let sha = read.split("sha=").nth(1).unwrap().get(..12).unwrap().to_string();
    let second = exec(3, "edit-file", edit(&wrong));
    assert!(second.starts_with("error: sha mismatch") && !second.contains("no record"), "{second}");
    let done = exec(4, "edit-file", edit(&sha));
    assert!(!done.starts_with("error"), "{done}");
    // a file the session made counts as known
    let made = exec(5, "write-file", json!({"path": "b.txt", "content": "x\n"}));
    assert!(!made.starts_with("error"), "{made}");
    let again = exec(6, "write-file", json!({"path": "b.txt", "content": "y\n", "expected_sha": wrong}));
    assert!(again.starts_with("error: sha mismatch") && !again.contains("no record"), "{again}");
}

/// a tool that asks reaches the harness on fd 3 of its runner: the ask goes up the control line, the answer comes back as the result
#[test]
fn a_tool_that_asks_is_answered_by_the_harness_through_its_runner() {
    let mut toolbox = Toolbox::start();
    let mut client = toolbox.connect(TOKEN);
    let tools = json!([{"name": "ask-human", "description": "d", "inputSchema": {"type": "object"}}]);
    toolbox.initialize(&mut client, 1, json!({}), &tools);
    client.send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ask-human", "arguments": {"request": "x"}}}));
    let call = toolbox.next_control();
    assert_eq!(call["type"], "call");
    toolbox.control(json!({"type": "exec", "id": 300, "call": call["id"],
                           "request": {"protocol": 1, "tool": "ask-human", "args": {"request": "ready?"}, "sandboxed": false}}));
    let ask = toolbox.next_control();
    assert_eq!(ask["type"], "ask", "{ask}");
    assert_eq!(ask["call_id"], call["id"]);
    assert_eq!(ask["kind"], "human");
    assert_eq!(ask["body"], json!({"request": "ready?"}));
    toolbox.control(json!({"type": "answer", "call_id": call["id"], "ok": true, "body": "yes"}));
    let exec = toolbox.next_control();
    assert_eq!(exec["type"], "exec_result");
    assert_eq!(exec["response"]["result"], "yes");
}

/// the serve process writes its log file (under `XDG_STATE_HOME`), for the agent it was given, with each call at
/// debug; the runner it spawns takes the level and agent flags; a command it runs never sees the logging rows
#[test]
fn serve_writes_its_log_file_with_the_calls_at_debug() {
    let mut toolbox = Toolbox::start_env(&["--log-level", "debug", "--log-agent", "a/b"], &[("FX_LOG_LEVEL", "trace")]);
    toolbox.control(json!({"type": "exec", "id": 4, "request": {"protocol": 1, "tool": "run-shell",
                                                                "args": {"command": "echo \"[$FX_LOG_LEVEL][$FX_LOG_AGENT]\""}, "sandboxed": false}}));
    let result = toolbox.next_control()["response"]["result"].as_str().unwrap().to_string();
    assert!(result.contains("[][]"), "{result}");
    let log = toolbox._dir.path().join("state/fx-agents/logs/fx-microtoolbox/current.log");
    let mut text = String::new();
    for _ in 0..50 {
        text = std::fs::read_to_string(&log).unwrap_or_default();
        if text.contains("run-shell: done") {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(text.lines().any(|l| l.contains(" info pid ") && l.contains(" agent a/b serve: starting")), "{text}");
    assert!(text.lines().any(|l| l.contains(" debug pid ") && l.ends_with("serve: exec 4: run-shell: done")), "{text}");
    assert!(text.lines().any(|l| l.contains(" debug pid ") && l.contains("serve: worker started: runner ") && l.ends_with("for exec 4: run-shell")), "{text}");
    assert!(text.lines().any(|l| l.contains(" debug pid ") && l.contains("serve: worker ended: runner ") && l.ends_with("for exec 4: run-shell")), "{text}");
}
