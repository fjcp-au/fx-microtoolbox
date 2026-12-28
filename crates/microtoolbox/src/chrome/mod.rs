//! Driving a real, visible Google Chrome on a dedicated profile: the tools `chrome-open`,
//! `chrome-read`, `chrome-screenshot`, `chrome-act`, `chrome-tabs` and `chrome-close`.
//!
//! - `policy`: the `[toolbox.chrome]` settings (off unless enabled), the deny list, URL checks and
//!   the redaction of secrets in page text
//! - `cdp`: Chrome's DevTools protocol over a pipe (`--remote-debugging-pipe`: no port), raw JSON,
//!   through an allow-list of methods; nothing that runs script, reads cookies or storage
//! - `page`: the accessibility snapshot, its refs, key events and the diff of two snapshots
//! - `broker`: the long-lived process that owns Chrome and serves the tools on a Unix socket
//!
//! Each tool is a built-in child of the runner, as every built-in is: it sends its request to the
//! broker, starting it when it is not running, and returns the broker's answer. Only the broker
//! holds the pipe to Chrome; the sandbox profile denies a sandboxed command the broker's folder
//! (its socket and Chrome's profile).
//!
//! The tools have no sandboxed form: every call needs a human's approval. Their names, front
//! matter and that rule come from the pinned microprotocol (`UNSANDBOXED_ONLY_SCRIPTS`).

pub mod broker;
pub mod cdp;
pub mod page;
pub mod policy;

use std::fs::File;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::builtins::{read_binary, render, str_arg, Outcome, Param, Tool};
use policy::Config;

/// why a sandboxed run may not drive Chrome
pub const REFUSED: &str = "error: the chrome tools drive a real Chrome, and every call needs a human's approval: call the tool \
                           with unsandboxed: true (the human approves each call); Chrome was not touched";

/// how long a call waits for the broker's answer (the tools' front-matter timeouts are longer)
fn patience(tool: &str) -> Duration {
    Duration::from_secs(if tool == "chrome-open" { 100 } else { 50 })
}

fn param(name: &'static str, default: Value) -> Param {
    Param { name, default: Some(default) }
}

pub fn tools() -> Vec<Tool> {
    vec![
        Tool { name: "chrome-open", function: "chrome_open", run: run_open,
               params: vec![Param { name: "url", default: None }, param("new_tab", json!(false)), param("sign_in", json!(false)), param("purpose", json!(""))] },
        Tool { name: "chrome-read", function: "chrome_read", run: run_read,
               params: vec![Param { name: "host", default: None }, param("tab", json!("")), param("format", json!("markdown")), param("offset", json!(1)), param("limit", json!(500)), param("save_to", json!(""))] },
        Tool { name: "chrome-screenshot", function: "chrome_screenshot", run: run_screenshot,
               params: vec![Param { name: "host", default: None }, param("tab", json!("")), param("full_page", json!(false))] },
        Tool { name: "chrome-act", function: "chrome_act", run: run_act,
               params: vec![Param { name: "action", default: None }, Param { name: "host", default: None }, param("tab", json!("")),
                            param("ref", json!("")), param("element", json!("")), param("text", json!(""))] },
        Tool { name: "chrome-tabs", function: "chrome_tabs", run: run_tabs, params: vec![] },
        Tool { name: "chrome-close", function: "chrome_close", run: run_close, params: vec![param("tab", json!(""))] },
    ]
}

fn run_open(args: &Map<String, Value>) -> Result<Outcome, String> {
    go("chrome-open", args)
}

fn run_read(args: &Map<String, Value>) -> Result<Outcome, String> {
    go("chrome-read", args)
}

fn run_screenshot(args: &Map<String, Value>) -> Result<Outcome, String> {
    go("chrome-screenshot", args)
}

fn run_act(args: &Map<String, Value>) -> Result<Outcome, String> {
    go("chrome-act", args)
}

fn run_tabs(args: &Map<String, Value>) -> Result<Outcome, String> {
    go("chrome-tabs", args)
}

fn run_close(args: &Map<String, Value>) -> Result<Outcome, String> {
    go("chrome-close", args)
}

/// `fx-microtoolbox --chrome-broker [--stop]`: the broker process, or its stop
pub fn main(argv: &[String]) -> i32 {
    broker::main(argv, &paths())
}

/// the folder the broker keeps its socket and Chrome's profile in
pub fn paths() -> broker::Paths {
    broker::Paths::of(&microprotocol_util::locations::state_dir())
}

/// the broker's folder and socket as the sandbox profile names them: the state folder resolved
/// (symlinks followed) first, then `chrome` and `chrome/broker.sock` joined to it, so the paths
/// are the real ones whether or not the socket is there yet
pub fn resolved_paths() -> broker::Paths {
    broker::Paths::of(&microprotocol_util::realpath(&microprotocol_util::locations::state_dir()))
}

/// the environment variable in which `serve` hands its own pid to every runner it spawns
pub const OWNER_ENV: &str = "FX_TOOLBOX_OWNER_PID";

/// the pid of the process whose end ends the Chrome session: the serve process, named by `serve` in
/// `OWNER_ENV`. A built-in's own parent is its runner, which ends with the call, so `getppid()` is no
/// owner; with no session (a one-shot runner) there is none: 0, and the idle limit and
/// `--chrome-broker --stop` end the broker
fn owner_pid() -> i64 {
    owner_from(&env(OWNER_ENV))
}

fn owner_from(value: &str) -> i64 {
    value.trim().parse::<i64>().ok().filter(|pid| *pid > 1).unwrap_or(0)
}

fn truthy(v: &Value) -> bool {
    microprotocol_util::pyfmt::truthy(v)
}

/// the arguments as the broker takes them: flags as booleans, bounds as given, the rest as text
fn broker_args(args: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (key, value) in args {
        let kept = match key.as_str() {
            "new_tab" | "sign_in" | "full_page" => json!(truthy(value)),
            "offset" | "limit" => value.clone(),
            _ => json!(str_arg(args, key)),
        };
        out.insert(key.clone(), kept);
    }
    out
}

fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_default()
}

/// one call: refused when sandboxed or off, else the broker's answer (an error is the result's text, as in render-web-page)
pub fn go(tool: &str, args: &Map<String, Value>) -> Result<Outcome, String> {
    let config = Config::from_env();
    if !config.enabled {
        return Ok(policy::OFF.to_string().into());
    }
    if render::in_sandbox() {
        return Ok(REFUSED.to_string().into());
    }
    let paths = paths();
    if tool == "chrome-open" && args.get("sign_in").is_some_and(truthy) {
        return Ok(sign_in(&config, &paths, args).unwrap_or_else(|e| e).into());
    }
    let request = json!({
        "tool": tool,
        "args": broker_args(args),
        "agent": env("MICA_AGENT"),
        // the session's process: the broker quits Chrome when it ends
        "owner": owner_pid(),
        "tmp": env("MICA_AGENT_TMP"),
        "transfer": read_binary::transfer_dir().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default(),
    });
    Ok(send(&paths, tool, &request).unwrap_or_else(Outcome::from))
}

/// the broker's answer to a request, starting the broker for a chrome-open
pub fn send(paths: &broker::Paths, tool: &str, request: &Value) -> Result<Outcome, String> {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    let reply = match broker::ask(&paths.socket, request, patience(tool)) {
        Ok(v) => v,
        Err(e) if matches!(e.kind(), NotFound | ConnectionRefused) => {
            if tool != "chrome-open" {
                return Err("error: no Chrome is open: call chrome-open first".into());
            }
            spawn_broker(paths)?;
            broker::ask(&paths.socket, request, patience(tool)).map_err(|e| format!("error: the Chrome broker did not answer: {e}"))?
        }
        Err(e) => return Err(format!("error: the Chrome broker did not answer: {e}")),
    };
    if reply["ok"] == true {
        let attachments = reply["attachments"].as_array().map(|a| a.iter().filter_map(|n| n.as_str().map(String::from)).collect()).unwrap_or_default();
        Ok(Outcome { result: reply["result"].as_str().unwrap_or("").to_string(), attachments })
    } else {
        Err(reply["error"].as_str().unwrap_or("error: the Chrome broker failed").to_string())
    }
}

/// the broker's stderr, in its folder, from each start: what it said when it failed to start
const STDERR_FILE: &str = "broker.stderr";

/// start the broker, detached (its own process group, so a runner timeout does not take it), and wait for its socket
fn spawn_broker(paths: &broker::Paths) -> Result<(), String> {
    paths.ensure_dir()?;
    let exe = std::env::current_exe().map_err(|e| format!("error: cannot find the toolbox to start the Chrome broker: {e}"))?;
    // its stderr, kept only to say why it failed to start: the broker's own log is the toolbox's (logging.rs)
    let log = File::create(paths.dir.join(STDERR_FILE)).map_err(|e| format!("error: cannot write the broker's stderr: {e}"))?;
    let mut child = Command::new(exe)
        .arg("--chrome-broker")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .process_group(0)
        .spawn()
        .map_err(|e| format!("error: could not start the Chrome broker: {e}"))?;
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if std::os::unix::net::UnixStream::connect(&paths.socket).is_ok() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let log = std::fs::read_to_string(paths.dir.join(STDERR_FILE)).unwrap_or_default();
            return Err(format!("error: the Chrome broker exited at once ({status}): {}", log.trim().lines().last().unwrap_or("no message")));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("error: the Chrome broker did not come up in 5 s".into())
}

/// `chrome-open` with `sign_in`: Chrome on the profile with no debugging switch, for the human to sign in by hand.
/// returns at once, and the agent sees nothing of the window
fn sign_in(config: &Config, paths: &broker::Paths, args: &Map<String, Value>) -> Result<String, String> {
    let url = config.check_url(&str_arg(args, "url"))?;
    if std::os::unix::net::UnixStream::connect(&paths.socket).is_ok() {
        return Err("error: Chrome is already open under the tools: chrome-close it first, then call chrome-open with sign_in".into());
    }
    paths.ensure_dir()?;
    broker::ensure_profile(&paths.profile)?;
    let chrome = render::find_chrome(std::env::var(render::CHROME_ENV).ok().as_deref(), std::env::var("HOME").ok().as_deref())
        .map_err(|e| e.replace("render-web-page needs", "chrome-open needs"))?;
    let proxy = microprotocol_util::net::proxy_for(url.as_str());
    let mut child = Command::new(&chrome)
        .args(broker::sign_in_args(&paths.profile, proxy.as_deref(), url.as_str()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("error: could not start {}: {e}", chrome.display()))?;
    std::thread::sleep(Duration::from_millis(1500));
    if let Ok(Some(_)) = child.try_wait() {
        return Err("error: Chrome exited at once: another Chrome is probably running on the tools' profile; ask the human to quit it, then try again".into());
    }
    Ok(format!(
        "chrome: a sign-in window is open on the tools' own profile at {}, started with no debugging switches: you see nothing of it. \
         The human signs in by hand and quits Chrome; when he says he is done, call chrome-open again with the page you want.",
        url.host_str().unwrap_or("")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a short folder for a test's socket: a socket path must fit `SUN_LEN` (104 on macOS), which a long temp
    /// folder (an agent's, or a worktree's own tmp/) overruns; so it is in the tmp/ of the main checkout (the repo,
    /// or the parent of the `worktrees/` folder this crate sits in), which always exists and the sandbox can write
    pub(crate) fn short_dir(prefix: &str, rand_bytes: usize) -> ::tempfile::TempDir {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = manifest.ancestors()
            .find(|dir| dir.file_name().is_some_and(|name| name == "worktrees"))
            .and_then(std::path::Path::parent)
            .map_or_else(|| manifest.join("../.."), std::path::Path::to_path_buf);
        let tmp = std::fs::canonicalize(root.join("tmp")).unwrap();
        ::tempfile::Builder::new().prefix(prefix).rand_bytes(rand_bytes).tempdir_in(tmp).unwrap()
    }

    /// the tests' `tempfile::tempdir()`, in that short folder
    mod tempfile {
        pub fn tempdir() -> std::io::Result<::tempfile::TempDir> {
            Ok(super::short_dir("", 3))
        }
    }

    #[test]
    fn the_tools_are_the_chrome_tools_microprotocol_lists_with_its_arguments() {
        use microprotocol_sandbox::scripts::{parse_comment_front_matter, script_arguments, UNSANDBOXED_ONLY_SCRIPTS};
        let mut names: Vec<&str> = tools().iter().map(|t| t.name).collect();
        names.sort();
        let listed: Vec<&str> = UNSANDBOXED_ONLY_SCRIPTS.iter().map(|(n, _)| *n).filter(|n| n.starts_with("chrome-")).collect();
        assert_eq!(names, listed);
        for (name, front_matter) in UNSANDBOXED_ONLY_SCRIPTS.iter().filter(|(n, _)| n.starts_with("chrome-")) {
            let meta = parse_comment_front_matter(front_matter).unwrap();
            let declared: Vec<String> = script_arguments(meta.get("args")).into_iter().map(|a| a.name).collect();
            let tool = tools().into_iter().find(|t| t.name == *name).unwrap();
            let mut params: Vec<String> = tool.params.iter().map(|p| p.name.to_string()).collect();
            let mut declared = declared;
            params.sort();
            declared.sort();
            assert_eq!(params, declared, "{name}");
        }
    }

    #[test]
    fn the_owner_is_the_pid_serve_names_or_none() {
        assert_eq!(owner_from("4242"), 4242);
        assert_eq!(owner_from(" 4242\n"), 4242);
        for odd in ["", "0", "1", "-5", "x", "12 13"] {
            assert_eq!(owner_from(odd), 0, "{odd:?}");
        }
    }

    #[test]
    fn arguments_reach_the_broker_as_text_flags_and_bounds() {
        let args: Map<String, Value> = serde_json::from_value(json!({"url": "https://example.com", "new_tab": 1, "offset": 5, "tab": 2})).unwrap();
        let out = broker_args(&args);
        assert_eq!(out["new_tab"], true);
        assert_eq!(out["offset"], 5);
        assert_eq!(out["url"], "https://example.com");
        assert_eq!(out["tab"], "2");
    }

    #[test]
    fn a_tool_other_than_open_does_not_start_a_broker() {
        let dir = tempfile::tempdir().unwrap();
        let paths = broker::Paths::of(dir.path());
        let e = send(&paths, "chrome-read", &json!({"tool": "chrome-read"})).err().unwrap();
        assert!(e.contains("call chrome-open first"), "{e}");
        assert!(!paths.dir.exists());
    }

    use crate::builtins::test_env;
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    fn args_of(v: Value) -> Map<String, Value> {
        serde_json::from_value(v).unwrap()
    }

    fn script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(format!("fake-chrome-{}", body.len()));
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// a broker that answers one request with `reply`; none when this sandbox refuses a socket bind
    fn answer_once(paths: &broker::Paths, reply: &'static str) -> Option<std::thread::JoinHandle<()>> {
        use std::io::{BufRead, BufReader, Write};
        paths.ensure_dir().unwrap();
        let listener = UnixListener::bind(&paths.socket).ok()?;
        Some(std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            stream.write_all(reply.as_bytes()).unwrap();
        }))
    }

    #[test]
    fn every_tool_is_off_unless_chrome_is_enabled() {
        let _env = test_env::set(&[(policy::ENABLED_ENV, None)]);
        for tool in tools() {
            let out = (tool.run)(&Map::new()).unwrap();
            assert_eq!(out.result, policy::OFF, "{}", tool.name);
        }
    }

    #[test]
    fn the_brokers_folder_is_chrome_in_the_state_folder_and_the_command_takes_nothing_unknown() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().to_string_lossy().into_owned();
        let _env = test_env::set(&[("XDG_STATE_HOME", Some(dir.as_str()))]);
        assert!(paths().socket.ends_with("chrome/broker.sock"));
        assert!(paths().socket.starts_with(state.path()));
        assert!(resolved_paths().profile.ends_with("chrome/profile"));
        assert_eq!(main(&["--bogus".to_string()]), 2);
    }

    #[test]
    fn an_enabled_call_with_no_broker_running_says_to_open_chrome_first_unless_it_is_sandboxed() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().to_string_lossy().into_owned();
        let _env = test_env::set(&[(policy::ENABLED_ENV, Some("1")), ("XDG_STATE_HOME", Some(dir.as_str())), (OWNER_ENV, Some("4242")),
                                   ("MICA_AGENT", Some("a1")), ("MICA_AGENT_TMP", Some(dir.as_str()))]);
        let out = go("chrome-read", &args_of(json!({"host": "example.com"}))).unwrap().result;
        if render::in_sandbox() {
            assert_eq!(out, REFUSED);
        } else {
            assert!(out.contains("call chrome-open first"), "{out}");
        }
    }

    #[test]
    fn the_brokers_answer_is_the_calls_result_its_attachments_or_its_error() {
        let dir = tempfile::tempdir().unwrap();
        let paths = broker::Paths::of(dir.path());
        let Some(server) = answer_once(&paths, "{\"ok\":true,\"result\":\"chrome: done\",\"attachments\":[\"a.png\",7,\"b.png\"]}\n") else { return };
        let out = send(&paths, "chrome-tabs", &json!({"tool": "chrome-tabs"})).unwrap();
        server.join().unwrap();
        assert_eq!((out.result.as_str(), out.attachments.as_slice()), ("chrome: done", ["a.png".to_string(), "b.png".to_string()].as_slice()));
        for (reply, want) in [("{\"ok\":true}\n", Ok("")), ("{\"ok\":false,\"error\":\"error: no\"}\n", Err("error: no")),
                              ("{\"ok\":false}\n", Err("error: the Chrome broker failed")), ("not json\n", Err("error: the Chrome broker did not answer"))] {
            std::fs::remove_file(&paths.socket).unwrap();
            let server = answer_once(&paths, reply).unwrap();
            let got = send(&paths, "chrome-tabs", &json!({"tool": "chrome-tabs"}));
            server.join().unwrap();
            match (got, want) {
                (Ok(out), Ok(text)) => assert_eq!(out.result, text),
                (Err(e), Err(text)) => assert!(e.starts_with(text), "{e}"),
                (_, want) => panic!("the reply was not {want:?}"),
            }
        }
    }

    #[test]
    fn a_broker_that_exits_at_once_is_reported_with_what_it_said() {
        let dir = tempfile::tempdir().unwrap();
        let paths = broker::Paths::of(dir.path());
        // the test binary, started as the broker, does not know the switch and exits
        let e = send(&paths, "chrome-open", &json!({"tool": "chrome-open"})).err().unwrap();
        assert!(e.contains("the Chrome broker exited at once"), "{e}");
        assert!(paths.dir.join(STDERR_FILE).exists());
        // a socket that cannot be reached for another reason than its absence is not a reason to start one
        std::fs::write(dir.path().join("file"), "x").unwrap();
        let blocked = broker::Paths::of(&dir.path().join("file"));
        assert!(send(&blocked, "chrome-open", &json!({"tool": "chrome-open"})).err().unwrap().contains("did not answer"));
    }

    #[test]
    fn a_sign_in_window_is_left_to_the_human_or_refused_with_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let paths = broker::Paths::of(&dir.path().join("state"));
        let config = Config::from_lookup(|k| (k == policy::ENABLED_ENV).then(|| "1".to_string()));
        let args = args_of(json!({"url": "https://example.com/login", "sign_in": true}));
        let stays = script(dir.path(), "exec sleep 3").to_string_lossy().into_owned();
        let _env = test_env::set(&[(render::CHROME_ENV, Some(stays.as_str()))]);
        let ok = sign_in(&config, &paths, &args).unwrap();
        assert!(ok.contains("a sign-in window is open on the tools' own profile at example.com"), "{ok}");
        assert!(paths.profile.join("Default").join("Preferences").exists());
        // a page the policy refuses
        assert!(sign_in(&config, &paths, &args_of(json!({"url": "file:///etc/passwd"}))).is_err());
        // a Chrome that is not there
        drop(_env);
        let _env = test_env::set(&[(render::CHROME_ENV, Some("/no/such/chrome"))]);
        assert!(sign_in(&config, &paths, &args).err().unwrap().contains("not a file"));
        // a Chrome that exits at once: the profile is in use
        drop(_env);
        let exits = script(dir.path(), "exit 0").to_string_lossy().into_owned();
        let _env = test_env::set(&[(render::CHROME_ENV, Some(exits.as_str()))]);
        assert!(sign_in(&config, &paths, &args).err().unwrap().contains("Chrome exited at once"));
        // a broker already holds the profile
        drop(_env);
        if let Ok(_held) = UnixListener::bind(&paths.socket) {
            let e = sign_in(&config, &paths, &args).err().unwrap();
            assert!(e.contains("already open under the tools"), "{e}");
        }
    }

    #[test]
    fn a_chrome_open_with_sign_in_goes_the_sign_in_way() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().to_string_lossy().into_owned();
        let exits = script(dir.path(), "exit 0").to_string_lossy().into_owned();
        let _env = test_env::set(&[(policy::ENABLED_ENV, Some("1")), ("XDG_STATE_HOME", Some(state.as_str())), (render::CHROME_ENV, Some(exits.as_str()))]);
        let out = go("chrome-open", &args_of(json!({"url": "https://example.com", "sign_in": true}))).unwrap().result;
        if render::in_sandbox() {
            assert_eq!(out, REFUSED);
        } else {
            assert!(out.contains("Chrome exited at once"), "{out}");
        }
    }
}
