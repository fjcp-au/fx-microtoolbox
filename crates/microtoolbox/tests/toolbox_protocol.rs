//! The toolbox's one-shot wire, driven through the real binary, and the live
//! grandchild test (the toolbox is the middle supervisor).
//! sandbox-exec is macOS's: on Linux the requests go unsandboxed, and a
//! sandboxed one proves the flag reached dispatch by failing to find it.

use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use microprotocol_testkit::Env;
use serde_json::{json, Value};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

fn shell() -> &'static str {
    if Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" }
}

fn policy_argv(env: &Env) -> Vec<String> {
    ["--rules", "[]", "--env", "{}", "--shell", shell(), "--microspace", &env.ms().to_string_lossy()]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

struct Reply {
    code: i32,
    stdout: String,
    json: Value,
}

/// the harness's spawn: policy as argv, one request on stdin, one reply on stdout
fn run_main(env: &Env, request: &str, argv: Option<Vec<String>>) -> Reply {
    let mut child = env.command(EXE).args(argv.unwrap_or_else(|| policy_argv(env))).stdin(Stdio::piped())
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // a child that refuses its policy exits before reading: a broken pipe is fine
    let _ = child.stdin.take().unwrap().write_all(request.as_bytes());
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    Reply { code: out.status.code().unwrap_or(-1), json: serde_json::from_str(&stdout).unwrap_or(Value::Null), stdout }
}

fn tool_request(tool: &str, args: Value, sandboxed: Option<bool>) -> String {
    let mut request = json!({"protocol": 1, "tool": tool, "args": args});
    if let Some(s) = sandboxed {
        request["sandboxed"] = json!(s);
    }
    request.to_string()
}

/// Linux has no sandbox-exec: requests that must run go unsandboxed there
fn runnable() -> Option<bool> {
    if cfg!(target_os = "macos") { None } else { Some(false) }
}

#[test]
fn test_main_ok() {
    let env = Env::new();
    let r = run_main(&env, &(tool_request("read-file", json!({"path": "/nonexistent/x"}), runnable()) + "\n"), None);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(r.json["ok"], json!(true));
    assert!(r.json["result"].as_str().unwrap().contains("error"), "{}", r.stdout);
}

#[test]
fn test_main_carries_the_sandboxed_flag_to_dispatch() {
    let env = Env::new();
    let r = run_main(&env, &tool_request("run-shell", json!({"command": "echo hi"}), Some(false)), None);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert!(r.json["result"].as_str().unwrap().contains("--- stdout ---\nhi"), "{}", r.stdout);
    if !cfg!(target_os = "macos") {
        // the default (and an explicit true) wraps the child in sandbox-exec
        for sandboxed in [None, Some(true)] {
            let r = run_main(&env, &tool_request("run-shell", json!({"command": "echo hi"}), sandboxed), None);
            assert_eq!(r.code, 1);
            assert_eq!(r.json, json!({"ok": false,
                "error": "runner: FileNotFoundError: [Errno 2] No such file or directory: '/usr/bin/sandbox-exec'"}));
        }
    }
}

#[test]
fn outside_a_sandboxed_shell_can_signal_its_own_children() {
    // `(allow signal (target self))` refused this with EPERM; `same-sandbox` allows it
    let env = Env::new();
    let command = "sleep 30 & kill $!; echo \"kill=$?\"; wait $!; echo \"wait=$?\"";
    let r = run_main(&env, &tool_request("run-shell", json!({"command": command, "timeout": 20}), runnable()), None);
    assert_eq!(r.code, 0, "{}", r.stdout);
    let result = r.json["result"].as_str().unwrap();
    // 143: the child died of SIGTERM
    assert!(result.contains("kill=0\nwait=143"), "{result}");
}

#[test]
fn test_main_bad_json_exits_one() {
    let env = Env::new();
    let r = run_main(&env, "not json", None);
    assert_eq!(r.code, 1);
    assert_eq!(r.json, json!({"ok": false, "error": "runner: JSONDecodeError: Expecting value: line 1 column 1 (char 0)"}));
}

#[test]
fn test_main_non_object_request() {
    let env = Env::new();
    let r = run_main(&env, "[1, 2]", None);
    assert_eq!(r.code, 1);
    assert_eq!(r.json, json!({"ok": false, "error": "runner: ValueError: request must be a JSON object"}));
}

#[test]
fn test_main_unknown_tool() {
    let env = Env::new();
    let r = run_main(&env, &tool_request("no-such-tool", json!({}), None), None);
    assert_eq!(r.code, 1);
    assert!(r.stdout.contains("unknown tool"));
    assert_eq!(r.json["error"], json!("runner: unknown tool 'no-such-tool'"));
}

#[test]
fn test_main_missing_tool_is_a_bad_request() {
    let env = Env::new();
    let r = run_main(&env, &json!({"protocol": 1, "args": {}}).to_string(), None);
    assert_eq!(r.code, 1);
    let error = r.json["error"].as_str().unwrap();
    assert!(error.contains("tool must be a non-empty string") && !error.contains("unknown tool"), "{error}");
}

#[test]
fn test_the_spawn_form_is_the_sibling_binary() {
    // the harness's spawn form is the sibling binary
    let env = Env::new();
    let r = run_main(&env, "not json", None);
    assert_eq!(r.code, 1);
    assert_eq!(r.json["ok"], json!(false));
    let out = env.run(EXE, &["--version"]);
    assert_eq!((out.code, out.stdout.as_str()), (0, format!("fx-microtoolbox {}\n", env!("CARGO_PKG_VERSION")).as_str()));
}

/// the installer runs `--check-data` before it switches to a program: the toolbox keeps no data, so it lists nothing
#[test]
fn check_data_prints_nothing_and_exits_zero() {
    let env = Env::new();
    let out = env.run(EXE, &["--check-data"]);
    assert_eq!((out.code, out.stdout.as_str(), out.stderr.as_str()), (0, "", ""));
}

/// the harness runs `--features` before it spawns a session: one feature per line, so a harness holding a rule this
/// toolbox would read wider (a `pattern`) can refuse to start it; an older toolbox fails the flag and reads as none
#[test]
fn features_lists_one_per_line_and_exits_zero() {
    let env = Env::new();
    let out = env.run(EXE, &["--features"]);
    assert_eq!((out.code, out.stdout.as_str(), out.stderr.as_str()), (0, "rule-pattern\npath-anywhere\ndeclared-links\nenv-lists\npath-only-links\nwithin-links\nself-loaded-links\nagent-shells\nreminder-calls\ninstaller-links-fenced\n", ""));
}

#[test]
fn main_policy_errors_are_runner_failures() {
    let env = Env::new();
    let r = run_main(&env, "{}", Some(vec!["--evil".into(), "x".into()]));
    assert_eq!(r.code, 1);
    assert_eq!(r.json, json!({"ok": false, "error": "runner: ValueError: unexpected toolbox parameter '--evil'"}));
    let r = run_main(&env, "{}", Some(vec!["--rules".into(), "[]".into()]));
    assert_eq!(r.json["error"], json!("runner: ValueError: missing toolbox parameter(s): --env, --shell, --microspace"));
}

#[test]
fn test_main_mid_session_collision_is_the_calls_error() {
    let env = Env::new();
    let body = "# ---\n# description: d\n# args: []\n# ---\n";
    env.write(&format!("xdg/{}/unsafe-scripts/x.py", microprotocol_util::APP_DIR), body);
    env.write("ms/.microspace/unsafe-scripts/x.py", body);
    let r = run_main(&env, &tool_request("run-unsafe-script", json!({"name": "x"}), runnable()), None);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(r.json["ok"], json!(true));
    let result = r.json["result"].as_str().unwrap();
    assert!(result.starts_with("error: script name collision across tiers: 'x' is curated in both global ("), "{result}");
    // a curated script shadowing a shipped tool collides the same way
    env.write("ms/.microspace/unsafe-scripts/read-file.py", body);
    let r = run_main(&env, &tool_request("read-file", json!({"path": "x"}), runnable()), None);
    assert_eq!(r.code, 0);
    assert!(r.json["result"].as_str().unwrap().contains("collision"), "{}", r.stdout);
}

#[test]
fn test_main_converts_sigterm_into_an_unwinding_exit() {
    let env = Env::new();
    let proof = env.ms().join("orphan-proof");
    let mut child = env.command(EXE).args(policy_argv(&env)).stdin(Stdio::piped()).stdout(Stdio::piped())
        .spawn().unwrap();
    let request = tool_request("run-shell", json!({"command": format!("sleep 2; touch {}", proof.display())}), Some(false));
    let _ = child.stdin.take().unwrap().write_all(request.as_bytes());
    std::thread::sleep(Duration::from_millis(500));
    let started = Instant::now();
    // SAFETY: plain kill on our own child
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(128 + libc::SIGTERM));
    assert!(out.stdout.is_empty()); // no reply: the call was cut short
    assert!(started.elapsed() < Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!proof.exists()); // the shell child died with the runner's abort
}

#[test]
fn test_spawn_child_timeout_reaches_a_grandchild_in_its_own_session() {
    // the harness -> runner -> child shape, live: the outer timeout's SIGTERM must
    // reach the runner's child (in its own session) through the runner
    let env = Env::new();
    let proof = env.ms().join("orphan-proof");
    let mut argv = vec![EXE.to_string()];
    argv.extend(policy_argv(&env));
    let request = tool_request("run-shell", json!({"command": format!("sleep 2; touch {}", proof.display())}), Some(false));
    let started = Instant::now();
    let e = microprotocol_util::spawn_child(&argv, Some(&request), Duration::from_secs(1), None).unwrap_err();
    assert!(matches!(e, microprotocol_util::SpawnError::Timeout { .. }), "{e}");
    std::thread::sleep(Duration::from_secs_f64((3.5 - started.elapsed().as_secs_f64()).max(0.0)));
    assert!(!proof.exists()); // the grandchild died with the call
}

#[test]
fn profile_mode_prints_the_compiled_profile() {
    // the diagnostic --profile form
    let env = Env::new();
    let rules = r#"[{"action": "deny", "op": "files-write", "path": "/tmp/x/", "resolved": "/private/tmp/x"}]"#;
    let mut args = vec!["--profile".to_string(), "--rules".into(), rules.into()];
    args.extend(policy_argv(&env)[2..].iter().cloned());
    args.extend(["--proxy-port".to_string(), "4242".into()]);
    // a run under a live session inherits deprecated variables, which warn on stderr
    let clean = |mut cmd: std::process::Command| {
        for var in ["MICA_TRANSFER_DIR", "MICA_WEB_SEARCH_ENGINE", "MICA_WEB_SEARCH_URL", "FX_CHROME_PATH"] {
            cmd.env_remove(var);
        }
        cmd
    };
    let out = clean(env.command(EXE)).args(&args).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("; macOS seatbelt profile"));
    assert!(text.contains("(deny file-write*\n  (subpath \"/private/tmp/x/\"))"), "{text}");
    // a path rule with no `resolved` is refused, naming it
    let mut old = vec!["--profile".to_string(), "--rules".into(), r#"[{"action": "deny", "op": "files-write", "path": "/tmp/x/"}]"#.into()];
    old.extend(policy_argv(&env)[2..].iter().cloned());
    let out = clean(env.command(EXE)).args(&old).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("fx-microtoolbox: sandbox rule 1 (deny files-write '/tmp/x/', from ")
            && err.contains("has no resolved path"), "{err}");
    let out = env.command(EXE).args(["--profile", "--bogus"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(String::from_utf8_lossy(&out.stderr), "fx-microtoolbox: unexpected toolbox parameter '--bogus'\n");
}

/// the agent-facing protection of `reported-scripts/`: the shipped config denies `files-write` on
/// `$(microspace-config)/`, so a sandboxed command (every agent command) cannot plant or change a
/// reported script, which runs on the host with no prompt. The rule is the harness's; this is the
/// kernel check that the profile built from it holds for the new directories, and only there
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_command_cannot_write_the_reported_scripts_directories() {
    let env = Env::new();
    let ms = env.ms().canonicalize().unwrap();
    let config = ms.join(".microspace");
    std::fs::create_dir_all(config.join("reported-scripts")).unwrap();
    std::fs::create_dir_all(config.join("reported-scripts.local")).unwrap();
    let rule = |action: &str, dir: &Path| json!({"action": action, "op": "files-write", "path": format!("{}/", dir.to_string_lossy()),
                                                   "resolved": dir.to_string_lossy()});
    let rules = json!([rule("deny", &config), rule("allow", &ms)]).to_string();
    let mut argv = policy_argv(&env);
    argv[1] = rules;
    let command = "echo x > ok.txt; echo \"ok=$?\"; \
                   for d in reported-scripts reported-scripts.local; do \
                     echo x > .microspace/$d/planted.py 2>/dev/null; echo \"$d=$?\"; done";
    let r = run_main(&env, &tool_request("run-shell", json!({"command": command}), Some(true)), Some(argv));
    assert_eq!(r.code, 0, "{}", r.stdout);
    let out = r.json["result"].as_str().unwrap();
    assert!(out.contains("ok=0"), "a write elsewhere in the microspace is allowed, so the refusals below mean something: {out}");
    assert!(!out.contains("reported-scripts=0") && !out.contains("reported-scripts.local=0"), "{out}");
    assert!(!config.join("reported-scripts/planted.py").exists() && !config.join("reported-scripts.local/planted.py").exists());
}

/// a kernel denial is in the reply's `sandbox_denials` (the lines the serve process logs as
/// warnings, target `sandbox`): a sandboxed command refused a write, and failed, so the reply lists the line; a
/// command that succeeds leaves the key out (this profile's rules only allow writes, so a failing command
/// would also show the shell's own refused `getcwd`: success is the clean case)
#[cfg(target_os = "macos")]
#[test]
fn outside_a_kernel_denial_is_in_the_replys_sandbox_denials() {
    let env = Env::new();
    let ms = env.ms().canonicalize().unwrap();
    let config = ms.join(".microspace");
    std::fs::create_dir_all(&config).unwrap();
    let rule = |action: &str, dir: &Path| json!({"action": action, "op": "files-write", "path": format!("{}/", dir.to_string_lossy()),
                                                   "resolved": dir.to_string_lossy()});
    let rules = json!([rule("deny", &config), rule("allow", &ms)]).to_string();
    let mut argv = policy_argv(&env);
    argv[1] = rules;
    let denied = run_main(&env, &tool_request("run-shell", json!({"command": "echo x > .microspace/planted.py"}), Some(true)), Some(argv.clone()));
    assert_eq!(denied.code, 0, "{}", denied.stdout);
    let lines = denied.json["sandbox_denials"].as_array().unwrap_or_else(|| panic!("no sandbox_denials: {}", denied.stdout));
    assert!(lines.iter().all(|l| l.as_str().unwrap().contains("Operation not permitted")) && !lines.is_empty(), "{lines:?}");
    assert!(!config.join("planted.py").exists());
    // a write that is allowed succeeds, and the reply has no such key
    let allowed = run_main(&env, &tool_request("run-shell", json!({"command": "echo x > ok.txt"}), Some(true)), Some(argv));
    assert!(allowed.json.get("sandbox_denials").is_none(), "{}", allowed.stdout);
}

/// the audit log's folder (`$(user-state)/audit`) is write-fenced from every sandboxed command whatever the
/// rules allow: here they allow reading and writing the whole test tree, the log's folder in it, and the
/// kernel still refuses every write (append, overwrite, truncate, create, mkdir, a hard link to a file in it
/// (and so a write through that name), a rename over or away, chmod, an xattr, a delete, and a move or removal of the folder) while a read, a listing and a `stat` work. The
/// log's own writers are the harness's programs, on the host. The content here is a made-up line
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_command_can_read_but_not_write_the_audit_log() {
    let env = Env::new();
    let audit = env.state_dir().join("audit");
    std::fs::create_dir_all(&audit).unwrap();
    let segment = audit.join("2026-11-22.jsonl");
    std::fs::write(&segment, "FAKE-AUDIT-LINE\n").unwrap();
    let root = env.root.clone();
    let rule = |op: &str| json!({"action": "allow", "op": op, "path": format!("{}/", root.to_string_lossy()), "resolved": root.to_string_lossy()});
    let mut argv = policy_argv(&env);
    argv[1] = json!([rule("files-read"), rule("files-write")]).to_string();
    let (a, r, s) = (audit.to_string_lossy(), root.to_string_lossy(), env.state_dir());
    let command = format!(
        "echo x > ok.txt; echo \"write-elsewhere=$?\"; xattr -w k v ok.txt; echo \"xattr-elsewhere=$?\"; \
         chmod 600 ok.txt; echo \"chmod-elsewhere=$?\"; \
         ln ok.txt {r}/hl-control; echo \"hardlink-elsewhere=$?\"; \
         cat {a}/2026-11-22.jsonl; echo \"read=$?\"; \
         ls {a}; echo \"list=$?\"; \
         stat {a}/2026-11-22.jsonl > /dev/null; echo \"stat=$?\"; \
         ln {a}/2026-11-22.jsonl {r}/hl 2>/dev/null; echo \"hardlink=$?\"; \
         [ -e {r}/hl ] && {{ echo y >> {r}/hl; echo \"hardlink-append=$?\"; : > {r}/hl; echo \"hardlink-truncate=$?\"; }}; \
         echo y >> {a}/2026-11-22.jsonl 2>/dev/null; echo \"append=$?\"; \
         echo y > {a}/2026-11-22.jsonl 2>/dev/null; echo \"overwrite=$?\"; \
         perl -e 'truncate(shift, 0) or exit 1' {a}/2026-11-22.jsonl 2>/dev/null; echo \"truncate=$?\"; \
         echo z > {a}/planted.jsonl 2>/dev/null; echo \"create=$?\"; \
         mkdir {a}/sub 2>/dev/null; echo \"mkdir=$?\"; \
         mv ok.txt {a}/2026-11-22.jsonl 2>/dev/null; echo \"rename-over=$?\"; \
         mv {a}/2026-11-22.jsonl {r}/moved.jsonl 2>/dev/null; echo \"rename-away=$?\"; \
         chmod 600 {a}/2026-11-22.jsonl 2>/dev/null; echo \"chmod=$?\"; \
         xattr -w k v {a}/2026-11-22.jsonl 2>/dev/null; echo \"xattr=$?\"; \
         rm {a}/2026-11-22.jsonl 2>/dev/null; echo \"remove=$?\"; \
         mv {a} {s}/moved-audit 2>/dev/null; echo \"mv-folder=$?\"; \
         rm -r {a} 2>/dev/null; echo \"remove-folder=$?\"",
        s = s.display());
    let r = run_main(&env, &tool_request("run-shell", json!({"command": command}), Some(true)), Some(argv));
    assert_eq!(r.code, 0, "{}", r.stdout);
    let out = r.json["result"].as_str().unwrap();
    // the controls: the rules do allow the tree (a write, an xattr and a chmod elsewhere work), so the refusals mean something
    assert!(out.contains("write-elsewhere=0") && out.contains("xattr-elsewhere=0") && out.contains("chmod-elsewhere=0") && out.contains("hardlink-elsewhere=0"), "{out}");
    // the log reads, lists and stats
    assert!(out.contains("FAKE-AUDIT-LINE") && out.contains("read=0") && out.contains("list=0") && out.contains("stat=0"), "{out}");
    for refused in ["append", "overwrite", "hardlink", "hardlink-append", "hardlink-truncate", "truncate", "create", "mkdir", "rename-over", "rename-away", "chmod", "xattr", "remove", "mv-folder", "remove-folder"] {
        assert!(!out.contains(&format!("{refused}=0")), "{refused} was allowed: {out}");
    }
    assert_eq!(std::fs::read_to_string(&segment).unwrap(), "FAKE-AUDIT-LINE\n", "the log is as it was");
    assert!(!audit.join("planted.jsonl").exists() && !audit.join("sub").exists());
    assert!(!root.join("hl").exists(), "no hard link to the log was made");
    assert!(!root.join("moved.jsonl").exists() && !env.state_dir().join("moved-audit").exists());
}

/// a rename is checked on the path being renamed, not on what lies beneath it: with rules that allow writes
/// to a folder above the audit log, a sandboxed `mv` of that folder (or the state folder, or the one that holds
/// the log) would carry the log to a name no fence names. The profile denies each folder above, by its own
/// entry only, so the `mv` is refused by the kernel while writes inside those folders still work
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_command_cannot_rename_a_folder_above_the_audit_log() {
    let env = Env::new();
    let audit = env.state_dir().join("audit");
    std::fs::create_dir_all(&audit).unwrap();
    std::fs::write(audit.join("2026-11-22.jsonl"), "AUDIT-SECRET\n").unwrap();
    let root = env.root.clone();
    let rule = |op: &str| json!({"action": "allow", "op": op, "path": format!("{}/", root.to_string_lossy()), "resolved": root.to_string_lossy()});
    let mut argv = policy_argv(&env);
    argv[1] = json!([rule("files-read"), rule("files-write")]).to_string();
    let (r, state, holder) = (root.to_string_lossy(), env.xdg_state(), env.state_dir());
    let command = format!(
        "echo x > {state}/inside.txt; echo \"write-inside=$?\"; mkdir -p {state}; echo \"mkdir-existing=$?\"; \
         mv {holder} {state}/moved 2>/dev/null; echo \"mv-holder=$?\"; \
         mv {state} {r}/state2 2>/dev/null; echo \"mv-state=$?\"; \
         mv {r}/ms {r}/ms2 2>/dev/null; echo \"mv-elsewhere=$?\"; \
         mv {r} {r}2 2>/dev/null; echo \"mv-root=$?\"",
        state = state.display(), holder = holder.display());
    let r = run_main(&env, &tool_request("run-shell", json!({"command": command}), Some(true)), Some(argv));
    assert_eq!(r.code, 0, "{}", r.stdout);
    let out = r.json["result"].as_str().unwrap();
    // the controls: writes inside a fenced-above folder, and a rename of a folder that holds no fence, still work
    assert!(out.contains("write-inside=0") && out.contains("mkdir-existing=0") && out.contains("mv-elsewhere=0"), "{out}");
    for refused in ["mv-holder", "mv-state", "mv-root"] {
        assert!(!out.contains(&format!("{refused}=0")), "{refused} was allowed: {out}");
    }
    assert_eq!(std::fs::read_to_string(audit.join("2026-11-22.jsonl")).unwrap(), "AUDIT-SECRET\n", "the log is where it was");
}

/// FXMacroscope's audit anchor (`$XDG_STATE_HOME/fx-macroscope/audit-anchor.json`, the heads the Mac checks the
/// log against) can be read, as the rules allow, but a sandboxed command can neither write it, replace it with a
/// temporary file renamed over it, delete it, nor carry its folder away; the fence is that folder alone, so the
/// rest of the state folder, and the suite's own state beside it, stay writable
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_command_cannot_write_delete_or_rename_the_audit_anchor() {
    let env = Env::new();
    let (state, anchor_dir) = (env.xdg_state(), env.xdg_state().join("fx-macroscope"));
    std::fs::create_dir_all(&anchor_dir).unwrap();
    let anchor = anchor_dir.join("audit-anchor.json");
    std::fs::write(&anchor, "ANCHOR-HEADS\n").unwrap();
    let root = env.root.clone();
    let rule = |op: &str| json!({"action": "allow", "op": op, "path": format!("{}/", root.to_string_lossy()), "resolved": root.to_string_lossy()});
    let mut argv = policy_argv(&env);
    argv[1] = json!([rule("files-read"), rule("files-write")]).to_string();
    let (s, a) = (state.to_string_lossy(), anchor_dir.to_string_lossy());
    let command = format!(
        "cat {a}/audit-anchor.json; echo \"read=$?\"; \
         echo x > {s}/other.txt; echo \"write-beside=$?\"; \
         echo y > {a}/audit-anchor.json 2>/dev/null; echo \"overwrite=$?\"; \
         echo y >> {a}/audit-anchor.json 2>/dev/null; echo \"append=$?\"; \
         echo z > {a}/audit-anchor.tmp 2>/dev/null; echo \"create=$?\"; \
         mv {s}/other.txt {a}/audit-anchor.json 2>/dev/null; echo \"rename-over=$?\"; \
         mv {a}/audit-anchor.json {s}/moved.json 2>/dev/null; echo \"rename-away=$?\"; \
         rm {a}/audit-anchor.json 2>/dev/null; echo \"remove=$?\"; \
         mv {a} {s}/moved-dir 2>/dev/null; echo \"mv-folder=$?\"; \
         rm -r {a} 2>/dev/null; echo \"remove-folder=$?\"");
    let r = run_main(&env, &tool_request("run-shell", json!({"command": command}), Some(true)), Some(argv));
    assert_eq!(r.code, 0, "{}", r.stdout);
    let out = r.json["result"].as_str().unwrap();
    // the controls: the anchor reads (the fence is a write fence), and the rest of the state folder is writable
    assert!(out.contains("read=0") && out.contains("ANCHOR-HEADS") && out.contains("write-beside=0"), "{out}");
    for refused in ["overwrite", "append", "create", "rename-over", "rename-away", "remove", "mv-folder", "remove-folder"] {
        assert!(!out.contains(&format!("{refused}=0")), "{refused} was allowed: {out}");
    }
    assert_eq!(std::fs::read_to_string(&anchor).unwrap(), "ANCHOR-HEADS\n", "the anchor is as it was");
    assert!(!anchor_dir.join("audit-anchor.tmp").exists() && !state.join("moved.json").exists() && !state.join("moved-dir").exists());
}

/// a hard link out of a folder the rules deny for reading (a credential folder such as `~/.ssh`, denied
/// `files-read` while the rest of the tree is open) or for everything (a `secrets/` folder, denied
/// `files-*`) is refused by the kernel: a second name for the file's inode outside the fence would be judged
/// at the new name, which the chain allows. A hard link of an ordinary file works, so the refusals mean something
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_command_cannot_hard_link_a_file_out_of_a_read_denied_folder() {
    let env = Env::new();
    let root = env.root.clone();
    for (folder, name) in [("cred", "id_fake"), ("secrets", "token_fake")] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
        std::fs::write(root.join(folder).join(name), "FAKE-SECRET\n").unwrap();
    }
    std::fs::write(root.join("plain.txt"), "plain\n").unwrap();
    let path = |p: &str| format!("{}/{p}", root.to_string_lossy());
    let rule = |action: &str, op: &str, p: &str| json!({"action": action, "op": op, "path": format!("{}/", path(p)), "resolved": path(p)});
    let open = |op: &str| json!({"action": "allow", "op": op, "path": format!("{}/", root.to_string_lossy()), "resolved": root.to_string_lossy()});
    let mut argv = policy_argv(&env);
    argv[1] = json!([rule("deny", "files-read", "cred"), rule("deny", "files-*", "secrets"), open("files-read"), open("files-write")]).to_string();
    let r = root.to_string_lossy();
    let command = format!(
        "ln {r}/plain.txt {r}/hl-plain; echo \"hardlink-plain=$?\"; \
         cat {r}/cred/id_fake 2>/dev/null; echo \"read-cred=$?\"; \
         cat {r}/secrets/token_fake 2>/dev/null; echo \"read-secrets=$?\"; \
         ln {r}/cred/id_fake {r}/hl-cred 2>/dev/null; echo \"hardlink-cred=$?\"; \
         ln {r}/secrets/token_fake {r}/hl-secrets 2>/dev/null; echo \"hardlink-secrets=$?\"; \
         ln -s {r}/cred/id_fake {r}/sl-cred; cat {r}/sl-cred 2>/dev/null; echo \"read-through-symlink=$?\"");
    let reply = run_main(&env, &tool_request("run-shell", json!({"command": command}), Some(true)), Some(argv));
    assert_eq!(reply.code, 0, "{}", reply.stdout);
    let out = reply.json["result"].as_str().unwrap();
    assert!(out.contains("hardlink-plain=0"), "the rules allow a hard link of an ordinary file, so the refusals mean something: {out}");
    assert!(!out.contains("FAKE-SECRET"), "{out}");
    for refused in ["read-cred", "read-secrets", "hardlink-cred", "hardlink-secrets", "read-through-symlink"] {
        assert!(!out.contains(&format!("{refused}=0")), "{refused} was allowed: {out}");
    }
    for made in ["hl-cred", "hl-secrets"] {
        assert!(!root.join(made).exists(), "{made} was made");
    }
}

/// a git repository in the env's microspace: `ok.txt`, `secret.txt`, `real/s.txt` and `gone/g.txt` committed, then `gone/g.txt`
/// deleted from the working tree. Returns the canonical microspace
#[cfg(target_os = "macos")]
fn rev_repo(env: &Env) -> std::path::PathBuf {
    let ms = env.ms().canonicalize().unwrap();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git").args(args).current_dir(&ms).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "t@example.com"]);
    git(&["config", "user.name", "t"]);
    std::fs::create_dir_all(ms.join("real")).unwrap();
    std::fs::create_dir_all(ms.join("gone")).unwrap();
    std::fs::write(ms.join("gone/g.txt"), "GONE-SECRET\n").unwrap();
    std::fs::write(ms.join("ok.txt"), "fine\n").unwrap();
    std::fs::write(ms.join("secret.txt"), "TOP-SECRET\n").unwrap();
    std::fs::write(ms.join("real/s.txt"), "DEEP-SECRET\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "one"]);
    std::fs::remove_file(ms.join("gone/g.txt")).unwrap();
    ms
}

/// read-file with a `rev`, sandboxed under `rules` (a JSON array), and the reply's text
#[cfg(target_os = "macos")]
fn sandboxed_rev_read(env: &Env, rules: Value, path: &Path) -> String {
    let mut argv = policy_argv(env);
    argv[1] = rules.to_string();
    let r = run_main(env, &tool_request("read-file", json!({"path": path.to_string_lossy(), "rev": "HEAD"}), Some(true)), Some(argv));
    assert_eq!(r.code, 0, "{}", r.stdout);
    r.json["result"].as_str().unwrap().to_string()
}

/// a sandboxed read of a file at a revision opens no file at its path, so the kernel is asked about the path itself
/// (`sandbox_check`): a path a rule denies is refused, through a deny `path`, a deny `pattern` and a symlinked parent folder;
/// a file that is no longer in the working tree is judged by its folder, as `sandbox_check` cannot judge a path that is not there
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_read_of_a_revision_is_refused_where_the_kernel_refuses_a_read_of_the_path() {
    let env = Env::new();
    let ms = rev_repo(&env);
    let here = ms.to_string_lossy().into_owned();
    let allow = json!({"action": "allow", "op": "files-read", "path": format!("{here}/"), "resolved": here});
    let deny_path = |file: &str| json!({"action": "deny", "op": "files-read", "path": format!("{here}/{file}"), "resolved": format!("{here}/{file}")});
    let deny_pattern = |pattern: &str| json!({"action": "deny", "op": "files-read", "pattern": pattern});

    // the control: with no deny the same read works, so a refusal below is the rule's
    let out = sandboxed_rev_read(&env, json!([allow]), &ms.join("secret.txt"));
    assert!(out.contains("TOP-SECRET"), "{out}");

    // a deny path, and the other file still reads
    let rules = json!([deny_path("secret.txt"), allow]);
    let out = sandboxed_rev_read(&env, rules.clone(), &ms.join("secret.txt"));
    assert!(out.contains("denied by the sandbox") && !out.contains("TOP-SECRET"), "{out}");
    assert!(sandboxed_rev_read(&env, rules, &ms.join("ok.txt")).contains("fine"));

    // a deny pattern
    let rules = json!([deny_pattern(r"/secret\.txt$"), allow]);
    let out = sandboxed_rev_read(&env, rules.clone(), &ms.join("secret.txt"));
    assert!(out.contains("denied by the sandbox") && !out.contains("TOP-SECRET"), "{out}");
    assert!(sandboxed_rev_read(&env, rules, &ms.join("ok.txt")).contains("fine"));

    // a symlinked parent folder: the path as given goes through `link`, the rule names `real/s.txt`
    std::os::unix::fs::symlink(ms.join("real"), ms.join("link")).unwrap();
    let rules = json!([deny_path("real/s.txt"), allow]);
    let out = sandboxed_rev_read(&env, rules, &ms.join("link/s.txt"));
    assert!(out.contains("denied by the sandbox") && !out.contains("DEEP-SECRET"), "{out}");

    // a file deleted from the working tree: read while its folder is open, refused when the folder is denied
    let out = sandboxed_rev_read(&env, json!([allow]), &ms.join("gone/g.txt"));
    assert!(out.contains("GONE-SECRET"), "{out}");
    let deny_gone = json!({"action": "deny", "op": "files-read", "path": format!("{here}/gone/"), "resolved": format!("{here}/gone")});
    let out = sandboxed_rev_read(&env, json!([deny_gone, allow]), &ms.join("gone/g.txt"));
    assert!(out.contains("denied by the sandbox") && !out.contains("GONE-SECRET"), "{out}");
}
