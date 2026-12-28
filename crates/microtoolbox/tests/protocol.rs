//! The toolbox binary over its wire: one request on stdin, one reply on stdout.
//! Unsandboxed requests only --- sandbox-exec is macOS's, and these run anywhere.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

fn shell() -> &'static str {
    if std::path::Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" }
}

fn call(microspace: &std::path::Path, request: Value, extra: &[&str]) -> (i32, Value) {
    let mut cmd = Command::new(EXE);
    cmd.args(["--rules", "[]", "--env", "{}", "--shell", shell(), "--microspace", &microspace.to_string_lossy()])
        .args(extra)
        .env("XDG_CONFIG_HOME", microspace.join("xdg"))
        // the agent running the gate has its own microspace pinned in the environment: the files must land in this one
        .env_remove("MICA_MICROSPACE_ROOT")
        .env_remove("MICA_MICROSPACE_DOTDIR")
        .env_remove("MICA_TRANSFER_DIR")
        .current_dir(microspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(request.to_string().as_bytes());
    let out = child.wait_with_output().unwrap();
    (out.status.code().unwrap_or(-1), serde_json::from_slice(&out.stdout).unwrap_or(Value::Null))
}

fn microspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".microspace/transfer")).unwrap();
    dir
}

#[test]
fn run_shell_unsandboxed() {
    let ms = microspace();
    let (code, reply) = call(ms.path(), json!({"protocol": 1, "tool": "run-shell", "args": {"command": "echo hi"},
                                               "sandboxed": false}), &[]);
    assert_eq!(code, 0);
    let result = reply["result"].as_str().unwrap();
    assert!(result.starts_with("cwd: ") && result.contains("exit code: 0\n--- stdout ---\nhi"), "{result}");
}

#[test]
fn run_shell_runs_in_the_requests_cwd_and_reports_the_final_one() {
    let ms = microspace();
    let root = std::fs::canonicalize(ms.path()).unwrap();
    std::fs::create_dir_all(root.join("docs/fixtures")).unwrap();
    let (code, reply) = call(ms.path(), json!({"protocol": 1, "tool": "run-shell", "sandboxed": false, "cwd": "docs",
                                               "args": {"command": "pwd -P\ncd fixtures"}}), &[]);
    assert_eq!(code, 0, "{reply}");
    let result = reply["result"].as_str().unwrap();
    assert!(result.starts_with(&format!("cwd: {}\nexit code: 0\n--- stdout ---\n{}", root.join("docs").display(),
                                        root.join("docs").display())), "{result}");
    assert!(!result.contains("--- stderr ---"), "{result}");
    assert_eq!(reply["cwd"], "docs/fixtures", "{reply}");
    let (_, reply) = call(ms.path(), json!({"protocol": 1, "tool": "run-shell", "sandboxed": false,
                                            "args": {"command": "cd /"}}), &[]);
    assert_eq!((reply.get("cwd"), reply["cwd_outside"].as_str()), (None, Some("/")), "{reply}");
}

#[test]
fn outside_file_tools_resolve_a_relative_path_against_the_requests_cwd() {
    let ms = microspace();
    let root = std::fs::canonicalize(ms.path()).unwrap();
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("top.txt"), "top\n").unwrap();
    let tool = |name: &str, args: Value| -> String {
        let (code, reply) = call(ms.path(), json!({"protocol": 1, "tool": name, "sandboxed": false, "cwd": "docs", "args": args}), &[]);
        assert_eq!(code, 0, "{reply}");
        reply["result"].as_str().unwrap().to_string()
    };
    let wrote = tool("write-file", json!({"path": "new.md", "content": "hello\n"}));
    assert!(wrote.starts_with(&format!("wrote {} (created)", root.join("docs/new.md").display())), "{wrote}");
    assert_eq!(std::fs::read_to_string(root.join("docs/new.md")).unwrap(), "hello\n");
    let read = tool("read-file", json!({"path": "new.md", "offset": 1, "limit": 500}));
    assert!(read.starts_with(&root.join("docs/new.md").display().to_string()) && read.contains("     1\thello"), "{read}");
    // climbing out of the working directory is judged as any path is (here: unsandboxed, so read)
    assert!(tool("read-file", json!({"path": "../top.txt", "offset": 1, "limit": 500})).contains("     1\ttop"));
    // absolute paths are untouched; a missing file's error names where it looked
    assert!(tool("read-file", json!({"path": root.join("top.txt"), "offset": 1, "limit": 500})).contains("     1\ttop"));
    let missing = tool("read-file", json!({"path": "nope.md", "offset": 1, "limit": 500}));
    assert!(missing.starts_with(&format!("error: file not found: '{}'", root.join("docs/nope.md").display())), "{missing}");
}

#[test]
fn outside_builtin_tools_run_as_children() {
    let ms = microspace();
    let file = ms.path().join("f.txt");
    std::fs::write(&file, "hello\n").unwrap();
    let (code, reply) = call(ms.path(), json!({"protocol": 1, "tool": "read-file", "sandboxed": false,
                                               "args": {"path": file, "offset": 1, "limit": 500}}), &[]);
    assert_eq!(code, 0, "{reply}");
    assert!(reply["result"].as_str().unwrap().contains("     1\thello"), "{reply}");

    let png = ms.path().join("p.png");
    std::fs::write(&png, b"\x89PNG").unwrap();
    let (_, reply) = call(ms.path(), json!({"protocol": 1, "tool": "read-binary", "sandboxed": false,
                                            "args": {"path": png, "meta_only": false}}), &[]);
    let names = reply["attachments"].as_array().unwrap();
    assert_eq!(names.len(), 1);
    let name = names[0].as_str().unwrap();
    assert!(ms.path().join(".microspace/transfer").join(name).is_file());

    let (_, reply) = call(ms.path(), json!({"protocol": 1, "tool": "write-file", "sandboxed": false,
                                            "args": {"path": "new.txt", "content": "x", "bogus": 1}}), &[]);
    assert_eq!(reply["result"], json!("TypeError: write_file() got an unexpected keyword argument 'bogus'"));
}

#[test]
fn curated_python_scripts() {
    let ms = microspace();
    let dir = ms.path().join(".microspace/unsafe-scripts");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("greet.py"), "# ---\n# description: greets\n# args:\n#   - name: who\n# ---\nimport sys\nprint('hi', sys.argv[1:])\n").unwrap();
    let python = which("python3");
    let Some(python) = python else { return };
    let (code, reply) = call(ms.path(), json!({"protocol": 1, "tool": "run-unsafe-script", "sandboxed": false,
                                               "args": {"name": "greet", "arguments": {"who": "you"}}}),
                             &["--python", &python]);
    assert_eq!(code, 0);
    assert!(reply["result"].as_str().unwrap().contains("hi ['--who', 'you']"), "{reply}");
    let (_, reply) = call(ms.path(), json!({"protocol": 1, "tool": "run-unsafe-script", "sandboxed": false,
                                            "args": {"name": "nope"}}), &[]);
    let result = reply["result"].as_str().unwrap();
    assert!(result.starts_with("error: no utility script named 'nope' --- available: "), "{result}");
    assert!(result.contains("greet") && result.contains("read-file"), "{result}");
}

#[test]
fn runner_level_failures() {
    let ms = microspace();
    let (code, reply) = call(ms.path(), json!({"protocol": 1, "tool": "teleport", "args": {}}), &[]);
    assert_eq!((code, reply), (1, json!({"ok": false, "error": "runner: unknown tool 'teleport'"})));
    let (code, reply) = call(ms.path(), json!({"protocol": 9, "tool": "x"}), &[]);
    assert_eq!(code, 1);
    assert_eq!(reply["error"], json!("runner: ValueError: unsupported protocol 9 --- expected 1 or 2"));
}

/// the runner's stdout, line by line
fn call_lines(microspace: &std::path::Path, request: Value) -> Vec<Value> {
    let mut child = Command::new(EXE)
        .args(["--rules", "[]", "--env", "{}", "--shell", shell(), "--microspace", &microspace.to_string_lossy()])
        .env("XDG_CONFIG_HOME", microspace.join("xdg"))
        .env_remove("MICA_MICROSPACE_ROOT")
        .env_remove("MICA_MICROSPACE_DOTDIR")
        .current_dir(microspace)
        .stdin(Stdio::piped()).stdout(Stdio::piped())
        .spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(request.to_string().as_bytes());
    let out = child.wait_with_output().unwrap();
    String::from_utf8(out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

#[test]
fn protocol_2_streams_the_output_then_the_same_reply() {
    let ms = microspace();
    let command = "echo one\necho warn >&2\nsleep 0.5\necho two";
    let shell = |protocol: i64, stream: Option<bool>| {
        let mut request = json!({"protocol": protocol, "tool": "run-shell", "sandboxed": false, "args": {"command": command}});
        if let Some(stream) = stream {
            request["stream"] = json!(stream);
        }
        call_lines(ms.path(), request)
    };
    let lines = shell(2, Some(true));
    let (reply, frames) = lines.split_last().unwrap();
    assert!(frames.iter().all(|f| f["type"] == "output"), "{lines:?}");
    let text = |stream: &str| frames.iter().filter(|f| f["stream"] == stream)
        .map(|f| f["text"].as_str().unwrap()).collect::<String>();
    assert_eq!(text("stdout"), "one\ntwo\n", "{lines:?}");
    assert_eq!(text("stderr"), "warn\n", "the final-directory report is the toolbox's, never streamed: {lines:?}");
    // the sleep parts them: what came before it was sent before what came after
    let two = frames.iter().position(|f| f["text"].as_str().unwrap().contains("two")).unwrap();
    assert!(frames[..two].iter().any(|f| f["text"].as_str().unwrap().contains("one")), "{lines:?}");
    // the reply is the one without streaming, byte for byte
    let plain = shell(1, None);
    assert_eq!(plain.len(), 1);
    assert_eq!(reply, &plain[0]);
    assert_eq!(shell(2, None), plain, "protocol 2 without stream is protocol 1");
    assert_eq!(shell(2, Some(false)), plain);
}

#[test]
fn outside_a_builtin_never_streams() {
    let ms = microspace();
    std::fs::write(ms.path().join("f.txt"), "hello\n").unwrap();
    let lines = call_lines(ms.path(), json!({"protocol": 2, "stream": true, "tool": "read-file", "sandboxed": false,
                                             "args": {"path": "f.txt", "offset": 1, "limit": 500}}));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0]["result"].as_str().unwrap().contains("     1\thello"), "{lines:?}");
}

fn which(name: &str) -> Option<String> {
    std::env::var("PATH").ok()?.split(':').map(|d| std::path::Path::new(d).join(name)).find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

#[test]
fn outside_read_file_serves_and_accepts_force() {
    // the schema: the shipped front matter of read-file (the twin is derived from it) names `force`
    let (_, front) = microprotocol_sandbox::scripts::SHIPPED_SCRIPTS.iter().find(|(n, _)| *n == "read-file").unwrap();
    assert!(front.contains("name: force") && front.contains("arg-type: boolean"), "{front}");
    // the call: passing it neither breaks the read nor changes its text
    let ms = microspace();
    let file = ms.path().join("f.txt");
    std::fs::write(&file, "one\ntwo\n").unwrap();
    let read = |args: Value| -> String {
        let (code, reply) = call(ms.path(), json!({"protocol": 1, "tool": "read-file", "sandboxed": false, "args": args}), &[]);
        assert_eq!(code, 0, "{reply}");
        reply["result"].as_str().unwrap().to_string()
    };
    let plain = read(json!({"path": file}));
    assert_eq!(read(json!({"path": file, "force": true})), plain);
    assert!(plain.contains("     2\ttwo"), "{plain}");
}
