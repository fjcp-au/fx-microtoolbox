//! The built-in tools as the runner spawns them: `fx-microtoolbox --builtin
//! NAME --json` (the toolbox wire), the human CLI form, a closed stdout, a
//! non-root caller for the EPERM cases, and real HTTP against a local
//! recording server. The function-level cases are unit tests beside the code
//! (`tests` in src/builtins/*.rs).
//!
//! The fetch-url and web-search tests talk to a recording server on a Unix socket
//! (`http+unix://...`), so they run in the sandbox. That URL form is a feature of
//! the test build (`unix-endpoint`, switched on by the gate), off in every shipped
//! build, where the tests at the end check that no such URL is reached. The tests
//! that need a listener by nature (a fake proxy) stay `outside_`.

#![cfg_attr(not(feature = "unix-endpoint"), allow(dead_code))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

/// a 1x1 red PNG (70 bytes)
const PNG: &[u8] = b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a\x00\x00\x00\x0d\x49\x48\x44\x52\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\
    \x00\x00\x1f\x15\xc4\x89\x00\x00\x00\x0d\x49\x44\x41\x54\x78\xda\x63\xfc\xcf\xc0\x50\x0f\x00\x04\x85\x01\x80\x84\xa9\x8c\x21\x00\
    \x00\x00\x00\x49\x45\x4e\x44\xae\x42\x60\x82";

fn sha12(raw: &[u8]) -> String {
    Sha256::digest(raw).iter().map(|b| format!("{b:02x}")).collect::<String>()[..12].to_string()
}

fn tmp() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    (dir, root)
}

// --- spawning the built-ins ---------------------------------------------------------

/// the built-in as the runner spawns it: no proxy, no inherited MICA_* or FX_CHROME_* knobs (the gate may run
/// where Chrome driving is switched on, and a test that wants it on says so in `envs`)
fn command(args: &[&str], envs: &[(&str, &str)], cwd: &Path) -> Command {
    let mut cmd = Command::new(EXE);
    cmd.arg("--builtin").args(args).current_dir(cwd);
    for (k, _) in std::env::vars() {
        if k.to_lowercase().ends_with("_proxy") || k.starts_with("MICA_") || k.starts_with("FX_CHROME_") {
            cmd.env_remove(k);
        }
    }
    cmd.envs(envs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    cmd
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn spawn(mut cmd: Command, stdin: &str) -> Out {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let out = child.wait_with_output().unwrap();
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// the JSON door: one request on stdin, the reply object (exit code asserted 0)
fn door_raw(tool: &str, stdin: &str, envs: &[(&str, &str)], cwd: &Path) -> Value {
    let out = spawn(command(&[tool, "--json"], envs, cwd), stdin);
    assert_eq!(out.code, 0, "{} {}", out.stdout, out.stderr);
    serde_json::from_str(&out.stdout).unwrap_or_else(|_| panic!("unparseable reply: {:?} {:?}", out.stdout, out.stderr))
}

fn door(tool: &str, args: Value, envs: &[(&str, &str)], cwd: &Path) -> Value {
    door_raw(tool, &json!({"protocol": 1, "tool": tool, "args": args}).to_string(), envs, cwd)
}

/// the reply's result text (asserting ok: true)
fn result(reply: &Value) -> String {
    assert_eq!(reply["ok"], json!(true), "{reply}");
    reply["result"].as_str().unwrap().to_string()
}

fn cli(args: &[&str], envs: &[(&str, &str)], cwd: &Path) -> Out {
    spawn(command(args, envs, cwd), "")
}

// --- the non-root caller (the EPERM cases) -----------------------------------------

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// a tree a non-root caller can work in (root's tempdirs are 0700)
fn open_tmp() -> (tempfile::TempDir, PathBuf) {
    let (dir, root) = tmp();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
    (dir, root)
}

/// the JSON door as an unprivileged user: root would read through chmod 000
fn door_unprivileged(tool: &str, args: Value, envs: &[(&str, &str)], cwd: &Path) -> Value {
    let mut cmd = command(&[tool, "--json"], envs, cwd);
    if is_root() {
        cmd.uid(65534).gid(65534);
    }
    let out = spawn(cmd, &json!({"protocol": 1, "tool": tool, "args": args}).to_string());
    serde_json::from_str(&out.stdout).unwrap_or_else(|_| panic!("unparseable reply: {:?} {:?}", out.stdout, out.stderr))
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// makes a directory read-only and puts its mode back (0o755) when dropped, even on a panic,
/// so a failed test never leaves a directory the tmp sweep cannot delete
struct Locked(PathBuf);

impl Locked {
    fn new(path: &Path) -> Locked {
        chmod(path, 0o555);
        Locked(path.to_path_buf())
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
    }
}

/// a panic while a directory is locked leaves it writable again
#[test]
fn locked_guard_restores_on_panic() {
    let (_d, root) = open_tmp();
    let locked = root.join("locked");
    std::fs::create_dir(&locked).unwrap();
    let p = locked.clone();
    let outcome = std::panic::catch_unwind(move || {
        let _lock = Locked::new(&p);
        panic!("a failing assertion");
    });
    assert!(outcome.is_err());
    assert_eq!(std::fs::metadata(&locked).unwrap().permissions().mode() & 0o777, 0o755);
}

// --- a recording HTTP server on a Unix socket ------------------------------------------

/// `http+unix://<the socket's absolute path, percent-encoded>/<request path>`
fn unix_url(socket: &Path, request_path: &str) -> String {
    let mut url = String::from("http+unix://");
    for b in socket.to_string_lossy().bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            url.push(b as char);
        } else {
            url.push_str(&format!("%{b:02X}"));
        }
    }
    url.push_str(request_path);
    url
}

static SOCKETS: AtomicUsize = AtomicUsize::new(0);

/// a fresh socket path in the temp dir (`$/tmp/` in the sandbox, where the unix-sockets rule allows it); sun_path is short on macOS
fn socket_path(kind: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("tb-{}-{}-{kind}.sock", std::process::id(), SOCKETS.fetch_add(1, Ordering::SeqCst)));
    assert!(path.as_os_str().len() <= 103, "the socket path is too long for sun_path: {}", path.display());
    path
}

/// the URL of a socket nobody listens on: a connection error, no EPERM
fn gone_url(request_path: &str) -> String {
    unix_url(&socket_path("gone"), request_path)
}

#[derive(Clone, Debug)]
struct Request {
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// (path, status, content type, body, extra headers)
type Route = (&'static str, u16, &'static str, Vec<u8>, Vec<(&'static str, String)>);

struct Server {
    socket: PathBuf,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Server {
    fn start(routes: Vec<Route>) -> Server {
        let socket = socket_path("srv");
        let listener = UnixListener::bind(&socket).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (log, routes) = (Arc::clone(&requests), Arc::new(routes));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (log, routes) = (Arc::clone(&log), Arc::clone(&routes));
                std::thread::spawn(move || {
                    let _ = serve(stream, &routes, &log);
                });
            }
        });
        Server { socket, requests }
    }

    fn url(&self, path: &str) -> String {
        unix_url(&self.socket, path)
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn serve(stream: UnixStream, routes: &[Route], log: &Mutex<Vec<Request>>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut out = stream;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h.trim_end().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let length = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    log.lock().unwrap().push(Request { path: path.clone(), headers, body });
    let route = routes.iter().find(|r| r.0 == path.split('?').next().unwrap_or(""));
    let (status, ctype, data, extra) = match route {
        Some((_, s, t, b, x)) => (*s, *t, b.as_slice(), x.clone()),
        None => (404, "text/plain", b"no such page".as_slice(), vec![]),
    };
    let mut head = format!("HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n", data.len());
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    out.write_all(head.as_bytes())?;
    out.write_all(data)?;
    out.flush()?;
    // the client closes first: a peer that closed makes the client's own setsockopt (its read timeout) EINVAL on macOS
    let _ = out.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let mut rest = [0u8; 64];
    while reader.read(&mut rest).is_ok_and(|n| n > 0) {}
    Ok(())
}

fn page(path: &'static str, ctype: &'static str, body: &str) -> Route {
    (path, 200, ctype, body.as_bytes().to_vec(), vec![])
}

/// on macOS a setsockopt (the client's read timeout) on a Unix socket whose peer has closed is EINVAL: so
/// the test server must not close first, or a fast reply beats the client's timeout and the fetch fails
#[test]
fn the_test_server_leaves_the_connection_to_the_client_to_close() {
    let server = Server::start(vec![page("/x", "text/plain", "ok")]);
    let mut client = UnixStream::connect(&server.socket).unwrap();
    client.write_all(b"GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let mut heard = Vec::new();
    let mut chunk = [0u8; 256];
    while !heard.ends_with(b"ok") {
        let n = client.read(&mut chunk).unwrap();
        assert!(n > 0, "the server closed before the client did: {:?}", String::from_utf8_lossy(&heard));
        heard.extend_from_slice(&chunk[..n]);
    }
    // long after the reply: a server that closes after it has closed by now
    std::thread::sleep(std::time::Duration::from_millis(300));
    client.set_read_timeout(Some(std::time::Duration::from_secs(5))).expect("the peer closed first");
}

// --- serve_json: the toolbox-mode wire --------------------------------------------------

#[test]
fn serve_json_plain_result() {
    let (_d, root) = tmp();
    std::fs::write(root.join("f.txt"), "one\n").unwrap();
    let reply = door("read-file", json!({"path": root.join("f.txt")}), &[], &root);
    assert_eq!(reply.as_object().unwrap().keys().collect::<Vec<_>>(), ["ok", "result"]);
}

#[test]
fn serve_json_attached_reply() {
    let (_d, root) = tmp();
    std::fs::write(root.join("p.png"), PNG).unwrap();
    let transfer = root.join("transfer");
    let reply = door("read-binary", json!({"path": root.join("p.png")}), &[("MICA_TRANSFER_DIR", &transfer.to_string_lossy())], &root);
    assert_eq!(reply.as_object().unwrap().keys().collect::<Vec<_>>(), ["ok", "result", "attachments"]);
    assert_eq!(reply["attachments"].as_array().unwrap().len(), 1);
}

#[test]
fn serve_json_non_object_args_is_an_error_reply() {
    let (_d, root) = tmp();
    let reply = door_raw("read-file", r#"{"tool": "t", "args": [1]}"#, &[], &root);
    assert_eq!(reply, json!({"ok": false, "error": "ValueError: args must be an object"}));
    // falsy args read as {}: the TypeError names the missing path
    let reply = door_raw("read-file", r#"{"tool": "t", "args": []}"#, &[], &root);
    assert_eq!(reply["error"], json!("TypeError: read_file() missing 1 required positional argument: 'path'"));
    // a request that is not an object at all, or not JSON
    let reply = door_raw("read-file", "[1]", &[], &root);
    assert_eq!(reply, json!({"ok": false, "error": "AttributeError: 'list' object has no attribute 'get'"}));
    let reply = door_raw("read-file", "{nope", &[], &root);
    assert!(reply["error"].as_str().unwrap().starts_with("JSONDecodeError: Expecting property name enclosed in double quotes"),
            "{reply}");
}

// --- the JSON door per script ------------------------------------------------------------

#[test]
fn json_door_round_trip() {
    let (_d, root) = tmp();
    std::fs::write(root.join("f.txt"), "one\n").unwrap();
    let reply = door("read-file", json!({"path": root.join("f.txt")}), &[], &root);
    assert!(result(&reply).contains("1\tone"), "{reply}");
}

/// a tool-level error string is a RESULT (ok: true); a malformed request
/// (TypeError) is ok: false --- both exit 0
#[test]
fn json_door_error_string_is_data() {
    let (_d, root) = tmp();
    let reply = door("read-file", json!({"path": ""}), &[], &root);
    assert_eq!(reply, json!({"ok": true, "result": "error: no path given"}));
    let reply = door("read-file", json!({}), &[], &root);
    assert_eq!(reply["ok"], json!(false));
    assert!(reply["error"].as_str().unwrap().contains("path"), "{reply}");
}

#[test]
fn edit_file_json_door() {
    let (_d, root) = tmp();
    let f = root.join("d.txt");
    std::fs::write(&f, "hello").unwrap();
    let reply = door("edit-file", json!({"path": f, "old_string": "hello", "new_string": "bye", "expected_sha": sha12(b"hello")}), &[], &root);
    assert!(result(&reply).contains("edited"), "{reply}");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "bye");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_url_json_door() {
    let server = Server::start(vec![page("/", "text/plain", "body")]);
    let (_d, root) = tmp();
    let reply = door("fetch-url", json!({"url": server.url("/"), "limit": 5}), &[], &root);
    assert!(result(&reply).contains("body"), "{reply}");
}

#[test]
fn read_binary_json_door() {
    let (_d, root) = tmp();
    let src = root.join("j.png");
    std::fs::write(&src, PNG).unwrap();
    // no MICA_TRANSFER_DIR: the pinned dotdir decides
    let dotdir = root.join("ms/.microspace");
    let reply = door("read-binary", json!({"path": src}), &[("MICA_MICROSPACE_DOTDIR", &dotdir.to_string_lossy())], &root);
    assert_eq!(reply["ok"], json!(true), "{reply}");
    let name = reply["attachments"][0].as_str().unwrap();
    assert!(name.ends_with(".png"));
    assert_eq!(std::fs::read(dotdir.join("transfer").join(name)).unwrap(), PNG);
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn web_search_json_door() {
    let server = Server::start(vec![page("/s", "application/json", r#"{"results": [{"title": "t", "url": "https://x/"}]}"#)]);
    let (_d, root) = tmp();
    let reply = door("web-search", json!({"query": "q", "num": 3, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &server.url("/s"))], &root);
    assert_eq!(result(&reply), "### results for 'q'\n\n1. [t](https://x/)");
}

#[test]
fn write_file_json_door() {
    let (_d, root) = tmp();
    let f = root.join("w.txt");
    let reply = door("write-file", json!({"path": f, "content": "hi"}), &[], &root);
    assert!(result(&reply).starts_with("wrote "), "{reply}");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "hi");
}

/// a relative path resolves against the caller's cwd (the microspace)
#[test]
fn json_door_relative_paths_follow_the_cwd() {
    let (_d, root) = tmp();
    let reply = door("write-file", json!({"path": "rel.txt", "content": "x"}), &[], &root);
    assert_eq!(result(&reply), format!("wrote {}/rel.txt (created): now 1 lines, 1 bytes, sha={}", root.display(), sha12(b"x")));
}

#[test]
fn unknown_builtin_and_bare_builtin() {
    let (_d, root) = tmp();
    let out = cli(&["teleport"], &[], &root);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("no built-in tool named 'teleport' --- built-ins: read-file, write-file"), "{}", out.stderr);
    // no tool, or anything but --json after one
    for argv in [&[][..], &["read-file"], &["read-file", "--path", "x"], &["read-file", "--json", "--path", "x"]] {
        let out = cli(argv, &[], &root);
        assert_eq!(out.code, 2, "{argv:?}");
        assert_eq!(out.stderr.trim_end(), "usage: fx-microtoolbox --builtin NAME --json", "{argv:?}");
    }
}

/// piping a tool into `head` closes stdout under it: exit 0, not a crash
#[test]
#[cfg(feature = "unix-endpoint")]
fn broken_pipe_guard_exits_cleanly() {
    let server = Server::start(vec![page("/", "text/plain", "body"), page("/s", "application/json", r#"{"results": []}"#)]);
    let (_d, root) = tmp();
    let f = root.join("p.txt");
    std::fs::write(&f, "hello").unwrap();
    let png = root.join("p.png");
    std::fs::write(&png, PNG).unwrap();
    let cases = [
        ("read-file", json!({"path": f})),
        ("write-file", json!({"path": root.join("p2.txt"), "content": "hi"})),
        ("edit-file", json!({"path": f, "old_string": "hello", "new_string": "bye", "expected_sha": sha12(b"hello")})),
        ("fetch-url", json!({"url": server.url("/")})),
        ("web-search", json!({"query": "q"})),
        ("read-binary", json!({"path": png, "meta_only": true})),
    ];
    for (tool, args) in cases {
        let request = root.join("request.json");
        std::fs::write(&request, json!({"tool": tool, "args": args}).to_string()).unwrap();
        let argv = [tool, "--json"];
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        unsafe { libc::close(fds[0]) }; // the reader is gone before the first write
        let write_end = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fds[1]) };
        let mut cmd = command(&argv, &[], &root);
        cmd.stdin(std::fs::File::open(&request).unwrap()).stdout(Stdio::from(write_end)).stderr(Stdio::piped());
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{argv:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

// --- the EPERM cases: a reader the kernel refuses -------------------------------------------

#[test]
fn read_permission_denied() {
    let (_d, root) = open_tmp();
    let f = root.join("f.txt");
    std::fs::write(&f, "secret\n").unwrap();
    chmod(&f, 0o000);
    let reply = door_unprivileged("read-file", json!({"path": f}), &[], &root);
    assert!(result(&reply).contains("denied by the sandbox (EPERM)"), "{reply}");
}

/// a directory the caller cannot write refuses the staging file
#[test]
fn write_eperm_on_replace() {
    let (_d, root) = open_tmp();
    let locked = root.join("locked");
    std::fs::create_dir(&locked).unwrap();
    let _lock = Locked::new(&locked);
    let reply = door_unprivileged("write-file", json!({"path": locked.join("f.txt"), "content": "x\n"}), &[], &root);
    assert_eq!(result(&reply), format!("error: '{}/f.txt' was denied by the sandbox (EPERM) --- the kernel enforces the \
                                        [toolbox] rules chain against this runner", locked.display()));
}

#[test]
fn write_eperm_reading_existing() {
    let (_d, root) = open_tmp();
    let f = root.join("f.txt");
    std::fs::write(&f, "x\n").unwrap();
    chmod(&f, 0o000);
    let reply = door_unprivileged("write-file", json!({"path": f, "content": "y\n", "expected_sha": "0".repeat(12)}), &[], &root);
    assert!(result(&reply).contains("denied by the sandbox (EPERM)"), "{reply}");
}

/// the rename over the target is refused: the real denial
#[test]
fn edit_eperm_on_replace() {
    let (_d, root) = open_tmp();
    let locked = root.join("locked");
    std::fs::create_dir(&locked).unwrap();
    let f = locked.join("f.txt");
    std::fs::write(&f, "alpha\nbeta\ngamma\n").unwrap();
    chmod(&f, 0o444);
    let lock = Locked::new(&locked);
    let reply = door_unprivileged("edit-file", json!({"path": f, "old_string": "beta", "new_string": "BETA",
                                                      "expected_sha": sha12(b"alpha\nbeta\ngamma\n")}), &[], &root);
    assert!(result(&reply).contains("denied by the sandbox (EPERM)"), "{reply}");
    drop(lock);
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "alpha\nbeta\ngamma\n");
}

/// every write is staged in TMPDIR, never beside the target: nothing is left
/// in either directory, and the target keeps its mode
#[test]
fn edit_stages_in_tmpdir() {
    let (_d, root) = tmp();
    let (work, stage) = (root.join("work"), root.join("stage"));
    std::fs::create_dir(&work).unwrap();
    std::fs::create_dir(&stage).unwrap();
    let f = work.join("f.txt");
    std::fs::write(&f, "alpha\nbeta\ngamma\n").unwrap();
    chmod(&f, 0o750);
    let reply = door("edit-file", json!({"path": f, "old_string": "beta", "new_string": "BETA",
                                         "expected_sha": sha12(b"alpha\nbeta\ngamma\n")}),
                     &[("TMPDIR", &stage.to_string_lossy())], &root);
    assert!(result(&reply).starts_with("edited "), "{reply}");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "alpha\nBETA\ngamma\n");
    assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o750);
    let names = |d: &Path| std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name()).collect::<Vec<_>>();
    assert_eq!(names(&work), [std::ffi::OsString::from("f.txt")]);
    assert!(names(&stage).is_empty());
}

/// a TMPDIR the writer can't stage in is a denial that names TMPDIR, and the
/// target is untouched
#[test]
fn write_tmpdir_denied() {
    let (_d, root) = open_tmp();
    let stage = root.join("stage");
    std::fs::create_dir(&stage).unwrap();
    chmod(&stage, 0o555);
    let f = root.join("f.txt");
    std::fs::write(&f, "x\n").unwrap();
    chmod(&f, 0o666);
    let reply = door_unprivileged("write-file", json!({"path": f, "content": "y\n", "expected_sha": sha12(b"x\n")}),
                                  &[("TMPDIR", &stage.to_string_lossy())], &root);
    chmod(&stage, 0o755);
    let text = result(&reply);
    assert!(text.contains("denied by the sandbox (EPERM)") && text.contains("staging the write in TMPDIR"), "{text}");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "x\n");
}

#[test]
fn edit_eperm_reading() {
    let (_d, root) = open_tmp();
    let f = root.join("f.txt");
    std::fs::write(&f, "alpha\nbeta\ngamma\n").unwrap();
    chmod(&f, 0o000);
    let reply = door_unprivileged("edit-file", json!({"path": f, "old_string": "beta", "new_string": "BETA", "expected_sha": "0".repeat(12)}),
                                  &[], &root);
    assert!(result(&reply).contains("denied by the sandbox (EPERM)"), "{reply}");
}

#[test]
fn read_binary_denied() {
    let (_d, root) = open_tmp();
    let f = root.join("x.png");
    std::fs::write(&f, PNG).unwrap();
    chmod(&f, 0o000);
    let reply = door_unprivileged("read-binary", json!({"path": f}), &[], &root);
    assert!(result(&reply).contains("denied by the sandbox"), "{reply}");
}

/// the transfer mkdir is refused
#[test]
fn read_binary_transfer_not_writable() {
    let (_d, root) = open_tmp();
    let src = root.join("a.png");
    std::fs::write(&src, PNG).unwrap();
    chmod(&src, 0o644);
    let locked = root.join("locked");
    std::fs::create_dir(&locked).unwrap();
    let _lock = Locked::new(&locked);
    let transfer = locked.join("transfer");
    let reply = door_unprivileged("read-binary", json!({"path": src}), &[("MICA_TRANSFER_DIR", &transfer.to_string_lossy())], &root);
    assert!(result(&reply).contains("not writable under the sandbox rules"), "{reply}");
    assert!(reply.get("attachments").is_none());
}

// --- fetch-url against a live server -------------------------------------------------------------

fn fetch(args: Value) -> String {
    let (_d, root) = tmp();
    result(&door("fetch-url", args, &[], &root))
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_converts_html_to_markdown() {
    let html = "<html><head><style>body{}</style></head><body><h1>Title</h1><p>see <a href='https://x'>that</a></p>\
                <ul><li>one</li><li>two</li></ul><script>alert(1)</script></body></html>";
    let server = Server::start(vec![page("/", "text/html; charset=utf-8", html)]);
    let out = fetch(json!({"url": server.url("/")}));
    assert!(out.contains("# Title") && out.contains("[that](https://x)") && out.contains("* one"), "{out}");
    assert!(!out.contains("alert(1)") && !out.contains("body{}"), "{out}");
    assert!(out.contains("content-type text/html") && !out.contains("showing lines"), "{out}");
    // the request: a GET with the runner's User-Agent
    let req = &server.requests()[0];
    assert!(req.header("user-agent").unwrap().ends_with("fx-microharness"), "{req:?}");
}

/// whether this process (and so the door it spawns) runs under a seatbelt profile: render-web-page
/// is refused there, and runs only unsandboxed
fn sandboxed() -> bool {
    extern "C" {
        fn sandbox_check(pid: libc::pid_t, operation: *const libc::c_char, filter_type: libc::c_int, ...) -> libc::c_int;
    }
    unsafe { sandbox_check(libc::getpid(), std::ptr::null(), 0) != 0 }
}

/// render-web-page through the door, with a fake browser (a script) named by FX_CHROME_PATH. Run
/// unsandboxed (as `render-web-page-unsandboxed` is, once the human approves), the page is the
/// browser's DOM, converted like any fetched page, and the browser got the url and flags. Run
/// sandboxed it is refused, naming `render-web-page-unsandboxed`, and the browser never starts (it
/// would leave a mark).
#[test]
fn render_web_page_runs_the_browser_only_unsandboxed() {
    let (_d, root) = tmp();
    let mark = root.join("started");
    let chrome = root.join("chrome");
    std::fs::write(&chrome, format!("#!/bin/sh\ntouch '{}'\necho \"<html><body><h1>Rendered by JS</h1><p>$*</p><script>x()</script></body></html>\"\n",
                                    mark.display())).unwrap();
    chmod(&chrome, 0o755);
    let envs = [("FX_CHROME_PATH", chrome.to_str().unwrap()), ("TMPDIR", root.to_str().unwrap())];
    let reply = door("render-web-page", json!({"url": "https://example.test/app"}), &envs, &root);
    let out = result(&reply);
    if sandboxed() {
        assert!(out.starts_with("error: render-web-page starts Chrome") && out.contains("unsandboxed: true"), "{out}");
        assert!(!mark.exists(), "no Chrome process started");
        return;
    }
    assert!(out.contains("# Rendered by JS") && out.contains("--headless=new") && out.contains("https://example.test/app"), "{out}");
    assert!(!out.contains("x()") && out.contains("content-type text/html"), "{out}");
    assert!(!out.contains("no-sandbox"), "Chrome keeps its own sandbox: {out}");
    assert!(mark.exists());
    // the throwaway profile is gone
    assert!(std::fs::read_dir(&root).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with("fx-render-")));
}

#[test]
fn render_web_page_without_a_browser_is_a_clear_error() {
    let (_d, root) = tmp();
    let envs = [("FX_CHROME_PATH", "/no/such/chrome")];
    let out = result(&door("render-web-page", json!({"url": "https://example.test/"}), &envs, &root));
    // sandboxed, the refusal comes first
    let want = if sandboxed() { "error: render-web-page starts Chrome" } else { "error: FX_CHROME_PATH names" };
    assert!(out.starts_with(want), "{out}");
}

/// the old name, `browse-website`, still reaches the tool for one release (`--builtin`), which answers as render-web-page
#[test]
fn the_old_name_browse_website_still_reaches_the_tool() {
    let (_d, root) = tmp();
    let envs = [("FX_CHROME_PATH", "/no/such/chrome")];
    let old = result(&door("browse-website", json!({"url": "https://example.test/"}), &envs, &root));
    let new = result(&door("render-web-page", json!({"url": "https://example.test/"}), &envs, &root));
    assert_eq!(old, new);
    assert!(old.starts_with("error: render-web-page starts Chrome") || old.starts_with("error: FX_CHROME_PATH names"), "{old}");
}

/// the page is paged like read-file: offset and limit pick the lines (unsandboxed only: the fake
/// browser must run)
#[test]
fn render_web_page_pages_its_page() {
    if sandboxed() {
        return;
    }
    let (_d, root) = tmp();
    let chrome = root.join("chrome");
    std::fs::write(&chrome, "#!/bin/sh\necho '<html><body><p>one</p><p>two</p><p>three</p></body></html>'\n").unwrap();
    chmod(&chrome, 0o755);
    let envs = [("FX_CHROME_PATH", chrome.to_str().unwrap()), ("TMPDIR", root.to_str().unwrap())];
    let out = result(&door("render-web-page", json!({"url": "https://example.test/", "offset": 5, "limit": 1}), &envs, &root));
    assert!(out.contains("three") && !out.contains("one") && !out.contains("two") && out.contains("5 lines"), "{out}");
}

/// fetch-url has no `render` any more: one way in
#[test]
fn fetch_url_refuses_the_render_argument() {
    let (_d, root) = tmp();
    let reply = door("fetch-url", json!({"url": "https://example.test/", "render": true}), &[], &root);
    assert_eq!(reply["ok"], json!(false), "{reply}");
    assert_eq!(reply["error"], json!("TypeError: fetch_url() got an unexpected keyword argument 'render'"));
}

/// the shipped tier knows the tool as unsandboxed-only, and the built-in's arguments are the
/// front matter's
#[test]
fn render_web_page_is_an_unsandboxed_only_tool() {
    use microprotocol_sandbox::scripts as s;
    assert!(s::is_unsandboxed_only("render-web-page") && !s::is_unsandboxed_only("render-web-page-unsandboxed"));
    assert!(s::has_own_tool("render-web-page-unsandboxed") && !s::has_twin("render-web-page"));
    let (_, front) = s::UNSANDBOXED_ONLY_SCRIPTS.iter().find(|(n, _)| *n == "render-web-page").unwrap();
    let meta = s::parse_comment_front_matter(front).unwrap();
    let declared: Vec<String> = s::script_arguments(meta.get("args")).into_iter().map(|a| a.name).collect();
    assert_eq!(declared, ["url", "offset", "limit", "save_to"]);
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_raw_is_verbatim() {
    let server = Server::start(vec![page("/", "text/html; charset=utf-8", "<h1>hi</h1>")]);
    assert!(fetch(json!({"url": server.url("/"), "format": "raw"})).contains("<h1>hi</h1>"));
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_non_html_content_comes_back_raw() {
    let svg = "<svg xmlns='http://www.w3.org/2000/svg'></svg>";
    let server = Server::start(vec![page("/", "image/svg+xml", svg)]);
    let out = fetch(json!({"url": server.url("/")}));
    assert!(out.contains("<svg") && out.contains("image/svg+xml"), "{out}");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_http_error() {
    let server = Server::start(vec![("/", 404, "text/plain", b"gone".to_vec(), vec![])]);
    let url = server.url("/");
    assert_eq!(fetch(json!({"url": url})), format!("error: HTTP 404 from '{url}': gone"));
}

/// a proxy that answers every CONNECT with 403, the way the session proxy
/// refuses a host the network rules deny; returns its address
fn refusing_proxy() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                line.clear();
            }
            let _ = reader.get_mut().write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    format!("http://{addr}")
}

/// ureq reports a refused CONNECT as a transport error, not as the 403: the
/// reply still names the host and the rule to add
#[test]
fn outside_fetch_through_a_refusing_proxy_names_the_rule() {
    let proxy = refusing_proxy();
    let (_d, root) = tmp();
    let out = result(&door("fetch-url", json!({"url": "https://denied.example/page"}),
                           &[("https_proxy", &proxy), ("HTTPS_PROXY", &proxy)], &root));
    assert!(out.contains("could not fetch") && out.contains("network rules denied the fetch"), "{out}");
    assert!(out.contains("host = \"denied.example\", port = 443 }"), "{out}");
}

#[test]
fn outside_search_through_a_refusing_proxy_names_the_rule() {
    let proxy = refusing_proxy();
    let (_d, root) = tmp();
    let out = result(&door("web-search", json!({"query": "q", "num": 5, "api_key": "k"}),
                           &[("MICA_WEB_SEARCH_URL", "https://denied.example/search"),
                             ("https_proxy", &proxy), ("HTTPS_PROXY", &proxy)], &root));
    assert!(out.contains("could not search") && out.contains("network rules denied the search"), "{out}");
    assert!(out.contains("host = \"denied.example\", port = 443 }"), "{out}");
}

/// the session's network rules as the runner hands them to a built-in
fn rules_env(rules: Value) -> String {
    rules.to_string()
}

/// a failed CONNECT to a host the rules deny: the rule to add; to a host they
/// allow: the proxy could not reach it, and no rule is suggested
#[test]
fn outside_a_failed_connect_is_judged_against_the_network_rules() {
    let proxy = refusing_proxy();
    let (_d, root) = tmp();
    let rules = rules_env(json!([
        {"action": "deny", "op": "network", "host": "denied.example", "port": null},
        {"action": "allow", "op": "network", "host": "*.example", "port": 443},
    ]));
    let ask = |url: &str, rules: &str| {
        result(&door("fetch-url", json!({"url": url}),
                     &[("https_proxy", &proxy), ("HTTPS_PROXY", &proxy), ("MICA_NETWORK_RULES", rules)], &root))
    };
    let out = ask("https://denied.example/", &rules);
    assert!(out.contains("network rules denied the fetch") && out.contains("host = \"denied.example\""), "{out}");
    let out = ask("https://api.example/", &rules);
    assert!(out.contains("could not fetch") && out.contains("the proxy could not connect to api.example:443"), "{out}");
    assert!(!out.contains("denied the fetch") && !out.contains("add {"), "{out}");
    // the allow names another port: first match wins, no match denies
    let out = ask("http://api.example:8080/", &rules);
    assert!(out.contains("could not fetch"), "{out}");
    // no rule matches: denied
    let out = ask("https://other.test/", &rules);
    assert!(out.contains("network rules denied the fetch") && out.contains("host = \"other.test\""), "{out}");
    // an unreadable rules value: the note stays, the rule to add
    let out = ask("https://api.example/", "not json");
    assert!(out.contains("network rules denied the fetch"), "{out}");
}

#[test]
fn outside_a_failed_search_connect_to_an_allowed_host_suggests_no_rule() {
    let proxy = refusing_proxy();
    let (_d, root) = tmp();
    let rules = rules_env(json!([{"action": "allow", "op": "*", "host": "*", "port": null}]));
    let out = result(&door("web-search", json!({"query": "q", "num": 5, "api_key": "k"}),
                           &[("MICA_WEB_SEARCH_URL", "https://api.example/search"), ("https_proxy", &proxy),
                             ("HTTPS_PROXY", &proxy), ("MICA_NETWORK_RULES", &rules)], &root));
    assert!(out.contains("could not search") && out.contains("the proxy could not connect to api.example:443"), "{out}");
    assert!(!out.contains("denied the search"), "{out}");
}

/// no listener on the socket: a connection error, without the EPERM note (the
/// note's wording is pinned by helpers' denial_note_only_for_eperm)
#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_connection_error_without_eperm() {
    let out = fetch(json!({"url": gone_url("/")}));
    assert!(out.contains("could not fetch") && !out.contains("network rule denied"), "{out}");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_size_cap() {
    let server = Server::start(vec![page("/", "text/html; charset=utf-8", &"x".repeat(2_000_001))]);
    assert!(fetch(json!({"url": server.url("/")})).contains("too large"));
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_paging() {
    let html: String = (0..3000).map(|i| format!("<p>paragraph {i} word word</p>")).collect();
    let server = Server::start(vec![page("/", "text/html; charset=utf-8", &html)]);
    let out = fetch(json!({"url": server.url("/"), "limit": 10}));
    assert!(out.contains("showing lines 1-10 of") && out.contains("offset=11"), "{out}");
    let out = fetch(json!({"url": server.url("/"), "offset": 11, "limit": 10}));
    assert!(out.lines().nth(1).unwrap().starts_with("    11\t"), "{out}");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_offset_past_end() {
    let server = Server::start(vec![page("/", "text/html; charset=utf-8", "<p>one line</p>")]);
    assert!(fetch(json!({"url": server.url("/"), "offset": 99})).contains("past the end"));
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_empty_page() {
    let server = Server::start(vec![page("/", "text/html; charset=utf-8", "")]);
    assert!(fetch(json!({"url": server.url("/")})).contains("(empty page)"));
}

/// links resolve against the FINAL URL (after redirects), as requests' resp.url
#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_resolves_relative_links() {
    let server = Server::start(vec![
        ("/start", 302, "text/plain", Vec::new(), vec![("Location", "/news/".to_string())]),
        page("/news/", "text/html; charset=utf-8", "<a href='/new'>new</a><img src='pic.png'>"),
    ]);
    let out = fetch(json!({"url": server.url("/start")}));
    assert!(out.contains(&server.url("/new")) && out.contains(&server.url("/news/pic.png")), "{out}");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_pretty_prints_json_apis() {
    let server = Server::start(vec![page("/api/v1/search", "application/json", r#"{"hits":[{"title":"a"},{"title":"b"}]}"#)]);
    let out = fetch(json!({"url": server.url("/api/v1/search?query=nixos")}));
    assert!(out.contains("\"title\": \"a\"") && out.matches('\n').count() > 3, "{out}");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_json_survives_invalid_payload() {
    let server = Server::start(vec![page("/", "application/json", "not really json")]);
    assert!(fetch(json!({"url": server.url("/")})).contains("not really json"));
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn fetch_url_wire_paths() {
    // the fetched half of the bounds (raw, text/plain)
    let server = Server::start(vec![page("/", "text/plain", "body")]);
    let out = fetch(json!({"url": server.url("/"), "format": "raw", "offset": 1, "limit": 5}));
    assert_eq!(out, format!("{} --- 1 lines, content-type text/plain\n     1\tbody", server.url("/")));
}

// --- web-search against a live server ----------------------------------------------------------

fn search(args: Value, envs: &[(&str, &str)]) -> String {
    let (_d, root) = tmp();
    result(&door("web-search", args, envs, &root))
}

fn exa(results: Value) -> Server {
    Server::start(vec![page("/search", "application/json", &json!({"results": results}).to_string())])
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_happy() {
    let server = exa(json!([{"title": "Exa docs", "url": "https://exa.ai", "publishedDate": " 2026-01-15 ", "text": " search \n api "},
                            {"title": "", "url": "https://b", "text": ""}]));
    let out = search(json!({"query": "exa api", "num": 3, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &server.url("/search"))]);
    assert!(out.contains("1. [Exa docs](https://exa.ai) (2026-01-15)") && out.contains("search api"), "{out}");
    assert!(out.contains("2. [(no title)](https://b)"), "{out}");
    assert_eq!(out.matches("\n\n").count(), 2);
    let req = &server.requests()[0];
    assert_eq!(req.path, "/search");
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!((&body["numResults"], &body["query"]), (&json!(3), &json!("exa api")));
    assert_eq!(req.header("x-api-key"), Some("k"));
    assert_eq!(req.header("content-type"), Some("application/json"));
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_http_error() {
    let server = Server::start(vec![("/search", 403, "application/json", br#"{"error":"bad key"}"#.to_vec(), vec![])]);
    let out = search(json!({"query": "q", "num": 5, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &server.url("/search"))]);
    assert_eq!(out, "error: HTTP 403 from the search API: {\"error\":\"bad key\"}");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_connection_error_without_eperm() {
    let url = gone_url("/search");
    let out = search(json!({"query": "q", "num": 5, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &url)]);
    assert!(out.contains("could not search") && !out.contains("network rule denied"), "{out}");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_unparseable_json() {
    let server = Server::start(vec![page("/search", "application/json", "...")]);
    let out = search(json!({"query": "q", "num": 5, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &server.url("/search"))]);
    assert_eq!(out, "error: search API returned unparseable JSON");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_no_results() {
    let server = exa(json!([]));
    let out = search(json!({"query": "q", "num": 5, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &server.url("/search"))]);
    assert_eq!(out, "no results for 'q'");
}

/// the body half (the timeout constant is pinned in helpers' unit tests)
#[test]
#[cfg(feature = "unix-endpoint")]
fn search_request_body() {
    let server = exa(json!([{"title": "t", "url": "u", "text": "x"}]));
    search(json!({"query": "q", "num": 1, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &server.url("/search"))]);
    let body: Value = serde_json::from_slice(&server.requests()[0].body).unwrap();
    assert_eq!(body, json!({"query": "q", "numResults": 1, "contents": {"text": {"maxCharacters": 500}}}));
}

/// regression (GLM-006): a non-string publishedDate renders without the date
#[test]
#[cfg(feature = "unix-endpoint")]
fn search_non_string_published_date_does_not_crash() {
    let server = exa(json!([{"title": "t", "url": "u", "publishedDate": {"iso": "2026-01-15"}, "text": "x"}]));
    let out = search(json!({"query": "q", "num": 1, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &server.url("/search"))]);
    assert!(out.contains("1. [t](u)\n"), "{out}");
}

const DDG_SAMPLE: &str = r#"
<div class="result">
  <h2><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.python.org%2Flibrary%2Fmock&amp;rut=aa">The <b>mock</b> docs</a></h2>
  <a class="result__snippet" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.python.org&amp;rut=aa">a library for <b>testing</b></a>
</div>
<div class="result">
  <a class="result__a" href="https://direct.example.com/x">direct result</a>
  <a class="result__snippet" href="https://direct.example.com/x">plain &amp; simple</a>
</div>
"#;

fn ddg(body: &str) -> Server {
    Server::start(vec![page("/html/", "text/html", body)])
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_engine_env_selects_duckduckgo() {
    let server = ddg(DDG_SAMPLE);
    let out = search(json!({"query": "python mock", "num": 5, "api_key": ""}),
                     &[("MICA_WEB_SEARCH_ENGINE", "duckduckgo"), ("MICA_WEB_SEARCH_URL", &server.url("/html/"))]);
    assert!(out.contains("The mock docs") && out.contains("docs.python.org/library/mock"), "{out}");
    assert!(out.contains("direct result") && out.contains("plain & simple"), "{out}");
    let req = &server.requests()[0];
    assert_eq!(req.body, b"q=python+mock"); // the query travels in the POST body
    assert_eq!(req.header("content-type"), Some("application/x-www-form-urlencoded"));
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_duckduckgo_num_caps_the_results() {
    let server = ddg(DDG_SAMPLE);
    let out = search(json!({"query": "q", "num": 1}), &[("MICA_WEB_SEARCH_ENGINE", "duckduckgo"), ("MICA_WEB_SEARCH_URL", &server.url("/html/"))]);
    assert_eq!(out.matches("](").count(), 1);
    assert_eq!(out.lines().filter(|l| l.starts_with("1. ")).count(), 1);
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_duckduckgo_structural_surprise_degrades() {
    let server = ddg("<html>totally different</html>");
    let out = search(json!({"query": "q", "num": 5}), &[("MICA_WEB_SEARCH_ENGINE", "duckduckgo"), ("MICA_WEB_SEARCH_URL", &server.url("/html/"))]);
    assert_eq!(out, "no results for 'q'");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_duckduckgo_empty_page() {
    let server = ddg("");
    let out = search(json!({"query": "q", "num": 5}), &[("MICA_WEB_SEARCH_ENGINE", "duckduckgo"), ("MICA_WEB_SEARCH_URL", &server.url("/html/"))]);
    assert!(out.contains("empty page"), "{out}");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_duckduckgo_errors_keep_the_search_wording() {
    let url = gone_url("/html/");
    let out = search(json!({"query": "q", "num": 5}), &[("MICA_WEB_SEARCH_ENGINE", "duckduckgo"), ("MICA_WEB_SEARCH_URL", &url)]);
    assert!(out.starts_with("error: could not search"), "{out}");
    let server = Server::start(vec![("/html/", 503, "text/html", b"<p>  busy\n now </p>".to_vec(), vec![])]);
    let out = search(json!({"query": "q", "num": 5}), &[("MICA_WEB_SEARCH_ENGINE", "duckduckgo"), ("MICA_WEB_SEARCH_URL", &server.url("/html/"))]);
    assert_eq!(out, "error: HTTP 503 from the search API: <p> busy now </p>");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_url_env_overrides_the_endpoint() {
    let server = ddg("<html></html>");
    search(json!({"query": "q", "num": 5}), &[("MICA_WEB_SEARCH_ENGINE", "duckduckgo"), ("MICA_WEB_SEARCH_URL", &server.url("/x"))]);
    assert_eq!(server.requests()[0].path, "/x");
}

#[test]
#[cfg(feature = "unix-endpoint")]
fn search_url_env_also_overrides_exa() {
    let server = exa(json!([{"title": "t", "url": "u", "text": "x"}]));
    search(json!({"query": "q", "num": 5, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &server.url("/exa-proxy"))]);
    assert_eq!(server.requests()[0].path, "/exa-proxy");
}

// --- a shipped build never reaches a Unix socket ---------------------------------------------
//
// These run only without the `unix-endpoint` feature (every shipped build; the gate's run has it
// on, so by hand: `cargo nextest run --profile inside`): no URL a model supplies names a socket.

/// a socket with a listener on it, to see whether the tool connects
#[cfg(not(feature = "unix-endpoint"))]
fn watched_socket() -> (PathBuf, UnixListener) {
    let socket = socket_path("watched");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    (socket, listener)
}

#[test]
#[cfg(not(feature = "unix-endpoint"))]
fn fetch_url_refuses_a_socket_url_without_connecting() {
    let (socket, listener) = watched_socket();
    let url = unix_url(&socket, "/x");
    let out = fetch(json!({"url": url}));
    assert!(out.starts_with("error: 'http+unix' is not supported"), "{out}");
    assert!(listener.accept().is_err(), "fetch-url connected to the socket");
    // a unix: URL is refused too, and so are the other schemes a socket might hide behind
    for other in [format!("unix:{}", socket.display()), format!("unix://{}", socket.display()), "HTTP+UNIX://%2Ftmp%2Fx.sock/".to_string()] {
        let out = fetch(json!({"url": other}));
        assert!(out.starts_with("error: ") && out.contains("is not supported"), "{out}");
    }
    assert!(listener.accept().is_err(), "fetch-url connected to the socket");
    let _ = std::fs::remove_file(&socket);
}

#[test]
#[cfg(not(feature = "unix-endpoint"))]
fn web_search_refuses_a_socket_url_without_connecting() {
    let (socket, listener) = watched_socket();
    let url = unix_url(&socket, "/search");
    let out = search(json!({"query": "q", "num": 5, "api_key": "k"}), &[("MICA_WEB_SEARCH_URL", &url)]);
    assert!(out.starts_with("error: could not search") && out.contains("this build does not reach"), "{out}");
    assert!(listener.accept().is_err(), "web-search connected to the socket");
    let _ = std::fs::remove_file(&socket);
}

// --- the runner side ----------------------------------------------------------

/// the runner resolves read-binary like any own tool: its child's attachments
/// ride the reply (sandboxed: false here --- sandbox-exec is macOS's)
#[test]
fn outside_runner_dispatches_read_binary() {
    let (_d, root) = tmp();
    std::fs::create_dir_all(root.join(".microspace/transfer")).unwrap();
    let png = root.join("p.png");
    std::fs::write(&png, PNG).unwrap();
    let mut cmd = Command::new(EXE);
    cmd.args(["--rules", "[]", "--env", "{}", "--shell", "/bin/sh", "--microspace", &root.to_string_lossy()])
        .env("XDG_CONFIG_HOME", root.join("xdg"))
        // the agent running the gate has its own microspace pinned in the environment: the files must land in this one
        .env_remove("MICA_MICROSPACE_ROOT")
        .env_remove("MICA_MICROSPACE_DOTDIR")
        .env_remove("MICA_TRANSFER_DIR")
        .current_dir(&root);
    let request = json!({"protocol": 1, "tool": "read-binary", "args": {"path": png}, "sandboxed": false});
    let out = spawn(cmd, &request.to_string());
    let reply: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(reply["ok"], json!(true), "{reply}");
    let name = reply["attachments"][0].as_str().unwrap();
    assert!(reply["result"].as_str().unwrap().ends_with(&format!("attached as {name} (the bytes as copied, at every request)")));
    assert_eq!(std::fs::read(root.join(".microspace/transfer").join(name)).unwrap(), PNG);
}

#[test]
fn read_binary_is_an_own_tool() {
    assert!(microprotocol_sandbox::scripts::OWN_TOOL_NAMES.contains(&"read-binary"));
    assert!(microprotocol_sandbox::scripts::has_own_tool("read-binary") && microprotocol_sandbox::scripts::has_own_tool("read-binary-unsandboxed"));
}

// --- the chrome tools ------------------------------------------------------------------

/// the tools are off unless a microspace turns them on, and say so; with them on and no Chrome open,
/// a tool other than chrome-open says to open one, and starts nothing (sandboxed, they are refused first)
#[test]
fn the_chrome_tools_are_off_by_default_and_start_nothing() {
    let (_d, root) = tmp();
    // short: a Unix socket's path is cut at about a hundred bytes
    let short = tempfile::tempdir().unwrap();
    let state = short.path().join("s");
    let off = result(&door("chrome-open", json!({"url": "https://example.com/"}), &[("XDG_STATE_HOME", state.to_str().unwrap())], &root));
    assert!(off.starts_with("error: driving Chrome is off here"), "{off}");
    let on = [("XDG_STATE_HOME", state.to_str().unwrap()), ("FX_CHROME_ENABLED", "1")];
    let out = result(&door("chrome-read", json!({"host": "example.com"}), &on, &root));
    assert!(out.starts_with(if sandboxed() { "error: the chrome tools drive a real Chrome" } else { "error: no Chrome is open: call chrome-open first" }), "{out}");
    assert!(!state.exists(), "nothing was started or made");
    let bad = door("chrome-act", json!({"action": "click"}), &on, &root);
    assert_eq!(bad["ok"], json!(false), "host is required: {bad}");
}
