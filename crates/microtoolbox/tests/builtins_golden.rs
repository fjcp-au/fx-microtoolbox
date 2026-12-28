//! The built-in file and web tools, case by case: each case runs
//! `fx-microtoolbox --builtin TOOL --json` on a fresh fixture tree, and its
//! reply plus the tree's files afterwards are compared with one golden file.
//! `UPDATE_GOLDEN=1 cargo test` rewrites it after an intended change.
//!
//! The pages are served on a Unix socket (`http+unix://...`), a feature of the
//! test build (`unix-endpoint`, switched on by the gate): without it the test is
//! not built.

#![cfg(feature = "unix-endpoint")]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use microprotocol_testkit::golden;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

fn pages() -> Vec<(&'static str, &'static str, String)> {
    vec![
        ("/page.html", "text/html; charset=utf-8", "<html><head><title>T</title><script>x()</script><style>p{}</style></head><body><h1>Title</h1><p>Some <b>bold</b> and <a href='/rel'>a link</a>.</p><ul><li>one</li><li>two</li></ul></body></html>".into()),
        ("/data.json", "application/json", r#"{"a": [1, 2, {"b": "c"}], "u": "é"}"#.into()),
        ("/plain.txt", "text/plain; charset=utf-8", "line1\nline2\nline3\n".into()),
        ("/ddg", "text/html", r#"<a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fex.com%2Fa&amp;rut=x">The <b>Ex</b> &amp; co</a><a class="result__snippet" href="x">snip <b>one</b> &#39;q&#39;</a><a class="result__a" href="https://two.org/">Two</a>"#.into()),
        ("/exa", "application/json", json!({"results": [{"title": " T1 ", "url": "https://a", "publishedDate": "2026-01-01", "text": "some\n  text"}, {"title": null, "url": null}]}).to_string()),
    ]
}

/// a static HTTP server on a Unix socket in the temp dir (`$/tmp/` in the sandbox); a miss is a 404
struct StaticServer {
    socket: PathBuf,
}

impl StaticServer {
    fn start(pages: Vec<(&'static str, &'static str, String)>) -> StaticServer {
        let socket = std::env::temp_dir().join(format!("tb-golden-{}.sock", std::process::id()));
        assert!(socket.as_os_str().len() <= 103, "the socket path is too long for sun_path: {}", socket.display());
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let pages = Arc::new(pages);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let pages = Arc::clone(&pages);
                std::thread::spawn(move || {
                    let _ = serve_static(stream, &pages);
                });
            }
        });
        StaticServer { socket }
    }

    /// the URL the pages' paths hang from: `http+unix://<encoded socket path>`
    fn base(&self) -> String {
        let mut url = String::from("http+unix://");
        for b in self.socket.to_string_lossy().bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                url.push(b as char);
            } else {
                url.push_str(&format!("%{b:02X}"));
            }
        }
        url
    }
}

impl Drop for StaticServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn serve_static(stream: UnixStream, pages: &[(&'static str, &'static str, String)]) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut out = stream;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    let mut length = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h.trim_end().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    let (status, ctype, data) = match pages.iter().find(|(p, _, _)| *p == path) {
        Some((_, t, b)) => ("200 OK", *t, b.as_str()),
        None => ("404 Not Found", "text/plain", "no such   page\nat all"),
    };
    write!(out, "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}", data.len())?;
    out.flush()?;
    // the client closes first: a peer that closed makes the client's own setsockopt (its read timeout) EINVAL on macOS
    let _ = out.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let mut rest = [0u8; 64];
    while reader.read(&mut rest).is_ok_and(|n| n > 0) {}
    Ok(())
}

fn fixtures(root: &Path) {
    let d = root.join("d");
    std::fs::create_dir_all(d.join(".microspace/transfer")).unwrap();
    std::fs::write(d.join("a.txt"), format!("alpha\nbeta\nbeta\n{}\nend\n", "x".repeat(2500))).unwrap();
    std::fs::write(d.join("crlf.txt"), b"one\r\ntwo\r\n").unwrap();
    std::fs::write(d.join("bin.dat"), b"\x00\x01\x02").unwrap();
    std::fs::write(d.join("bad.txt"), b"ok \xff\xfe bytes\n").unwrap();
    std::fs::write(d.join("pic.png"), b"\x89PNG\r\n\x1a\nfake").unwrap();
    std::fs::write(d.join("v.svg"), "<svg/>").unwrap();
    std::fs::write(d.join("empty.txt"), "").unwrap();
    std::fs::write(d.join("many.txt"), (0..3000).map(|i| format!("l{i}\n")).collect::<String>()).unwrap();
    std::os::unix::fs::symlink(d.join("a.txt"), d.join("link.txt")).unwrap();
}

fn sha(root: &Path, name: &str) -> String {
    let digest = Sha256::digest(std::fs::read(root.join("d").join(name)).unwrap());
    digest.iter().map(|b| format!("{b:02x}")).collect::<String>()[..12].to_string()
}

type Case = (&'static str, fn(&str, &Path, &str) -> Value);

fn cases() -> Vec<Case> {
    vec![
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/a.txt")})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/a.txt"), "offset": 2, "limit": 2})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "offset": 1, "limit": 2000})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "offset": 4000})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/bin.dat")})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/bad.txt")})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/empty.txt")})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/a.tx")})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d")})),
        ("read-file", |_, _, _| json!({"path": ""})),
        ("read-file", |_, _, _| json!({"path": "x", "offset": "abc"})),
        ("read-file", |_, _, _| json!({"path": "x", "bogus": 1})),
        ("read-file", |_, _, _| json!({})),
        ("read-file", |_, _, _| json!({"path": 5})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "lines": "2-3, 10, 12-13"})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "lines": "2990-"})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "lines": "2998-3010"})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "lines": "1-3, x"})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "lines": "1-", "offset": 5})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "pattern": "^l(7|2000)$", "context": 1})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "pattern": "^l99$", "lines": "1-50"})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "pattern": "^l29[0-4]0$", "context": 0})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "pattern": "a("})),
        ("read-file", |_, _, _| json!({"path": "/no-such-folder/a.txt", "rev": "HEAD"})),
        ("read-file", |r, _, _| json!({"path": format!("{r}/d/many.txt"), "rev": "--output=x"})),
        ("write-file", |r, _, _| json!({"path": format!("{r}/d/new.txt"), "content": "hello\nworld\n"})),
        ("write-file", |r, _, _| json!({"path": format!("{r}/d/a.txt"), "content": "x"})),
        ("write-file", |r, _, _| json!({"path": format!("{r}/d/a.txt"), "content": "x", "expected_sha": "000000000000"})),
        ("write-file", |r, p, _| json!({"path": format!("{r}/d/a.txt"), "content": "tail\n", "expected_sha": sha(p, "a.txt"), "append": true})),
        ("write-file", |r, _, _| json!({"path": format!("{r}/d/new2.txt"), "content": "x", "expected_sha": "abc"})),
        ("write-file", |r, _, _| json!({"path": format!("{r}/d/link.txt"), "content": "x"})),
        ("write-file", |r, _, _| json!({"path": format!("{r}/d/nodir/x.txt"), "content": "x"})),
        ("write-file", |r, _, _| json!({"path": format!("{r}/d"), "content": "x"})),
        ("write-file", |r, _, _| json!({"path": format!("{r}/d/big.txt"), "content": "x".repeat(100001)})),
        ("write-file", |r, _, _| json!({"path": format!("{r}/d/n.txt"), "content": 5})),
        ("edit-file", |r, p, _| json!({"path": format!("{r}/d/a.txt"), "old_string": "beta", "new_string": "B", "expected_sha": sha(p, "a.txt")})),
        ("edit-file", |r, p, _| json!({"path": format!("{r}/d/a.txt"), "old_string": "alpha\n", "new_string": "A\n", "expected_sha": sha(p, "a.txt")})),
        ("edit-file", |r, p, _| json!({"path": format!("{r}/d/a.txt"), "edits": [{"old_string": "end", "new_string": "END"}, {"old_string": "zzz", "new_string": "y"}], "expected_sha": sha(p, "a.txt")})),
        ("edit-file", |r, p, _| json!({"path": format!("{r}/d/a.txt"), "edits": [{"old_string": "end", "new_string": "END"}, {"old_string": "alpha", "new_string": "y"}], "expected_sha": sha(p, "a.txt")})),
        ("edit-file", |r, p, _| json!({"path": format!("{r}/d/a.txt"), "edits": "[{\"old_string\": \"end\", \"new_string\": \"E\"}]", "expected_sha": sha(p, "a.txt")})),
        ("edit-file", |r, _, _| json!({"path": format!("{r}/d/a.txt"), "edits": [], "expected_sha": "x"})),
        ("edit-file", |r, _, _| json!({"path": format!("{r}/d/a.txt"), "edits": [{"old_string": ""}], "expected_sha": "x"})),
        ("edit-file", |r, _, _| json!({"path": format!("{r}/d/a.txt"), "old_string": "a", "edits": [{"old_string": "a", "new_string": "b"}]})),
        ("edit-file", |r, p, _| json!({"path": format!("{r}/d/crlf.txt"), "old_string": "one\ntwo", "new_string": "x", "expected_sha": sha(p, "crlf.txt")})),
        ("edit-file", |r, p, _| json!({"path": format!("{r}/d/bad.txt"), "old_string": "ok", "new_string": "x", "expected_sha": sha(p, "bad.txt")})),
        ("edit-file", |r, _, _| json!({"path": format!("{r}/d/missing.txt"), "old_string": "a", "new_string": "b", "expected_sha": "x"})),
        ("edit-file", |_, _, _| json!({"path": "", "old_string": "a"})),
        ("edit-file", |r, _, _| json!({"path": format!("{r}/d/a.txt"), "old_string": "", "expected_sha": "x"})),
        ("read-binary", |r, _, _| json!({"path": format!("{r}/d/pic.png")})),
        ("read-binary", |r, _, _| json!({"path": format!("{r}/d/pic.png"), "meta_only": true})),
        ("read-binary", |r, _, _| json!({"path": format!("{r}/d/v.svg")})),
        ("read-binary", |r, _, _| json!({"path": format!("{r}/d/nope.png")})),
        ("read-binary", |r, _, _| json!({"path": format!("{r}/d")})),
        ("fetch-url", |_, _, b| json!({"url": format!("{b}/page.html")})),
        ("fetch-url", |_, _, b| json!({"url": format!("{b}/page.html"), "format": "raw"})),
        ("fetch-url", |_, _, b| json!({"url": format!("{b}/data.json")})),
        ("fetch-url", |_, _, b| json!({"url": format!("{b}/plain.txt"), "offset": 2, "limit": 1})),
        ("fetch-url", |_, _, b| json!({"url": format!("{b}/missing")})),
        ("fetch-url", |_, _, _| json!({"url": "file:///etc/passwd"})),
        ("fetch-url", |_, _, _| json!({"url": "/relative"})),
        ("fetch-url", |_, _, b| json!({"url": format!("{b}/plain.txt"), "format": "pdf"})),
        ("fetch-url", |_, _, _| json!({"url": ""})),
        ("web-search", |_, _, _| json!({"query": "q", "num": 5, "api_key": "k"})),
        ("web-search", |_, _, _| json!({"query": "q", "num": 11})),
        ("web-search", |_, _, _| json!({"query": "", "num": 3})),
        ("web-search", |_, _, _| json!({"query": "q", "num": 5, "api_key": ""})),
    ]
}

fn call(tool: &str, args: Value, root: &Path, extra: &[(String, String)]) -> String {
    let mut cmd = Command::new(EXE);
    cmd.args(["--builtin", tool, "--json"]).current_dir(root);
    for (k, _) in std::env::vars() {
        if k.to_lowercase().ends_with("_proxy") {
            cmd.env_remove(k);
        }
    }
    cmd.envs(extra.iter().cloned())
        .env("MICA_MICROSPACE_ROOT", root.join("d"))
        .env("MICA_MICROSPACE_DOTDIR", root.join("d/.microspace"))
        .env("XDG_CONFIG_HOME", root.join("xdg"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(json!({"protocol": 1, "tool": tool, "args": args}).to_string().as_bytes());
    let out = child.wait_with_output().unwrap();
    let reply: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        json!({"raw": String::from_utf8_lossy(&out.stdout), "stderr": String::from_utf8_lossy(&out.stderr)})
    });
    let text = serde_json::to_string_pretty(&reply).unwrap().replace(&root.display().to_string(), "<ROOT>");
    Regex::new(r"[0-9a-f]{12}\.(png|bin)").unwrap().replace_all(&text, "<UUID>.$1").into_owned()
}

fn files(root: &Path) -> String {
    let mut lines: Vec<String> = std::fs::read_dir(root.join("d"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| std::fs::symlink_metadata(p).map(|m| m.is_file()).unwrap_or(false))
        .map(|p| format!("{}:{}", p.file_name().unwrap().to_string_lossy(), std::fs::read(&p).unwrap().escape_ascii()))
        .collect();
    lines.sort();
    lines.join("\n")
}

#[test]
fn builtin_tools_case_by_case() {
    let server = StaticServer::start(pages());
    let base = server.base();
    let engines: Vec<(&str, Vec<(String, String)>)> = vec![
        ("default", vec![]),
        ("exa", vec![("MICA_WEB_SEARCH_URL".into(), format!("{base}/exa"))]),
        ("duckduckgo", vec![("MICA_WEB_SEARCH_ENGINE".into(), "duckduckgo".into()), ("MICA_WEB_SEARCH_URL".into(), format!("{base}/ddg"))]),
    ];
    let port = Regex::new(r"127\.0\.0\.1:\d+").unwrap();
    let mut doc = String::new();
    for (engine, extra) in &engines {
        for (i, (tool, make)) in cases().into_iter().enumerate() {
            if (tool == "web-search") == (*engine == "default") {
                continue;
            }
            let dir = tempfile::tempdir().unwrap();
            let root: PathBuf = dir.path().canonicalize().unwrap();
            fixtures(&root);
            let args = make(&root.display().to_string(), &root, &base);
            let shown = args.to_string().replace(&root.display().to_string(), "<ROOT>").replace(&base, "<BASE>");
            let reply = call(tool, args, &root, extra).replace(&base, "<BASE>");
            let reply = port.replace_all(&reply, "127.0.0.1:<PORT>").into_owned();
            doc.push_str(&format!("=== #{i} {tool} [{engine}] {shown}\n{reply}\n--- files\n{}\n", files(&root)));
        }
    }
    golden(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/builtins.txt"), &doc);
}
