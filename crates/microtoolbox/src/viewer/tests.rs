//! The viewer in process, outside any sandbox: the frames, the watching,
//! the reading and the rule naming. What only the kernel can show (a refused
//! open, no writes, no network) is in tests/open_file_viewer.rs.

use std::io::{BufRead, BufReader, PipeWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::Duration;

use microprotocol::viewer::{self, Detail, Event, State};
use microprotocol_sandbox::policy::SandboxRule;
use serde_json::json;

use super::read::{self, Failure};
use super::session::{self, Document};
use super::watch::Watcher;
use super::*;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn rule(action: &str, op: &str, path: &str) -> SandboxRule {
    SandboxRule::new(action, op).with_path(path).with_resolved(path.trim_end_matches('/'))
}

fn message(text: &str) -> Detail {
    Detail { message: text.into(), ..Detail::default() }
}

fn microspace() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("space");
    std::fs::create_dir_all(root.join("docs/images")).unwrap();
    (dir, root)
}

// ---- the command line and the profile

#[test]
fn the_parameters_are_parsed_and_checked() {
    let args = parse_args(&strings(&["docs/a.md", "--microspace", "/m", "--rules", "[]", "--sandboxed", "--load-error", "no", "--profile"])).unwrap();
    assert_eq!(args, Args { path: "docs/a.md".into(), microspace: "/m".into(), rules: Some("[]".into()), sandboxed: true,
                            load_error: Some("no".into()), profile: true, links: None });
    for (argv, expected) in [
        (strings(&[]), "needs the file's path"),
        (strings(&["--microspace", "/m"]), "needs the file's path"),
        (strings(&["a.md"]), "needs --microspace"),
        (strings(&["a.md", "--microspace", "m"]), "needs --microspace"),
        (strings(&["a.md", "--microspace"]), "missing value for --microspace"),
        (strings(&["a.md", "--microspace", "/m", "--shell", "sh"]), "unexpected open-file-viewer parameter '--shell'"),
    ] {
        let e = parse_args(&argv).unwrap_err();
        assert!(e.contains(expected), "{argv:?}: {e}");
    }
    assert_eq!(main(&strings(&["a.md"])), 2);
}

#[test]
fn only_the_read_side_of_a_chain_is_compiled() {
    let chain = vec![
        rule("deny", "files-*", "/m/secret/"),
        rule("allow", "files-write", "/m/out/"),
        rule("allow", "files-read", "/m/"),
        SandboxRule::new("allow", "network").with_host("*", None),
        SandboxRule::new("deny", "*"),
    ];
    let read: Vec<(String, String, Option<String>)> = read_rules(&chain).into_iter().map(|r| (r.action, r.op, r.path)).collect();
    assert_eq!(read, vec![
        ("deny".into(), "files-read".into(), Some("/m/secret/".into())),
        ("allow".into(), "files-read".into(), Some("/m/".into())),
        ("deny".into(), "files-read".into(), None),
    ]);
    let profile = viewer_profile(&chain, &[]).unwrap();
    assert!(!profile.contains("{{"), "{profile}");
    assert!(!profile.contains("/m/out"), "{profile}");
    assert!(!profile.contains("(allow file-write") && !profile.contains("(allow network"), "{profile}");
    // last match wins: the chain's first rule after its later ones, and the standing denies after them all
    let at = |needle: &str| profile.find(needle).unwrap_or_else(|| panic!("{needle}: {profile}"));
    assert!(at("(deny file-read*)\n") < at("(subpath \"/m/\")") && at("(subpath \"/m/\")") < at("(subpath \"/m/secret/\")"));
    assert!(at("(subpath \"/m/secret/\")") < at("(deny file-write*)") && at("(deny file-write*)") < at("(deny network*)"));
    // nothing but the audit log's fence, the audit anchor's, and the folders above them (their own test) comes after the standing denies
    let after_the_denies = &profile[at("(deny network*)") + "(deny network*)".len()..];
    let rules: Vec<&str> = after_the_denies.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(';')).collect();
    assert!(rules[0].starts_with("(deny file-write* (subpath"), "{after_the_denies}");
    assert!(rules[1].starts_with("(deny file-write* (subpath"), "{after_the_denies}");
    assert!(rules[2..].iter().all(|l| l.starts_with("(deny file-write* (literal \"") || l.starts_with("(deny file-write* (subpath \"")), "{after_the_denies}");
    // a rule the compiler refuses is an error
    let broken = vec![SandboxRule::new("allow", "files-read").with_path("/m/")];
    assert!(viewer_profile(&broken, &[]).unwrap_err().contains("has no resolved path"));
}

#[test]
fn the_sandboxed_step_gets_the_chain_or_the_reason_there_is_none() {
    let chain = vec![rule("allow", "files-read", "/m/")];
    let args = Args { path: "a.md".into(), microspace: "/m".into(), rules: Some(microprotocol_sandbox::policy::rules_to_json(&chain)), ..Args::default() };
    let argv = sandboxed_argv(&args, "/m").unwrap();
    assert_eq!(&argv[..2], &strings(&[SANDBOX_EXEC, "-p"])[..]);
    assert_eq!(argv[2], viewer_profile(&chain, &[]).unwrap());
    assert_eq!(&argv[4..], &strings(&["--open-file-viewer", "a.md", "--microspace", "/m", "--rules", &microprotocol_sandbox::policy::rules_to_json(&chain),
                                      "--sandboxed"])[..]);
    // a chain that can't be used: no rules at all, and why
    let args = Args { rules: Some("not json".into()), ..args };
    let argv = sandboxed_argv(&args, "/m").unwrap();
    assert_eq!(argv[2], viewer_profile(&[], &[]).unwrap());
    assert_eq!(argv[9], "[]");
    assert_eq!(argv[11], "--load-error");
    assert!(argv[12].starts_with("error: --rules: "), "{}", argv[12]);
}

// ---- reading

#[test]
fn base64_is_the_standard_alphabet_padded() {
    for (plain, encoded) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="),
                             ("foobar", "Zm9vYmFy"), ("# Design\n", "IyBEZXNpZ24K")] {
        assert_eq!(read::base64(plain.as_bytes()), encoded);
    }
    assert_eq!(read::base64(&[0xfb, 0xff, 0xfe]), "+//+");
}

#[test]
fn a_media_type_comes_from_the_extension_then_the_first_bytes() {
    for (name, expected) in [
        ("a.pdf", viewer::TYPE_PDF), ("a.PNG", viewer::TYPE_PNG), ("a.jpg", viewer::TYPE_JPEG), ("a.jpeg", viewer::TYPE_JPEG),
        ("a.gif", viewer::TYPE_GIF), ("a.heic", viewer::TYPE_HEIC), ("a.tiff", viewer::TYPE_TIFF), ("a.webp", viewer::TYPE_WEBP),
        ("a.svg", viewer::TYPE_SVG), ("a.html", viewer::TYPE_HTML), ("a.htm", viewer::TYPE_HTML), ("a.md", viewer::TYPE_MARKDOWN),
        ("a.markdown", viewer::TYPE_MARKDOWN), ("a.css", "text/css"), ("a.js", "text/javascript"), ("a.json", "application/json"),
        ("a.txt", "text/plain"), ("a.csv", "text/csv"), ("a.xml", "application/xml"), ("a.bmp", "image/bmp"),
        ("a.ico", "image/vnd.microsoft.icon"), ("a.avif", "image/avif"), ("a.woff", "font/woff"), ("a.woff2", "font/woff2"),
        ("a.ttf", "font/ttf"), ("a.otf", "font/otf"),
    ] {
        // the extension wins over the content
        assert_eq!(read::media_type(Path::new(name), b"%PDF-1.7"), expected, "{name}");
    }
    let mut heic = b"\0\0\0\x18ftypheic".to_vec();
    heic.extend([0; 8]);
    let mut cut = "é".repeat(2048).into_bytes();
    cut.push(0xc3);
    for (bytes, expected) in [
        (&b"%PDF-1.7\n"[..], viewer::TYPE_PDF),
        (b"\x89PNG\r\n\x1a\n\0\0", viewer::TYPE_PNG),
        (b"\xff\xd8\xff\xe0", viewer::TYPE_JPEG),
        (b"GIF89a..", viewer::TYPE_GIF),
        (b"GIF87a..", viewer::TYPE_GIF),
        (b"RIFF\x10\0\0\0WEBPVP8 ", viewer::TYPE_WEBP),
        (b"II*\0....", viewer::TYPE_TIFF),
        (b"MM\0*....", viewer::TYPE_TIFF),
        (&heic[..], viewer::TYPE_HEIC),
        (b"\xef\xbb\xbf  <!DOCTYPE html><html>", viewer::TYPE_HTML),
        (b"<html lang=\"en\">", viewer::TYPE_HTML),
        (b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>", viewer::TYPE_SVG),
        (b"<?xml version=\"1.0\"?>\n<svg/>", viewer::TYPE_SVG),
        (b"<?xml version=\"1.0\"?>\n<note/>", "text/plain"),
        (b"just some text\n", "text/plain"),
        (&cut[..], "text/plain"),
        (b"text\0with a NUL", viewer::TYPE_UNKNOWN),
        (b"\xff\xfe\x00\x01", viewer::TYPE_UNKNOWN),
        (b"", viewer::TYPE_UNKNOWN),
    ] {
        assert_eq!(read::media_type(Path::new("README"), bytes), expected, "{:?}", String::from_utf8_lossy(bytes));
        assert_eq!(read::media_type(Path::new("a.unknown"), bytes), expected);
    }
}

#[test]
fn a_file_is_read_whole_or_the_state_says_why_not() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "# Design\n").unwrap();
    let reading = read::read(&file, &[]).unwrap();
    assert_eq!((reading.bytes.as_slice(), reading.media_type.as_str()), (&b"# Design\n"[..], "text/markdown"));
    assert_eq!(reading.sha256, "2c1f01e37a150fd02e10dd63ce8a268c168a68813b40f16f18c3430319073ce6");
    assert_eq!(reading.modified.len(), 25, "{}", reading.modified);
    assert!(read::signature(&file).is_some() && read::signature(&root.join("gone")).is_none());

    let missing = Failure { state: State::Missing, detail: Detail::default() };
    assert_eq!(read::read(&root.join("docs/gone.md"), &[]).unwrap_err(), missing);
    // a path through a file
    assert_eq!(read::read(&file.join("below.md"), &[]).unwrap_err(), missing);
    assert_eq!(read::read(&root.join("docs"), &[]).unwrap_err(), Failure::new(State::Error, "Is a directory"));

    let fifo = root.join("docs/fifo");
    let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
    // SAFETY: mkfifo on a NUL-terminated path
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert_eq!(read::read(&fifo, &[]).unwrap_err(), Failure::new(State::Error, "Not a regular file"));

    let big = root.join("docs/big.bin");
    std::fs::File::create(&big).unwrap().set_len(61_300_000).unwrap();
    let detail = Detail { message: "61.3 MB is over the 50 MiB cap".into(), size: Some(61_300_000), cap: Some(52_428_800), ..Detail::default() };
    assert_eq!(read::read(&big, &[]).unwrap_err(), Failure { state: State::TooLarge, detail });

    // the file's own permissions are an error, not the rules' refusal
    let locked = root.join("docs/locked.md");
    std::fs::write(&locked, "x").unwrap();
    std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    assert_eq!(read::read(&locked, &[]).unwrap_err(), Failure::new(State::Error, "Permission denied"));
}

#[test]
fn a_refusal_names_the_rule_that_decided_it() {
    microprotocol_util::freeze_microspace(Some("/"));
    let mut microspace_deny = rule("deny", "files-*", "/m/secret/");
    microspace_deny.source = "microspace".into();
    let chain = vec![
        rule("allow", "files-write", "/m/secret/"),
        microspace_deny,
        rule("deny", "files-read", "/m/notes.txt"),
        rule("allow", "files-read", "/m/"),
        rule("allow", "files-read", "/m2/").with_resolved("/real/m2"),
        SandboxRule::new("allow", "files-read").with_path("/unresolved/"),
        SandboxRule::new("deny", "*"),
    ];
    let decided = |path: &str| read::deciding_rule(&chain, path).map(|r| (r.action.as_str(), r.op.as_str(), r.path.as_deref()));
    assert_eq!(decided("/m/secret/key"), Some(("deny", "files-*", Some("/m/secret/"))));
    assert_eq!(decided("/m/secret"), Some(("deny", "files-*", Some("/m/secret/"))));
    // a sibling whose name starts the same isn't under the folder
    assert_eq!(decided("/m/secrets.txt"), Some(("allow", "files-read", Some("/m/"))));
    assert_eq!(decided("/m/notes.txt"), Some(("deny", "files-read", Some("/m/notes.txt"))));
    // a file rule covers the file, nothing below it
    assert_eq!(decided("/m/notes.txt/x"), Some(("allow", "files-read", Some("/m/"))));
    // a rule is matched where it resolved to, not as it was written
    assert_eq!(decided("/real/m2/a"), Some(("allow", "files-read", Some("/m2/"))));
    assert_eq!(decided("/m2/a"), Some(("deny", "*", None)));
    assert_eq!(decided("/unresolved/a"), Some(("deny", "*", None)));
    let whole = vec![rule("deny", "files-read", "/nope"), rule("allow", "files-read", "/").with_resolved("/"),
                     SandboxRule::new("deny", "files-read").with_path("*")];
    assert_eq!(read::deciding_rule(&whole, "/anything/at/all").unwrap().action, "allow");
    assert!(read::deciding_rule(&whole[..1], "/anything").is_none());
    assert_eq!(read::deciding_rule(&whole[2..], "/anything").unwrap().action, "deny");

    // a pattern rule decides only the paths its regex matches (within its scope, when it has one)
    let patterned = vec![
        SandboxRule::new("deny", "files-read").with_pattern(r"\.env$"),
        rule("deny", "files-read", "/m/keys/").with_pattern(r"\.pem$"),
        rule("allow", "files-read", "/m/"),
        SandboxRule::new("deny", "files-read").with_pattern("("),
    ];
    let decided = |path: &str| read::deciding_rule(&patterned, path).map(|r| (r.action.as_str(), r.pattern.as_deref()));
    assert_eq!(decided("/m/a/.env"), Some(("deny", Some(r"\.env$"))));
    assert_eq!(decided("/m/keys/a.pem"), Some(("deny", Some(r"\.pem$"))));
    assert_eq!(decided("/m/other/a.pem"), Some(("allow", None)));
    assert_eq!(decided("/elsewhere/a.pem"), None);
    assert!(read::rule_wording(&patterned[1]).starts_with("deny files-read /m/keys/ matching \\.pem$, in "));

    let global = microprotocol_sandbox::toolbox_config::global_config_file();
    assert_eq!(read::refused(Path::new("/m/secret/key"), &chain), Failure {
        state: State::Refused,
        detail: Detail { message: "the sandbox rules refuse this file".into(),
                         rule: "deny files-* /m/secret/, in the microspace's .microspace/config.toml".into(), ..Detail::default() },
    });
    assert_eq!(read::refused(Path::new("/m/notes.txt"), &chain).detail.rule, format!("deny files-read /m/notes.txt, in {}", global.display()));
    assert_eq!(read::refused(Path::new("/elsewhere"), &chain).detail.rule, format!("deny *, in {}", global.display()));
    assert_eq!(read::refused(Path::new("/m/a.md"), &chain), Failure::new(State::Refused, "the sandbox refuses this file"));
    assert_eq!(read::refused(Path::new("/m/a.md"), &[]), Failure::new(State::Refused, "no sandbox rule allows reading this file"));
}

// ---- the session

struct Viewer {
    up: Option<PipeWriter>,
    frames: Receiver<Event>,
    run: Option<JoinHandle<std::io::Result<()>>>,
}

impl Viewer {
    fn start(root: &Path, path: &str) -> Viewer {
        Viewer::with(Document::new(&root.to_string_lossy(), path, Vec::new(), None))
    }

    fn with(document: Document) -> Viewer {
        Viewer::custom(document, Duration::from_secs(30), |notify| Watcher::new(notify).ok())
    }

    /// the safety-net poll's interval and the watcher's making given
    fn custom(document: Document, safety_poll: Duration, make_watcher: impl FnOnce(Box<dyn Fn() + Send>) -> Option<Watcher> + Send + 'static) -> Viewer {
        let (up_reader, up) = std::io::pipe().unwrap();
        let (down_reader, down) = std::io::pipe().unwrap();
        let (sender, frames) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(down_reader).lines().map_while(Result::ok) {
                let _ = sender.send(serde_json::from_str::<Event>(&line).unwrap_or_else(|e| panic!("{e}: {line}")));
            }
        });
        let run = std::thread::spawn(move || session::run_with(document, BufReader::new(up_reader), down, safety_poll, make_watcher));
        Viewer { up: Some(up), frames, run: Some(run) }
    }

    fn next(&self) -> Event {
        self.frames.recv_timeout(Duration::from_secs(10)).expect("a frame within 10 s")
    }

    fn quiet(&self) {
        if let Ok(frame) = self.frames.recv_timeout(Duration::from_millis(400)) {
            panic!("an unexpected frame: {frame:?}");
        }
    }

    fn send(&mut self, frame: serde_json::Value) {
        writeln!(self.up.as_mut().unwrap(), "{frame}").unwrap();
    }

    fn state(&self) -> (State, Detail, String) {
        match self.next() {
            Event::State { state, detail, tag } => (state, detail, tag),
            other => panic!("expected a state, got {other:?}"),
        }
    }

    /// the next frame as a one-chunk content: (seq, data, tag)
    fn content(&self) -> (u64, String, String) {
        match self.next() {
            Event::Content { seq, data, chunk: 0, chunks: 1, tag, .. } => (seq, data, tag),
            other => panic!("expected a one-chunk content, got {other:?}"),
        }
    }

    /// close its input: it ends, with this result
    fn end(mut self) -> std::io::Result<()> {
        drop(self.up.take());
        self.run.take().unwrap().join().unwrap()
    }
}

fn ok() -> (State, Detail, String) {
    (State::Ok, Detail::default(), String::new())
}

fn b64(text: &str) -> String {
    read::base64(text.as_bytes())
}

#[test]
fn a_document_is_sent_and_sent_again_on_every_change() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "one\n").unwrap();
    let mut viewer = Viewer::start(&root, "docs/./a.md");
    assert_eq!(viewer.state(), ok());
    let modified = read::read(&file, &[]).unwrap().modified;
    assert_eq!(viewer.next(), Event::Content {
        seq: 1, path: "docs/a.md".into(), media_type: "text/markdown".into(), size: 4, sha256: read::sha256_hex(b"one\n"), modified,
        chunk: 0, chunks: 1, data: b64("one\n"), tag: String::new(),
    });
    // in place
    std::fs::write(&file, "two\n").unwrap();
    assert_eq!(viewer.content(), (2, b64("two\n"), String::new()));
    // swapped in
    std::fs::write(root.join("docs/a.md.tmp"), "three\n").unwrap();
    std::fs::rename(root.join("docs/a.md.tmp"), &file).unwrap();
    assert_eq!(viewer.content(), (3, b64("three\n"), String::new()));
    // rewritten with what it already held: nothing to send
    std::fs::write(&file, "three\n").unwrap();
    viewer.quiet();
    // an empty file is one chunk with no data
    std::fs::write(&file, "").unwrap();
    assert_eq!(viewer.content(), (4, String::new(), String::new()));
    // gone, asked about, and back
    std::fs::remove_file(&file).unwrap();
    assert_eq!(viewer.state(), (State::Missing, message("File removed"), String::new()));
    viewer.send(json!({"type": "viewer-refresh"}));
    assert_eq!(viewer.state(), (State::Missing, message("File removed"), String::new()));
    viewer.quiet();
    std::fs::write(&file, "five\n").unwrap();
    assert_eq!(viewer.state(), ok());
    assert_eq!(viewer.content(), (5, b64("five\n"), String::new()));
    // a refresh answers with the state and the same reading, tagged
    viewer.send(json!({"type": "viewer-refresh", "tag": "c2"}));
    assert_eq!(viewer.state(), (State::Ok, Detail::default(), "c2".into()));
    assert_eq!(viewer.content(), (5, b64("five\n"), "c2".into()));
    // a state that changes its detail is sent again
    std::fs::File::create(&file).unwrap().set_len(viewer::SIZE_CAP_BYTES + 1).unwrap();
    assert_eq!(viewer.state().0, State::TooLarge);
    std::fs::File::create(&file).unwrap().set_len(viewer::SIZE_CAP_BYTES + 2).unwrap();
    assert_eq!(viewer.state().1.size, Some(viewer::SIZE_CAP_BYTES + 2));
    // frames it doesn't know are refused, and it carries on
    viewer.send(json!({"type": "viewer-close"}));
    viewer.send(json!("not a frame"));
    writeln!(viewer.up.as_mut().unwrap()).unwrap();
    viewer.send(json!({"type": "viewer-refresh", "tag": "c3"}));
    assert_eq!(viewer.state().2, "c3");
    assert!(viewer.end().is_ok());
}

#[test]
fn a_healthy_watch_that_misses_a_change_is_caught_by_the_safety_poll() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "one\n").unwrap();
    // a watcher that never says anything changed
    let document = Document::new(&root.to_string_lossy(), "docs/a.md", Vec::new(), None);
    let viewer = Viewer::custom(document, Duration::from_millis(200), |_notify| Watcher::new(|| {}).ok());
    assert_eq!(viewer.state(), ok());
    assert_eq!(viewer.content(), (1, b64("one\n"), String::new()));
    std::fs::write(&file, "two\n").unwrap();
    assert_eq!(viewer.content(), (2, b64("two\n"), String::new()));
    assert!(viewer.end().is_ok());
}

#[test]
fn a_watcher_that_dies_leaves_the_viewer_polling() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "one\n").unwrap();
    let (handle_sender, handle) = mpsc::channel();
    let document = Document::new(&root.to_string_lossy(), "docs/a.md", Vec::new(), None);
    // the safety poll is long: only the 1 s poll of an uncovered watch can find the change
    let viewer = Viewer::custom(document, Duration::from_secs(600), move |notify| {
        let watcher = Watcher::new(notify).ok()?;
        handle_sender.send(Box::new(watcher.fault_handle()) as Box<dyn Fn() + Send>).unwrap();
        Some(watcher)
    });
    assert_eq!(viewer.state(), ok());
    assert_eq!(viewer.content(), (1, b64("one\n"), String::new()));
    let fault = handle.recv_timeout(Duration::from_secs(10)).unwrap();
    fault();
    viewer.quiet();
    std::fs::write(&file, "two\n").unwrap();
    assert_eq!(viewer.content(), (2, b64("two\n"), String::new()));
    assert!(viewer.end().is_ok());
}

#[test]
fn a_large_file_is_sent_in_chunks() {
    let (_dir, root) = microspace();
    let bytes: Vec<u8> = (0..viewer::CHUNK_BYTES * 2 + 5).map(|i| (i % 251) as u8).collect();
    std::fs::write(root.join("docs/big.png"), &bytes).unwrap();
    std::fs::write(root.join("docs/a.md"), "![big](big.png)\n").unwrap();
    let mut viewer = Viewer::start(&root, "docs/big.png");
    assert_eq!(viewer.state(), ok());
    let mut sizes = Vec::new();
    for expected in 0..3 {
        match viewer.next() {
            Event::Content { seq: 1, size, chunk, chunks: 3, data, media_type, .. } => {
                assert_eq!((size, chunk, media_type.as_str()), (bytes.len() as u64, expected, "image/png"));
                sizes.push(data.len());
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(sizes, vec![1_398_104, 1_398_104, 8]);
    // and so is a resource
    viewer.send(json!({"type": "viewer-resource-request", "id": "r1", "path": "big.png"}));
    for expected in 0..3 {
        match viewer.next() {
            Event::Resource { id, path, chunk, chunks: 3, .. } => assert_eq!((id.as_str(), path.as_str(), chunk), ("r1", "big.png", expected)),
            other => panic!("{other:?}"),
        }
    }
    assert!(viewer.end().is_ok());
}

#[test]
fn linked_files_are_served_from_inside_the_microspace_and_watched() {
    let (dir, root) = microspace();
    std::fs::write(root.join("docs/a.md"), "![c](images/c.svg)\n").unwrap();
    std::fs::write(root.join("docs/images/c.svg"), "<svg/>\n").unwrap();
    std::fs::write(root.join("logo.png"), "png").unwrap();
    std::fs::write(dir.path().join("beside.png"), "x").unwrap();
    let mut viewer = Viewer::start(&root, "docs/a.md");
    assert_eq!(viewer.state(), ok());
    assert_eq!(viewer.content().0, 1);
    let ask = |viewer: &mut Viewer, id: &str, path: &str, tag: &str| {
        viewer.send(json!({"type": "viewer-resource-request", "id": id, "path": path, "tag": tag}));
        viewer.next()
    };
    let served = |id: &str, path: &str, media_type: &str, data: &str, tag: &str| Event::Resource {
        id: id.into(), path: path.into(), media_type: media_type.into(), chunk: 0, chunks: 1, data: b64(data), tag: tag.into(),
    };
    let failed = |id: &str, reason: State, detail: Detail| Event::ResourceFailed { id: id.into(), reason, detail, tag: String::new() };
    assert_eq!(ask(&mut viewer, "r1", "images/c.svg", "c2"), served("r1", "images/c.svg", "image/svg+xml", "<svg/>\n", "c2"));
    assert_eq!(ask(&mut viewer, "r2", "../logo.png", ""), served("r2", "../logo.png", "image/png", "png", ""));
    assert_eq!(ask(&mut viewer, "r3", "../../beside.png", ""), failed("r3", State::Refused, message("outside the microspace")));
    assert_eq!(ask(&mut viewer, "r4", "/etc/hosts", ""), failed("r4", State::Refused, message("outside the microspace")));
    assert_eq!(ask(&mut viewer, "r5", "", ""), failed("r5", State::Refused, message("outside the microspace")));
    assert_eq!(ask(&mut viewer, "r6", "images/gone.png", ""), failed("r6", State::Missing, Detail::default()));
    assert_eq!(ask(&mut viewer, "r7", "images", ""), failed("r7", State::Error, message("Is a directory")));
    // asked for twice, watched once
    assert_eq!(ask(&mut viewer, "r8", "images/c.svg", ""), served("r8", "images/c.svg", "image/svg+xml", "<svg/>\n", ""));
    viewer.quiet();
    // a served file changes: the document again, under a new seq
    std::fs::write(root.join("docs/images/c.svg"), "<svg></svg>\n").unwrap();
    assert_eq!(viewer.content(), (2, b64("![c](images/c.svg)\n"), String::new()));
    // from there nothing is watched until it is asked for again
    std::fs::write(root.join("logo.png"), "png2").unwrap();
    viewer.quiet();
    assert_eq!(ask(&mut viewer, "r9", "../logo.png", ""), served("r9", "../logo.png", "image/png", "png2", ""));
    std::fs::remove_file(root.join("logo.png")).unwrap();
    assert_eq!(viewer.content().0, 3);
    assert!(viewer.end().is_ok());
}

#[test]
fn a_file_in_a_folder_that_is_not_there_is_found_when_it_appears() {
    let (_dir, root) = microspace();
    let viewer = Viewer::start(&root, "later/a.md");
    assert_eq!(viewer.state(), (State::Missing, message("No such file"), String::new()));
    // no folder to watch: it looks now and then
    std::fs::create_dir(root.join("later")).unwrap();
    std::fs::write(root.join("later/a.md"), "here\n").unwrap();
    assert_eq!(viewer.state(), ok());
    assert_eq!(viewer.content(), (1, b64("here\n"), String::new()));
    assert!(viewer.end().is_ok());
}

#[test]
fn a_failure_no_reading_can_change_is_the_state() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/a.md"), "one\n").unwrap();
    let text = root.to_string_lossy().into_owned();
    // the rules didn't load
    let mut viewer = Viewer::with(Document::new(&text, "docs/a.md", Vec::new(), Some("error: bad config".into())));
    assert_eq!(viewer.state(), (State::Error, message("error: bad config"), String::new()));
    std::fs::write(root.join("docs/a.md"), "two\n").unwrap();
    viewer.quiet();
    viewer.send(json!({"type": "viewer-refresh", "tag": "c1"}));
    assert_eq!(viewer.state(), (State::Error, message("error: bad config"), "c1".into()));
    assert!(viewer.end().is_ok());
    // the path leaves the microspace, or isn't relative
    for path in ["../a.md", "docs/../../a.md", "/etc/hosts", ""] {
        let viewer = Viewer::with(Document::new(&text, path, Vec::new(), None));
        assert_eq!(viewer.state(), (State::Refused, message("outside the microspace"), String::new()), "{path}");
        assert!(viewer.end().is_ok());
    }
}

#[test]
fn it_ends_when_nobody_reads_its_frames() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/a.md"), "one\n").unwrap();
    let document = Document::new(&root.to_string_lossy(), "docs/a.md", Vec::new(), None);
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let (_up_reader, _up) = std::io::pipe().unwrap();
    assert!(session::run(document, BufReader::new(_up_reader), writer).is_err());
}

#[test]
fn input_that_ends_while_a_change_settles_still_ends_it() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "one\n").unwrap();
    let mut viewer = Viewer::start(&root, "docs/a.md");
    assert_eq!(viewer.state(), ok());
    assert_eq!(viewer.content().0, 1);
    std::fs::write(&file, "two\n").unwrap();
    // a frame and the end, both inside the settling time: the change and the answer still go out
    viewer.send(json!({"type": "viewer-refresh", "tag": "c1"}));
    let frames = std::mem::replace(&mut viewer.frames, mpsc::channel().1);
    assert!(viewer.end().is_ok());
    let seen: Vec<Event> = frames.iter().collect();
    assert!(matches!(seen.last(), Some(Event::Content { seq: 2, tag, .. }) if tag == "c1"), "{seen:?}");
}

/// the audit log is read-only to the viewer whatever the chain says (it reads as the chain's read rules allow):
/// the write fence is the last rule
#[test]
fn the_viewer_profile_fences_the_audit_folder_last() {
    let chain = vec![rule("allow", "files-read", "/m/")];
    let profile = viewer_profile(&chain, &[]).unwrap();
    let fence = format!("(deny file-write* (subpath \"{}\"))", crate::session::audit_fence_dir().unwrap());
    assert_eq!(profile.matches(&fence).count(), 1, "{profile}");
    assert!(!profile.contains("(deny file-read* file-write*"), "the audit log is not fenced against reads: {profile}");
    // then FXMacroscope's anchor, never written; after every rule, and then only the folders above, each by its own entry
    let anchor = format!("(deny file-write* (subpath \"{}\"))", crate::session::anchor_fence_dir().unwrap());
    assert_eq!(profile.matches(&anchor).count(), 1, "{profile}");
    assert!(profile.find(&fence).unwrap() < profile.find(&anchor).unwrap(), "{profile}");
    let after: Vec<&str> = profile[profile.find(&anchor).unwrap() + anchor.len()..].lines().map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(';')).collect();
    assert!(!after.is_empty() && after.iter().all(|l| l.starts_with("(deny file-write* (literal \"") || l.starts_with("(deny file-write* (subpath \"")), "{profile}");
    let state = crate::session::audit_fence_dir().unwrap();
    let parent = std::path::Path::new(&state).parent().unwrap().to_string_lossy().into_owned();
    assert!(after.contains(&format!("(deny file-write* (literal \"{parent}\"))").as_str()), "{profile}");
    assert!(!profile.contains("{{"));
}

// ---- the chain it views under

fn args_in(root: &Path, rules: Option<&str>) -> Args {
    Args { path: "docs/a.md".into(), microspace: root.to_string_lossy().into_owned(), rules: rules.map(str::to_string), ..Args::default() }
}

#[test]
fn a_chain_given_wrong_or_not_at_all_is_the_error_reported_or_the_configs() {
    let (_dir, root) = microspace();
    let root_str = root.to_string_lossy().into_owned();
    let (rules, error) = chain(&args_in(&root, Some("not json")), &root_str);
    assert!(rules.is_empty() && error.is_some_and(|e| e.contains("--rules")));
    let (rules, error) = chain(&args_in(&root, Some("[]")), &root_str);
    assert!(rules.is_empty() && error.is_none());
    // none given: the microspace's config is read (a bare one gives a chain, or says why not)
    let (_rules, _error) = chain(&args_in(&root, None), &root_str);
    let argv = sandboxed_argv(&args_in(&root, Some("not json")), &root_str).unwrap();
    assert!(argv.iter().any(|a| a == "--load-error") && argv.iter().any(|a| a == "--sandboxed"), "{argv:?}");
}

#[test]
fn the_profile_flag_prints_the_profile_and_a_bad_command_line_is_refused() {
    let (_dir, root) = microspace();
    let _env = crate::builtins::test_env::set(&[]);
    let argv = strings(&["docs/a.md", "--microspace", &root.to_string_lossy(), "--rules", "[]", "--profile"]);
    assert_eq!(main(&argv), 0);
    assert_eq!(main(&strings(&["--microspace", "/m"])), 2);
}

/// a link declared by its path alone is fenced in the viewer's profile, after the chain; one with a target is not
#[test]
fn the_viewer_profile_fences_a_path_only_link_and_the_args_carry_the_links() {
    let json = r#"[{"path":"/zz/links/rules/"},{"path":"/zz/links/AGENTS.md","target":"/x/AGENTS.md"}]"#;
    let args = parse_args(&["a.md".to_string(), "--microspace".into(), "/m".into(), "--links".into(), json.into()]).unwrap();
    let profile = viewer_profile(&[], &crate::session::links_of(&args.links)).unwrap();
    assert!(profile.contains("(deny file-write* (literal \"/zz/links/rules\"))"), "{profile}");
    assert!(profile.contains("(deny file-write* (literal \"/zz/links\"))"), "{profile}");
    assert!(!profile.contains("AGENTS.md"), "{profile}");
    assert!(parse_args(&["a.md".to_string(), "--microspace".into(), "/m".into(), "--links".into(), "nope".into()]).is_err());
    let argv = sandboxed_argv(&args, "/m").unwrap();
    assert!(argv.windows(2).any(|w| w[0] == "--links" && w[1] == json), "{argv:?}");
}

#[test]
fn a_dying_watcher_logs_an_error_and_is_no_longer_alive() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let subscriber = microprotocol_log::subscriber(dir.path(), microprotocol_log::Options::new(microprotocol_log::Level::Info).agent("mito/engineer"));
    let woken = AtomicUsize::new(0);
    let dead = AtomicBool::new(false);
    tracing::subscriber::with_default(subscriber, || {
        super::watch::die(&dead, &|| { woken.fetch_add(1, Ordering::SeqCst); }, 9);
    });
    assert!(dead.load(Ordering::SeqCst));
    assert_eq!(woken.load(Ordering::SeqCst), 1);
    let log = std::fs::read_to_string(dir.path().join("current.log")).unwrap();
    assert!(log.contains("the file watcher stopped") && log.contains("errno 9"), "{log}");
}

#[test]
fn a_wiki_link_is_answered_by_its_path_ending_under_its_tag() {
    let (_dir, root) = microspace();
    std::fs::create_dir_all(root.join("x/y/z")).unwrap();
    std::fs::create_dir_all(root.join("x/y/w")).unwrap();
    std::fs::write(root.join("docs/a.md"), "[[AAA.md]]\n").unwrap();
    std::fs::write(root.join("x/y/z/AAA.md"), "z").unwrap();
    std::fs::write(root.join("x/y/w/AAA.md"), "w").unwrap();
    std::fs::write(root.join("x/only.md"), "o").unwrap();
    let mut viewer = Viewer::start(&root, "docs/a.md");
    assert_eq!(viewer.state(), ok());
    viewer.content();
    for (id, target, path, matches, tag) in [
        ("w1", "z/AAA.md", "x/y/z/AAA.md", vec![], "c1"),
        ("w2", "AAA.md", "", vec!["x/y/w/AAA.md", "x/y/z/AAA.md"], ""),
        ("w3", "only", "x/only.md", vec![], ""),
        ("w4", "nope.md", "", vec![], "c4"),
    ] {
        viewer.send(json!({"type": "viewer-link-request", "id": id, "target": target, "tag": tag}));
        assert_eq!(viewer.next(), Event::Link {
            id: id.into(), target: target.into(), path: path.into(), matches: matches.into_iter().map(String::from).collect(), tag: tag.into(),
        });
    }
    // a file made later is found at the next refresh
    std::fs::write(root.join("x/later.md"), "l").unwrap();
    viewer.send(json!({"type": "viewer-link-request", "id": "w5", "target": "later.md"}));
    assert!(matches!(viewer.next(), Event::Link { path, .. } if path.is_empty()));
    viewer.send(json!({"type": "viewer-refresh"}));
    viewer.state();
    viewer.content();
    viewer.send(json!({"type": "viewer-link-request", "id": "w6", "target": "later.md"}));
    assert!(matches!(viewer.next(), Event::Link { path, .. } if path == "x/later.md"));
    assert!(viewer.end().is_ok());
}
