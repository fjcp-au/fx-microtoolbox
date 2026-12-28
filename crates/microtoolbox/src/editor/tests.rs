//! The editor in process, outside any sandbox: the text, the edits, the
//! saves, the changes on disk and the merge. What only the kernel can show
//! (no network, no write but the file and its temporary file) is in
//! tests/open_file_editor.rs.

use std::io::{BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use microprotocol::editor::{apply_changes, Change, Detail, Event, Origin, Refusal, State};
use microprotocol_sandbox::policy::SandboxRule;
use serde_json::json;

use super::session::{self, Access, Document, Editor};
use super::text::{self, Format, NotText};
use super::*;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn rule(action: &str, op: &str, path: &str) -> SandboxRule {
    SandboxRule::new(action, op).with_path(path).with_resolved(path.trim_end_matches('/'))
}

fn microspace() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("space");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    (dir, root)
}

/// the microspace's AI may read and write all of it
fn writable(root: &Path) -> Vec<SandboxRule> {
    vec![rule("allow", "files-*", &format!("{}/", root.display()))]
}

/// frames written to a buffer the test can drain
#[derive(Clone, Default)]
struct Frames(Arc<Mutex<Vec<u8>>>);

impl Write for Frames {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Frames {
    /// the lines as written: a handoff isn't an `Event`
    fn lines(&self) -> Vec<String> {
        let bytes = std::mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8(bytes).unwrap().lines().map(String::from).collect()
    }

    fn take(&self) -> Vec<Event> {
        let bytes = std::mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8(bytes).unwrap().lines().map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"))).collect()
    }
}

fn open(root: &Path, path: &str, rules: Vec<SandboxRule>) -> (Editor<Frames>, Frames) {
    let frames = Frames::default();
    let mut editor = Editor::new(Document::new(&root.to_string_lossy(), path, rules, None), frames.clone(), None);
    editor.look().unwrap();
    (editor, frames)
}

fn state_of(event: &Event) -> (State, u64, u64) {
    match event {
        Event::State { state, rev, saved_rev, .. } => (*state, *rev, *saved_rev),
        other => panic!("expected a state, got {other:?}"),
    }
}

fn content_of(event: &Event) -> (u64, String) {
    match event {
        Event::Content { rev, data, chunk: 0, chunks: 1, .. } => (*rev, data.clone()),
        other => panic!("expected a one-chunk content, got {other:?}"),
    }
}

fn change(from: u64, to: u64, text: &str) -> Change {
    Change { from, to, text: text.into() }
}

fn edit(editor: &mut Editor<Frames>, base_rev: u64, changes: &[Change]) {
    editor.input(&json!({"type": "editor-edit", "base_rev": base_rev, "changes": changes, "tag": "e"}).to_string()).unwrap();
}

/// the time autosave is due, passed
fn later() -> Instant {
    Instant::now() + Duration::from_millis(microprotocol::editor::AUTOSAVE_DELAY_MS + 10)
}

// ---- the text

#[test]
fn a_files_line_ends_bom_and_final_newline_survive_a_round_trip() {
    for bytes in [&b"a\nb\n"[..], b"a\r\nb\r\n", b"a\r\nb", b"\xef\xbb\xbfa\r\nb\r\n", b"\xef\xbb\xbf", b"", b"mixed\r\nends\n", b"lone\rcr\n"] {
        let (text, format) = text::decode(bytes).unwrap();
        assert!(!text.starts_with('\u{feff}'));
        assert_eq!(text::encode(&text, format), bytes, "{:?}", String::from_utf8_lossy(bytes));
    }
    assert_eq!(text::decode(b"a\r\nb").unwrap(), ("a\nb".into(), Format { bom: false, crlf: true }));
    assert_eq!(text::decode(b"mixed\r\nends\n").unwrap(), ("mixed\r\nends\n".into(), Format::default()));
    assert_eq!(text::decode(b"\xef\xbb\xbfx").unwrap(), ("x".into(), Format { bom: true, crlf: false }));
    // an edit in the editor's LF comes out as the file's CRLF
    assert_eq!(text::encode("a\nb\nc\n", Format { bom: false, crlf: true }), b"a\r\nb\r\nc\r\n");
    assert_eq!(text::decode(b"\xff\xfeA\0"), Err(NotText::Encoding));
    assert_eq!(text::decode(b"a\0b"), Err(NotText::Binary));
}

#[test]
fn the_changes_between_two_texts_rebuild_the_new_one_line_by_line() {
    for (old, new) in [
        ("a\nb\nc\n", "a\nB\nc\n"),
        ("a\nb\nc\n", "a\nc\n"),
        ("a\nb\nc\n", "x\na\nb\nc\ny\n"),
        ("", "new\n"),
        ("gone\n", ""),
        ("no final newline", "no final newline\n"),
        ("é👋\nsame\nend", "é👋 more\nsame\nEND"),
        ("1\n2\n3\n4\n5\n", "1\nTWO\n3\n4\nFIVE\n"),
    ] {
        let changes = text::changes(old, new);
        assert_eq!(apply_changes(old, &changes).unwrap(), new, "{old:?} -> {new:?}: {changes:?}");
    }
    // what is unchanged keeps its place: two edits far apart are two changes
    assert_eq!(text::changes("1\n2\n3\n4\n5\n", "1\nTWO\n3\n4\nFIVE\n"),
               vec![change(2, 4, "TWO\n"), change(10, 12, "FIVE\n")]);
    assert!(text::changes("same\n", "same\n").is_empty());
}

#[test]
fn a_merges_differences_are_whole_lines_in_utf16() {
    let yours = "# Notes\nHello, wörld 👋\nshared\nmine\n";
    let disk = "# Notes\nHello, world\nshared\n";
    let differences = text::differences(yours, disk);
    let spans: Vec<((u64, u64), (u64, u64))> = differences.iter().map(|d| ((d.yours.from, d.yours.to), (d.disk.from, d.disk.to))).collect();
    // "Hello, wörld 👋\n" is 16 UTF-16 units (the emoji is 2); the disk has no "mine" line: an empty span
    assert_eq!(spans, vec![((8, 24), (8, 21)), ((31, 36), (28, 28))]);
    assert!(text::differences("a\n", "a\n").is_empty());
}

#[test]
fn a_media_type_goes_by_the_extension() {
    for (name, expected) in [("a.md", "text/markdown"), ("a.rs", "text/x-rust"), ("a.SWIFT", "text/x-swift"), ("a.py", "text/x-python"),
                             ("a.toml", "application/toml"), ("a.yml", "application/yaml"), ("a.sh", "text/x-shellscript"),
                             ("Makefile", "text/plain"), ("a.json", "application/json")] {
        assert_eq!(text::media_type(Path::new(name)), expected, "{name}");
    }
}

// ---- the command line, the rules and the profile

#[test]
fn the_parameters_are_parsed_and_checked() {
    let args = parse_args(&strings(&["docs/a.md", "--microspace", "/m", "--rules", "[]", "--sandboxed", "--load-error", "no", "--profile"])).unwrap();
    assert_eq!(args, Args { path: "docs/a.md".into(), microspace: "/m".into(), rules: Some("[]".into()), sandboxed: true,
                            load_error: Some("no".into()), profile: true, temp_id: None, resume: false, links: None });
    let args = parse_args(&strings(&["docs/a.md", "--microspace", "/m", "--temp-id", "42", "--resume"])).unwrap();
    assert_eq!((args.temp_id, args.resume), (Some(42), true));
    for (argv, expected) in [
        (strings(&[]), "needs the file's path"),
        (strings(&["a.md"]), "needs --microspace"),
        (strings(&["a.md", "--microspace"]), "missing value for --microspace"),
        (strings(&["a.md", "--microspace", "/m", "--shell", "sh"]), "unexpected open-file-editor parameter '--shell'"),
        (strings(&["a.md", "--microspace", "/m", "--temp-id", "x"]), "--temp-id needs a number"),
    ] {
        let e = parse_args(&argv).unwrap_err();
        assert!(e.contains(expected), "{argv:?}: {e}");
    }
    assert_eq!(main(&strings(&["a.md"])), 2);
}

#[test]
fn it_may_write_the_file_and_its_temporary_file_only_as_the_chain_allows() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "x\n").unwrap();
    let temp = session::temp_path(&file, std::process::id());
    assert!(session::temp_path(&file, 42).ends_with(".a.md.42.fx-editor.tmp"));
    assert_eq!(temp.parent(), file.parent());
    assert!(temp.file_name().unwrap().to_string_lossy().starts_with(".a.md."));

    let access = Access::new(&file, &writable(&root));
    assert_eq!((access.target.clone(), access.temp.clone(), access.writable.clone()), (file.clone(), Some(temp.clone()), Ok(())));
    let profile = editor_profile(&writable(&root), &access.writes(), &[]).unwrap();
    assert!(profile.contains(&format!("(allow file-write* (literal \"{}\"))", file.display())), "{profile}");
    assert!(profile.contains(&format!("(allow file-write* (literal \"{}\"))", temp.display())), "{profile}");
    assert!(!profile.contains("{{") && !profile.contains("(allow network"), "{profile}");
    // the chain's own write allows are not compiled: only the editor's two paths
    assert_eq!(profile.matches("(allow file-write*").count(), 2, "{profile}");

    // the file alone may be written: the save is in place
    let only_file = vec![rule("allow", "files-*", &file.to_string_lossy()), rule("allow", "files-read", &format!("{}/", root.display()))];
    let access = Access::new(&file, &only_file);
    assert_eq!((access.temp.clone(), access.writable.is_ok()), (None, true));
    assert_eq!(access.writes(), vec![file.as_path()]);

    // read only, naming the rule
    let mut deny = rule("deny", "files-write", &format!("{}/docs/", root.display()));
    deny.source = "microspace".into();
    let access = Access::new(&file, &[deny, writable(&root).remove(0)]);
    let detail = access.writable.clone().unwrap_err();
    assert_eq!(detail.message, "the sandbox rules don't let this microspace write it");
    assert!(detail.rule.starts_with(&format!("deny files-write {}/docs/, in ", root.display())), "{}", detail.rule);
    assert!(access.writes().is_empty());
    let none = Access::new(&file, &[rule("allow", "files-read", &format!("{}/", root.display()))]);
    assert_eq!(none.writable.unwrap_err().message, "no sandbox rule lets this microspace write it");

    // a symlink is followed: a save replaces the file it leads to, never the link
    std::os::unix::fs::symlink(&file, root.join("link.md")).unwrap();
    assert_eq!(Access::new(&root.join("link.md"), &writable(&root)).target, file);
}

// ---- opening

#[test]
fn opening_sends_the_state_then_the_text() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/a.md"), "# Notes\r\nHello\r\n").unwrap();
    let (_editor, frames) = open(&root, "docs/a.md", writable(&root));
    let events = frames.take();
    assert_eq!(state_of(&events[0]), (State::Ok, 1, 1));
    let Event::Content { rev, path, media_type, length, size, sha256, modified, data, .. } = &events[1] else { panic!("{events:?}") };
    assert_eq!((*rev, path.as_str(), media_type.as_str(), *length, *size), (1, "docs/a.md", "text/markdown", 14, 16));
    assert_eq!(data, "# Notes\nHello\n");
    assert_eq!(sha256.len(), 64);
    assert!(!modified.is_empty());
    assert_eq!(events.len(), 2);
}

#[test]
fn what_cant_be_edited_says_why_and_holds_no_text() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/bin.dat"), b"\xff\xfe\x00\x01").unwrap();
    std::fs::write(root.join("docs/big.txt"), vec![b'a'; microprotocol::editor::SIZE_CAP_BYTES as usize + 1]).unwrap();
    for (path, expected) in [("docs/bin.dat", State::NotText), ("docs/big.txt", State::TooLarge), ("docs/none.md", State::Missing),
                             ("../outside.md", State::Refused)] {
        let (mut editor, frames) = open(&root, path, writable(&root));
        let events = frames.take();
        assert_eq!(events.len(), 1, "{path}: {events:?}");
        assert_eq!(state_of(&events[0]), (expected, 0, 0), "{path}");
        edit(&mut editor, 0, &[change(0, 0, "x")]);
        assert!(matches!(frames.take()[..], [Event::EditRefused { reason: Refusal::NotEditable, .. }]), "{path}");
    }
    let (_editor, frames) = open(&root, "docs/big.txt", writable(&root));
    let Event::State { detail: Detail { size, cap, message, .. }, .. } = &frames.take()[0] else { panic!() };
    assert_eq!((*size, *cap), (Some(microprotocol::editor::SIZE_CAP_BYTES + 1), Some(microprotocol::editor::SIZE_CAP_BYTES)));
    assert!(message.contains("5 MiB"), "{message}");
}

#[test]
fn a_read_only_file_is_shown_and_takes_no_edits() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "x\n").unwrap();
    let rules = vec![rule("deny", "files-write", &format!("{}/docs/", root.display())), writable(&root).remove(0)];
    let (mut editor, frames) = open(&root, "docs/a.md", rules);
    let events = frames.take();
    let Event::State { state: State::ReadOnly, detail, rev: 1, .. } = &events[0] else { panic!("{events:?}") };
    assert!(detail.rule.starts_with("deny files-write "), "{detail:?}");
    assert_eq!(content_of(&events[1]), (1, "x\n".into()));
    edit(&mut editor, 1, &[change(0, 0, "y")]);
    assert!(matches!(frames.take()[..], [Event::EditRefused { reason: Refusal::NotEditable, rev: 1, .. }]));
    // a save is still answered, with nothing written
    editor.input(r#"{"type":"editor-save","tag":"s"}"#).unwrap();
    assert!(matches!(&frames.take()[..], [Event::Saved { rev: 1, tag, .. }] if tag == "s"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "x\n");
}

// ---- edits and saves

#[test]
fn edits_apply_in_order_and_a_stale_or_bad_one_is_refused() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/a.md"), "Hello, world").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    // each change against the text the one before left: the comma is at 7 after "# "
    let step = [change(0, 0, "# "), change(7, 8, ""), change(2, 2, "👋 ")];
    edit(&mut editor, 1, &step);
    let events = frames.take();
    assert!(matches!(&events[..], [Event::Changes { rev: 2, base_rev: 1, origin: Origin::Writer, changes }] if changes == &step), "{events:?}");
    // the writer's next step, against the revision it expects
    edit(&mut editor, 2, &[change(0, 0, ">")]);
    assert!(matches!(frames.take()[..], [Event::Changes { rev: 3, base_rev: 2, .. }]));
    edit(&mut editor, 2, &[change(0, 0, "late")]);
    assert!(matches!(&frames.take()[..], [Event::EditRefused { reason: Refusal::Stale, base_rev: 2, rev: 3, tag }] if tag == "e"));
    edit(&mut editor, 3, &[change(0, 99, "")]);
    assert!(matches!(frames.take()[..], [Event::EditRefused { reason: Refusal::Invalid, rev: 3, .. }]));
    edit(&mut editor, 3, &[change(4, 5, "")]); // inside the emoji
    assert!(matches!(frames.take()[..], [Event::EditRefused { reason: Refusal::Invalid, .. }]));
    editor.input(r#"{"type":"editor-refresh","tag":"r"}"#).unwrap();
    let events = frames.take();
    assert_eq!(state_of(&events[0]), (State::Ok, 3, 1));
    assert_eq!(content_of(&events[1]), (3, "># 👋 Hello world".into()));
}

#[test]
fn autosave_waits_a_second_after_the_last_edit_and_keeps_the_files_shape() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "\u{feff}one\r\ntwo\r\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    let typed = Instant::now();
    edit(&mut editor, 1, &[change(4, 7, "TWO")]);
    let due = editor.due().unwrap();
    assert!(due >= typed + Duration::from_millis(1000) && due <= Instant::now() + Duration::from_millis(1000));
    // not yet
    editor.tick(Instant::now()).unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), "\u{feff}one\r\ntwo\r\n".as_bytes());
    // another edit restarts the wait
    edit(&mut editor, 2, &[change(7, 7, "!")]);
    assert!(editor.due().unwrap() >= due);
    frames.take();
    editor.tick(later()).unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), "\u{feff}one\r\nTWO!\r\n".as_bytes());
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o640);
    let events = frames.take();
    let Event::Saved { rev: 3, sha256, tag, .. } = &events[0] else { panic!("{events:?}") };
    assert_eq!((sha256.as_str(), tag.as_str()), (crate::viewer::read::sha256_hex("\u{feff}one\r\nTWO!\r\n".as_bytes()).as_str(), ""));
    assert_eq!(events.len(), 1);
    assert!(editor.due().is_none());
    // atomic: no temporary file left beside it
    assert_eq!(std::fs::read_dir(root.join("docs")).unwrap().count(), 1);
    // its own save is no change from elsewhere
    editor.look().unwrap();
    assert!(frames.take().is_empty());
}

#[test]
fn a_save_is_always_answered() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    // nothing waiting: the current revision again
    editor.input(r#"{"type":"editor-save","tag":"s1"}"#).unwrap();
    assert!(matches!(&frames.take()[..], [Event::Saved { rev: 1, tag, .. }] if tag == "s1"));
    edit(&mut editor, 1, &[change(1, 1, "b")]);
    frames.take();
    editor.input(r#"{"type":"editor-save","tag":"s2"}"#).unwrap();
    assert!(matches!(&frames.take()[..], [Event::Saved { rev: 2, tag, .. }] if tag == "s2"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "ab");
    assert!(editor.due().is_none(), "a save ends the wait");
}

#[test]
fn a_failed_save_keeps_the_edits_and_tries_again_on_the_next_edit() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a").unwrap();
    // in place (no temporary file allowed), and the file made unwritable
    let rules = vec![rule("allow", "files-*", &file.to_string_lossy()), rule("allow", "files-read", &format!("{}/", root.display()))];
    let (mut editor, frames) = open(&root, "docs/a.md", rules);
    frames.take();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
    edit(&mut editor, 1, &[change(1, 1, "b")]);
    editor.input(r#"{"type":"editor-save","tag":"s"}"#).unwrap();
    let events = frames.take();
    let Event::State { state: State::SaveFailed, detail, rev: 2, saved_rev: 1, tag } = &events[1] else { panic!("{events:?}") };
    assert_eq!(tag, "s");
    assert!(detail.message.starts_with("Couldn't save: "), "{detail:?}");
    // the edits are kept, and still taken
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    edit(&mut editor, 2, &[change(2, 2, "c")]);
    editor.tick(later()).unwrap();
    let events = frames.take();
    assert!(matches!(events[1], Event::Saved { rev: 3, .. }), "{events:?}");
    assert_eq!(state_of(&events[2]), (State::Ok, 3, 3));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "abc");
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o644);
}

#[test]
fn the_end_of_input_saves_what_waits() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a").unwrap();
    let (mut editor, _frames) = open(&root, "docs/a.md", writable(&root));
    edit(&mut editor, 1, &[change(1, 1, "b")]);
    editor.finish().unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "ab");
}

// ---- changes from elsewhere

#[test]
fn a_change_on_disk_with_nothing_waiting_comes_in_as_edits() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "one\ntwo\nthree\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    std::fs::write(&file, "one\nTWO\nthree\nfour\n").unwrap();
    editor.look().unwrap();
    let events = frames.take();
    let Event::Changes { rev: 2, base_rev: 1, origin: Origin::Disk, changes } = &events[0] else { panic!("{events:?}") };
    assert_eq!(apply_changes("one\ntwo\nthree\n", changes).unwrap(), "one\nTWO\nthree\nfour\n");
    assert!(matches!(&events[1], Event::Saved { rev: 2, sha256, .. } if *sha256 == crate::viewer::read::sha256_hex(b"one\nTWO\nthree\nfour\n")));
    assert_eq!(events.len(), 2);
    // the writer's next edit is against the new revision
    edit(&mut editor, 2, &[change(0, 0, "0\n")]);
    assert!(matches!(frames.take()[..], [Event::Changes { rev: 3, .. }]));
}

#[test]
fn a_change_on_disk_while_edits_wait_is_a_merge() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "# Notes\nHello, world\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    edit(&mut editor, 1, &[change(2, 7, "My notes")]);
    frames.take();
    std::fs::write(&file, "# Notes\nHello, world\nAgent line.\n").unwrap();
    editor.look().unwrap();
    let events = frames.take();
    assert_eq!(state_of(&events[0]), (State::Merging, 2, 1));
    let Event::Merge { yours_rev: 2, sha256, length, differences, data, chunk: 0, chunks: 1, .. } = &events[1] else { panic!("{events:?}") };
    assert_eq!((data.as_str(), *length), ("# Notes\nHello, world\nAgent line.\n", 33));
    assert_eq!(differences.len(), 2);
    let sha = sha256.clone();
    // autosave pauses, and edits wait
    assert!(editor.due().is_none());
    edit(&mut editor, 2, &[change(0, 0, "x")]);
    assert!(matches!(frames.take()[..], [Event::EditRefused { reason: Refusal::NotEditable, .. }]));
    // a save's answer is the state
    editor.input(r#"{"type":"editor-save","tag":"h"}"#).unwrap();
    assert!(matches!(&frames.take()[..], [Event::State { state: State::Merging, tag, .. }] if tag == "h"));
    // a refresh sends the merge again
    editor.input(r#"{"type":"editor-refresh"}"#).unwrap();
    let events = frames.take();
    assert!(matches!(events[..], [Event::State { state: State::Merging, .. }, Event::Content { rev: 2, .. }, Event::Merge { .. },
                                   Event::Refreshed { rev: 2, .. }]), "{events:?}");
    // a resolve of another merge is dropped
    editor.input(&json!({"type": "editor-resolve", "sha256": "old", "data": "nope"}).to_string()).unwrap();
    assert!(frames.take().is_empty());
    // the merged text, in two chunks
    let merged = "# My notes\nHello, world\nAgent line.\n";
    editor.input(&json!({"type": "editor-resolve", "sha256": sha, "chunks": 2, "data": &merged[..12]}).to_string()).unwrap();
    assert!(frames.take().is_empty());
    editor.input(&json!({"type": "editor-resolve", "sha256": sha, "chunk": 1, "chunks": 2, "data": &merged[12..]}).to_string()).unwrap();
    let events = frames.take();
    assert_eq!(content_of(&events[0]), (3, merged.into()));
    assert!(matches!(events[1], Event::Saved { rev: 3, .. }), "{events:?}");
    assert_eq!(state_of(&events[2]), (State::Ok, 3, 3));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), merged);
}

#[test]
fn a_change_to_the_editors_own_text_needs_no_merge() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    edit(&mut editor, 1, &[change(2, 2, "b\n")]);
    frames.take();
    std::fs::write(&file, "a\nb\n").unwrap();
    editor.look().unwrap();
    assert!(matches!(frames.take()[..], [Event::Saved { rev: 2, .. }]));
    assert!(editor.due().is_none());
}

#[test]
fn a_removed_file_is_missing_until_it_returns_or_is_saved_again() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    std::fs::remove_file(&file).unwrap();
    editor.look().unwrap();
    let events = frames.take();
    let Event::State { state: State::Missing, detail, rev: 1, .. } = &events[0] else { panic!("{events:?}") };
    assert_eq!(detail.message, "File removed");
    // it comes back: taken in as edits, and ok again
    std::fs::write(&file, "b\n").unwrap();
    editor.look().unwrap();
    let events = frames.take();
    assert!(matches!(events[..], [Event::Changes { rev: 2, origin: Origin::Disk, .. }, Event::Saved { rev: 2, .. }, Event::State { state: State::Ok, .. }]),
            "{events:?}");
    // removed again, with an edit: autosave doesn't bring it back, Save Again does
    std::fs::remove_file(&file).unwrap();
    editor.look().unwrap();
    edit(&mut editor, 2, &[change(0, 0, "x")]);
    editor.tick(later()).unwrap();
    assert!(!file.exists());
    frames.take();
    editor.input(r#"{"type":"editor-save","tag":"again"}"#).unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "xb\n");
    let events = frames.take();
    assert!(matches!(&events[..], [Event::Saved { rev: 3, tag, .. }, Event::State { state: State::Ok, .. }] if tag == "again"), "{events:?}");
}

/// a save with `if_present` checks the disk itself, so a removal the watch hasn't seen yet
/// still stops it: nothing is written, the text and revision are kept, the answer is `missing`
#[test]
fn a_save_if_present_never_recreates_a_removed_file() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    edit(&mut editor, 1, &[change(0, 0, "x")]);
    frames.take();
    // removed, and not looked at: the editor still thinks the file is there
    std::fs::remove_file(&file).unwrap();
    editor.input(r#"{"type":"editor-save","tag":"h1","if_present":true}"#).unwrap();
    assert!(!file.exists());
    let events = frames.take();
    assert!(matches!(&events[..], [Event::State { state: State::Missing, rev: 2, saved_rev: 1, tag, .. }] if tag == "h1"), "{events:?}");
    // asked again: the same answer, still nothing written
    editor.input(r#"{"type":"editor-save","tag":"h2","if_present":true}"#).unwrap();
    assert!(!file.exists());
    let events = frames.take();
    assert!(matches!(&events[..], [Event::State { state: State::Missing, tag, .. }] if tag == "h2"), "{events:?}");
    // without it (or false) the save puts the file back: Save Again
    editor.input(r#"{"type":"editor-save","tag":"again","if_present":false}"#).unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "xa\n");
    let events = frames.take();
    assert!(matches!(&events[..], [Event::Saved { rev: 2, tag, .. }, Event::State { state: State::Ok, .. }] if tag == "again"), "{events:?}");
}

#[test]
fn a_save_if_present_with_nothing_waiting_still_answers_missing_for_a_removed_file() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    std::fs::remove_file(&file).unwrap();
    editor.input(r#"{"type":"editor-save","tag":"h1","if_present":true}"#).unwrap();
    assert!(!file.exists());
    let events = frames.take();
    assert!(matches!(&events[..], [Event::State { state: State::Missing, rev: 1, saved_rev: 1, tag, .. }] if tag == "h1"), "{events:?}");
    // present, the same save is as ever: the current revision
    std::fs::write(&file, "a\n").unwrap();
    editor.look().unwrap();
    frames.take();
    editor.input(r#"{"type":"editor-save","tag":"h2","if_present":true}"#).unwrap();
    let events = frames.take();
    assert!(matches!(&events[..], [Event::Saved { rev: 1, tag, .. }] if tag == "h2"), "{events:?}");
}

/// the process's own save at the end of its input behaves as `if_present`, and so does autosave
#[test]
fn the_end_of_input_and_autosave_never_recreate_a_removed_file() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    edit(&mut editor, 1, &[change(0, 0, "x")]);
    std::fs::remove_file(&file).unwrap();
    editor.finish().unwrap();
    assert!(!file.exists());
    // autosave, too, when the watch hasn't seen the removal
    std::fs::write(&file, "a\n").unwrap();
    let (mut editor, _frames) = open(&root, "docs/a.md", writable(&root));
    edit(&mut editor, 1, &[change(0, 0, "y")]);
    std::fs::remove_file(&file).unwrap();
    editor.tick(later()).unwrap();
    assert!(!file.exists());
}

#[test]
fn a_file_missing_at_opening_is_taken_in_when_it_appears() {
    let (_dir, root) = microspace();
    let (mut editor, frames) = open(&root, "docs/new.md", writable(&root));
    let events = frames.take();
    let Event::State { state: State::Missing, detail, rev: 0, .. } = &events[0] else { panic!("{events:?}") };
    assert_eq!(detail.message, "No such file");
    std::fs::write(root.join("docs/new.md"), "hi\n").unwrap();
    editor.look().unwrap();
    let events = frames.take();
    assert_eq!(state_of(&events[0]), (State::Ok, 1, 1));
    assert_eq!(content_of(&events[1]), (1, "hi\n".into()));
}

#[test]
fn the_harnesss_own_frames_and_strangers_are_refused() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/a.md"), "a").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    for line in [r#"{"type":"editor-take-over"}"#, r#"{"type":"bogus"}"#, "not json", "", r#"{"type":"editor-resolve","sha256":"x","data":""}"#] {
        editor.input(line).unwrap();
    }
    assert!(frames.take().is_empty());
}

// ---- the whole loop, with a real watcher

#[test]
fn the_loop_autosaves_watches_and_ends_with_its_input() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a\n").unwrap();
    let (reader, mut writer) = std::io::pipe().unwrap();
    let frames = Frames::default();
    let out = frames.clone();
    let document = Document::new(&root.to_string_lossy(), "docs/a.md", writable(&root), None);
    let thread = std::thread::spawn(move || session::run(document, None, BufReader::new(reader), out));
    let seen = Mutex::new(Vec::new());
    let wait_for = |what: &str, done: &dyn Fn(&Event) -> bool| {
        let start = Instant::now();
        loop {
            let mut all = seen.lock().unwrap();
            all.extend(frames.take());
            if all.iter().any(done) {
                return;
            }
            drop(all);
            assert!(start.elapsed() < Duration::from_secs(10), "{what}: {:?}", seen.lock().unwrap());
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait_for("the content", &|e| matches!(e, Event::Content { .. }));
    let typed = Instant::now();
    writeln!(writer, "{}", json!({"type": "editor-edit", "base_rev": 1, "changes": [change(0, 0, "b")]})).unwrap();
    wait_for("the autosave", &|e| matches!(e, Event::Saved { rev: 2, .. }));
    let waited = typed.elapsed();
    assert!(waited >= Duration::from_millis(1000) && waited < Duration::from_millis(3000), "{waited:?}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "ba\n");
    // a change from elsewhere, seen by the watch
    std::fs::write(&file, "ba\nagent\n").unwrap();
    wait_for("the disk's change", &|e| matches!(e, Event::Changes { origin: Origin::Disk, .. }));
    // an edit, then the input ends before autosave: saved on the way out
    writeln!(writer, "{}", json!({"type": "editor-edit", "base_rev": 3, "changes": [change(0, 0, "!")]})).unwrap();
    drop(writer);
    thread.join().unwrap().unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "!ba\nagent\n");
}

// ---- the file's conversation: its edits and the selection

fn conversation_edit(editor: &mut Editor<Frames>, base_rev: u64, changes: &[Change], tag: &str) {
    editor.input(&json!({"type": "editor-edit", "base_rev": base_rev, "changes": changes, "origin": "conversation", "tag": tag})
        .to_string()).unwrap();
}

fn select(editor: &mut Editor<Frames>, rev: u64, from: u64, to: u64, origin: Option<&str>, tag: &str) {
    let mut frame = json!({"type": "editor-selection", "rev": rev, "selection": {"from": from, "to": to}, "tag": tag});
    if let Some(origin) = origin {
        frame["origin"] = json!(origin);
    }
    editor.input(&frame.to_string()).unwrap();
}

fn selection_of(event: &Event) -> (u64, u64, u64, Origin, String) {
    match event {
        Event::Selection { rev, selection, origin, tag } => (*rev, selection.from, selection.to, *origin, tag.clone()),
        other => panic!("expected a selection, got {other:?}"),
    }
}

#[test]
fn a_conversations_edit_lands_with_its_origin_while_the_writer_writes() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "Hello, world\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    // the human, the writer, types; the conversation's edit comes after his, against the latest revision
    edit(&mut editor, 1, &[change(0, 0, "# ")]);
    conversation_edit(&mut editor, 2, &[change(9, 14, "everyone")], "f2");
    let events = frames.take();
    assert!(matches!(&events[0], Event::Changes { rev: 2, origin: Origin::Writer, .. }), "{events:?}");
    let Event::Changes { rev: 3, base_rev: 2, changes, origin: Origin::Conversation } = &events[1] else { panic!("{events:?}") };
    assert_eq!(changes, &vec![change(9, 14, "everyone")]);
    // one against the revision the human has moved past is refused as stale, its tag kept: read again, retry
    edit(&mut editor, 3, &[change(0, 0, "!")]);
    conversation_edit(&mut editor, 3, &[change(0, 0, "?")], "f3");
    let events = frames.take();
    assert!(matches!(&events[1], Event::EditRefused { reason: Refusal::Stale, base_rev: 3, rev: 4, tag } if tag == "f3"), "{events:?}");
    // a front end's claim of another origin is the writer's (the harness strips it anyway)
    editor.input(&json!({"type": "editor-edit", "base_rev": 4, "changes": [change(0, 0, "x")], "origin": "disk"}).to_string()).unwrap();
    assert!(matches!(frames.take()[..], [Event::Changes { rev: 5, origin: Origin::Writer, .. }]));
    // saved as any edit is: the conversation's edits are in the file
    editor.tick(later()).unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "x!# Hello, everyone\n");
    // a read-only file takes no edit of the conversation's either
    let rules = vec![rule("deny", "files-write", &format!("{}/docs/", root.display())), writable(&root).remove(0)];
    let (mut editor, frames) = open(&root, "docs/a.md", rules);
    frames.take();
    conversation_edit(&mut editor, 1, &[change(0, 0, "x")], "f4");
    assert!(matches!(frames.take()[..], [Event::EditRefused { reason: Refusal::NotEditable, .. }]));
}

#[test]
fn the_selection_is_kept_mapped_through_every_edit_and_sent_last_on_a_refresh() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "Hello, world\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    // no selection yet: a refresh ends with the content, then its end
    editor.input(r#"{"type":"editor-refresh","tag":"r0"}"#).unwrap();
    assert!(matches!(answer(frames.take(), 1, "r0"), Event::Content { .. }));
    // the human selects "world"; every watcher is told
    select(&mut editor, 1, 7, 12, None, "");
    assert_eq!(selection_of(&frames.take()[0]), (1, 7, 12, Origin::Writer, String::new()));
    // the conversation's edit before it moves it on
    conversation_edit(&mut editor, 1, &[change(0, 0, "Oh, ")], "f1");
    frames.take();
    editor.input(r#"{"type":"editor-refresh","tag":"r1"}"#).unwrap();
    assert_eq!(selection_of(&answer(frames.take(), 2, "r1")), (2, 11, 16, Origin::Writer, "r1".into()));
    // the conversation shows the human a place, in the revision it read (1): mapped to the latest
    select(&mut editor, 1, 7, 12, Some("conversation"), "f2");
    assert_eq!(selection_of(&frames.take()[0]), (2, 11, 16, Origin::Conversation, "f2".into()));
    // a change on disk moves it too (saved first: nothing waits, so no merge)
    editor.save("s").unwrap();
    std::fs::write(&file, "New line\nOh, Hello, world\n").unwrap();
    editor.look().unwrap();
    frames.take();
    editor.input(r#"{"type":"editor-refresh","tag":"r2"}"#).unwrap();
    assert_eq!(selection_of(&answer(frames.take(), 3, "r2")), (3, 20, 25, Origin::Conversation, "r2".into()));
    // one for a revision ahead, too far behind, outside the text, or backwards is dropped
    for (rev, from, to) in [(9, 0, 1), (0, 0, 1), (3, 0, 999), (3, 5, 2)] {
        select(&mut editor, rev, from, to, None, "x");
        assert!(frames.take().is_empty(), "{rev} {from} {to}");
    }
    // the selection held is unchanged by them
    editor.input(r#"{"type":"editor-refresh","tag":"r3"}"#).unwrap();
    assert_eq!(selection_of(&answer(frames.take(), 3, "r3")), (3, 20, 25, Origin::Conversation, "r3".into()));
}

/// a refresh's answer ends with `editor-refreshed`, its revision and tag:
/// the frame before that end
fn answer(mut events: Vec<Event>, rev: u64, tag: &str) -> Event {
    assert_eq!(events.pop(), Some(Event::Refreshed { rev, tag: tag.into() }), "{events:?}");
    events.pop().unwrap()
}

#[test]
fn a_refresh_ends_with_refreshed_after_a_waiting_merge_and_without_a_text() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "one\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    // edits wait, the file changes on disk: a merge is offered, and a refresh sends it, then its end
    edit(&mut editor, 1, &[change(0, 0, "zero\n")]);
    std::fs::write(&file, "one\ntwo\n").unwrap();
    editor.look().unwrap();
    frames.take();
    editor.input(r#"{"type":"editor-refresh","tag":"m"}"#).unwrap();
    let events = frames.take();
    assert!(events.iter().any(|e| matches!(e, Event::Merge { .. })), "{events:?}");
    assert!(matches!(answer(events, 2, "m"), Event::Merge { .. }));
    // no text at all (a removed file before any edit): still an end, untagged when asked untagged
    let (_dir, root) = microspace();
    let (mut editor, frames) = open(&root, "docs/none.md", writable(&root));
    frames.take();
    editor.input(r#"{"type":"editor-refresh"}"#).unwrap();
    assert!(matches!(answer(frames.take(), 0, ""), Event::State { .. }));
}

#[test]
fn a_resolved_merge_takes_the_selection_with_it_and_says_where() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "one\ntwo\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    select(&mut editor, 1, 4, 7, None, "");
    edit(&mut editor, 1, &[change(8, 8, "three\n")]);
    std::fs::write(&file, "zero\none\ntwo\n").unwrap();
    editor.look().unwrap();
    let sha = frames.take().iter().find_map(|e| match e {
        Event::Merge { sha256, .. } => Some(sha256.clone()),
        _ => None,
    }).expect("a merge");
    editor.input(&json!({"type": "editor-resolve", "sha256": sha, "data": "zero\none\ntwo\nthree\n"}).to_string()).unwrap();
    let events = frames.take();
    assert_eq!(content_of(&events[0]).0, 3);
    // "two" moved down a line, and every watcher hears where, after the new text
    assert_eq!(selection_of(&events[1]), (3, 9, 12, Origin::Writer, String::new()));
}

// ---- the file moved: editor-retarget

/// retarget `editor` to `path`: the handoff it writes, and the editor
/// resumed from it at `path` (as the supervisor's next child would be),
/// with what it sent on arriving
fn retarget(root: &Path, editor: &mut Editor<Frames>, frames: &Frames, path: &str, rules: Vec<SandboxRule>)
    -> (Editor<Frames>, Frames, Vec<Event>) {
    editor.input(&json!({"type": "editor-retarget", "path": path, "tag": "h/m1"}).to_string()).unwrap();
    let lines = frames.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let handoff = session::handoff_of(&lines[0]).expect("a handoff");
    assert!(editor.handed_off());
    assert_eq!(handoff.path, path);
    // it takes nothing more: the next process does
    edit(editor, 2, &[change(0, 0, "late")]);
    assert!(frames.lines().is_empty());
    let next = Frames::default();
    let document = Document::new(&root.to_string_lossy(), &handoff.path, rules, None);
    let (mut resumed, from, tag) = Editor::resume(document, next.clone(), None, handoff);
    resumed.arrive(from, tag).unwrap();
    let events = next.take();
    (resumed, next, events)
}

fn retargeted_of(event: &Event) -> (String, String, u64, String) {
    match event {
        Event::Retargeted { from, path, rev, tag } => (from.clone(), path.clone(), *rev, tag.clone()),
        other => panic!("expected a retargeted, got {other:?}"),
    }
}

#[test]
fn a_retarget_with_an_edit_waiting_lands_it_at_the_new_path_keeping_the_rest() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/a.md"), "Hello, world\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    select(&mut editor, 1, 7, 12, None, "");
    edit(&mut editor, 1, &[change(0, 0, "# ")]);
    frames.take();
    // the file moves (the conversation's rename-file, or from elsewhere), then the harness says so
    std::fs::rename(root.join("docs/a.md"), root.join("docs/b.md")).unwrap();
    let (mut editor, frames, events) = retarget(&root, &mut editor, &frames, "docs/b.md", writable(&root));
    // to every watcher: the move, then the edit waiting saved there; the state unchanged, so not sent
    assert_eq!(retargeted_of(&events[0]), ("docs/a.md".into(), "docs/b.md".into(), 2, "h/m1".into()));
    assert!(matches!(&events[1..], [Event::Saved { rev: 2, .. }]), "{events:?}");
    assert_eq!(std::fs::read_to_string(root.join("docs/b.md")).unwrap(), "# Hello, world\n");
    assert!(!root.join("docs/a.md").exists());
    // the revision, the selection (mapped through the edit) and the history go on
    editor.input(r#"{"type":"editor-refresh","tag":"r"}"#).unwrap();
    let events = frames.take();
    assert_eq!(content_of(&events[1]), (2, "# Hello, world\n".into()));
    assert_eq!(selection_of(&answer(events, 2, "r")), (2, 9, 14, Origin::Writer, "r".into()));
    select(&mut editor, 1, 1, 5, None, "old");
    assert_eq!(selection_of(&frames.take()[0]), (2, 3, 7, Origin::Writer, "old".into()));
    edit(&mut editor, 2, &[change(0, 0, "!")]);
    assert!(matches!(frames.take()[..], [Event::Changes { rev: 3, base_rev: 2, .. }]));
}

#[test]
fn a_different_file_at_the_new_path_is_a_change_from_disk_merged_when_edits_wait() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/a.md"), "one\n").unwrap();
    std::fs::write(root.join("docs/b.md"), "other\n").unwrap();
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    edit(&mut editor, 1, &[change(4, 4, "two\n")]);
    frames.take();
    let (_editor, _frames, events) = retarget(&root, &mut editor, &frames, "docs/b.md", writable(&root));
    assert_eq!(retargeted_of(&events[0]).2, 2);
    assert_eq!(state_of(&events[1]).0, State::Merging);
    let Event::Merge { yours_rev: 2, data, .. } = &events[2] else { panic!("{events:?}") };
    assert_eq!(data, "other\n");
    // nothing saved over it while the merge waits
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(std::fs::read_to_string(root.join("docs/b.md")).unwrap(), "other\n");

    // nothing waiting: taken in as edits from disk
    let (mut editor, frames) = open(&root, "docs/a.md", writable(&root));
    frames.take();
    let (_editor, _frames, events) = retarget(&root, &mut editor, &frames, "docs/b.md", writable(&root));
    assert!(matches!(&events[1..], [Event::Changes { rev: 2, origin: Origin::Disk, .. }, Event::Saved { rev: 2, .. }]), "{events:?}");
}

#[test]
fn a_retarget_where_the_rules_differ_sends_the_new_state() {
    let (_dir, root) = microspace();
    std::fs::create_dir_all(root.join("locked")).unwrap();
    std::fs::write(root.join("docs/a.md"), "same\n").unwrap();
    let rules = vec![rule("allow", "files-read", &format!("{}/", root.display())),
                     rule("allow", "files-*", &format!("{}/docs/", root.display()))];
    let (mut editor, frames) = open(&root, "docs/a.md", rules.clone());
    frames.take();
    std::fs::rename(root.join("docs/a.md"), root.join("locked/a.md")).unwrap();
    let (_editor, _frames, events) = retarget(&root, &mut editor, &frames, "locked/a.md", rules);
    assert_eq!(retargeted_of(&events[0]).1, "locked/a.md");
    assert!(matches!(&events[1..], [Event::State { state: State::ReadOnly, rev: 1, .. }]), "{events:?}");
}

#[test]
fn the_loop_stops_at_a_retarget_saving_nothing_and_resumes_from_a_handoff() {
    let (_dir, root) = microspace();
    let file = root.join("docs/a.md");
    std::fs::write(&file, "a\n").unwrap();
    let (reader, mut writer) = std::io::pipe().unwrap();
    let frames = Frames::default();
    let out = frames.clone();
    let document = Document::new(&root.to_string_lossy(), "docs/a.md", writable(&root), None);
    let thread = std::thread::spawn(move || session::run(document, None, BufReader::new(reader), out));
    writeln!(writer, "{}", json!({"type": "editor-edit", "base_rev": 1, "changes": [change(0, 0, "b")]})).unwrap();
    writeln!(writer, "{}", json!({"type": "editor-retarget", "path": "docs/c.md"})).unwrap();
    // it ends with its input still open: the next process goes on
    thread.join().unwrap().unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "a\n");
    let lines = frames.lines();
    let handoff = session::handoff_of(lines.last().unwrap()).expect("a handoff last");
    // the next one, at the new path (gone, so missing): it saves what waits there all the same
    let (reader, writer) = std::io::pipe().unwrap();
    let out = frames.clone();
    let document = Document::new(&root.to_string_lossy(), "docs/c.md", writable(&root), None);
    let thread = std::thread::spawn(move || session::run(document, Some(handoff), BufReader::new(reader), out));
    drop(writer);
    thread.join().unwrap().unwrap();
    let events = frames.take();
    assert_eq!(retargeted_of(&events[0]), ("docs/a.md".into(), "docs/c.md".into(), 2, String::new()));
    assert_eq!(std::fs::read_to_string(root.join("docs/c.md")).unwrap(), "ba\n");
}

/// the audit log is read-only to the editor whatever the chain says, even for the file it holds (it reads as
/// the chain's read rules allow): the write fence is the last rule, after the editor's own writes
#[test]
fn the_editor_profile_fences_the_audit_folder_last() {
    let profile = editor_profile(&[], &[std::path::Path::new("/m/a.md")], &[]).unwrap();
    let fence = format!("(deny file-write* (subpath \"{}\"))", crate::session::audit_fence_dir().unwrap());
    assert_eq!(profile.matches(&fence).count(), 1, "{profile}");
    assert!(!profile.contains("(deny file-read* file-write*"), "the audit log is not fenced against reads: {profile}");
    // then FXMacroscope's anchor, never written, whatever the editor holds; after the editor's writes, and then
    // only the folders above, each by its own entry
    let anchor = format!("(deny file-write* (subpath \"{}\"))", crate::session::anchor_fence_dir().unwrap());
    assert_eq!(profile.matches(&anchor).count(), 1, "{profile}");
    assert!(profile.find(&fence).unwrap() < profile.find(&anchor).unwrap(), "{profile}");
    assert!(profile.find("(allow file-write* (literal \"/m/a.md\"))").unwrap() < profile.find(&anchor).unwrap(), "{profile}");
    let after: Vec<&str> = profile[profile.find(&anchor).unwrap() + anchor.len()..].lines().map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(';')).collect();
    assert!(!after.is_empty() && after.iter().all(|l| l.starts_with("(deny file-write* (literal \"") || l.starts_with("(deny file-write* (subpath \"")), "{profile}");
    assert!(profile.find("(allow file-write* (literal \"/m/a.md\"))").unwrap() < profile.find(&fence).unwrap(), "{profile}");
    assert!(!profile.contains("{{"));
}

// ---- the chain it edits under, and the children the supervisor runs

fn args_in(root: &Path, rules: Option<&str>) -> Args {
    Args { path: "docs/a.md".into(), microspace: root.to_string_lossy().into_owned(), rules: rules.map(str::to_string), ..Args::default() }
}

#[test]
fn a_chain_given_wrong_or_not_at_all_makes_a_document_that_says_so_or_loads_the_config() {
    let (_dir, root) = microspace();
    let root_str = root.to_string_lossy().into_owned();
    let bad = document(&args_in(&root, Some("not json")), &root_str, 7);
    assert!(bad.fixed.as_ref().is_some_and(|p| p.state == tp::editor::State::Error && p.detail.message.contains("--rules")), "a chain that is not JSON");
    // none given: the microspace's config is read (a bare one gives a chain, or says why not)
    let loaded = document(&args_in(&root, None), &root_str, 7);
    assert_eq!(loaded.path, "docs/a.md");
    // the chain the first child had is the one every later child gets, with the reason when it was none
    let frozen_bad = frozen(&args_in(&root, Some("not json")), &root_str, 7);
    assert_eq!(frozen_bad.rules.as_deref(), Some("[]"));
    assert!(frozen_bad.load_error.as_deref().is_some_and(|e| e.contains("--rules")));
    let frozen_ok = frozen(&args_in(&root, Some("[]")), &root_str, 7);
    assert_eq!((frozen_ok.rules.as_deref(), frozen_ok.load_error), (Some("[]"), None));
}

#[test]
fn a_child_is_started_with_the_chain_the_temp_id_and_the_resume_flag_when_it_follows_a_retarget() {
    let (_dir, root) = microspace();
    let root_str = root.to_string_lossy().into_owned();
    let argv = sandboxed_argv(&args_in(&root, Some("[]")), &root_str, 7, true).unwrap();
    assert!(argv.windows(2).any(|w| w == ["--temp-id", "7"]) && argv.last().map(String::as_str) == Some("--resume"), "{argv:?}");
    let first = sandboxed_argv(&args_in(&root, Some("[]")), &root_str, 7, false).unwrap();
    assert!(!first.iter().any(|a| a == "--resume" || a == "--load-error"), "{first:?}");
    let bad = sandboxed_argv(&args_in(&root, Some("not json")), &root_str, 7, false).unwrap();
    assert!(bad.iter().any(|a| a == "--load-error"), "{bad:?}");
}

#[test]
fn the_profile_flag_prints_the_editors_profile_and_stops() {
    let (_dir, root) = microspace();
    let _env = crate::builtins::test_env::set(&[]);
    let argv = strings(&["docs/a.md", "--microspace", &root.to_string_lossy(), "--rules", "[]", "--profile", "--temp-id", "5"]);
    assert_eq!(main(&argv), 0);
}

#[test]
fn a_child_that_cannot_start_is_an_error_and_one_that_runs_has_its_lines_relayed_and_its_end_heard() {
    let (tx, rx) = mpsc::channel();
    assert!(start(&strings(&["/no/such/program"]), 0, tx.clone()).is_err());
    let (mut child, stdin) = start(&strings(&["cat"]), 3, tx).unwrap();
    let mut stdin = Some(stdin);
    send_line(&mut stdin, "hello");
    let Ok(Relay::Down(3, line)) = rx.recv_timeout(Duration::from_secs(10)) else { panic!("no line came down") };
    assert_eq!(line, "hello");
    drop(stdin.take());
    assert!(matches!(rx.recv_timeout(Duration::from_secs(10)), Ok(Relay::DownEnded(3))));
    assert_eq!(code_of(&mut child), 0);
    // a line to no child is dropped
    send_line(&mut None, "nobody");
}

#[test]
fn a_child_killed_by_a_signal_makes_the_supervisors_code_128_plus_it() {
    let (tx, _rx) = mpsc::channel();
    let (mut child, _stdin) = start(&strings(&["sleep", "30"]), 0, tx).unwrap();
    child.kill().unwrap();
    assert_eq!(code_of(&mut child), 128 + libc::SIGKILL);
}

/// a link declared by its path alone is fenced in the editor's profile; one with a target is not
#[test]
fn the_editor_profile_fences_a_path_only_link_and_the_argv_carries_the_links() {
    let json = r#"[{"path":"/zz/links/rules/"},{"path":"/zz/links/AGENTS.md","target":"/x/AGENTS.md"}]"#;
    let args = parse_args(&["a.md".to_string(), "--microspace".into(), "/m".into(), "--links".into(), json.into()]).unwrap();
    let profile = editor_profile(&[], &[], &crate::session::links_of(&args.links)).unwrap();
    assert!(profile.contains("(deny file-write* (literal \"/zz/links/rules\"))"), "{profile}");
    assert!(profile.contains("(deny file-write* (literal \"/zz/links\"))"), "{profile}");
    assert!(!profile.contains("AGENTS.md"), "{profile}");
    let argv = sandboxed_argv(&args, "/m", 7, false).unwrap();
    assert!(argv.windows(2).any(|w| w[0] == "--links" && w[1] == json), "{argv:?}");
}

#[test]
fn a_dead_watcher_leaves_the_editor_not_covered() {
    use crate::viewer::watch::Watcher;
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/a.md"), "one\n").unwrap();
    let watcher = Watcher::new(|| {}).unwrap();
    let fault = watcher.fault_handle();
    let mut editor = Editor::new(Document::new(&root.to_string_lossy(), "docs/a.md", writable(&root), None), Frames::default(), Some(watcher));
    editor.look().unwrap();
    assert!(editor.is_covered());
    fault();
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until && editor.watcher_alive() {
        std::thread::sleep(Duration::from_millis(10));
    }
    editor.look().unwrap();
    assert!(!editor.is_covered());
}
