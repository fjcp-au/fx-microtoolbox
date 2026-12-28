//! The file primitives: file-create, file-duplicate, file-rename, for a file
//! session's conversation (docs/file-sessions.md in fx-microprotocol; their
//! front matter is its `scripts::FILE_MODE_SCRIPTS`). Each works within the
//! microspace, as the sandbox's rules let it, and never overwrites: a file
//! that exists at the new path is refused, not replaced.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use microprotocol_util::pyfmt::{char_len, oserror, repr_str, splitlines};
use serde_json::{Map, Value};

use super::helpers as tk;
use super::{path_arg, Outcome, Param, Tool};

pub fn create_tool() -> Tool {
    Tool { name: "file-create", function: "file_create",
           params: vec![Param { name: "path", default: None }, Param { name: "content", default: None }], run: run_create }
}

pub fn duplicate_tool() -> Tool {
    Tool { name: "file-duplicate", function: "file_duplicate",
           params: vec![Param { name: "path", default: None }, Param { name: "to", default: None }], run: run_duplicate }
}

pub fn rename_tool() -> Tool {
    Tool { name: "file-rename", function: "file_rename",
           params: vec![Param { name: "path", default: None }, Param { name: "to", default: None }], run: run_rename }
}

/// the microspace's root, as the runner froze it (its real path)
fn root() -> Result<PathBuf, String> {
    match super::microspace_root_value() {
        Some(root) => Ok(microprotocol_util::realpath(Path::new(&root))),
        _ => Err("error: no microspace: the file tools work within one".into()),
    }
}

/// `path` placed: its folder's real path and its own name (a last-part
/// symlink not followed), inside the microspace; the error result otherwise
fn inside(root: &Path, path: &str) -> Result<PathBuf, String> {
    if path.is_empty() {
        return Err("error: no path given".into());
    }
    let given = tk::given_path(path);
    let absolute = match given.is_absolute() {
        true => given,
        false => std::env::current_dir().map_err(|e| format!("error: {}", oserror(&e, None)))?.join(given),
    };
    let placed = crate::file_mode::placed(&microprotocol_util::normpath(&absolute));
    match placed.starts_with(root) && placed != root {
        true => Ok(placed),
        false => Err(format!("error: {} is outside the microspace ({})", repr_str(path), root.display())),
    }
}

/// a new file's path: inside, its folder there, nothing at it yet
fn new_path(root: &Path, path: &str) -> Result<PathBuf, String> {
    let placed = inside(root, path)?;
    let folder = placed.parent().unwrap_or(root);
    if !folder.is_dir() {
        return Err(format!("error: its folder does not exist: {} --- the new path's folder must exist", folder.display()));
    }
    if placed.symlink_metadata().is_ok() {
        return Err(exists(&placed));
    }
    Ok(placed)
}

fn exists(path: &Path) -> String {
    format!("error: {} exists already --- the file tools never overwrite: choose another path", path.display())
}

/// an io error as the call's result: the sandbox's refusal, a file that
/// appeared meanwhile, or the OSError
fn failed(e: &std::io::Error, path: &Path) -> String {
    match e.kind() {
        std::io::ErrorKind::AlreadyExists => exists(path),
        _ if tk::is_permission(e) => tk::denied_by_sandbox(&path.to_string_lossy()),
        _ => format!("error: {}", oserror(e, Some(&path.to_string_lossy()))),
    }
}

/// write a new file, never over one: on any failure, nothing is left behind
fn write_new(target: &Path, bytes: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o666).open(target)?;
    let written = (|| {
        file.write_all(bytes)?;
        if let Some(mode) = mode {
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        file.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(target);
    }
    written
}

fn run_create(args: &Map<String, Value>) -> Result<Outcome, String> {
    let path = path_arg(args, "path")?;
    let Value::String(content) = &args["content"] else { return Ok(Outcome::from("error: content must be a string".to_string())) };
    Ok(Outcome::from(create(&path, content).unwrap_or_else(|e| e)))
}

pub fn create(path: &str, content: &str) -> Result<String, String> {
    let len = char_len(content);
    if len > tk::WRITE_FILE_MAX_CHARS {
        return Err(format!("error: content too large ({len} chars; cap {}) --- create it smaller, then add to it", tk::WRITE_FILE_MAX_CHARS));
    }
    let target = new_path(&root()?, path)?;
    write_new(&target, content.as_bytes(), None).map_err(|e| failed(&e, &target))?;
    Ok(format!("created {}: {} lines, {} bytes, sha={}", target.display(), splitlines(content).len(), content.len(),
               tk::short_sha(content.as_bytes())))
}

fn run_duplicate(args: &Map<String, Value>) -> Result<Outcome, String> {
    let (path, to) = (path_arg(args, "path")?, path_arg(args, "to")?);
    Ok(Outcome::from(duplicate(&path, &to).unwrap_or_else(|e| e)))
}

pub fn duplicate(path: &str, to: &str) -> Result<String, String> {
    let root = root()?;
    let source = inside(&root, path)?;
    // the copy is of what it leads to, inside the microspace too
    let real = microprotocol_util::realpath(&source);
    if !real.starts_with(&root) {
        return Err(format!("error: {} leads outside the microspace ({})", repr_str(path), real.display()));
    }
    if !real.is_file() {
        return Err(match real.exists() {
            true => format!("error: {} is not a file", repr_str(path)),
            false => tk::not_found_msg(path),
        });
    }
    let target = new_path(&root, to)?;
    let bytes = tk::read_bytes(&real).map_err(|e| failed(&e, &real))?;
    let mode = std::fs::metadata(&real).map(|m| m.permissions().mode() & 0o7777).map_err(|e| failed(&e, &real))?;
    write_new(&target, &bytes, Some(mode)).map_err(|e| failed(&e, &target))?;
    Ok(format!("duplicated {} to {}: {} bytes, sha={}", source.display(), target.display(), bytes.len(), tk::short_sha(&bytes)))
}

fn run_rename(args: &Map<String, Value>) -> Result<Outcome, String> {
    let (path, to) = (path_arg(args, "path")?, path_arg(args, "to")?);
    Ok(Outcome::from(rename(&path, &to).unwrap_or_else(|e| e)))
}

pub fn rename(path: &str, to: &str) -> Result<String, String> {
    let root = root()?;
    let source = inside(&root, path)?;
    match source.symlink_metadata() {
        Ok(meta) if meta.is_dir() => return Err(format!("error: {} is a folder: file-rename moves a file", repr_str(path))),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(tk::not_found_msg(path)),
        Err(e) => return Err(failed(&e, &source)),
    }
    let target = new_path(&root, to)?;
    rename_exclusive(&source, &target).map_err(|e| failed(&e, &target))?;
    Ok(format!("renamed {} to {}", source.display(), target.display()))
}

/// rename, refused when the new path exists (`RENAME_EXCL`: no window
/// between a check and the rename)
fn rename_exclusive(from: &Path, to: &Path) -> std::io::Result<()> {
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(std::io::Error::other);
    let (from, to) = (c(from)?, c(to)?);
    // SAFETY: two NUL-terminated paths that outlive the call
    match unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::test_env;

    fn space() -> (tempfile::TempDir, PathBuf, test_env::Vars) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap().join("space");
        std::fs::create_dir_all(root.join("docs")).unwrap();
        let mut vars = test_env::set(&[(microprotocol_util::MICROSPACE_ENV_VAR, Some(&root.to_string_lossy()))]);
        vars.chdir(&root);
        (dir, root, vars)
    }

    #[test]
    fn create_makes_a_new_file_and_never_overwrites() {
        let (_dir, root, _vars) = space();
        let made = create("docs/new.md", "# New\n").unwrap();
        assert!(made.starts_with(&format!("created {}/docs/new.md: 1 lines, 6 bytes, sha=", root.display())), "{made}");
        assert_eq!(std::fs::read_to_string(root.join("docs/new.md")).unwrap(), "# New\n");
        assert!(create("docs/new.md", "other").unwrap_err().contains("exists already"));
        assert_eq!(std::fs::read_to_string(root.join("docs/new.md")).unwrap(), "# New\n");
        assert!(create("nofolder/x.md", "").unwrap_err().contains("its folder does not exist"));
        assert!(create("../outside.md", "").unwrap_err().contains("is outside the microspace"));
        assert!(create("/tmp/x.md", "").unwrap_err().contains("is outside the microspace"));
        assert_eq!(create("", "").unwrap_err(), "error: no path given");
        let big = "a".repeat(tk::WRITE_FILE_MAX_CHARS + 1);
        assert!(create("docs/big.md", &big).unwrap_err().contains("content too large"));
        // a dangling link counts as something there
        std::os::unix::fs::symlink(root.join("nowhere"), root.join("docs/link.md")).unwrap();
        assert!(create("docs/link.md", "x").unwrap_err().contains("exists already"));
    }

    #[test]
    fn duplicate_copies_a_file_its_mode_kept() {
        let (_dir, root, _vars) = space();
        let source = root.join("docs/run.sh");
        std::fs::write(&source, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o750)).unwrap();
        let done = duplicate("docs/run.sh", "docs/run-copy.sh").unwrap();
        assert!(done.starts_with(&format!("duplicated {0}/docs/run.sh to {0}/docs/run-copy.sh: 10 bytes", root.display())), "{done}");
        let copy = root.join("docs/run-copy.sh");
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), "#!/bin/sh\n");
        assert_eq!(std::fs::metadata(&copy).unwrap().permissions().mode() & 0o7777, 0o750);
        assert!(duplicate("docs/run.sh", "docs/run-copy.sh").unwrap_err().contains("exists already"));
        assert!(duplicate("docs/none.sh", "docs/x.sh").unwrap_err().starts_with("error: file not found"));
        assert!(duplicate("docs", "docs/x").unwrap_err().contains("is not a file"));
        assert!(duplicate("docs/run.sh", "../x.sh").unwrap_err().contains("is outside the microspace"));
        // a link out of the microspace is not copied in
        let outside = root.parent().unwrap().join("secret.txt");
        std::fs::write(&outside, "s").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("docs/out.txt")).unwrap();
        assert!(duplicate("docs/out.txt", "docs/in.txt").unwrap_err().contains("leads outside the microspace"));
        assert!(!root.join("docs/in.txt").exists());
    }

    #[test]
    fn rename_moves_a_file_and_never_overwrites() {
        let (_dir, root, _vars) = space();
        std::fs::write(root.join("docs/notes.md"), "n").unwrap();
        std::fs::write(root.join("docs/other.md"), "o").unwrap();
        std::fs::create_dir(root.join("archive")).unwrap();
        assert_eq!(rename("docs/notes.md", "archive/meeting-notes.md").unwrap(),
                   format!("renamed {0}/docs/notes.md to {0}/archive/meeting-notes.md", root.display()));
        assert!(!root.join("docs/notes.md").exists());
        assert_eq!(std::fs::read_to_string(root.join("archive/meeting-notes.md")).unwrap(), "n");
        assert!(rename("archive/meeting-notes.md", "docs/other.md").unwrap_err().contains("exists already"));
        assert_eq!(std::fs::read_to_string(root.join("docs/other.md")).unwrap(), "o");
        assert!(rename("docs/none.md", "docs/x.md").unwrap_err().starts_with("error: file not found"));
        assert!(rename("archive", "archive2").unwrap_err().contains("is a folder"));
        assert!(rename("docs/other.md", "nofolder/x.md").unwrap_err().contains("its folder does not exist"));
        assert!(rename("docs/other.md", "../x.md").unwrap_err().contains("is outside the microspace"));
        // the exclusive rename itself refuses, whatever was checked before it
        let e = rename_exclusive(&root.join("docs/other.md"), &root.join("archive/meeting-notes.md")).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
    }

    fn args(pairs: Value) -> Map<String, Value> {
        serde_json::from_value(pairs).unwrap()
    }

    #[test]
    fn the_tools_take_their_arguments_from_the_call_and_say_what_is_wrong_with_them() {
        let (_dir, root, _vars) = space();
        let created = (create_tool().run)(&args(serde_json::json!({"path": "docs/a.md", "content": "hi\n"}))).unwrap().result;
        assert!(created.starts_with("created "), "{created}");
        let bad = (create_tool().run)(&args(serde_json::json!({"path": "docs/b.md", "content": 7}))).unwrap().result;
        assert_eq!(bad, "error: content must be a string");
        assert!(!root.join("docs/b.md").exists());
        let copied = (duplicate_tool().run)(&args(serde_json::json!({"path": "docs/a.md", "to": "docs/c.md"}))).unwrap().result;
        assert!(copied.starts_with("duplicated "), "{copied}");
        let moved = (rename_tool().run)(&args(serde_json::json!({"path": "docs/c.md", "to": "docs/d.md"}))).unwrap().result;
        assert!(moved.starts_with("renamed "), "{moved}");
        // a path that is not text is the call's TypeError; none at all is no path
        assert!((rename_tool().run)(&args(serde_json::json!({"path": 3, "to": "docs/e.md"}))).err().unwrap().starts_with("TypeError"));
        let none = (duplicate_tool().run)(&args(serde_json::json!({"path": null, "to": "docs/e.md"}))).unwrap().result;
        assert_eq!(none, "error: no path given");
    }

    #[test]
    fn an_io_error_is_the_calls_result_by_its_kind() {
        let path = Path::new("/m/docs/x.md");
        assert!(failed(&std::io::Error::from(std::io::ErrorKind::AlreadyExists), path).contains("exists already"));
        let denied = failed(&std::io::Error::from(std::io::ErrorKind::PermissionDenied), path);
        assert_eq!(denied, tk::denied_by_sandbox("/m/docs/x.md"));
        let other = failed(&std::io::Error::from_raw_os_error(libc::ENOSPC), path);
        assert!(other.starts_with("error: ") && other.contains("/m/docs/x.md"), "{other}");
    }

    #[test]
    fn a_rename_of_a_path_below_a_file_is_the_os_error() {
        let (_dir, root, _vars) = space();
        std::fs::write(root.join("docs/file.md"), "x").unwrap();
        let e = rename("docs/file.md/below", "docs/z.md").unwrap_err();
        assert!(e.starts_with("error: "), "{e}");
    }

    #[test]
    fn without_a_microspace_nothing_is_done() {
        let _vars = test_env::set(&[]);
        assert_eq!(create("x", "").unwrap_err(), "error: no microspace: the file tools work within one");
    }
}
