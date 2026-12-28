//! write-file: create or overwrite a text file (UTF-8), sha-guarded and atomic.

use std::path::Path;

use microprotocol_util::pyfmt::{char_len, oserror, repr_str, splitlines, truthy};
use serde_json::{json, Map, Value};

use super::helpers as tk;
use super::{path_arg, str_arg, Outcome, Param, Tool};

pub fn tool() -> Tool {
    Tool {
        name: "write-file",
        function: "write_file",
        params: vec![Param { name: "path", default: None },
                     Param { name: "content", default: None },
                     Param { name: "expected_sha", default: Some(json!("")) },
                     Param { name: "append", default: Some(json!(false)) }],
        run,
    }
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    let path = path_arg(args, "path")?;
    let Value::String(content) = &args["content"] else {
        if path.is_empty() {
            return Ok(Outcome::from("error: no path given".to_string()));
        }
        return Ok(Outcome::from("error: content must be a string".to_string()));
    };
    write_file(&path, content, &str_arg(args, "expected_sha"), truthy(&args["append"])).map(Outcome::from)
}

pub fn write_file(path: &str, content: &str, expected_sha: &str, append: bool) -> Result<String, String> {
    if path.is_empty() {
        return Ok("error: no path given".into());
    }
    let len = char_len(content);
    if len > tk::WRITE_FILE_MAX_CHARS {
        return Ok(format!("error: content too large ({len} chars; cap {}) --- split into smaller writes or use append",
                          tk::WRITE_FILE_MAX_CHARS));
    }
    if let Some(refused) = tk::link_refusal(path) {
        return Ok(refused);
    }
    let given = tk::given_path(path);
    if given.symlink_metadata().map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        // before resolve(): resolve() follows the link, so the refusal inside
        // atomic_write would never fire --- check the path as given
        return Ok(format!("error: {} is a symlink --- refusing to write through it; replace the link yourself or point \
                           the call at a real file", repr_str(path)));
    }
    let resolved = tk::resolve(path);
    if resolved.is_dir() {
        return Ok(format!("error: {} is a directory, not a file", repr_str(path)));
    }
    let parent = resolved.parent().unwrap_or(Path::new("/"));
    if !parent.is_dir() {
        return Ok(format!("error: parent directory does not exist: {} --- create it first (run-shell: mkdir -p)",
                          parent.display()));
    }
    let exists = resolved.is_file();
    let payload = match write_payload(&resolved, content, expected_sha, append, exists)? {
        Ok(bytes) => bytes,
        Err(message) => return Ok(message),
    };
    let verb = if !exists { "created" } else if append { "appended" } else { "updated" };
    let lines = splitlines(&String::from_utf8_lossy(&payload)).len();
    tk::atomic_write(&resolved, &payload,
                     &format!("wrote {} ({verb}): now {lines} lines, {} bytes", resolved.display(), payload.len()))
}

/// the bytes to write, or an error message --- overwrites are sha-guarded.
/// the outer Err is an unexpected OSError (the tool's exception reply).
fn write_payload(resolved: &Path, content: &str, expected_sha: &str, append: bool, exists: bool)
                 -> Result<Result<Vec<u8>, String>, String> {
    if !exists {
        if !expected_sha.is_empty() {
            return Ok(Err(format!("error: {} does not exist but expected_sha was given --- drop it for new files", resolved.display())));
        }
        return Ok(Ok(content.as_bytes().to_vec()));
    }
    let raw = match tk::read_bytes(resolved) {
        Ok(r) => r,
        Err(e) if tk::is_permission(&e) => return Ok(Err(tk::denied_by_sandbox(&resolved.to_string_lossy()))),
        Err(e) => return Err(format!("{}: {}", tk::error_class(&e), oserror(&e, Some(&resolved.to_string_lossy())))),
    };
    if let Some(error) = tk::sha_guard(&raw, expected_sha, &resolved.to_string_lossy()) {
        return Ok(Err(error));
    }
    Ok(Ok(if append { [raw, content.as_bytes().to_vec()].concat() } else { content.as_bytes().to_vec() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn create_update_append() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        let f = dir.path().join("w.txt").to_string_lossy().into_owned();
        let out = write_file(&f, "a\nb\n", "", false).unwrap();
        assert_eq!(out, format!("wrote {}/w.txt (created): now 2 lines, 4 bytes, sha={}", real.display(), tk::short_sha(b"a\nb\n")));
        assert!(write_file(&f, "x", "", false).unwrap().contains("requires expected_sha"));
        assert!(write_file(&f, "x", "000000000000", false).unwrap().contains("sha mismatch"));
        let sha = tk::short_sha(b"a\nb\n");
        assert!(write_file(&f, "c\n", &sha, true).unwrap().contains("(appended): now 3 lines"));
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "a\nb\nc\n");
        assert!(write_file(&format!("{f}.d/x"), "x", "", false).unwrap().starts_with("error: parent directory does not exist"));
        std::os::unix::fs::symlink(&f, dir.path().join("link")).unwrap();
        assert!(write_file(&dir.path().join("link").to_string_lossy(), "x", "", false).unwrap().contains("is a symlink"));
    }

    #[test]
    fn edit_keeps_mode() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("s.sh");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        write_file(&f.to_string_lossy(), "y", &tk::short_sha(b"x"), false).unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o755);
    }

    use std::path::PathBuf;

    fn tmp() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        (dir, real)
    }

    fn wf(path: &Path, content: &str) -> String {
        write_file(&path.to_string_lossy(), content, "", false).unwrap()
    }

    /// sha_of: the sha read-file reports
    fn sha_of(path: &Path) -> String {
        let out = super::super::read_file::read_file(&path.to_string_lossy(), &json!(1), &json!(500));
        out.split("sha=").nth(1).unwrap()[..12].to_string()
    }

    fn run_tool(args: Value) -> Result<Outcome, String> {
        let bound = super::super::bind(&tool(), args.as_object().unwrap())?;
        (tool().run)(&bound)
    }

    #[test]
    fn write_creates_new_file() {
        let (_d, root) = tmp();
        let out = wf(&root.join("new.txt"), "hi\n");
        assert!(out.contains("created"), "{out}");
        assert_eq!(std::fs::read_to_string(root.join("new.txt")).unwrap(), "hi\n");
    }

    #[test]
    fn write_no_path() {
        assert_eq!(write_file("", "x", "", false).unwrap(), "error: no path given");
        assert_eq!(run_tool(json!({"path": "", "content": null})).ok().unwrap().result, "error: no path given");
    }

    #[test]
    fn write_non_string_content() {
        let (_d, root) = tmp();
        let out = run_tool(json!({"path": root.join("n.txt"), "content": null})).ok().unwrap().result;
        assert!(out.contains("content must be a string"), "{out}");
    }

    #[test]
    fn write_too_large() {
        let (_d, root) = tmp();
        assert!(wf(&root.join("n.txt"), &"x".repeat(100_001)).contains("content too large"));
    }

    #[test]
    fn write_onto_directory() {
        let (_d, root) = tmp();
        assert!(wf(&root, "x").contains("is a directory"));
    }

    #[test]
    fn write_missing_parent() {
        let (_d, root) = tmp();
        assert!(wf(&root.join("nope").join("f.txt"), "x").contains("parent directory does not exist"));
    }

    #[test]
    fn write_existing_requires_sha() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "x\n").unwrap();
        assert!(wf(&f, "y\n").contains("requires expected_sha"));
    }

    #[test]
    fn write_sha_mismatch() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "x\n").unwrap();
        let out = write_file(&f.to_string_lossy(), "y\n", &"0".repeat(12), false).unwrap();
        assert!(out.contains("sha mismatch") && out.contains("re-read the file with read-file"), "{out}");
    }

    #[test]
    fn write_overwrite_with_sha() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "x\n").unwrap();
        let out = write_file(&f.to_string_lossy(), "y\n", &sha_of(&f), false).unwrap();
        assert!(out.contains("updated"), "{out}");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "y\n");
    }

    #[test]
    fn write_append_with_sha() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "x\n").unwrap();
        let out = run_tool(json!({"path": f, "content": "y\n", "expected_sha": sha_of(&f), "append": true})).ok().unwrap().result;
        assert!(out.contains("appended"), "{out}");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "x\ny\n");
    }

    #[test]
    fn write_new_file_rejects_sha() {
        let (_d, root) = tmp();
        let out = write_file(&root.join("n.txt").to_string_lossy(), "x", &"0".repeat(12), false).unwrap();
        assert!(out.contains("does not exist but expected_sha was given"), "{out}");
    }

    /// an existing file that cannot be read (not a permission error) is the
    /// exception reply (an OSError)
    #[test]
    #[cfg(target_os = "linux")] // /proc/self/mem: a file whose read fails with EIO
    fn write_unreadable_existing_is_an_exception() {
        let err = write_file("/proc/self/mem", "x", "000000000000", false).err().unwrap();
        assert_eq!(err, "OSError: [Errno 5] Input/output error");
    }

    #[test]
    fn helpers_atomic_write_refuses_a_symlink_target_directly() {
        let (_d, root) = tmp();
        let real = root.join("real.txt");
        std::fs::write(&real, "real\n").unwrap();
        let link = root.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(tk::atomic_write(&link, b"x", "s").unwrap().contains("is a symlink"));
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "real\n");
    }

    /// regression (OPUS-005): the swap kept the original's mode
    #[test]
    fn atomic_write_preserves_mode() {
        let (_d, root) = tmp();
        let f = root.join("script.sh");
        std::fs::write(&f, "#!/bin/sh\necho hi\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = super::super::edit_file::edit_file(&f.to_string_lossy(), &json!("hi"), &json!("bye"), &sha_of(&f), &Value::Null)
            .unwrap();
        assert!(out.starts_with("edited "), "{out}");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn atomic_write_new_file_gets_default_mode() {
        let (_d, root) = tmp();
        let f = root.join("new.sh");
        wf(&f, "#!/bin/sh\n");
        let mask = unsafe {
            let m = libc::umask(0);
            libc::umask(m);
            m as u32
        };
        // the umask default (0o644 under the usual 022), not mkstemp's 0600
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o666 & !mask);
    }

    /// regression (review round 4): a symlink planted at the old predictable
    /// stage name is never followed
    #[test]
    fn atomic_write_leaves_no_planted_stage_victim() {
        let (_d, root) = tmp();
        let target = root.join("approved.txt");
        std::fs::write(&target, "original\n").unwrap();
        let victim = root.join("victim.txt");
        std::fs::write(&victim, "victim\n").unwrap();
        std::os::unix::fs::symlink(&victim, root.join("approved.txt.mica.tmp")).unwrap();
        let out = write_file(&target.to_string_lossy(), "new content\n", &sha_of(&target), false).unwrap();
        assert!(!out.contains("error"), "{out}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new content\n");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        assert!(!target.symlink_metadata().unwrap().file_type().is_symlink());
    }

    #[test]
    fn atomic_write_refuses_a_symlink_target() {
        let (_d, root) = tmp();
        let real = root.join("real.txt");
        std::fs::write(&real, "real\n").unwrap();
        let link = root.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let out = wf(&link, "through the link\n");
        assert!(out.contains("is a symlink") && out.contains("refusing"), "{out}");
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "real\n");
        let out = super::super::edit_file::edit_file(&link.to_string_lossy(), &json!("real"), &json!("swapped"), "", &Value::Null)
            .unwrap();
        assert!(out.contains("is a symlink"), "{out}");
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "real\n");
    }

    /// atomic_write's unexpected OSError (the target's directory vanished
    /// before the rename) is the exception reply, and the stage is cleaned up
    #[test]
    fn atomic_write_oserror_is_an_exception() {
        let (_d, root) = tmp();
        let err = tk::atomic_write(&root.join("gone").join("f.txt"), b"x", "s").err().unwrap();
        assert_eq!(err, format!("FileNotFoundError: [Errno 2] No such file or directory: '{}/gone/f.txt'", root.display()));
    }
}

