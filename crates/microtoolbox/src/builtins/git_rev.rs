//! read-file's `rev`: a file as it is in a commit, read in process with gix (read-only: no spawned `git`, no user git config,
//! no network), so the revision text can never be taken for an option of a command.

use std::path::{Component, Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use microprotocol_util::pyfmt::repr_str;

use super::helpers as tk;

/// the most a revision read may take
pub const REV_TIMEOUT: Duration = Duration::from_secs(30);

/// a file's content in a revision
#[derive(Debug)]
pub struct RevBlob {
    /// the first seven hex digits of the commit the revision names
    pub short: String,
    /// the head of the content, at most [`tk::READ_FILE_MAX_BYTES`]
    pub head: Vec<u8>,
    /// the whole content's size
    pub size: u64,
    /// sha256 prefix over the whole content, as read-file shows for a working-tree file
    pub sha: String,
}

/// the content of `path` (absolute; it need not exist in the working tree) at `rev`, or a one-line error message
pub fn read_at(rev: &str, path: &Path) -> Result<RevBlob, String> {
    if rev.starts_with('-') {
        return Err(format!("error: revision {} must not start with '-'", repr_str(rev)));
    }
    let (rev, path) = (rev.to_string(), path.to_path_buf());
    // the timeout only stops the wait: the thread goes on after it, which is harmless in a child that exits with its answer
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_blob(&rev, &path));
    });
    match rx.recv_timeout(REV_TIMEOUT) {
        Ok(result) => result,
        Err(_) => Err(format!("error: reading the revision took more than {} s; gave up", REV_TIMEOUT.as_secs())),
    }
}

/// the nearest existing ancestor of `path` (itself, if it exists) made canonical, with the rest of the path put back
fn anchored(path: &Path) -> (PathBuf, PathBuf) {
    let mut rest = Vec::new();
    let mut here = path;
    loop {
        if let Ok(real) = here.canonicalize() {
            let mut full = real.clone();
            for part in rest.iter().rev() {
                full.push(part);
            }
            let dir = if real.is_dir() { real } else { real.parent().map(Path::to_path_buf).unwrap_or(real) };
            return (dir, full);
        }
        match (here.file_name(), here.parent()) {
            (Some(name), Some(parent)) => {
                rest.push(name.to_os_string());
                here = parent;
            }
            _ => return (path.to_path_buf(), path.to_path_buf()),
        }
    }
}

/// whether the kernel would refuse this process a read of `path`, asked of the kernel itself (macOS's `sandbox_check`, operation
/// `file-read-data`, on a path filter): a gix read opens no file at the path, so no rule would judge it otherwise. With no profile on
/// the process the kernel allows everything. An error of the check counts as a denial.
///
/// `sandbox_check` cannot judge a path that is not there (it answers 1 for every operation, even one the profile allows: checked
/// under `sandbox-exec`, 2026-11-27), so a path missing from the working tree is judged by its nearest ancestor that exists: a rule on
/// that folder, or on any folder above it, still holds, and a rule naming only the missing file itself cannot be asked about. That
/// file's content is in the repository's objects, which this process may read, so a read of `.git` is the real boundary there
pub(crate) fn kernel_denies_read(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
        let path = path.ancestors().find(|p| exists(p)).unwrap_or(path);
        extern "C" {
            fn sandbox_check(pid: libc::pid_t, operation: *const libc::c_char, filter_type: libc::c_int, ...) -> libc::c_int;
        }
        /// SANDBOX_FILTER_PATH in <sandbox.h>
        const FILTER_PATH: libc::c_int = 1;
        let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return true };
        // SAFETY: a query about our own pid, with NUL-terminated strings that outlive the call
        unsafe { sandbox_check(libc::getpid(), c"file-read-data".as_ptr(), FILTER_PATH, path.as_ptr()) != 0 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn read_blob(rev: &str, path: &Path) -> Result<RevBlob, String> {
    let (dir, full) = anchored(path);
    // one path for the check and the lookup: the canonical one, which is what the kernel judges a read of it by
    if kernel_denies_read(&full) {
        return Err(tk::denied_by_sandbox(&path.to_string_lossy()));
    }
    let repo = gix::discover_opts(&dir, gix::discover::upwards::Options::default(), gix::open::Options::isolated())
        .map_err(|_| format!("error: {} is not in a git repository", repr_str(&path.to_string_lossy())))?;
    let unknown = || format!("error: unknown revision {}", repr_str(rev));
    let id = repo.rev_parse_single(rev).map_err(|_| unknown())?;
    let commit = id.object().map_err(|_| unknown())?.peel_to_commit().map_err(|_| format!("error: revision {} is not a commit", repr_str(rev)))?;
    let short = commit.id().to_hex_with_len(7).to_string();
    let work = repo.workdir().ok_or_else(|| format!("error: {} has no working tree", repr_str(&path.to_string_lossy())))?;
    let work = work.canonicalize().unwrap_or_else(|_| work.to_path_buf());
    let relative = full.strip_prefix(&work).map_err(|_| format!("error: {} is outside the repository at {}", repr_str(&path.to_string_lossy()), work.display()))?;
    if relative.components().any(|c| !matches!(c, Component::Normal(_))) || relative.as_os_str().is_empty() {
        return Err(format!("error: no such file in {}: {}", repr_str(rev), relative.display()));
    }
    let missing = || format!("error: no such file in {}: {}", repr_str(rev), relative.display());
    let tree = commit.tree().map_err(|_| unknown())?;
    let entry = tree.lookup_entry_by_path(relative).map_err(|_| missing())?.ok_or_else(missing)?;
    if entry.mode().is_tree() {
        return Err(format!("error: {} is a directory in {}, not a file", relative.display(), repr_str(rev)));
    }
    let object = entry.object().map_err(|e| format!("error: could not read {} in {}: {e}", relative.display(), repr_str(rev)))?;
    let data = &object.data;
    let cap = (tk::READ_FILE_MAX_BYTES as usize).min(data.len());
    Ok(RevBlob { short, head: data[..cap].to_vec(), size: data.len() as u64, sha: tk::short_sha(data) })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::process::Command;

    /// a repository in a temp dir with `a.txt` committed as "one\ntwo\n" on `main`, then changed to "one\nTWO\nthree\n" on `feat`
    pub fn repo() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git").args(args).current_dir(&root).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_SYSTEM", "/dev/null")
                .output().unwrap();
            assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "t@example.com"]);
        git(&["config", "user.name", "t"]);
        std::fs::write(root.join("a.txt"), "one\ntwo\n").unwrap();
        git(&["add", "a.txt"]);
        git(&["commit", "-q", "-m", "first"]);
        git(&["switch", "-q", "-c", "feat"]);
        std::fs::write(root.join("a.txt"), "one\nTWO\nthree\n").unwrap();
        git(&["commit", "-q", "-a", "-m", "second"]);
        (dir, root)
    }

    #[test]
    fn a_file_is_read_at_a_branch_and_at_a_relative_revision() {
        let (_d, root) = repo();
        let on_main = read_at("main", &root.join("a.txt")).unwrap();
        assert_eq!(on_main.head, b"one\ntwo\n");
        assert_eq!((on_main.size, on_main.sha.as_str(), on_main.short.len()), (8, tk::short_sha(b"one\ntwo\n").as_str(), 7));
        assert_eq!(read_at("feat", &root.join("a.txt")).unwrap().head, b"one\nTWO\nthree\n");
        assert_eq!(read_at("HEAD~1", &root.join("a.txt")).unwrap().head, b"one\ntwo\n");
    }

    #[test]
    fn the_file_need_not_exist_in_the_working_tree() {
        let (_d, root) = repo();
        std::fs::remove_file(root.join("a.txt")).unwrap();
        assert_eq!(read_at("HEAD", &root.join("a.txt")).unwrap().head, b"one\nTWO\nthree\n");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        assert!(read_at("HEAD", &root.join("gone/dir/a.txt")).unwrap_err().starts_with("error: no such file in 'HEAD': gone/dir/a.txt"));
    }

    #[test]
    fn errors_are_one_line() {
        let (_d, root) = repo();
        let e = read_at("nope", &root.join("a.txt")).unwrap_err();
        assert_eq!(e, "error: unknown revision 'nope'");
        let e = read_at("main", &root.join("b.txt")).unwrap_err();
        assert_eq!(e, "error: no such file in 'main': b.txt");
        let e = read_at("main", Path::new("/no-such-folder/a.txt")).unwrap_err();
        assert!(e.starts_with("error: ") && e.contains("is not in a git repository") && !e.contains('\n'), "{e}");
    }

    #[test]
    fn a_revision_that_looks_like_an_option_is_refused() {
        let (_d, root) = repo();
        for rev in ["--output=/tmp/x", "-p", "--help"] {
            let e = read_at(rev, &root.join("a.txt")).unwrap_err();
            assert_eq!(e, format!("error: revision {} must not start with '-'", repr_str(rev)));
        }
    }
}
