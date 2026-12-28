//! The confined handle for the `-unsandboxed` file tools (write-file, edit-file, read-file, read-binary).
//!
//! A sandboxed call is judged by the kernel on where a path really leads, so a link planted by an agent
//! cannot widen it. An unsandboxed call has no such judge, and the human approves the path as typed:
//! so there the path is walked by fd from `/` (`microprotocol_util::nofollow`), each component opened with
//! `O_NOFOLLOW`, and a link is followed only if it is a system link (root's, in a folder only root can
//! write: macOS `/tmp`, `/var`, `/etc`) or the user declared it, by path and target, in `[toolbox.links]`
//! of `microspace.local.toml`. Any other link is refused, naming the link and where it leads. The walk
//! and the open are one act, at execution: there is no check of the path followed by an open of it, which
//! a link swapped in between (by a background shell, say) would defeat.
//!
//! Only a call the toolbox spawned unsandboxed is confined: `session::script_env` sets [`ENV`] (and the
//! declared links, [`LINKS_ENV`]) for a built-in child that runs on the host, and removes them for every
//! other child. A harness that sends no `--links` declares none.

use microprotocol_util::nofollow::{self, Declared, Dir, Kind, Leads};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

/// the variable that turns the confinement on in a built-in child (`1`)
pub const ENV: &str = "MICA_CONFINED_PATHS";

/// the variable that carries the declared links (the `--links` JSON) to a confined built-in child
pub const LINKS_ENV: &str = "MICA_DECLARED_LINKS";

#[cfg(test)]
thread_local! {
    static FORCED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    static LINKS: std::cell::RefCell<Option<Declared>> = const { std::cell::RefCell::new(None) };
    static AFTER_CHECK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static AFTER_STAGE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// whether this process is an unsandboxed built-in: its paths are walked by fd
pub fn active() -> bool {
    #[cfg(test)]
    if let Some(forced) = FORCED.with(|f| f.get()) {
        return forced;
    }
    std::env::var_os(ENV).is_some_and(|v| v == "1")
}

/// the links this call may follow: those the harness declared (none when it sent none, or text that does not parse)
pub fn declared() -> Declared {
    #[cfg(test)]
    if let Some(declared) = LINKS.with(|l| l.borrow().clone()) {
        return declared;
    }
    let Some(text) = std::env::var_os(LINKS_ENV) else { return Declared::none() };
    let Ok(links) = microprotocol_sandbox::links::links_from_json(&text.to_string_lossy()) else { return Declared::none() };
    declared_from(links)
}

/// the declared links as `Declared` holds them: an entry with a target leads there only; with a `within`
/// (v7.20.0), to a direct child of that folder; with neither (v7.18.0), anywhere. A `within` entry must never be
/// read as path-only, which follows anywhere
fn declared_from(links: Vec<microprotocol_sandbox::links::DeclaredLink>) -> Declared {
    Declared::with_leads(links.into_iter().map(|l| {
        let leads = match (l.target, l.within) {
            (Some(target), _) => Leads::To(PathBuf::from(target)),
            (None, Some(folder)) => Leads::Within(PathBuf::from(folder)),
            (None, None) => Leads::Anywhere,
        };
        (PathBuf::from(l.path), leads)
    }))
}

/// run `f` with the confinement on (or off) for this thread
#[cfg(test)]
pub fn forced<R>(on: bool, f: impl FnOnce() -> R) -> R {
    FORCED.with(|c| c.set(Some(on)));
    let result = f();
    FORCED.with(|c| c.set(None));
    result
}

/// run `f` with these links declared (`(path, target)`) for this thread
#[cfg(test)]
pub fn declaring<R>(pairs: &[(&Path, &Path)], f: impl FnOnce() -> R) -> R {
    LINKS.with(|l| *l.borrow_mut() = Some(Declared::new(pairs.iter().map(|(p, t)| (p.to_path_buf(), t.to_path_buf())))));
    let result = f();
    LINKS.with(|l| *l.borrow_mut() = None);
    result
}

/// run `f` with these declared links (as the harness sends them) for this thread
#[cfg(test)]
pub fn declaring_links<R>(links: Vec<microprotocol_sandbox::links::DeclaredLink>, f: impl FnOnce() -> R) -> R {
    LINKS.with(|l| *l.borrow_mut() = Some(declared_from(links)));
    let result = f();
    LINKS.with(|l| *l.borrow_mut() = None);
    result
}

/// run `f` with these links declared by their path alone (no target) for this thread
#[cfg(test)]
pub fn declaring_path_only<R>(paths: &[&Path], f: impl FnOnce() -> R) -> R {
    LINKS.with(|l| *l.borrow_mut() = Some(Declared::with_path_only(paths.iter().map(|p| (p.to_path_buf(), None)))));
    let result = f();
    LINKS.with(|l| *l.borrow_mut() = None);
    result
}

/// run `hook` once, just before the next commit walks its path (after every early check): the place a test
/// swaps a link in
#[cfg(test)]
pub fn after_the_check(hook: impl FnOnce() + 'static) {
    AFTER_CHECK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
}

/// run `hook` once, after the stage is written and before it is renamed: the place a test looks for the stage
/// and swaps it
#[cfg(test)]
pub fn after_the_stage(hook: impl FnOnce() + 'static) {
    AFTER_STAGE.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
}

/// a link the walk met and refused: where it is, and where it leads
pub struct Refused {
    pub link: PathBuf,
    pub target: PathBuf,
}

fn refused(e: &io::Error) -> Option<Refused> {
    nofollow::link_refused(e).map(|r| Refused { link: r.path.clone(), target: r.target.clone() })
}

/// `path` as the walk takes it: absolute, with `.` and `..` dropped lexically
fn absolute(path: &Path) -> io::Result<PathBuf> {
    let joined = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) };
    let mut out = PathBuf::from("/");
    for c in joined.components() {
        match c {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    Ok(out)
}

/// the folder and the name of the last component (`.` for a path that is `/`)
fn split(path: &Path) -> (PathBuf, OsString) {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => (parent.to_path_buf(), name.to_os_string()),
        _ => (path.to_path_buf(), OsString::from(".")),
    }
}

/// the first link the walk of `path` refuses (the last component included), or none when it meets no such link,
/// or the path stops existing before one: the tool then says so itself
pub fn first_link(path: &Path) -> Option<Refused> {
    let abs = absolute(path).ok()?;
    if abs == Path::new("/") {
        return None;
    }
    let (parent, leaf) = split(&abs);
    let declared = declared();
    let dir = match Dir::open(&parent, &declared) {
        Ok(dir) => dir,
        Err(e) => return refused(&e),
    };
    match dir.kind(&leaf) {
        Ok(Kind::Link) => dir.open_file(&leaf).err().and_then(|e| refused(&e)),
        _ => None,
    }
}

fn hook_after_check() {
    #[cfg(test)]
    if let Some(hook) = AFTER_CHECK.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// the file at `path`, opened for reading: a link on the way is refused unless declared or the system's
pub fn open_read(path: &Path) -> io::Result<File> {
    hook_after_check();
    nofollow::open_file(&absolute(path)?, &declared())
}

/// a name nobody can predict, for a stage file
fn unpredictable() -> u64 {
    #[cfg(target_vendor = "apple")]
    {
        // SAFETY: arc4random takes no arguments and cannot fail
        unsafe { (u64::from(libc::arc4random()) << 32) | u64::from(libc::arc4random()) }
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        nanos ^ (u64::from(std::process::id()) << 40)
    }
}

/// write `bytes` over the file at `to`: staged in the directory the walk holds, as a fresh `O_EXCL | O_NOFOLLOW`
/// file, then `renameat` within that one directory. The stage is never named by a path outside a root an agent
/// cannot write (TMPDIR is `$/tmp`, which a sandboxed shell can), so nothing the human approved can be swapped
/// for a file or a link the agent made. An existing file keeps its mode, a new one gets `default_mode`; a link
/// at the name is refused (the rename would replace it anyway, never write through it)
pub fn write_atomic(to: &Path, bytes: &[u8], default_mode: u32) -> io::Result<()> {
    hook_after_check();
    let abs = absolute(to)?;
    let (parent, leaf) = split(&abs);
    let dir = Dir::open(&parent, &declared())?;
    let mode = match dir.kind(&leaf) {
        Ok(Kind::Link) => {
            let target = dir.read_link(&leaf)?;
            return Err(io::Error::other(nofollow::LinkRefused { path: dir.join(&leaf), target }));
        }
        Ok(Kind::File) => dir.open_file(&leaf)?.metadata()?.permissions().mode() & 0o777,
        Ok(_) => default_mode,
        Err(e) if e.kind() == io::ErrorKind::NotFound => default_mode,
        Err(e) => return Err(e),
    };
    let short: String = leaf.to_string_lossy().chars().take(100).collect();
    let mut attempts = 0;
    let stage = loop {
        let name = OsString::from(format!(".{short}.{:016x}.mica-tmp", unpredictable()));
        match dir.write_new_with_mode(&name, bytes, mode) {
            Ok(()) => break name,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 8 => attempts += 1,
            Err(e) => return Err(e),
        }
    };
    #[cfg(test)]
    if let Some(hook) = AFTER_STAGE.with(|h| h.borrow_mut().take()) {
        hook();
    }
    let result = dir.rename_into(&stage, &dir, OsStr::new(&leaf));
    if result.is_err() {
        // a failed removal leaves a stray stage, which the error already reports around
        let _ = dir.remove_entry(&stage);
    }
    result
}

#[cfg(test)]
mod tests;
