//! The agent's shells on disk, in its package (`<slug>.agent/`): `shells.json` and `stopped.json`.
//!
//! - **`shells.json`:** `{"version": 1, "shells": [{label, cwd, command}]}`: the shells started with
//!   `resume`, rerun at every start; dropped again when its `resume` command ends, whoever waits ([`Store::forget`], [`Store::forget_ended`]). Written here alone (`--serve`, never a sandboxed runner child: the
//!   sandbox refuses every write at or under `*.agent/`)
//! - **`stopped.json`:** `{"version": 1, "shells": [{label, command}]}`: the commands a clean stop
//!   interrupted. Replaced whole at each clean stop (an empty list removes it); the micro harness reads
//!   it at the next start and deletes it
//! - **Written like `reminders.json`:** a lock (`shells.json.lock`, `flock`, one lock for both files),
//!   a temporary file, a rename; an unreadable file is moved aside to `<name>.bad`
//! - **The command** `fx-microtoolbox shells import --package P --file F`: the macro harness's migration
//! - **A `ResumeShell` with an empty `cwd`:** the holder reruns it in the microspace's root
//! - **`cwd` is the workdir form:** relative to the microspace's root (so it survives a move of the
//!   microspace), or absolute for a directory outside it; the rerun falls back to the root if it is gone
//!
//! The shapes follow fx-microprotocol's `docs/agent-shells.md`, "The package files".

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub use microprotocol::shell_link::{ResumeShell, StoppedShell};
use microprotocol::shell_link::FILE_VERSION as VERSION;

#[cfg(test)]
mod tests;

/// the shells to rerun at every start
pub const SHELLS: &str = "shells.json";
/// the commands the last clean stop interrupted
pub const STOPPED: &str = "stopped.json";
const LOCK: &str = "shells.json.lock";
/// the most `resume` shells one agent keeps: the toolbox's own limit on its shells, so a full store still fits
const MAX_RESUME: usize = 8;

/// an entry of an import file: `cwd` may be missing (it becomes empty)
#[derive(Deserialize)]
struct Entry {
    #[serde(default)]
    label: String,
    #[serde(default)]
    cwd: String,
    #[serde(default)]
    command: String,
}

#[derive(Serialize)]
struct ListedRef<'a, T> {
    version: u32,
    shells: &'a [T],
}

#[derive(Serialize, Deserialize)]
struct Listed<T> {
    version: u32,
    #[serde(default = "Vec::new")]
    shells: Vec<T>,
}

/// both files of one package, held under the lock (dropped, it lets go)
pub struct Store {
    package: PathBuf,
    _lock: File,
}

impl Store {
    /// lock the package's shell files. The package must be a `*.agent` folder with an `agent.json`
    pub fn open(package: &Path) -> Result<Store, String> {
        crate::reminders::check_package(package)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(package.join(LOCK))
            .map_err(|e| format!("cannot open the lock: {e}"))?;
        // SAFETY: flock on an open descriptor we own; the lock goes when the file closes
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!("cannot lock the shells: {}", std::io::Error::last_os_error()));
        }
        Ok(Store { package: package.to_path_buf(), _lock: lock })
    }

    /// the shells to rerun; none when there is no file. An unreadable file is moved aside (and an audit
    /// entry made), and the second value says so. A file of another version is left alone, and is an error
    pub fn resume_shells(&self) -> Result<(Vec<ResumeShell>, Option<String>), String> {
        self.load(SHELLS)
    }

    /// the commands the last stop interrupted, as the file holds them
    pub fn stopped_shells(&self) -> Result<(Vec<StoppedShell>, Option<String>), String> {
        self.load(STOPPED)
    }

    /// keep `shell` to rerun at every start: one per label, a later start of the same label replaces it.
    /// An error when the agent already keeps [`MAX_RESUME`] others
    pub fn keep(&self, shell: ResumeShell) -> Result<(), String> {
        let (mut shells, _) = self.resume_shells()?;
        match shells.iter().position(|s| s.label == shell.label) {
            Some(at) => shells[at] = shell,
            None if shells.len() >= MAX_RESUME => {
                return Err(format!("this agent already keeps {MAX_RESUME} shells to rerun at every start: stop one first"))
            }
            None => shells.push(shell),
        }
        self.save(SHELLS, &shells)
    }

    /// a `shell-result` line (the answer to a `resume` run): when its command ended inside the call
    /// (`state` done), stop keeping its shell, so a command that is over is never rerun; whether one was dropped
    pub fn forget_ended(&self, result: &Value) -> Result<bool, String> {
        match (result["state"].as_str(), result["label"].as_str()) {
            (Some("done"), Some(label)) => self.forget(label),
            _ => Ok(false),
        }
    }

    /// stop keeping the shell with this label; whether there was one
    pub fn forget(&self, label: &str) -> Result<bool, String> {
        let (mut shells, _) = self.resume_shells()?;
        let before = shells.len();
        shells.retain(|s| s.label != label);
        if shells.len() == before {
            return Ok(false);
        }
        self.save(SHELLS, &shells)?;
        Ok(true)
    }

    /// replace `stopped.json` whole: what a clean stop interrupted. Empty removes the file
    pub fn set_stopped(&self, stopped: &[StoppedShell]) -> Result<(), String> {
        self.save(STOPPED, stopped)
    }

    fn load<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Result<(Vec<T>, Option<String>), String> {
        let path = self.package.join(name);
        let read = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<Listed<T>>(&text).map_err(|e| e.to_string()),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), None)),
            Err(e) => Err(e.to_string()),
        };
        let why = match read {
            Ok(file) if file.version == VERSION => return Ok((file.shells, None)),
            Ok(file) => {
                return Err(format!("{} is version {}, not {VERSION}: left alone, as a newer toolbox wrote it", path.display(), file.version))
            }
            Err(why) => why,
        };
        let bad = format!("{name}.bad");
        let moved = match fs::rename(&path, self.package.join(&bad)) {
            Ok(()) => format!("moved aside to {bad}"),
            Err(e) => format!("not moved aside: {e}"),
        };
        let note = format!("{}: {why}; {moved}", path.display());
        let mut fields = Map::new();
        fields.insert("event".into(), Value::String("unreadable".into()));
        fields.insert("detail".into(), Value::String(note.clone()));
        crate::report::note("shells", fields);
        Ok((Vec::new(), Some(note)))
    }

    /// write whole (a temporary file in the package, then a rename); an empty list removes the file
    fn save<T: Serialize>(&self, name: &str, shells: &[T]) -> Result<(), String> {
        let path = self.package.join(name);
        if shells.is_empty() {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("cannot write {name}: {e}")),
                _ => Ok(()),
            };
        }
        let mut text = serde_json::to_string_pretty(&ListedRef { version: VERSION, shells }).map_err(|e| e.to_string())?;
        text.push('\n');
        let tmp = self.package.join(format!("{name}.tmp"));
        (|| {
            let mut file = File::create(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            fs::rename(&tmp, &path)
        })()
        .map_err(|e| format!("cannot write {name}: {e}"))
    }
}

/// `fx-microtoolbox shells import --package P --file F`: add the shells in `file` (a list, or an object with a
/// `shells` list; each `{label, cwd, command}`) to the package's `shells.json`. An entry with no label or
/// command, a label already kept, or one past the limit is skipped. Says how many were added and skipped
pub fn import(package: &Path, file: &Path) -> Result<String, String> {
    let text = fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let json: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
    let entries = match &json {
        Value::Array(list) => list.clone(),
        other => other["shells"].as_array().cloned().ok_or("no list of shells in the file")?,
    };
    let store = Store::open(package)?;
    let (mut kept, bad) = store.resume_shells()?;
    let (mut added, mut skipped) = (0, 0);
    for entry in entries {
        let shell = match serde_json::from_value::<Entry>(entry) {
            Ok(e) if !e.label.is_empty() && !e.command.trim().is_empty() => {
                ResumeShell { label: e.label, cwd: e.cwd, command: e.command }
            }
            _ => {
                skipped += 1;
                continue;
            }
        };
        if kept.iter().any(|s| s.label == shell.label) || kept.len() >= MAX_RESUME {
            skipped += 1;
            continue;
        }
        kept.push(shell);
        added += 1;
    }
    if added > 0 {
        store.save(SHELLS, &kept)?;
    }
    let mut out = format!("imported {added} shells, skipped {skipped}");
    if let Some(note) = bad {
        out.push_str(&format!("\nnote: {note}"));
    }
    Ok(out)
}

/// `fx-microtoolbox shells import --package P --file F`
pub fn main(argv: &[String]) -> i32 {
    let usage = || {
        eprintln!("usage: fx-microtoolbox shells import --package P --file F");
        2
    };
    if argv.first().map(String::as_str) != Some("import") {
        return usage();
    }
    let mut given: std::collections::BTreeMap<&str, &str> = Default::default();
    let mut rest = argv[1..].iter();
    while let Some(flag) = rest.next() {
        let (Some(name), Some(value)) = (flag.strip_prefix("--"), rest.next()) else { return usage() };
        given.insert(name, value);
    }
    let (Some(package), Some(file)) = (given.get("package"), given.get("file")) else { return usage() };
    match import(Path::new(package), Path::new(file)) {
        Ok(text) => {
            println!("{text}");
            0
        }
        Err(why) => {
            tracing::error!(target: "shell_store", "{why}");
            1
        }
    }
}
