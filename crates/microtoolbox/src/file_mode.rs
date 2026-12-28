//! A file session's toolbox: MICA's file mode (docs/file-sessions.md in
//! fx-microprotocol). The file's conversation is an editor for one file; the
//! toolbox only tracks which files it has (its own, and those it has made:
//! created, duplicated to, renamed to).
//!
//! - **The policy:** `--file PATH` (its file, relative to the microspace
//!   root) and `--file-made PATH` for each file it has made, on the spawn
//!   parameters beside `--rules`; serve.rs keeps them up to date, from the
//!   runner's replies and the harness's `file_moved`
//! - **No narrowing:** the sandbox's rules alone decide what a file session
//!   may do, as in a folder session: no overlay on the profile, no check of
//!   the tool or of the path. Which tools exist is the harness's offer

use std::path::{Path, PathBuf};

use microprotocol_util as tpu;
use serde_json::{json, Map, Value};

/// the spawn parameter naming the session's file
pub const FILE_PARAM: &str = "--file";
/// the spawn parameter naming one file it has made (repeated)
pub const MADE_PARAM: &str = "--file-made";

/// the files a file session has: paths relative to the microspace root,
/// `/`-separated
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileMode {
    /// its own file
    pub file: String,
    /// the files it has made, in the order it made them
    pub made: Vec<String>,
}

/// a file the call makes or moves, once it has succeeded
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Making {
    /// a new file (file-create, file-duplicate): added to the files it made
    New(String),
    /// file-rename: one of its files, now at `to`
    Moved { from: String, to: String },
}

impl FileMode {
    /// its spawn parameters
    pub fn argv(&self) -> Vec<String> {
        let mut argv = vec![FILE_PARAM.to_string(), self.file.clone()];
        for made in &self.made {
            argv.extend([MADE_PARAM.to_string(), made.clone()]);
        }
        argv
    }

    /// as the runner's reply carries it
    pub fn to_json(&self) -> Value {
        json!({"file": self.file, "made": self.made})
    }

    /// from a runner's reply (`to_json`'s shape)
    pub fn from_json(value: &Value) -> Option<FileMode> {
        let file = value.get("file")?.as_str()?.to_string();
        let made = value.get("made")?.as_array()?.iter().map(|m| m.as_str().map(String::from)).collect::<Option<Vec<_>>>()?;
        Some(FileMode { file, made })
    }

    /// every path it may write: its file, then what it made
    pub fn writable(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.file.as_str()).chain(self.made.iter().map(String::as_str))
    }

    /// a file of its moved (its own rename, or the harness's `file_moved`):
    /// true when it was its own file
    pub fn moved(&mut self, from: &str, to: &str) -> bool {
        for made in self.made.iter_mut().filter(|m| m.as_str() == from) {
            *made = to.to_string();
        }
        let own = self.file == from;
        if own {
            self.file = to.to_string();
        }
        own
    }

    /// take in what a call made, once it succeeded: the file moved, when
    /// its own file did
    pub fn take(&mut self, making: &Making) -> Option<(String, String)> {
        match making {
            Making::New(path) => {
                if !self.writable().any(|w| w == path) {
                    self.made.push(path.clone());
                }
                None
            }
            Making::Moved { from, to } => self.moved(from, to).then(|| (from.clone(), to.clone())),
        }
    }
}

/// where `path` leads, for the rules and for comparing: its folder's real
/// path and its own name (a last-part symlink is not followed: a rename
/// moves the link, and a write through one is refused anyway)
pub fn placed(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(folder), Some(name)) => tpu::realpath(folder).join(name),
        _ => tpu::realpath(path),
    }
}

/// `path` (absolute, or relative to the root) as a path relative to the
/// microspace root, `/`-separated: None outside it
pub fn relative(root: &Path, path: &str) -> Option<String> {
    let absolute = match path.starts_with('/') {
        true => PathBuf::from(path),
        false => root.join(path),
    };
    let placed = placed(&tpu::normpath(&absolute));
    let inside = placed.strip_prefix(tpu::realpath(root)).ok()?;
    let text = inside.to_string_lossy().into_owned();
    (!text.is_empty()).then_some(text)
}

fn path_of<'a>(args: &'a Map<String, Value>, key: &str) -> &'a str {
    args.get(key).and_then(Value::as_str).unwrap_or("")
}

/// the file a file session's call would make or move, if it succeeds (`args`
/// placed already: absolute, or relative to the root); none for any other
/// call, or a path outside the microspace. Nothing is refused here: the rules
/// judge the call itself
pub fn making(root: &Path, tool: &str, args: &Map<String, Value>) -> Option<Making> {
    let inside = |key: &str| relative(root, path_of(args, key));
    match tool {
        "file-create" => inside("path").map(Making::New),
        "file-duplicate" => inside("to").map(Making::New),
        "file-rename" => Some(Making::Moved { from: inside("path")?, to: inside("to")? }),
        _ => None,
    }
}

/// whether a primitive's result says it did what it was asked (its errors
/// are results too)
pub fn succeeded(tool: &str, result: &str) -> bool {
    let verb = match tool {
        "file-create" => "created ",
        "file-duplicate" => "duplicated ",
        "file-rename" => "renamed ",
        _ => return false,
    };
    result.starts_with(verb)
}

#[cfg(test)]
mod tests;
