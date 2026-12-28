//! What this session has read: a file the agent edits or overwrites with a wrong sha
//! is told when the session never read it (or made it), since a sha made up out
//! of nothing is the likeliest cause.
//!
//! The record lives in `serve`, which lasts as long as the session: a built-in
//! tool is a child of a one-shot runner and keeps nothing between calls. A
//! restart of the session starts it empty, and the note says so.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;

use microprotocol_util as tpu;
use serde_json::{Map, Value};

use crate::runner;
use crate::session::{self, SessionPolicy};

/// said after a sha error on a file the session has no record of
pub const NOT_READ: &str = "\n(note: this session has no record of reading this file, so the sha may not have been taken from a \
                            read-file or a receipt: read the file with read-file first, and never make up or compute a sha; a restart of the \
                            session forgets what was read)";

#[derive(Default)]
pub struct Reads(Mutex<HashSet<PathBuf>>);

impl Reads {
    /// note what a finished file call did to the record, and add the note to a sha error on a file never read:
    /// `request` is the exec's tool request, `reply` the runner's (its `result` is changed)
    pub fn observe(&self, policy: &SessionPolicy, request: &Value, reply: &mut Value) {
        let Some(tool) = request["tool"].as_str().filter(|t| ["read-file", "write-file", "edit-file"].contains(t)) else { return };
        let Some(text) = reply["result"].as_str().map(str::to_owned) else { return };
        let Some(path) = placed_path(policy, request, tool) else { return };
        let mut seen = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !text.starts_with("error:") {
            // a read of an older version (`rev`) tells nothing of the file as it is
            // (read-file reads a null or empty `rev` as none)
            let old = tool == "read-file" && request["args"]["rev"].as_str().is_some_and(|r| !r.is_empty());
            if !old {
                seen.insert(path);
            }
        } else if is_sha_error(&text) && !seen.contains(&path) {
            reply["result"] = Value::String(format!("{text}{NOT_READ}"));
        }
    }
}

fn is_sha_error(text: &str) -> bool {
    text.starts_with("error: sha mismatch on ") || (text.starts_with("error: editing ") && text.contains("requires expected_sha"))
}

/// the absolute path the call names, placed as the runner places it
fn placed_path(policy: &SessionPolicy, request: &Value, tool: &str) -> Option<PathBuf> {
    let args: Map<String, Value> = request["args"].as_object()?.clone();
    let root = session::canonical_root(policy);
    let dir = match request["cwd"].as_str().unwrap_or(tpu::workdir::ROOT) {
        tpu::workdir::ROOT => None,
        cwd => Some(tpu::workdir::resolve(&root, cwd)),
    };
    let placed = runner::place_path(&args, tool, dir.as_deref(), &runner::call_roots(policy)).ok()?;
    // at the root a relative path is left as it is: the tool runs there
    let placed = root.join(placed.get("path")?.as_str()?);
    // `..`, `//` and symlinks name one file in many ways
    Some(std::fs::canonicalize(&placed).unwrap_or(placed))
}

#[cfg(test)]
mod tests;
