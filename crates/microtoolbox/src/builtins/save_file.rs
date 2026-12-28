//! save-file: a new file written from base64 data, for the toolbox's save routine (`save_to`). Not a tool the
//! model is offered: the toolbox calls it by name, always sandboxed, so the kernel judges the path.
//!
//! - the file is created exclusively: one that exists is never touched (reply `exists`)
//! - the folder must exist; a link in the path is refused as write-file does
//! - the reply is `saved <resolved path>`, `exists`, or an error text

use base64::Engine as _;
use microprotocol_util::pyfmt::{oserror, repr_str};
use serde_json::{Map, Value};
use std::io::Write as _;

use super::helpers as tk;
use super::{path_arg, Outcome, Param, Tool};

pub const NAME: &str = "save-file";

pub fn script() -> microprotocol_sandbox::scripts::TrustedScript {
    super::hidden_script(NAME, "a new file written from base64 data (the toolbox's save routine, not the model's)")
}

pub fn tool() -> Tool {
    Tool { name: NAME, function: "save_file", params: vec![Param { name: "path", default: None }, Param { name: "data", default: None }], run }
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    let (path, data) = (path_arg(args, "path")?, path_arg(args, "data")?);
    Ok(save_file(&path, &data).into())
}

pub fn save_file(path: &str, data: &str) -> String {
    if path.is_empty() {
        return "error: no path given".into();
    }
    if let Some(refused) = tk::link_refusal(path) {
        return refused;
    }
    let resolved = tk::resolve(path);
    let Some(parent) = resolved.parent().filter(|p| p.is_dir()) else {
        return format!("error: the folder of {} does not exist", repr_str(path));
    };
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(data) else {
        return "error: the data is not base64".into();
    };
    let opened = std::fs::OpenOptions::new().write(true).create_new(true).open(&resolved);
    let mut file = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return "exists".into(),
        Err(e) if tk::is_permission(&e) => return tk::denied_by_sandbox(path),
        Err(e) => return format!("error: could not write {}: {}", repr_str(path), oserror(&e, Some(&parent.to_string_lossy()))),
    };
    if let Err(e) = file.write_all(&bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = std::fs::remove_file(&resolved);
        return format!("error: could not write {}: {}", repr_str(path), oserror(&e, Some(&resolved.to_string_lossy())));
    }
    format!("saved {}", resolved.display())
}

#[cfg(test)]
mod tests;
