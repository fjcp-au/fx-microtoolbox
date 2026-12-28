//! The save routine: a tool result written whole to a file (`save_to`), and the note that replaces it.
//!
//! - what is written: JSON pretty-printed, CSV for a `.csv` path given a list of records, text as it came,
//!   images and other blobs as files of their own
//! - the write itself is a [`Put`] closure: the toolbox's is the sandboxed `save-file` child (the kernel
//!   judges the path), the tests' is a plain write into a temporary folder
//! - the design: `fx-agents-arch/docs/2026-12-02-tool-output-to-file-design.md`

use base64::Engine as _;
use microprotocol_util as tpu;
use microprotocol_util::pyfmt::repr_str;
use serde_json::{json, Map, Value};

use crate::session::SessionPolicy;

/// the most one file may hold
pub const MAX_BYTES: usize = 100 * 1024 * 1024;
const PREVIEW_LINES: usize = 20;
const PREVIEW_BYTES: usize = 2048;
/// the text a refused save still returns, cut to this many characters
pub const FALLBACK_CAP: usize = 50_000;

/// starts the reply of a built-in run with `save_to` when it succeeded: the whole page follows; the runner
/// strips it (a reply without it is an error or a notice, returned as it is)
pub const RAW_MARK: char = '\u{1}';
pub const NO_PAGING: &str = "error: offset and limit cannot be used with save_to: the whole response is saved";

pub struct Blob {
    pub ext: String,
    pub bytes: Vec<u8>,
}

pub enum Body {
    Empty,
    Json(Value),
    Text(String),
}

/// what a result holds: one main body, blobs (images and the like), and links only listed
pub struct Parts {
    pub body: Body,
    pub blobs: Vec<Blob>,
    pub links: Vec<String>,
}

/// the writer's answer for one file
pub enum Put {
    /// written, at this resolved path
    Saved(String),
    /// a file is there already
    Exists,
    /// the writer refused, with its reason
    Refused(String),
}

pub enum Target {
    /// a named file, absolute
    File(String),
    /// a folder (ends `/`, absolute): the tool names the file
    Folder(String),
}

pub struct Saved {
    pub path: String,
    pub bytes: u64,
    pub lines: u64,
    pub files: Vec<String>,
    pub note: String,
}

/// text, or text that parses whole as a JSON object or array
pub fn from_text(text: &str) -> Parts {
    let body = match serde_json::from_str::<Value>(text.trim()) {
        Ok(v @ (Value::Object(_) | Value::Array(_))) => Body::Json(v),
        _ => Body::Text(text.to_string()),
    };
    Parts { body, blobs: vec![], links: vec![] }
}

/// a raw `tools/call` result: `structuredContent` wins, text parts are joined with a blank line, blobs are
/// decoded, a resource link is only listed
pub fn from_mcp(result: &Value) -> Parts {
    let (mut texts, mut blobs, mut links) = (Vec::<String>::new(), Vec::new(), Vec::new());
    let blob = |data: &str, mime: &str| {
        base64::engine::general_purpose::STANDARD.decode(data).ok().map(|bytes| Blob { ext: ext_for_mime(mime), bytes })
    };
    for part in result.get("content").and_then(Value::as_array).into_iter().flatten() {
        let mime = part.get("mimeType").and_then(Value::as_str).unwrap_or("");
        match part.get("type").and_then(Value::as_str) {
            Some("text") => texts.push(part.get("text").and_then(Value::as_str).unwrap_or("").to_string()),
            Some("image" | "audio") => {
                blobs.extend(blob(part.get("data").and_then(Value::as_str).unwrap_or(""), mime));
            }
            Some("resource") => {
                let res = &part["resource"];
                let mime = res.get("mimeType").and_then(Value::as_str).unwrap_or("");
                if let Some(text) = res.get("text").and_then(Value::as_str) {
                    texts.push(text.to_string());
                } else if let Some(data) = res.get("blob").and_then(Value::as_str) {
                    blobs.extend(blob(data, mime));
                }
            }
            Some("resource_link") => links.extend(part.get("uri").and_then(Value::as_str).map(String::from)),
            _ => {}
        }
    }
    let body = match result.get("structuredContent").filter(|s| !s.is_null()) {
        Some(structured) => Body::Json(structured.clone()),
        None if texts.is_empty() => Body::Empty,
        None => return Parts { blobs, links, ..from_text(&texts.join("\n\n")) },
    };
    Parts { body, blobs, links }
}

pub fn ext_for_mime(mime: &str) -> String {
    let base = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let known = match base.as_str() {
        "image/png" => "png",
        "image/jpeg" | "image/jpg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        "audio/mpeg" => "mp3",
        "audio/wav" | "audio/x-wav" => "wav",
        "audio/ogg" => "ogg",
        "application/pdf" => "pdf",
        _ => "",
    };
    if !known.is_empty() {
        return known.into();
    }
    let sub: String = base.rsplit('/').next().unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    if sub.is_empty() { "bin".into() } else { sub }
}

/// the records of a CSV: a list of objects, or an object holding exactly one such list
fn records_of(v: &Value) -> Option<&Vec<Value>> {
    let list = match v {
        Value::Array(a) => a,
        Value::Object(m) if m.len() == 1 => m.values().next()?.as_array()?,
        _ => return None,
    };
    (!list.is_empty() && list.iter().all(Value::is_object)).then_some(list)
}

fn csv_cell(v: &Value) -> String {
    let text = match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Number(_) | Value::Bool(_) => v.to_string(),
        other => other.to_string(),
    };
    if text.contains([',', '"', '\n', '\r']) { format!("\"{}\"", text.replace('"', "\"\"")) } else { text }
}

/// (text, rows, columns): columns are the keys in first-seen order
fn to_csv(records: &[Value]) -> (String, usize, usize) {
    let mut columns: Vec<&str> = Vec::new();
    for record in records.iter().filter_map(Value::as_object) {
        for key in record.keys() {
            if !columns.contains(&key.as_str()) {
                columns.push(key);
            }
        }
    }
    let mut out = columns.iter().map(|c| csv_cell(&json!(c))).collect::<Vec<_>>().join(",");
    out.push('\n');
    for record in records.iter().filter_map(Value::as_object) {
        let cells: Vec<String> = columns.iter().map(|c| record.get(*c).map(csv_cell).unwrap_or_default()).collect();
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    (out, records.len(), columns.len())
}

fn num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn plural(n: u64, word: &str) -> String {
    if n == 1 { format!("1 {word}") } else { format!("{} {word}s", num(n)) }
}

fn count_lines(bytes: &[u8]) -> u64 {
    let newlines = bytes.iter().filter(|b| **b == b'\n').count() as u64;
    newlines + u64::from(!bytes.is_empty() && bytes.last() != Some(&b'\n'))
}

/// the first lines of a text file: at most 20, and 2 KB, whichever is shorter
fn preview(bytes: &[u8]) -> Option<(String, usize)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let (mut shown, mut lines) = (String::new(), 0);
    for line in text.split_inclusive('\n').take(PREVIEW_LINES) {
        if shown.len() + line.len() > PREVIEW_BYTES {
            if lines == 0 {
                let mut cut = PREVIEW_BYTES.min(line.len());
                while !line.is_char_boundary(cut) {
                    cut -= 1;
                }
                shown.push_str(&line[..cut]);
                lines = 1;
            }
            break;
        }
        shown.push_str(line);
        lines += 1;
    }
    Some((shown.trim_end_matches('\n').to_string(), lines))
}

struct Main {
    bytes: Vec<u8>,
    ext: String,
    detail: Vec<String>,
    /// a `.csv` path whose content is not records: the name changes to `.json`
    to_json: bool,
}

fn render_main(parts: &mut Parts, want_csv: bool) -> Option<Main> {
    let text_main = |bytes: Vec<u8>, ext: &str| Main { bytes, ext: ext.into(), detail: vec![], to_json: false };
    match &parts.body {
        Body::Json(v) => {
            if want_csv {
                if let Some(records) = records_of(v) {
                    let (csv, rows, cols) = to_csv(records);
                    let mut main = text_main(csv.into_bytes(), "csv");
                    main.detail.push(format!("CSV from JSON: {} rows, {} columns", num(rows as u64), num(cols as u64)));
                    return Some(main);
                }
            }
            let mut main = text_main(serde_json::to_vec_pretty(v).unwrap_or_default(), "json");
            if want_csv {
                main.to_json = true;
                main.detail.push("saved as JSON: a .csv needs a list of records, which this is not".into());
            }
            Some(main)
        }
        Body::Text(t) => Some(text_main(t.clone().into_bytes(), "txt")),
        Body::Empty if !parts.blobs.is_empty() => {
            let first = parts.blobs.remove(0);
            Some(Main { bytes: first.bytes, ext: first.ext, detail: vec![], to_json: false })
        }
        Body::Empty => None,
    }
}

/// `dir/name.ext` -> `dir/name`
fn stem_of(path: &str) -> &str {
    let name_at = path.rfind('/').map_or(0, |i| i + 1);
    match path[name_at..].rfind('.') {
        Some(i) if i > 0 => &path[..name_at + i],
        _ => path,
    }
}

/// write `parts` to `target`, the files named as the design says; `Err` is a refusal that lost nothing
pub fn save(tool: &str, target: &Target, stamp: &str, mut parts: Parts, put: &mut dyn FnMut(&str, &[u8]) -> Put) -> Result<Saved, String> {
    let want_csv = matches!(target, Target::File(p) if p.to_ascii_lowercase().ends_with(".csv"));
    let main = render_main(&mut parts, want_csv).ok_or("the result is empty: nothing to save")?;
    let biggest = main.bytes.len().max(parts.blobs.iter().map(|b| b.bytes.len()).max().unwrap_or(0));
    if biggest > MAX_BYTES {
        return Err(format!("a file would be {} bytes, over the {} MiB cap: nothing was written", num(biggest as u64), MAX_BYTES / (1024 * 1024)));
    }
    let path = match target {
        Target::File(p) => {
            let name = if main.to_json { format!("{}.json", stem_of(p)) } else { p.clone() };
            match put(&name, &main.bytes) {
                Put::Saved(resolved) => resolved,
                Put::Exists => return Err(format!("{} already exists: a saved file is never overwritten", repr_str(&name))),
                Put::Refused(why) => return Err(why),
            }
        }
        Target::Folder(dir) => {
            let mut saved = None;
            for n in 1..=1000 {
                let suffix = if n == 1 { String::new() } else { format!("-{n}") };
                match put(&format!("{dir}{tool}-{stamp}{suffix}.{}", main.ext), &main.bytes) {
                    Put::Saved(resolved) => {
                        saved = Some(resolved);
                        break;
                    }
                    Put::Exists => continue,
                    Put::Refused(why) => return Err(why),
                }
            }
            saved.ok_or_else(|| format!("no free file name in {}", repr_str(dir)))?
        }
    };
    let mut files = Vec::new();
    let mut notes = Vec::new();
    let stem = stem_of(&path).to_string();
    for (i, blob) in parts.blobs.iter().enumerate() {
        let name = format!("{stem}-{}.{}", i + 2, blob.ext);
        match put(&name, &blob.bytes) {
            Put::Saved(resolved) => files.push(resolved),
            Put::Exists => notes.push(format!("not saved, a file is there: {name}")),
            Put::Refused(why) => notes.push(format!("not saved: {name}: {why}")),
        }
    }
    let lines = if std::str::from_utf8(&main.bytes).is_ok() { count_lines(&main.bytes) } else { 0 };
    let mut head = format!("saved to {path}: {} bytes", num(main.bytes.len() as u64));
    let shown = preview(&main.bytes);
    if shown.is_some() {
        head.push_str(&format!(", {}", plural(lines, "line")));
    } else {
        head.push_str(" (binary)");
    }
    if !main.detail.is_empty() {
        head.push_str(&format!(" ({})", main.detail.join("; ")));
    }
    let mut note = head;
    if let Some((text, n)) = shown {
        if n > 0 {
            note.push_str(&format!("\nfirst {}:\n{text}", if n == 1 { "line".to_string() } else { format!("{n} lines") }));
        }
    }
    if !files.is_empty() {
        note.push_str(&format!("\nalso saved: {}", files.join(", ")));
    }
    for n in notes {
        note.push_str(&format!("\n{n}"));
    }
    if !parts.links.is_empty() {
        note.push_str(&format!("\nlinks in the result, not fetched: {}", parts.links.join(", ")));
    }
    Ok(Saved { path, bytes: main.bytes.len() as u64, lines, files, note })
}

/// the local clock as `HHMMSS`, for a folder-form file name
pub fn hhmmss() -> String {
    // SAFETY: `localtime_r` writes only into the `tm` it is given
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        format!("{:02}{:02}{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

/// `save_to` as the model gave it, made absolute: `$(tmp)/`, `$/` and `~/` expanded; a trailing `/` makes it a
/// folder. A path still relative is refused: the harness resolves one from the agent's working directory before it
/// reaches the toolbox, and a built-in's is placed before it is run
pub fn target_for(policy: &SessionPolicy, given: &str) -> Result<Target, String> {
    let expanded = tpu::roots::expand_leading_root(given, &crate::runner::call_roots(policy))
        .map_err(|e| format!("the path {} names no folder here: {e}", repr_str(given)))?;
    if !expanded.starts_with('/') {
        return Err(format!("the path {} is relative, and only the harness knows the agent's working directory: give an absolute path", repr_str(given)));
    }
    let absolute = expanded;
    Ok(if given.ends_with('/') {
        Target::Folder(if absolute.ends_with('/') { absolute } else { format!("{absolute}/") })
    } else {
        Target::File(absolute)
    })
}

/// the writer: one sandboxed `save-file` child per file, under the session's profile whatever the tool's own
pub fn sandboxed_put(policy: &SessionPolicy) -> impl FnMut(&str, &[u8]) -> Put + '_ {
    move |path: &str, bytes: &[u8]| {
        let mut args = Map::new();
        args.insert("path".into(), Value::String(path.into()));
        args.insert("data".into(), Value::String(base64::engine::general_purpose::STANDARD.encode(bytes)));
        let script = crate::builtins::save_file::script();
        match crate::runner::run_tool_script(policy, &script, crate::builtins::save_file::NAME, &args, true) {
            Ok((text, _)) => parse_reply(&text),
            Err(_) => Put::Refused("the writer did not run".into()),
        }
    }
}

fn parse_reply(text: &str) -> Put {
    match text.strip_prefix("saved ") {
        Some(path) => Put::Saved(path.trim().to_string()),
        None if text.trim() == "exists" => Put::Exists,
        None => Put::Refused(text.trim().trim_start_matches("error: ").to_string()),
    }
}

/// a text result saved to `given`: the note, or the refusal followed by the text cut to the cap
pub fn save_text(policy: &SessionPolicy, tool: &str, given: &str, text: &str) -> (String, Option<Saved>) {
    let outcome = target_for(policy, given).and_then(|target| save(tool, &target, &hhmmss(), from_text(text), &mut sandboxed_put(policy)));
    match outcome {
        Ok(saved) => (saved.note.clone(), Some(saved)),
        Err(why) => (refusal(&why, text), None),
    }
}

/// a refused save: the reason, then today's result cut to the cap
pub fn refusal(why: &str, text: &str) -> String {
    let cut: String = text.chars().take(FALLBACK_CAP).collect();
    format!("not saved: {why}\n{cut}")
}

#[cfg(test)]
mod tests;
