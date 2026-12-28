//! The editor's text and the file's bytes (docs/editor-protocol.md in
//! fx-microprotocol, "Text and offsets"): the text on the wire is UTF-8 with
//! `\n` line ends; the file keeps its own line ends, its byte-order mark and
//! its final newline (or its absence). And the line differences between two
//! texts, as edits (`editor-changes`) and as a merge's spans.

use std::ops::Range;
use std::path::Path;
use std::time::{Duration, Instant};

use microprotocol::editor::{utf16_len, Change, Difference, Span};
use similar::{capture_diff_slices_deadline, Algorithm, DiffTag};

const BOM: &str = "\u{feff}";

/// how long a line diff may take before it settles for a coarser answer
const DIFF_DEADLINE: Duration = Duration::from_secs(2);

/// how the file writes the text: what decoding took away, encoding puts back
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct Format {
    /// a byte-order mark first
    pub bom: bool,
    /// every line end is CRLF: the text has `\n`, the file `\r\n`. A file with
    /// any bare `\n` is taken as LF, its `\r`s kept in the text as they are,
    /// so nothing is lost either way
    pub crlf: bool,
}

/// why bytes are not an editor's text
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotText {
    /// not UTF-8 (another encoding, or binary)
    Encoding,
    /// a NUL byte: binary, though it decodes
    Binary,
}

/// a file's bytes as the editor's text, with how to write it back
pub fn decode(bytes: &[u8]) -> Result<(String, Format), NotText> {
    let text = std::str::from_utf8(bytes).map_err(|_| NotText::Encoding)?;
    if text.contains('\0') {
        return Err(NotText::Binary);
    }
    let (bom, text) = match text.strip_prefix(BOM) {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let crlf = text.contains("\r\n") && text.matches('\n').count() == text.matches("\r\n").count();
    let text = if crlf { text.replace("\r\n", "\n") } else { text.to_string() };
    Ok((text, Format { bom, crlf }))
}

/// the editor's text as the file's bytes
pub fn encode(text: &str, format: Format) -> Vec<u8> {
    let mut out = String::with_capacity(text.len() + 3);
    if format.bom {
        out.push_str(BOM);
    }
    match format.crlf {
        true => out.push_str(&text.replace('\n', "\r\n")),
        false => out.push_str(text),
    }
    out.into_bytes()
}

/// a text's lines, each with its `\n` (the last one may have none); an empty
/// text has none
fn lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

/// each line's start in UTF-16 units, and the text's end last
fn starts(lines: &[&str]) -> Vec<u64> {
    let mut out = Vec::with_capacity(lines.len() + 1);
    let mut at = 0;
    out.push(0);
    for line in lines {
        at += utf16_len(line);
        out.push(at);
    }
    out
}

/// the runs of lines that differ, in order, each as (old lines, new lines);
/// runs that touch are one
fn runs(old: &[&str], new: &[&str]) -> Vec<(Range<usize>, Range<usize>)> {
    let ops = capture_diff_slices_deadline(Algorithm::Myers, old, new, Some(Instant::now() + DIFF_DEADLINE));
    let mut out: Vec<(Range<usize>, Range<usize>)> = Vec::new();
    for op in ops {
        let (tag, o, n) = op.as_tag_tuple();
        if tag == DiffTag::Equal {
            continue;
        }
        match out.last_mut() {
            Some((lo, ln)) if lo.end == o.start && ln.end == n.start => {
                lo.end = o.end;
                ln.end = n.end;
            }
            _ => out.push((o, n)),
        }
    }
    out
}

/// the edits that turn `old` into `new`, line by line, applied in order (as
/// a step of `editor-changes`): what is unchanged keeps its place, so a view
/// keeps its cursor and scroll
pub fn changes(old: &str, new: &str) -> Vec<Change> {
    let (old_lines, new_lines) = (lines(old), lines(new));
    let (old_at, new_at) = (starts(&old_lines), starts(&new_lines));
    runs(&old_lines, &new_lines).into_iter().map(|(o, n)| {
        // the earlier changes have made everything before this run the new text's
        let from = new_at[n.start];
        Change { from, to: from + (old_at[o.end] - old_at[o.start]), text: new_lines[n].concat() }
    }).collect()
}

/// the differences between the editor's text and the disk's, as a merge
/// shows them: spans of whole lines in each, in order
pub fn differences(yours: &str, disk: &str) -> Vec<Difference> {
    let (yours_lines, disk_lines) = (lines(yours), lines(disk));
    let (yours_at, disk_at) = (starts(&yours_lines), starts(&disk_lines));
    runs(&yours_lines, &disk_lines).into_iter().map(|(y, d)| Difference {
        yours: Span { from: yours_at[y.start], to: yours_at[y.end] },
        disk: Span { from: disk_at[d.start], to: disk_at[d.end] },
    }).collect()
}

/// a text file's media type, for the front end's highlighting: by its
/// extension, the suite's languages first; `text/plain` otherwise
pub fn media_type(path: &Path) -> &'static str {
    let extension = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    match extension.as_str() {
        "md" | "markdown" => "text/markdown",
        "rs" => "text/x-rust",
        "swift" => "text/x-swift",
        "py" => "text/x-python",
        "toml" => "application/toml",
        "json" | "jsonl" => "application/json",
        "yaml" | "yml" => "application/yaml",
        "sh" | "bash" | "zsh" => "text/x-shellscript",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "ts" => "text/x-typescript",
        "xml" | "svg" => "application/xml",
        "csv" => "text/csv",
        _ => "text/plain",
    }
}
