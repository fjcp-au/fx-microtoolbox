//! edit-file: targeted edits to an existing text file; one atomic write,
//! all-or-nothing, guarded by one expected_sha. An edit may be anchored to
//! the line (`anchor`): the exactly-once rule then counts only the matches
//! that start a line, end a line, or are whole lines --- what agents used
//! `sed -i 's/^...$/.../'` for.

use std::path::Path;

use microprotocol_util::pyfmt::{repr_str, splitlines};
use serde_json::{json, Map, Value};

use super::helpers as tk;
use super::{path_arg, str_arg, Outcome, Param, Tool};

pub fn tool() -> Tool {
    Tool {
        name: "edit-file",
        function: "edit_file",
        params: vec![Param { name: "path", default: None },
                     Param { name: "old_string", default: Some(json!("")) },
                     Param { name: "new_string", default: Some(json!("")) },
                     Param { name: "expected_sha", default: Some(json!("")) },
                     Param { name: "edits", default: Some(Value::Null) },
                     Param { name: "anchor", default: Some(json!("")) }],
        run,
    }
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    let path = path_arg(args, "path")?;
    edit_file_anchored(&path, &args["old_string"], &args["new_string"], &str_arg(args, "expected_sha"), &args["edits"], &args["anchor"])
        .map(Outcome::from)
}

/// where an edit's `old_string` must sit in the line(s) it matches
#[derive(Clone, Copy, Debug, PartialEq)]
enum Anchor {
    /// it starts at the start of a line
    LineStart,
    /// it ends at the end of a line
    LineEnd,
    /// both: it is whole lines
    WholeLine,
}

/// the keys of one object in `edits`
const EDIT_FIELDS: [&str; 3] = ["old_string", "new_string", "anchor"];

const ANCHORS: &str = "\"line_start\", \"line_end\" or \"whole_line\"";

impl Anchor {
    /// `Ok(None)`: none given (null or empty); `Err`: the error reply for an unknown value
    fn parse(value: &Value, whose: &str) -> Result<Option<Anchor>, String> {
        match value {
            Value::Null => Ok(None),
            Value::String(s) => match s.as_str() {
                "" => Ok(None),
                "line_start" => Ok(Some(Anchor::LineStart)),
                "line_end" => Ok(Some(Anchor::LineEnd)),
                "whole_line" => Ok(Some(Anchor::WholeLine)),
                other => Err(format!("error: {whose}anchor {} is not one of {ANCHORS}", repr_str(other))),
            },
            _ => Err(format!("error: {whose}anchor must be a string: {ANCHORS}")),
        }
    }

    /// the phrase the messages use: where the text must be
    fn phrase(self) -> &'static str {
        match self {
            Anchor::LineStart => "at the start of a line",
            Anchor::LineEnd => "at the end of a line",
            Anchor::WholeLine => "as whole lines (from a line start to a line end)",
        }
    }

    fn holds(self, text: &str, start: usize, len: usize) -> bool {
        let bytes = text.as_bytes();
        let at_start = start == 0 || bytes[start - 1] == b'\n';
        // a needle that ends with a newline ends at a line end by itself
        let end = start + len;
        // a CRLF line ends before its `\r`
        let at_end = end == bytes.len() || bytes[end] == b'\n' || (bytes[end] == b'\r' && bytes.get(end + 1) == Some(&b'\n'))
            || (len > 0 && bytes[end - 1] == b'\n');
        match self {
            Anchor::LineStart => at_start,
            Anchor::LineEnd => at_end,
            Anchor::WholeLine => at_start && at_end,
        }
    }
}

/// one edit: the text, its replacement, and where in the line the text must sit
struct Edit {
    old: String,
    new: String,
    anchor: Option<Anchor>,
}

/// one targeted edit (old_string/new_string) or a batch (`edits`): the pairs
/// apply in order to the same file in a single atomic write guarded by one
/// expected_sha --- all-or-nothing. over the toolbox wire `edits` is a list; on
/// the human CLI it is a JSON string.
#[cfg(test)]
pub fn edit_file(path: &str, old_string: &Value, new_string: &Value, expected_sha: &str, edits: &Value)
                 -> Result<String, String> {
    edit_file_anchored(path, old_string, new_string, expected_sha, edits, &Value::Null)
}

/// `edit_file` with `anchor`: for the single form, where `old_string` must sit in its line(s); in the batch
/// form each edit carries its own `anchor` and this one must be absent
pub fn edit_file_anchored(path: &str, old_string: &Value, new_string: &Value, expected_sha: &str, edits: &Value,
                          anchor: &Value) -> Result<String, String> {
    if path.is_empty() {
        return Ok("error: no path given --- edit-file requires 'path' (the file to edit) on EVERY call, in both \
                   single-edit (old_string/new_string) and batch (edits) form; the edits array is per-file. retry with \
                   path + edits + expected_sha".into());
    }
    let parsed;
    let edits = match edits {
        Value::String(text) => match serde_json::from_str::<Value>(text) {
            Ok(v) => {
                parsed = v;
                &parsed
            }
            Err(_) => return Ok("error: edits must be a JSON array of {old_string, new_string} objects".into()),
        },
        other => other,
    };
    let truthy = |v: &Value| microprotocol_util::pyfmt::truthy(v);
    let pairs: Vec<Edit> = if !edits.is_null() {
        if truthy(old_string) || truthy(new_string) {
            return Ok("error: pass either old_string/new_string or edits, not both".into());
        }
        if truthy(anchor) {
            return Ok("error: with edits, give `anchor` inside each edit, not beside them".into());
        }
        let Some(list) = edits.as_array().filter(|l| !l.is_empty()) else {
            return Ok("error: edits must be a non-empty array of {old_string, new_string} objects".into());
        };
        let mut pairs = Vec::new();
        for (i, edit) in list.iter().enumerate() {
            // a field this version doesn't know is refused, not dropped: a later option must not run unseen
            if let Some(key) = edit.as_object().and_then(|o| o.keys().find(|k| !EDIT_FIELDS.contains(&k.as_str()))) {
                return Ok(format!("error: edits[{}] has an unknown field {} --- an edit takes {}", i + 1, repr_str(key),
                                  EDIT_FIELDS.join(", ")));
            }
            let anchor = match Anchor::parse(edit.get("anchor").unwrap_or(&Value::Null), &format!("edits[{}] ", i + 1)) {
                Ok(anchor) => anchor,
                Err(message) => return Ok(message),
            };
            match (edit.get("old_string").and_then(Value::as_str), edit.get("new_string").and_then(Value::as_str)) {
                (Some(old), Some(new)) if !old.is_empty() => pairs.push(Edit { old: old.to_string(), new: new.to_string(), anchor }),
                _ => return Ok(format!("error: edits[{}] must be an object with a non-empty 'old_string' and a \
                                        'new_string' string (empty deletes the matched text)", i + 1)),
            }
        }
        pairs
    } else {
        let old = match old_string {
            Value::String(s) if !s.is_empty() => s.clone(),
            v if !truthy(v) => return Ok("error: old_string must be a non-empty string".into()),
            v => microprotocol_util::pyfmt::py_str(v),
        };
        let Some(new) = new_string.as_str().map(String::from) else {
            return Ok("error: new_string must be a string (empty is allowed --- it deletes the matched text)".into());
        };
        let anchor = match Anchor::parse(anchor, "") {
            Ok(anchor) => anchor,
            Err(message) => return Ok(message),
        };
        vec![Edit { old, new, anchor }]
    };

    if let Some(refused) = tk::link_refusal(path) {
        return Ok(refused);
    }
    let given = tk::given_path(path);
    if given.symlink_metadata().map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Ok(format!("error: {} is a symlink --- refusing to edit through it; replace the link yourself or point \
                           the call at a real file", repr_str(path)));
    }
    let resolved = tk::resolve(path);
    if !resolved.is_file() {
        return Ok(format!("error: {} does not exist --- edit-file only edits existing files; create it with write-file",
                          repr_str(path)));
    }
    let raw = match tk::read_bytes(&resolved) {
        Ok(r) => r,
        Err(e) if tk::is_permission(&e) => return Ok(tk::denied_by_sandbox(path)),
        Err(e) => return Err(format!("{}: {}", tk::error_class(&e), microprotocol_util::pyfmt::oserror(&e, Some(&resolved.to_string_lossy())))),
    };
    if let Some(error) = tk::sha_guard(&raw, expected_sha, path) {
        return Ok(error);
    }
    let Ok(text) = String::from_utf8(raw) else {
        // a lossy decode would rewrite every undecodable byte on write-back ---
        // bytes the model never saw, corrupting the file
        return Ok(format!("error: {} is not valid UTF-8 --- edit-file refuses it; edit it with run-shell (e.g. a \
                           scripting tool) instead", repr_str(path)));
    };
    let updated = match apply_edits(text, &pairs, &resolved) {
        Ok(t) => t,
        Err(message) => return Ok(message),
    };
    let n = pairs.len();
    tk::atomic_write(&resolved, updated.as_bytes(),
                     &format!("edited {}: {n} replacement{}, now {} lines", resolved.display(),
                              if n == 1 { "" } else { "s" }, splitlines(&updated).len()))
}

/// 1-based line numbers where needle occurs in text (overlapping occurrences too)
fn match_lines(text: &str, needle: &str) -> Vec<usize> {
    let mut found = Vec::new();
    let mut start = 0;
    while let Some(idx) = text[start..].find(needle).map(|i| i + start) {
        found.push(text[..idx].matches('\n').count() + 1);
        start = idx + text[idx..].chars().next().map(char::len_utf8).unwrap_or(1);
        if start > text.len() {
            break;
        }
    }
    found
}

fn edit_miss_msg(resolved: &Path, text: &str, old: &str) -> String {
    // the usual suspects, in order: line endings, trailing whitespace, indentation
    if text.replace("\r\n", "\n").contains(old) {
        return "error: old_string not found exactly, but matches after normalizing CRLF line endings --- edit-file does \
                not support CRLF files".into();
    }
    let stripped: Vec<&str> = text.split('\n').map(str::trim_end).collect();
    if stripped.join("\n").contains(old) {
        return "error: old_string not found exactly, but matches when trailing whitespace is ignored --- check trailing \
                spaces on those lines".into();
    }
    let dedented: Vec<&str> = text.split('\n').map(str::trim_start).collect();
    if dedented.join("\n").contains(old) {
        return "error: old_string not found exactly, but matches when indentation is ignored --- check leading \
                whitespace (tabs vs spaces?)".into();
    }
    format!("error: old_string not found in {} --- read-file it again and copy the text exactly", resolved.display())
}

fn lines_shown(mut lines: Vec<usize>) -> String {
    lines.sort();
    lines.dedup();
    let mut shown = lines.iter().take(5).map(usize::to_string).collect::<Vec<_>>().join(", ");
    if lines.len() > 5 {
        shown.push_str(&format!(" (+{} more)", lines.len() - 5));
    }
    format!("line{} {shown}", if lines.len() == 1 { "" } else { "s" })
}

fn ambiguous_match_msg(text: &str, old: &str, count: usize) -> String {
    let shown = lines_shown(match_lines(text, old));
    format!("error: old_string matches {count} locations (on {shown}) --- include more surrounding context to make it unique")
}

/// the byte offsets where `old` occurs in `text` with its anchor holding (overlapping occurrences too)
fn anchored_matches(text: &str, old: &str, anchor: Anchor) -> Vec<usize> {
    let mut found = Vec::new();
    let mut start = 0;
    while let Some(idx) = text[start..].find(old).map(|i| i + start) {
        if anchor.holds(text, idx, old.len()) {
            found.push(idx);
        }
        start = idx + text[idx..].chars().next().map(char::len_utf8).unwrap_or(1);
        if start > text.len() {
            break;
        }
    }
    found
}

fn line_of(text: &str, offset: usize) -> usize {
    text[..offset].matches('\n').count() + 1
}

/// an anchored old_string with no match where it must sit: where it does occur, if anywhere
fn anchored_miss_msg(resolved: &Path, text: &str, old: &str, anchor: Anchor) -> String {
    let elsewhere = match_lines(text, old);
    if elsewhere.is_empty() {
        return edit_miss_msg(resolved, text, old);
    }
    format!("error: old_string occurs on {} but never {} --- anchor says it must; drop `anchor`, or fix old_string",
            lines_shown(elsewhere), anchor.phrase())
}

/// apply each old->new pair to the evolving text; the first miss or ambiguous
/// match aborts the whole batch (nothing written yet --- all-or-nothing).
fn apply_edits(mut text: String, pairs: &[Edit], resolved: &Path) -> Result<String, String> {
    let fail = |i: usize, msg: String| -> String {
        // a lone pair keeps the bare message; only batches say which edit failed
        if pairs.len() > 1 { format!("edit {i} of {}: {msg}", pairs.len()) } else { msg }
    };
    for (i, Edit { old, new, anchor }) in pairs.iter().enumerate() {
        if let Some(anchor) = *anchor {
            // only the matches where the anchor holds count, for the exactly-once rule too
            let at = anchored_matches(&text, old, anchor);
            match at.as_slice() {
                [] => {
                    let msg = anchored_miss_msg(resolved, &text, old, anchor);
                    return Err(fail(i + 1, msg.strip_prefix("error: ").unwrap_or(&msg).to_string()));
                }
                [one] => text.replace_range(*one..*one + old.len(), new),
                many => {
                    let shown = lines_shown(many.iter().map(|at| line_of(&text, *at)).collect());
                    return Err(fail(i + 1, format!("old_string matches {} locations {} (on {shown}) --- \
                                                    include more of the line to make it unique", many.len(), anchor.phrase())));
                }
            }
            continue;
        }
        let count = text.matches(old.as_str()).count();
        if count == 0 {
            let msg = edit_miss_msg(resolved, &text, old);
            return Err(fail(i + 1, msg.strip_prefix("error: ").unwrap_or(&msg).to_string()));
        }
        if count > 1 {
            return Err(fail(i + 1, ambiguous_match_msg(&text, old, count)));
        }
        text = text.replacen(old.as_str(), new, 1);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_and_batch() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("e.txt");
        std::fs::write(&f, "alpha\nbeta\nbeta\n").unwrap();
        let p = f.to_string_lossy().into_owned();
        let sha = tk::short_sha(b"alpha\nbeta\nbeta\n");
        let out = edit_file(&p, &json!("beta"), &json!("x"), &sha, &Value::Null).unwrap();
        assert_eq!(out, "error: old_string matches 2 locations (on lines 2, 3) --- include more surrounding context to make it unique");
        let out = edit_file(&p, &json!(""), &json!(""), &sha,
                            &json!([{"old_string": "alpha", "new_string": "A"}, {"old_string": "zeta", "new_string": "Z"}])).unwrap();
        assert!(out.starts_with("edit 2 of 2: old_string not found in "), "{out}");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "alpha\nbeta\nbeta\n", "all-or-nothing");
        let out = edit_file(&p, &Value::Null, &Value::Null, &sha,
                            &json!("[{\"old_string\": \"alpha\\n\", \"new_string\": \"\"}]")).unwrap();
        assert!(out.contains(": 1 replacement, now 2 lines, sha="), "{out}");
        std::fs::write(&f, "x  \ny\n").unwrap();
        let out = edit_file(&p, &json!("x\ny"), &json!("q"), &tk::short_sha(b"x  \ny\n"), &Value::Null).unwrap();
        assert!(out.contains("trailing whitespace is ignored"), "{out}");
        assert!(edit_file(&p, &json!("a"), &json!("b"), "", &json!([])).unwrap().contains("not both"));
    }

    use std::path::PathBuf;

    fn tmp() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        (dir, real)
    }

    fn sha_of(path: &Path) -> String {
        let out = super::super::read_file::read_file(&path.to_string_lossy(), &json!(1), &json!(500));
        out.split("sha=").nth(1).unwrap()[..12].to_string()
    }

    /// write_fixture: alpha/beta/gamma and its sha
    fn fixture(root: &Path) -> (PathBuf, String) {
        let f = root.join("f.txt");
        std::fs::write(&f, "alpha\nbeta\ngamma\n").unwrap();
        let sha = sha_of(&f);
        (f, sha)
    }

    fn single(f: &Path, old: &str, new: &str, sha: &str) -> String {
        edit_file(&f.to_string_lossy(), &json!(old), &json!(new), sha, &Value::Null).unwrap()
    }

    fn batch(f: &Path, edits: Value, sha: &str) -> String {
        edit_file(&f.to_string_lossy(), &json!(""), &json!(""), sha, &edits).unwrap()
    }

    fn file(f: &Path) -> String {
        std::fs::read_to_string(f).unwrap()
    }

    #[test]
    fn edit_happy() {
        let (_d, root) = tmp();
        let (f, sha) = fixture(&root);
        assert!(single(&f, "beta", "BETA", &sha).contains("edited"));
        assert_eq!(file(&f), "alpha\nBETA\ngamma\n");
    }

    #[test]
    fn edit_requires_sha() {
        let (_d, root) = tmp();
        let (f, _) = fixture(&root);
        assert!(single(&f, "beta", "BETA", "").contains("requires expected_sha"));
    }

    #[test]
    fn edit_sha_mismatch() {
        let (_d, root) = tmp();
        let (f, _) = fixture(&root);
        assert!(single(&f, "beta", "BETA", &"0".repeat(12)).contains("sha mismatch"));
    }

    #[test]
    fn edit_missing_file() {
        let (_d, root) = tmp();
        assert!(single(&root.join("nope.txt"), "a", "b", &"0".repeat(12)).contains("does not exist"));
    }

    #[test]
    fn edit_no_path() {
        assert_eq!(edit_file("", &json!(""), &json!(""), "", &Value::Null).unwrap(),
                   "error: no path given --- edit-file requires 'path' (the file to edit) on EVERY call, \
                    in both single-edit (old_string/new_string) and batch (edits) form; \
                    the edits array is per-file. retry with path + edits + expected_sha");
    }

    #[test]
    fn edit_no_path_batch_form() {
        let out = edit_file("", &json!(""), &json!(""), "", &json!([{"old_string": "a", "new_string": "b"}])).unwrap();
        assert!(out.contains("retry with path + edits + expected_sha"));
    }

    #[test]
    fn edit_empty_old_string() {
        let (_d, root) = tmp();
        let (f, sha) = fixture(&root);
        assert!(single(&f, "", "x", &sha).contains("must be a non-empty string"));
    }

    /// a null new_string is refused (it is not a string)
    #[test]
    fn edit_non_string_new_string() {
        let (_d, root) = tmp();
        let (f, sha) = fixture(&root);
        let out = edit_file(&f.to_string_lossy(), &json!("beta"), &Value::Null, &sha, &Value::Null).unwrap();
        assert!(out.contains("must be a string"), "{out}");
        assert_eq!(file(&f), "alpha\nbeta\ngamma\n");
    }

    #[test]
    fn edit_miss_plain() {
        let (_d, root) = tmp();
        let (f, sha) = fixture(&root);
        assert!(single(&f, "omega", "x", &sha).contains("old_string not found in"));
    }

    #[test]
    fn edit_miss_crlf() {
        let (_d, root) = tmp();
        let f = root.join("crlf.txt");
        std::fs::write(&f, b"alpha\r\nbeta\r\n").unwrap();
        assert!(single(&f, "alpha\nbeta", "x", &sha_of(&f)).contains("matches after normalizing CRLF line endings"));
    }

    #[test]
    fn edit_miss_trailing_whitespace() {
        let (_d, root) = tmp();
        let f = root.join("ws.txt");
        std::fs::write(&f, "alpha  \nbeta\n").unwrap();
        assert!(single(&f, "alpha\nbeta", "x", &sha_of(&f)).contains("matches when trailing whitespace is ignored"));
    }

    #[test]
    fn edit_miss_indentation() {
        let (_d, root) = tmp();
        let f = root.join("ind.txt");
        std::fs::write(&f, "alpha\n\tbeta\n").unwrap();
        assert!(single(&f, "alpha\nbeta", "x", &sha_of(&f)).contains("matches when indentation is ignored"));
    }

    #[test]
    fn edit_non_unique() {
        let (_d, root) = tmp();
        let f = root.join("dup.txt");
        std::fs::write(&f, "dup\nmid\ndup\n").unwrap();
        let out = single(&f, "dup", "x", &sha_of(&f));
        assert!(out.contains("matches 2 locations") && !out.contains("(+0 more)"), "{out}");
    }

    /// past five matching lines the list is cut with a (+N more) tail
    #[test]
    fn edit_non_unique_many_lines() {
        let (_d, root) = tmp();
        let f = root.join("dup.txt");
        std::fs::write(&f, "dup\n".repeat(7)).unwrap();
        let out = single(&f, "dup", "x", &sha_of(&f));
        assert_eq!(out, "error: old_string matches 7 locations (on lines 1, 2, 3, 4, 5 (+2 more)) --- include more surrounding \
                         context to make it unique");
    }

    #[test]
    fn edit_batch_applies_in_order() {
        let (_d, root) = tmp();
        let f = root.join("batch.txt");
        std::fs::write(&f, "alpha\nbeta\ngamma\n").unwrap();
        let out = batch(&f, json!([{"old_string": "beta", "new_string": "B"}, {"old_string": "gamma", "new_string": "G"}]), &sha_of(&f));
        assert!(out.contains("2 replacements"), "{out}");
        assert_eq!(file(&f), "alpha\nB\nG\n");
    }

    #[test]
    fn edit_batch_later_edit_sees_earlier_replacement() {
        let (_d, root) = tmp();
        let f = root.join("chain.txt");
        std::fs::write(&f, "one two\n").unwrap();
        let out = batch(&f, json!([{"old_string": "one", "new_string": "two"}, {"old_string": "two two", "new_string": "three"}]),
                        &sha_of(&f));
        assert!(!out.contains("error:"), "{out}");
        assert_eq!(file(&f), "three\n");
    }

    #[test]
    fn edit_batch_all_or_nothing_on_miss() {
        let (_d, root) = tmp();
        let f = root.join("atomic.txt");
        std::fs::write(&f, "alpha\nbeta\n").unwrap();
        let out = batch(&f, json!([{"old_string": "alpha", "new_string": "A"}, {"old_string": "omega", "new_string": "X"}]), &sha_of(&f));
        assert!(out.contains("edit 2 of 2") && out.contains("old_string not found in"), "{out}");
        assert_eq!(file(&f), "alpha\nbeta\n");
    }

    #[test]
    fn edit_batch_all_or_nothing_on_ambiguous() {
        let (_d, root) = tmp();
        let f = root.join("atomic2.txt");
        std::fs::write(&f, "dup\ndup\n").unwrap();
        let out = batch(&f, json!([{"old_string": "dup", "new_string": "x"}]), &sha_of(&f));
        assert!(out.contains("matches 2 locations") && !out.contains("edit 1 of 1"), "{out}");
        assert_eq!(file(&f), "dup\ndup\n");
    }

    #[test]
    fn edit_batch_rejects_both_forms() {
        let (_d, root) = tmp();
        let f = root.join("both.txt");
        std::fs::write(&f, "alpha\n").unwrap();
        let out = edit_file(&f.to_string_lossy(), &json!("alpha"), &json!("A"), &sha_of(&f),
                            &json!([{"old_string": "a", "new_string": "b"}])).unwrap();
        assert!(out.contains("not both"), "{out}");
    }

    #[test]
    fn edit_batch_validates_shape() {
        let (_d, root) = tmp();
        let f = root.join("shape.txt");
        std::fs::write(&f, "alpha\n").unwrap();
        let sha = sha_of(&f);
        assert!(batch(&f, json!([]), &sha).contains("non-empty array"));
        assert!(batch(&f, json!({"old_string": "alpha"}), &sha).contains("non-empty array"));
        assert!(batch(&f, json!([{"old_string": "", "new_string": "x"}]), &sha).contains("edits[1] must be"));
        assert!(batch(&f, json!([{"old_string": "alpha"}]), &sha).contains("edits[1] must be"));
        assert!(batch(&f, json!(["alpha->A"]), &sha).contains("edits[1] must be"));
        assert_eq!(file(&f), "alpha\n");
    }

    #[test]
    fn edit_batch_single_edit_reports_singular() {
        let (_d, root) = tmp();
        let f = root.join("one.txt");
        std::fs::write(&f, "alpha\nbeta\n").unwrap();
        let out = batch(&f, json!([{"old_string": "beta", "new_string": "B"}]), &sha_of(&f));
        assert!(out.contains("1 replacement,"), "{out}");
        assert_eq!(file(&f), "alpha\nB\n");
    }

    /// regression (GLM-013): a non-UTF-8 file is refused, never rewritten
    #[test]
    fn edit_file_refuses_non_utf8() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        let raw = b"caf\xe9 na\xefve".to_vec();
        std::fs::write(&f, &raw).unwrap();
        let out = single(&f, "caf", "CARIBOU", &tk::short_sha(&raw));
        assert!(out.contains("not valid UTF-8"), "{out}");
        assert_eq!(std::fs::read(&f).unwrap(), raw);
    }

    #[test]
    fn edit_file_json_string_edits_and_bad_json() {
        let (_d, root) = tmp();
        let f = root.join("x.txt");
        super::super::write_file::write_file(&f.to_string_lossy(), "hello", "", false).unwrap();
        let sha = tk::short_sha(&std::fs::read(&f).unwrap());
        let edits = json!([{"old_string": "hello", "new_string": "bye"}]).to_string();
        let out = edit_file(&f.to_string_lossy(), &json!(""), &json!(""), &sha, &json!(edits)).unwrap();
        assert!(out.starts_with("edited "), "{out}");
        let out = edit_file(&f.to_string_lossy(), &json!(""), &json!(""), "", &json!("[not json")).unwrap();
        assert!(out.starts_with("error: edits must be a JSON array"), "{out}");
    }

    /// a non-permission read failure is the exception reply (an OSError)
    #[test]
    #[cfg(target_os = "linux")] // /proc/self/mem: a file whose read fails with EIO
    fn edit_unreadable_is_an_exception() {
        let err = edit_file("/proc/self/mem", &json!("a"), &json!("b"), "x", &Value::Null).err().unwrap();
        assert_eq!(err, "OSError: [Errno 5] Input/output error");
    }

    fn anchored(f: &Path, old: &str, new: &str, anchor: &str) -> String {
        edit_file_anchored(&f.to_string_lossy(), &json!(old), &json!(new), &sha_of(f), &Value::Null, &json!(anchor)).unwrap()
    }

    /// `whole_line`: the text must be whole lines, and only those matches count for exactly-once: what
    /// `sed -i 's/^status: wip$/status: done/'` was used for, with `status: wip` also inside a longer line
    #[test]
    fn anchor_whole_line_counts_only_whole_line_matches() {
        let (_d, root) = tmp();
        let f = root.join("a.md");
        std::fs::write(&f, "status: wip\nnote: status: wip\nstatus: wip later\n").unwrap();
        assert!(single(&f, "status: wip", "x", &sha_of(&f)).contains("matches 3 locations"), "unanchored is ambiguous");
        let out = anchored(&f, "status: wip", "status: done", "whole_line");
        assert!(out.contains("1 replacement"), "{out}");
        assert_eq!(file(&f), "status: done\nnote: status: wip\nstatus: wip later\n");
    }

    #[test]
    fn anchor_line_start_and_line_end() {
        let (_d, root) = tmp();
        let f = root.join("b.txt");
        std::fs::write(&f, "name = a\nx name = b\nname = c\n").unwrap();
        assert!(anchored(&f, "name =", "n =", "line_start").contains("old_string matches 2 locations at the start of a line (on lines 1, 3)"));
        assert!(anchored(&f, "name = b", "name = B", "line_start").contains("never at the start of a line"));
        assert!(anchored(&f, "name = b", "name = B", "line_end").contains("1 replacement"));
        assert_eq!(file(&f), "name = a\nx name = B\nname = c\n");
        std::fs::write(&f, "a b\nb\nc b d\n").unwrap();
        assert!(anchored(&f, "b", "B", "line_end").contains("matches 2 locations at the end of a line (on lines 1, 2)"));
        // "b\nc" starts a line but its end is mid-line (`c b d`)
        assert!(anchored(&f, "b\nc", "B\nc", "line_end").contains("occurs on line 2 but never at the end of a line"));
        assert_eq!(file(&f), "a b\nb\nc b d\n");
    }

    /// whole lines span several lines; a trailing newline in old_string is part of the match and still whole
    #[test]
    fn anchor_whole_line_multi_line_and_trailing_newline() {
        let (_d, root) = tmp();
        let f = root.join("c.txt");
        std::fs::write(&f, "one\ntwo\nthree\nxtwo\nthree\n").unwrap();
        assert!(anchored(&f, "two\nthree", "2\n3", "whole_line").contains("1 replacement"));
        assert_eq!(file(&f), "one\n2\n3\nxtwo\nthree\n");
        assert!(anchored(&f, "xtwo\n", "", "whole_line").contains("1 replacement"), "a deleted whole line, newline too");
        assert_eq!(file(&f), "one\n2\n3\nthree\n");
        // the last line, with no trailing newline in the file
        std::fs::write(&f, "a\nlast").unwrap();
        assert!(anchored(&f, "last", "end", "whole_line").contains("1 replacement"));
        assert_eq!(file(&f), "a\nend");
    }

    #[test]
    fn anchor_misses_say_where_the_text_is_and_leave_the_file() {
        let (_d, root) = tmp();
        let f = root.join("d.txt");
        std::fs::write(&f, "say hello there\n").unwrap();
        let out = anchored(&f, "hello", "bye", "whole_line");
        assert!(out.contains("occurs on line 1 but never as whole lines"), "{out}");
        assert!(anchored(&f, "absent", "x", "whole_line").contains("old_string not found in"));
        assert_eq!(file(&f), "say hello there\n");
    }

    #[test]
    fn anchor_in_a_batch_is_per_edit_and_all_or_nothing() {
        let (_d, root) = tmp();
        let f = root.join("e.txt");
        std::fs::write(&f, "k = 1\nj = k = 1\nm = 2\n").unwrap();
        let out = batch(&f, json!([{"old_string": "k = 1", "new_string": "k = 9", "anchor": "line_start"},
                                   {"old_string": "m = 2", "new_string": "m = 3", "anchor": "whole_line"}]), &sha_of(&f));
        assert!(out.contains("2 replacements"), "{out}");
        assert_eq!(file(&f), "k = 9\nj = k = 1\nm = 3\n");
        let out = batch(&f, json!([{"old_string": "m = 3", "new_string": "m = 4"}, {"old_string": "j = k", "new_string": "x", "anchor": "line_end"}]), &sha_of(&f));
        assert!(out.starts_with("edit 2 of 2: old_string occurs on line 2 but never at the end of a line"), "{out}");
        assert_eq!(file(&f), "k = 9\nj = k = 1\nm = 3\n", "nothing written");
        // a later edit sees the earlier one's text
        let out = batch(&f, json!([{"old_string": "m = 3", "new_string": "m = 4"}, {"old_string": "m = 4", "new_string": "m = 5", "anchor": "whole_line"}]), &sha_of(&f));
        assert!(out.contains("2 replacements") && file(&f).ends_with("m = 5\n"), "{out}");
    }

    /// the line end of a CRLF file is before its `\r`, and the `\r\n` is kept
    #[test]
    fn anchor_line_end_holds_before_crlf() {
        let (_d, root) = tmp();
        let f = root.join("crlf.txt");
        std::fs::write(&f, "a\r\nb\r\n").unwrap();
        assert!(anchored(&f, "a", "A", "whole_line").contains("1 replacement"));
        assert_eq!(file(&f), "A\r\nb\r\n");
        assert!(anchored(&f, "b", "B", "line_end").contains("1 replacement"));
        assert_eq!(file(&f), "A\r\nB\r\n");
        // a bare \r mid-line is not a line end
        std::fs::write(&f, "x\ry\n").unwrap();
        assert!(anchored(&f, "x", "X", "line_end").contains("never at the end of a line"));
    }

    /// multibyte text before an anchored match, and overlapping candidates; the last line with no newline
    #[test]
    fn anchor_on_multibyte_text_and_an_unterminated_last_line() {
        let (_d, root) = tmp();
        let f = root.join("u.txt");
        std::fs::write(&f, "é\néa\na").unwrap();
        // `a` at a line start: only the last line's (`éa`'s is mid-line); the unterminated line ends the file
        assert!(anchored(&f, "a", "A", "line_start").contains("1 replacement"));
        assert_eq!(file(&f), "é\néa\nA");
        assert!(anchored(&f, "é", "E", "whole_line").contains("1 replacement"));
        assert_eq!(file(&f), "E\néa\nA");
        assert!(anchored(&f, "éa", "EA", "line_end").contains("1 replacement"));
        // `A` also ends the line `EA`, so a plain line_end `A` is ambiguous; with its newline it is the last line only
        assert!(anchored(&f, "A", "Z", "line_end").contains("matches 2 locations at the end of a line (on lines 2, 3)"));
        assert!(anchored(&f, "\nA", "\nZ", "line_end").contains("1 replacement"), "the last line, no trailing newline");
        assert_eq!(file(&f), "E\nEA\nZ");
        // overlapping candidates are counted: `aa` in `aaa` at a line start is one, at a line end is one
        std::fs::write(&f, "aaa").unwrap();
        assert!(anchored(&f, "aa", "b", "line_start").contains("1 replacement"));
        assert_eq!(file(&f), "ba");
    }

    #[test]
    fn an_unknown_field_in_an_edit_is_refused_not_dropped() {
        let (_d, root) = tmp();
        let f = root.join("k.txt");
        std::fs::write(&f, "alpha\n").unwrap();
        let out = batch(&f, json!([{"old_string": "alpha", "new_string": "A", "anchr": "whole_line"}]), &sha_of(&f));
        assert_eq!(out, "error: edits[1] has an unknown field 'anchr' --- an edit takes old_string, new_string, anchor");
        assert_eq!(file(&f), "alpha\n");
    }

    #[test]
    fn anchor_values_and_placement_are_validated() {
        let (_d, root) = tmp();
        let f = root.join("g.txt");
        std::fs::write(&f, "alpha\n").unwrap();
        assert!(anchored(&f, "alpha", "A", "middle").contains("anchor 'middle' is not one of \"line_start\", \"line_end\" or \"whole_line\""));
        let sha = sha_of(&f);
        let out = batch(&f, json!([{"old_string": "alpha", "new_string": "A", "anchor": "nope"}]), &sha);
        assert!(out.starts_with("error: edits[1] anchor 'nope' is not one of"), "{out}");
        let out = batch(&f, json!([{"old_string": "alpha", "new_string": "A", "anchor": 3}]), &sha);
        assert!(out.contains("edits[1] anchor must be a string"), "{out}");
        let out = edit_file_anchored(&f.to_string_lossy(), &json!(""), &json!(""), &sha,
                                     &json!([{"old_string": "alpha", "new_string": "A"}]), &json!("whole_line")).unwrap();
        assert!(out.contains("give `anchor` inside each edit"), "{out}");
        // empty or null is no anchor: the plain rule
        assert!(anchored(&f, "alph", "A", "").contains("1 replacement"));
        assert_eq!(file(&f), "Aa\n");
    }

    /// no anchor: nothing about the plain rule changes (a substring mid-line still matches)
    #[test]
    fn no_anchor_is_the_plain_exactly_once_rule() {
        let (_d, root) = tmp();
        let f = root.join("h.txt");
        std::fs::write(&f, "say hello there\n").unwrap();
        assert!(single(&f, "hello", "bye", &sha_of(&f)).contains("1 replacement"));
        assert_eq!(file(&f), "say bye there\n");
    }

    #[test]
    fn anchor_through_the_tool_entry() {
        let (_d, root) = tmp();
        let f = root.join("i.txt");
        std::fs::write(&f, "a\nb a\n").unwrap();
        let args = json!({"path": f, "old_string": "a", "new_string": "A", "anchor": "whole_line", "expected_sha": sha_of(&f)});
        let bound = super::super::bind(&tool(), args.as_object().unwrap()).unwrap();
        assert!((tool().run)(&bound).ok().unwrap().result.starts_with("edited "));
        assert_eq!(file(&f), "A\nb a\n");
    }

    #[test]
    fn edit_through_the_tool_entry() {
        let (_d, root) = tmp();
        let (f, sha) = fixture(&root);
        let args = json!({"path": f, "old_string": "beta", "new_string": "B", "expected_sha": sha});
        let bound = super::super::bind(&tool(), args.as_object().unwrap()).unwrap();
        assert!((tool().run)(&bound).ok().unwrap().result.starts_with("edited "));
    }
}

