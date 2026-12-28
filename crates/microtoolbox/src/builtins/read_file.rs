//! read-file: a text file with line numbers, paged, binary files detected.

use microprotocol_util::pyfmt::{oserror, repr_str, splitlines_keepends};
use serde_json::{json, Map, Value};

use super::helpers as tk;
use super::{path_arg, str_arg, Outcome, Param, Tool};

pub fn tool() -> Tool {
    Tool {
        name: "read-file",
        function: "read_file",
        params: vec![Param { name: "path", default: None },
                     Param { name: "offset", default: Some(json!(1)) },
                     Param { name: "limit", default: Some(json!(500)) },
                     // which lines, as ranges (`"120-180, 300"`), or around the lines a regex matches; `rev`: the file as it is in a commit
                     Param { name: "lines", default: Some(Value::Null) },
                     Param { name: "pattern", default: Some(Value::Null) },
                     Param { name: "context", default: Some(Value::Null) },
                     Param { name: "rev", default: Some(Value::Null) },
                     // the harness's: it stubs an unchanged re-read unless `force`; the toolbox always returns the text
                     Param { name: "force", default: Some(json!(false)) }],
        run,
    }
}

/// what read-file was asked to show besides pages: `lines`, `pattern` (with its `context`), and the revision `rev`; an empty
/// string or null is not given
#[derive(Default)]
pub struct Selectors {
    pub lines: String,
    pub pattern: String,
    pub context: Value,
    pub rev: String,
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    let path = path_arg(args, "path")?;
    let selectors = Selectors { lines: str_arg(args, "lines"), pattern: str_arg(args, "pattern"), context: args["context"].clone(),
                                rev: str_arg(args, "rev") };
    Ok(read_file_with(&path, &args["offset"], &args["limit"], &selectors).into())
}

/// the most a direct call's card holds, in bytes
const SHOW_CAP: usize = 32 * 1024;

/// the card of a direct call (`direct_output`): the file's text as it is, unnumbered, no line clipped, no header; the
/// lines asked for (`lines`, or `offset` and `limit`) are kept; a `.md` file is `markdown`, with `base` its folder;
/// capped at 32 KiB. None for a `pattern` or `rev` read, a binary or unreadable file: the caller makes the generic card
pub fn direct_show(args: &Map<String, Value>) -> Option<Value> {
    let path = str_arg(args, "path");
    if path.is_empty() || !str_arg(args, "pattern").is_empty() || !str_arg(args, "rev").is_empty() {
        return None;
    }
    let source = load(&path, "").ok()?;
    if source.raw[..source.raw.len().min(tk::READ_FILE_SNIFF_BYTES)].contains(&0) {
        return None;
    }
    let text = String::from_utf8_lossy(&source.raw).into_owned();
    let lines = splitlines_keepends(&text);
    let spec = str_arg(args, "lines");
    let mut body = if !spec.trim().is_empty() {
        let (kept, _) = super::read_ranges::clipped(&super::read_ranges::parse_lines(&spec).ok()?, lines.len());
        kept.iter().map(|&(first, last)| lines[first - 1..last].concat()).collect::<Vec<_>>().join("…\n")
    } else if paged_by_hand(&args["offset"], &args["limit"]) {
        let (offset, limit) = tk::read_bounds(&args["offset"], &args["limit"], tk::READ_FILE_MAX_LINES).ok()?;
        let first = (offset as usize - 1).min(lines.len());
        lines[first..(first + limit as usize).min(lines.len())].concat()
    } else {
        text
    };
    if body.len() > SHOW_CAP {
        let mut end = SHOW_CAP;
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        let left = body.len() - end;
        body.truncate(end);
        body.push_str(&format!("\n[... {left} bytes left out ...]"));
    }
    let resolved = tk::resolve(&path);
    let base = super::microspace_root_value().and_then(|root| base_of(&resolved, &root));
    let markdown = resolved.extension().is_some_and(|e| e.eq_ignore_ascii_case("md"));
    let mut show = json!({"format": if markdown { "markdown" } else { "text" }, "text": body});
    if let Some(base) = base.filter(|_| markdown) {
        show["base"] = Value::String(base);
    }
    Some(show)
}

/// a file's folder in `$/` form, when it is in the microspace at `root`
fn base_of(file: &std::path::Path, root: &str) -> Option<String> {
    let below = file.parent()?.strip_prefix(root).ok()?.to_string_lossy().into_owned();
    Some(if below.is_empty() { "$/".to_string() } else { format!("$/{below}/") })
}

/// a plain read (no selectors), for the tests of the tools that read back what they wrote
#[cfg(test)]
pub fn read_file(path: &str, offset: &Value, limit: &Value) -> String {
    read_file_with(path, offset, limit, &Selectors::default())
}

/// offset and limit count as given when they differ from the defaults the harness sends with every call
fn paged_by_hand(offset: &Value, limit: &Value) -> bool {
    let given = |v: &Value, default: i64| !v.is_null() && v.as_i64() != Some(default);
    given(offset, 1) || given(limit, microprotocol::READ_FILE_PAGE)
}

/// what a file holds, as the bytes read and how they were reached
struct Source {
    label: String,
    raw: Vec<u8>,
    sha: String,
    size: u64,
}

fn load(path: &str, rev: &str) -> Result<Source, String> {
    if let Some(refused) = tk::link_refusal(path) {
        return Err(refused);
    }
    let resolved = tk::resolve(path);
    if !rev.is_empty() {
        let blob = super::git_rev::read_at(rev, &resolved).map_err(|e| if e.contains("Permission denied") { tk::denied_by_sandbox(path) } else { e })?;
        return Ok(Source { label: format!("{} @ {rev} ({})", resolved.display(), blob.short), raw: blob.head, sha: blob.sha, size: blob.size });
    }
    if resolved.is_dir() {
        return Err(format!("error: {} is a directory, not a file", repr_str(path)));
    }
    match tk::read_capped(&resolved) {
        Ok((raw, sha, size)) => Ok(Source { label: resolved.to_string_lossy().into_owned(), raw, sha, size }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(tk::not_found_msg(path)),
        Err(e) if tk::is_permission(&e) => Err(tk::denied_by_sandbox(path)),
        Err(e) => Err(format!("error: could not read {}: {}", repr_str(path), oserror(&e, Some(&resolved.to_string_lossy())))),
    }
}

pub fn read_file_with(path: &str, offset: &Value, limit: &Value, selectors: &Selectors) -> String {
    if path.is_empty() {
        return "error: no path given".into();
    }
    let (offset, limit) = match tk::read_bounds(offset, limit, tk::READ_FILE_MAX_LINES) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let selecting = !selectors.lines.trim().is_empty() || !selectors.pattern.is_empty();
    if selecting && paged_by_hand(&json!(offset), &json!(limit)) {
        return "error: offset and limit cannot be combined with lines or pattern --- use lines: \"120-180\" alone, or offset and limit without lines".into();
    }
    let ranges = if selectors.lines.trim().is_empty() {
        None
    } else {
        match super::read_ranges::parse_lines(&selectors.lines) {
            Ok(r) => Some(r),
            Err(e) => return e,
        }
    };
    let re = if selectors.pattern.is_empty() {
        None
    } else {
        match super::read_ranges::compile(&selectors.pattern) {
            Ok(r) => Some(r),
            Err(e) => return e,
        }
    };
    let context = match super::read_ranges::context_arg(&selectors.context) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let Source { label, raw, sha, size } = match load(path, &selectors.rev) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sniff = &raw[..raw.len().min(tk::READ_FILE_SNIFF_BYTES)];
    if sniff.contains(&0) {
        return format!("binary file: {label} ({size} bytes, sha={sha}) --- not shown");
    }
    let text = String::from_utf8_lossy(&raw);
    let lines = splitlines_keepends(&text);
    let tail = format!("sha={sha}");
    if !selecting || lines.is_empty() {
        return tk::paged_file_view(&label, &lines, (offset, limit), &tail, Some(size));
    }
    let header = format!("{label} --- {} lines, {tail}{}", lines.len(), tk::truncation_note(size));
    super::read_ranges::selected_view(&header, &lines, ranges, re.as_ref(), context)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_pages_and_sniffs() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        let f = dir.path().join("a.txt");
        std::fs::write(&f, "one\ntwo\nthree\n").unwrap();
        let out = read_file(&f.to_string_lossy(), &json!(2), &json!(1));
        assert_eq!(out, format!("{}/a.txt --- 3 lines, sha=b6285c57e879\n     2\ttwo\n[showing lines 2-2 of 3 --- call again with offset=3]",
                                real.display()));
        std::fs::write(dir.path().join("b.bin"), b"\x00\x01").unwrap();
        assert!(read_file(&dir.path().join("b.bin").to_string_lossy(), &json!(1), &json!(5)).starts_with("binary file: "));
        assert_eq!(read_file(&dir.path().to_string_lossy(), &json!(1), &json!(5)),
                   format!("error: {} is a directory, not a file", repr_str(&dir.path().to_string_lossy())));
        let missing = read_file(&dir.path().join("a.tx").to_string_lossy(), &json!(1), &json!(5));
        assert!(missing.contains("error: file not found") && missing.contains("a.txt"), "{missing}");
        assert_eq!(read_file("x", &json!("abc"), &json!(5)), "error: offset and limit must be integers");
    }

    use std::path::{Path, PathBuf};

    fn sha12(raw: &[u8]) -> String {
        tk::short_sha(raw)
    }

    fn tmp() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        (dir, real)
    }

    fn rf(path: &Path) -> String {
        read_file(&path.to_string_lossy(), &json!(1), &json!(500))
    }

    fn direct(path: &Path, extra: Value) -> Option<Value> {
        let mut args = json!({"path": path.to_string_lossy(), "offset": 1, "limit": 500, "pattern": null, "rev": null, "lines": null});
        args.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        direct_show(args.as_object().unwrap())
    }

    #[test]
    fn a_direct_card_keeps_the_text_as_it_is_with_a_long_line_whole() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        let long = "x".repeat(2500);
        std::fs::write(&f, format!("one\n{long}\n")).unwrap();
        let show = direct(&f, json!({})).unwrap();
        assert_eq!(show["format"], "text");
        assert_eq!(show["text"], format!("one\n{long}\n"));
    }

    #[test]
    fn a_pattern_read_and_a_rev_read_get_no_direct_card() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "one\ntwo\n").unwrap();
        assert!(direct(&f, json!({"pattern": "two"})).is_none());
        assert!(direct(&f, json!({"rev": "HEAD"})).is_none());
        assert!(direct(&root.join("missing"), json!({})).is_none());
    }

    #[test]
    fn a_direct_card_keeps_the_ranges_asked_for_joined_with_an_ellipsis() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "1\n2\n3\n4\n5\n6\n").unwrap();
        assert_eq!(direct(&f, json!({"lines": "1-2, 5-6"})).unwrap()["text"], "1\n2\n…\n5\n6\n");
        assert_eq!(direct(&f, json!({"offset": 3, "limit": 2})).unwrap()["text"], "3\n4\n");
        assert_eq!(direct(&f, json!({"offset": 5})).unwrap()["text"], "5\n6\n");
    }

    #[test]
    fn a_direct_card_is_cut_at_32_kib_on_a_character_boundary_with_a_marker() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        // 3-byte characters: 32 KiB is not a multiple of 3, so the cut must step back
        let text = "€".repeat(SHOW_CAP / 3 + 100);
        std::fs::write(&f, &text).unwrap();
        let shown = direct(&f, json!({})).unwrap()["text"].as_str().unwrap().to_string();
        let (kept, marker) = shown.split_once("\n[... ").unwrap();
        assert!(kept.len() <= SHOW_CAP && kept.chars().all(|c| c == '€'));
        assert_eq!(kept.len() % 3, 0);
        assert_eq!(marker, format!("{} bytes left out ...]", text.len() - kept.len()));
    }

    #[test]
    fn a_markdown_file_is_a_markdown_card_with_its_folder_as_base() {
        let (_d, root) = tmp();
        let f = root.join("n.MD");
        std::fs::write(&f, "# t\n").unwrap();
        assert_eq!(direct(&f, json!({})).unwrap()["format"], "markdown");
        let below = root.join("docs/a.md");
        let root = root.to_string_lossy();
        assert_eq!(base_of(&below, &root).as_deref(), Some("$/docs/"));
        assert_eq!(base_of(&std::path::Path::new(&*root).join("a.md"), &root).as_deref(), Some("$/"));
        assert_eq!(base_of(std::path::Path::new("/elsewhere/a.md"), &root), None);
    }

    #[test]
    fn read_happy() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "one\ntwo\n").unwrap();
        let out = rf(&f);
        assert!(out.starts_with(&*f.to_string_lossy()) && out.contains("sha=") && out.contains("2 lines"), "{out}");
        assert!(out.contains("1\tone") && out.contains("2\ttwo"), "{out}");
    }

    #[test]
    fn read_paging_hint() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "a\nb\nc\n").unwrap();
        let out = read_file(&f.to_string_lossy(), &json!(1), &json!(2));
        assert!(out.contains("showing lines 1-2 of 3") && out.contains("offset=3"), "{out}");
    }

    #[test]
    fn read_char_budget() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, format!("{}\n", "x".repeat(900)).repeat(30)).unwrap();
        assert!(read_file(&f.to_string_lossy(), &json!(1), &json!(2000)).contains("(char budget reached)"));
    }

    #[test]
    fn read_line_clipping() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, format!("{}\n", "x".repeat(2100))).unwrap();
        assert!(rf(&f).contains("line clipped, 2100 chars total"));
    }

    #[test]
    fn read_offset_past_end() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "a\n").unwrap();
        assert!(read_file(&f.to_string_lossy(), &json!(99), &json!(500)).contains("past the end"));
    }

    #[test]
    fn read_bad_offset_type() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "a\n").unwrap();
        assert!(read_file(&f.to_string_lossy(), &json!("x"), &json!(500)).contains("offset and limit must be integers"));
    }

    #[test]
    fn read_empty_file() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "").unwrap();
        let out = rf(&f);
        assert!(out.contains("(empty file") && out.contains("e3b0c44298fc"), "{out}");
    }

    #[test]
    fn read_binary_detected() {
        let (_d, root) = tmp();
        let f = root.join("f.bin");
        std::fs::write(&f, [b"\0".as_slice(), &[1u8; 100]].concat()).unwrap();
        let out = rf(&f);
        assert!(out.contains("binary file") && out.contains("not shown"), "{out}");
    }

    #[test]
    fn read_directory() {
        let (_d, root) = tmp();
        assert!(rf(&root).contains("is a directory"));
    }

    #[test]
    fn read_not_found_with_hint() {
        let (_d, root) = tmp();
        std::fs::write(root.join("similar.txt"), "x\n").unwrap();
        let out = rf(&root.join("similar.tx"));
        assert!(out.contains("file not found") && out.contains("similar in"), "{out}");
    }

    #[test]
    fn read_no_path() {
        assert_eq!(read_file("", &json!(1), &json!(500)), "error: no path given");
    }

    /// a read that fails (not a permission error): /proc/self/mem opens but
    /// its first read fails with EIO
    #[test]
    #[cfg(target_os = "linux")] // /proc/self/mem: a file whose read fails with EIO
    fn read_oserror() {
        let out = read_file("/proc/self/mem", &json!(1), &json!(500));
        assert_eq!(out, "error: could not read '/proc/self/mem': [Errno 5] Input/output error");
    }

    /// regression (GLM-002): the display head is capped; the sha stays over
    /// the full content so expected_sha chaining still works
    #[test]
    fn read_file_capped_at_display_budget() {
        let (_d, root) = tmp();
        let f = root.join("big.log");
        let head = b"line of text with no NUL bytes at all\n".repeat(2_000_000 / 37);
        std::fs::write(&f, [head.as_slice(), b"TAIL-BEYOND-CAP"].concat()).unwrap();
        let out = rf(&f);
        assert!(out.contains("truncated for display"), "{}", &out[..200]);
        assert!(!out.contains("TAIL-BEYOND-CAP"));
        assert!(out.contains(&sha12(&std::fs::read(&f).unwrap())));
    }

    #[test]
    fn read_small_file_sha_unchanged() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "hello\n").unwrap();
        assert!(rf(&f).contains(&sha12(b"hello\n")));
    }

    #[test]
    fn read_through_the_tool_entry() {
        let (_d, root) = tmp();
        let f = root.join("f.txt");
        std::fs::write(&f, "one\n").unwrap();
        let bound = super::super::bind(&tool(), json!({"path": f}).as_object().unwrap()).unwrap();
        assert!((tool().run)(&bound).ok().unwrap().result.contains("1\tone"));
        let bad = super::super::bind(&tool(), json!({"path": 5}).as_object().unwrap()).unwrap();
        assert!((tool().run)(&bad).is_err());
    }

    // lines, pattern, context and rev ------------------------------------------------------

    fn ten(root: &Path) -> PathBuf {
        let f = root.join("ten.txt");
        std::fs::write(&f, (1..=10).map(|n| format!("l{n}\n")).collect::<String>()).unwrap();
        f
    }

    fn ask(path: &Path, lines: &str, pattern: &str, context: Value, rev: &str) -> String {
        let selectors = Selectors { lines: lines.into(), pattern: pattern.into(), context, rev: rev.into() };
        read_file_with(&path.to_string_lossy(), &json!(1), &json!(500), &selectors)
    }

    fn body(out: &str) -> Vec<&str> {
        out.lines().skip(1).collect()
    }

    #[test]
    fn lines_show_the_ranges_with_a_gap_mark_and_merge_the_touching_ones() {
        let (_d, root) = tmp();
        let f = ten(&root);
        let out = ask(&f, "2-3, 7", "", Value::Null, "");
        assert!(out.starts_with(&format!("{} --- 10 lines, sha={}\n", f.display(), sha12(&std::fs::read(&f).unwrap()))), "{out}");
        assert_eq!(body(&out), vec!["     2\tl2", "     3\tl3", "…", "     7\tl7"]);
        assert_eq!(body(&ask(&f, "4-5, 1-3, 5-6", "", Value::Null, "")).len(), 6);
        assert!(!ask(&f, "4-5, 1-3, 5-6", "", Value::Null, "").contains('…'));
        assert_eq!(body(&ask(&f, "9-", "", Value::Null, "")), vec!["     9\tl9", "    10\tl10"]);
    }

    #[test]
    fn a_range_past_the_end_is_clipped_with_a_note_or_an_error() {
        let (_d, root) = tmp();
        let f = ten(&root);
        assert_eq!(body(&ask(&f, "9-20", "", Value::Null, "")),
                   vec!["     9\tl9", "    10\tl10", "[note: lines 9-20 clipped to the file's last line, 10]"]);
        let out = ask(&f, "20-30", "", Value::Null, "");
        assert!(out.starts_with("error: ") && out.contains("past the end"), "{out}");
        let out = ask(&f, "1, 20-30", "", Value::Null, "");
        assert!(out.contains("     1\tl1") && out.contains("[note: lines 20-30 is past the end: the file has 10 lines]"), "{out}");
    }

    #[test]
    fn a_bad_lines_names_the_part() {
        let (_d, root) = tmp();
        let f = ten(&root);
        let out = ask(&f, "1-3, x", "", Value::Null, "");
        assert!(out.starts_with("error: cannot read 'x' in lines '1-3, x'"), "{out}");
        assert!(ask(&f, "5-2", "", Value::Null, "").contains("runs backwards"));
    }

    #[test]
    fn a_pattern_marks_its_matches_and_shows_the_context_around_them() {
        let (_d, root) = tmp();
        let f = ten(&root);
        let out = ask(&f, "", "^l5$", json!(1), "");
        assert_eq!(body(&out), vec!["     4\tl4", ">    5\tl5", "     6\tl6"]);
        // the default context is three lines either side
        assert_eq!(body(&ask(&f, "", "^l5$", Value::Null, "")).len(), 7);
        // windows that touch merge; others are told apart
        assert_eq!(body(&ask(&f, "", "^l(2|4)$", json!(1), "")), vec!["     1\tl1", ">    2\tl2", "     3\tl3", ">    4\tl4", "     5\tl5"]);
        assert_eq!(body(&ask(&f, "", "^l(2|8)$", json!(0), "")), vec![">    2\tl2", "…", ">    8\tl8"]);
        // the context is capped at fifty, and a negative one is none
        assert_eq!(body(&ask(&f, "", "^l5$", json!(500), "")).len(), 10);
        assert_eq!(body(&ask(&f, "", "^l5$", json!(-3), "")), vec![">    5\tl5"]);
    }

    #[test]
    fn a_pattern_with_lines_searches_only_those_lines() {
        let (_d, root) = tmp();
        let f = ten(&root);
        assert_eq!(body(&ask(&f, "6-", "l", json!(0), "")).len(), 5);
        let out = ask(&f, "1-3", "l7", json!(0), "");
        assert!(out.ends_with("\nno line matches l7") && out.contains("--- 10 lines, sha="), "{out}");
    }

    #[test]
    fn no_match_and_a_bad_pattern_are_one_line_each() {
        let (_d, root) = tmp();
        let f = ten(&root);
        assert!(ask(&f, "", "zzz", Value::Null, "").ends_with("\nno line matches zzz"));
        let out = ask(&f, "", "a(", Value::Null, "");
        assert!(out.starts_with("error: pattern 'a(' is not a valid regex: ") && !out.contains('\n'), "{out}");
        assert_eq!(ask(&f, "", "l", json!("x"), ""), "error: context must be an integer");
    }

    #[test]
    fn offset_and_limit_cannot_be_combined_with_lines_or_pattern_unless_they_are_the_defaults() {
        let (_d, root) = tmp();
        let f = ten(&root);
        let path = f.to_string_lossy();
        let lines = Selectors { lines: "2-3".into(), ..Selectors::default() };
        let out = read_file_with(&path, &json!(3), &json!(500), &lines);
        assert!(out.starts_with("error: offset and limit cannot be combined with lines or pattern") && out.contains("use lines: \"120-180\" alone"), "{out}");
        assert!(read_file_with(&path, &json!(1), &json!(5), &lines).starts_with("error: offset and limit cannot"));
        // what the harness sends with every call is not a choice
        assert_eq!(body(&read_file_with(&path, &json!(1), &json!(500), &lines)).len(), 2);
        // offset and limit alone still page
        assert!(read_file_with(&path, &json!(2), &json!(1), &Selectors::default()).contains("[showing lines 2-2 of 10"));
    }

    #[test]
    fn a_selected_view_stops_at_the_line_cap_and_names_the_first_line_left_out() {
        let (_d, root) = tmp();
        let f = root.join("long.txt");
        std::fs::write(&f, "x\n".repeat(2500)).unwrap();
        let out = ask(&f, "1-", "", Value::Null, "");
        let shown: Vec<&str> = body(&out);
        assert_eq!(shown.len(), 2001, "{}", shown.last().unwrap());
        assert_eq!(shown[1999], "  2000\tx");
        assert_eq!(shown[2000], "[showing 2000 lines (at most 2000 lines); the first line left out is 2001 --- call again with lines: \"2001-\"]");
        // a pattern that matches everywhere is capped the same way, naming the matches left out
        let out = ask(&f, "", "^x", json!(0), "");
        let last = out.lines().last().unwrap();
        assert!(last.starts_with("[showing 2000 lines") && last.contains("500 matches left out, the first at line 2001"), "{last}");
    }

    #[test]
    fn a_selected_view_stops_at_the_char_budget_too() {
        let (_d, root) = tmp();
        let f = root.join("wide.txt");
        std::fs::write(&f, "a line of some width\n".repeat(1500)).unwrap();
        let out = ask(&f, "1-", "", Value::Null, "");
        let last = out.lines().last().unwrap();
        assert!(last.starts_with("[showing ") && last.contains("(char budget reached); the first line left out is ") && last.ends_with("-\"]"), "{last}");
    }

    #[test]
    fn a_file_is_read_at_a_revision_with_every_other_argument() {
        let (_d, root) = super::super::git_rev::tests::repo();
        let f = root.join("a.txt");
        let out = ask(&f, "", "", Value::Null, "main");
        let short = out.split(" (").nth(1).unwrap().split(')').next().unwrap();
        assert_eq!(short.len(), 7);
        assert!(out.starts_with(&format!("{} @ main ({short}) --- 2 lines, sha={}\n", f.display(), sha12(b"one\ntwo\n"))), "{out}");
        assert_eq!(body(&out), vec!["     1\tone", "     2\ttwo"]);
        assert_eq!(body(&ask(&f, "", "", Value::Null, "feat")), vec!["     1\tone", "     2\tTWO", "     3\tthree"]);
        assert_eq!(body(&ask(&f, "3", "", Value::Null, "feat")), vec!["     3\tthree"]);
        assert_eq!(body(&ask(&f, "", "TWO", json!(0), "HEAD")), vec![">    2\tTWO"]);
        assert_eq!(body(&ask(&f, "", "", Value::Null, "HEAD~1")), vec!["     1\tone", "     2\ttwo"]);
        // the working tree is not consulted: the file may be gone from it, or differ
        std::fs::write(&f, "changed\n").unwrap();
        assert_eq!(body(&ask(&f, "", "", Value::Null, "main")), vec!["     1\tone", "     2\ttwo"]);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(body(&ask(&f, "", "", Value::Null, "main")).len(), 2);
        // offset and limit page a revision as they page a file
        let paged = read_file_with(&f.to_string_lossy(), &json!(2), &json!(1), &Selectors { rev: "feat".into(), ..Selectors::default() });
        assert!(paged.contains("     2\tTWO") && paged.contains("[showing lines 2-2 of 3"), "{paged}");
    }

    #[test]
    fn a_revision_that_cannot_be_read_is_one_line() {
        let (_d, root) = super::super::git_rev::tests::repo();
        assert_eq!(ask(&root.join("a.txt"), "", "", Value::Null, "nope"), "error: unknown revision 'nope'");
        assert_eq!(ask(&root.join("zzz.txt"), "", "", Value::Null, "main"), "error: no such file in 'main': zzz.txt");
        assert_eq!(ask(&root.join("a.txt"), "", "", Value::Null, "--output=/tmp/x"), "error: revision '--output=/tmp/x' must not start with '-'");
        let e = ask(Path::new("/no-such-folder/a.txt"), "", "", Value::Null, "main");
        assert!(e.contains("is not in a git repository") && !e.contains('\n'), "{e}");
    }

    #[test]
    fn the_tool_takes_the_new_arguments_and_nothing_else() {
        let (_d, root) = tmp();
        let f = ten(&root);
        let args = json!({"path": f, "lines": "2", "pattern": null, "context": null, "rev": "", "offset": 1, "limit": 500});
        let bound = super::super::bind(&tool(), args.as_object().unwrap()).unwrap();
        assert!((tool().run)(&bound).ok().unwrap().result.contains("     2\tl2"));
        let bogus = super::super::bind(&tool(), json!({"path": "x", "revision": "a"}).as_object().unwrap());
        assert!(bogus.is_err());
    }
}

