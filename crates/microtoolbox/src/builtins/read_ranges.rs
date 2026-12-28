//! read-file's `lines` and `pattern`: which lines of a text to show (ranges, or the windows around a match), and the
//! numbered view of them, with the caps and the hints that say what was left out.

use std::collections::BTreeSet;

use microprotocol_util::pyfmt::repr_str;
use regex::Regex;

use super::helpers as tk;

/// lines either side of a match when `context` is not given, and the most it may be
pub const DEFAULT_CONTEXT: i64 = 3;
pub const MAX_CONTEXT: i64 = 50;

/// an inclusive range of 1-based line numbers; the end of `"900-"` is `usize::MAX` until it is clipped
pub type Range = (usize, usize);

/// the ranges of a `lines` argument (`"120-180, 300-320, 400"`, `"900-"`), sorted, overlapping and adjacent ones merged;
/// Err is the message naming the part that could not be read
pub fn parse_lines(spec: &str) -> Result<Vec<Range>, String> {
    let mut ranges = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        let bad = |why: &str| {
            format!("error: cannot read {} in lines {}: {why} --- write ranges as \"120-180, 300-320, 400\" or \"900-\" (to the end)",
                    repr_str(part), repr_str(spec))
        };
        let number = |s: &str| -> Option<usize> {
            let s = s.trim();
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { None } else { s.parse().ok() }
        };
        if part.is_empty() {
            return Err(bad("it is empty"));
        }
        let (first, last) = match part.split_once('-') {
            None => {
                let n = number(part).ok_or_else(|| bad("it is not a line number"))?;
                (n, n)
            }
            Some((a, b)) => {
                let a = number(a).ok_or_else(|| bad("it is not a range of line numbers"))?;
                let b = if b.trim().is_empty() { usize::MAX } else { number(b).ok_or_else(|| bad("it is not a range of line numbers"))? };
                (a, b)
            }
        };
        if first == 0 {
            return Err(bad("lines count from 1"));
        }
        if last < first {
            return Err(bad("it runs backwards"));
        }
        ranges.push((first, last));
    }
    Ok(merged(ranges))
}

/// sorted, with the overlapping and the adjacent ranges made one
fn merged(mut ranges: Vec<Range>) -> Vec<Range> {
    ranges.sort_unstable();
    let mut out: Vec<Range> = Vec::new();
    for (first, last) in ranges {
        match out.last_mut() {
            Some(prev) if first <= prev.1.saturating_add(1) => prev.1 = prev.1.max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

fn named(first: usize, last: usize) -> String {
    match (first == last, last == usize::MAX) {
        (true, _) => format!("line {first}"),
        (_, true) => format!("lines {first}-"),
        _ => format!("lines {first}-{last}"),
    }
}

/// the ranges cut to a text of `total` lines, and a note for each one cut or dropped (past the end); a range that ends at
/// the end by design (`"900-"`) is no note
pub fn clipped(ranges: &[Range], total: usize) -> (Vec<Range>, Vec<String>) {
    let (mut kept, mut notes) = (Vec::new(), Vec::new());
    for &(first, last) in ranges {
        if first > total {
            notes.push(format!("[note: {} is past the end: the file has {total} lines]", named(first, last)));
        } else if last != usize::MAX && last > total {
            notes.push(format!("[note: {} clipped to the file's last line, {total}]", named(first, last)));
            kept.push((first, total));
        } else {
            kept.push((first, last.min(total)));
        }
    }
    (kept, notes)
}

/// the compiled `pattern`, or the error message (one line)
pub fn compile(pattern: &str) -> Result<Regex, String> {
    Regex::new(pattern).map_err(|e| format!("error: pattern {} is not a valid regex: {}", repr_str(pattern), one_line(&e.to_string())))
}

fn one_line(text: &str) -> String {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" ")
}

/// `context` as given (null for none): lines either side of a match, 0 to [`MAX_CONTEXT`]
pub fn context_arg(value: &serde_json::Value) -> Result<usize, String> {
    if value.is_null() {
        return Ok(DEFAULT_CONTEXT as usize);
    }
    match microprotocol::to_int(value) {
        Ok(n) => Ok(n.clamp(0, MAX_CONTEXT) as usize),
        Err(_) => Err("error: context must be an integer".into()),
    }
}

/// the 1-based numbers of the lines inside `ranges` that `re` matches (a line without its ending)
pub fn matching(lines: &[&str], ranges: &[Range], re: &Regex) -> Vec<usize> {
    let mut found = Vec::new();
    for &(first, last) in ranges {
        for number in first..=last.min(lines.len()) {
            if re.is_match(lines[number - 1].trim_end_matches(['\r', '\n'])) {
                found.push(number);
            }
        }
    }
    found
}

/// the windows of `context` lines either side of each match, cut to the text of `total` lines, overlapping and adjacent ones merged
pub fn windows(matches: &[usize], context: usize, total: usize) -> Vec<Range> {
    merged(matches.iter().map(|&m| (m.saturating_sub(context).max(1), m.saturating_add(context).min(total))).collect())
}

/// what stopped the numbered view short
struct Cut {
    /// the first line not shown
    first_left: usize,
    budget: bool,
}

/// the lines of `windows`, numbered, a `…` line between two windows; `marked` lines carry the `>`. Stops at the line cap or the
/// char budget (`whole_windows`: before a window that would pass the cap, unless it is the first, as a pattern's windows are
/// read whole); returns the text, the count of lines shown, and why it stopped short
fn render(lines: &[&str], windows: &[Range], marked: &BTreeSet<usize>, whole_windows: bool) -> (Vec<String>, usize, Option<Cut>) {
    let cap = tk::READ_FILE_MAX_LINES as usize;
    let (mut out, mut shown, mut chars) = (Vec::new(), 0usize, 0usize);
    for (w, &(first, last)) in windows.iter().enumerate() {
        if w > 0 && whole_windows && shown + (last - first + 1) > cap {
            return (out, shown, Some(Cut { first_left: first, budget: false }));
        }
        if w > 0 {
            out.push("…".into());
        }
        for number in first..=last {
            if shown >= cap {
                return (out, shown, Some(Cut { first_left: number, budget: false }));
            }
            let line = tk::numbered_line(number, lines[number - 1], marked.contains(&number));
            let len = line.chars().count();
            if chars + len > tk::READ_FILE_CHAR_BUDGET {
                return (out, shown, Some(Cut { first_left: number, budget: true }));
            }
            chars += len + 1;
            shown += 1;
            out.push(line);
        }
    }
    (out, shown, None)
}

/// the reply for a read of ranges (`ranges`), of the matches of a pattern (`re`, in `ranges` if given, else the whole text), or
/// of both: the header, the numbered lines, then the notes and the hint that say what was clipped or left out. `lines` is not
/// empty
pub fn selected_view(header: &str, lines: &[&str], ranges: Option<Vec<Range>>, re: Option<&Regex>, context: usize) -> String {
    let total = lines.len();
    let mut notes: Vec<String> = Vec::new();
    let searched = match ranges {
        Some(ranges) => {
            let (kept, clip_notes) = clipped(&ranges, total);
            if kept.is_empty() {
                let said: Vec<&str> = clip_notes.iter().map(|n| n.trim_start_matches("[note: ").trim_end_matches(']')).collect();
                return format!("error: {}", said.join("; "));
            }
            notes = clip_notes;
            kept
        }
        None => vec![(1, total)],
    };
    let (shown_windows, marked) = match re {
        Some(re) => {
            let found = matching(lines, &searched, re);
            if found.is_empty() {
                let mut out = vec![format!("{header}\nno line matches {}", re.as_str())];
                out.extend(notes);
                return out.join("\n");
            }
            (windows(&found, context, total), found.into_iter().collect::<BTreeSet<usize>>())
        }
        None => (searched, BTreeSet::new()),
    };
    let (body, shown, cut) = render(lines, &shown_windows, &marked, re.is_some());
    let mut out = vec![header.to_string()];
    out.extend(body);
    out.extend(notes);
    if let Some(Cut { first_left, budget }) = cut {
        let why = if budget { "char budget reached".to_string() } else { format!("at most {} lines", tk::READ_FILE_MAX_LINES) };
        let left = marked.range(first_left..).count();
        out.push(match re {
            Some(_) => format!("[showing {shown} lines ({why}); {left} {} left out, the first at line {} --- narrow the pattern, or search with lines: \"{first_left}-\"]",
                               if left == 1 { "match" } else { "matches" }, marked.range(first_left..).next().copied().unwrap_or(first_left)),
            None => format!("[showing {shown} lines ({why}); the first line left out is {first_left} --- call again with lines: \"{first_left}-\"]"),
        });
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_parse_sort_and_merge() {
        assert_eq!(parse_lines("120-180, 300-320, 400").unwrap(), vec![(120, 180), (300, 320), (400, 400)]);
        assert_eq!(parse_lines("900-").unwrap(), vec![(900, usize::MAX)]);
        assert_eq!(parse_lines("5-9, 1-3, 4, 8-12").unwrap(), vec![(1, 12)]);
        assert_eq!(parse_lines("1-3,5").unwrap(), vec![(1, 3), (5, 5)]);
    }

    #[test]
    fn a_bad_range_is_named() {
        for (spec, part) in [("180-120", "180-120"), ("0", "0"), ("0-5", "0-5"), ("a", "a"), ("1,,2", ""), ("1-2-3", "1-2-3"), ("-5", "-5"), ("1, x-2", "x-2")] {
            let e = parse_lines(spec).unwrap_err();
            assert!(e.starts_with(&format!("error: cannot read {} in lines", repr_str(part))), "{spec}: {e}");
        }
    }

    #[test]
    fn ranges_are_clipped_with_a_note() {
        let (kept, notes) = clipped(&[(1, 3), (8, 20), (30, 31), (50, usize::MAX), (9, 9)], 10);
        assert_eq!(kept, vec![(1, 3), (8, 10), (9, 9)]);
        assert_eq!(notes, vec!["[note: lines 8-20 clipped to the file's last line, 10]",
                               "[note: lines 30-31 is past the end: the file has 10 lines]",
                               "[note: lines 50- is past the end: the file has 10 lines]"]);
        assert_eq!(clipped(&[(5, usize::MAX)], 10).0, vec![(5, 10)]);
        assert!(clipped(&[(5, usize::MAX)], 10).1.is_empty());
    }

    #[test]
    fn windows_cover_a_match_and_merge() {
        assert_eq!(windows(&[10], 2, 100), vec![(8, 12)]);
        assert_eq!(windows(&[1, 3], 1, 100), vec![(1, 4)]);
        assert_eq!(windows(&[10, 14], 1, 100), vec![(9, 11), (13, 15)]);
        assert_eq!(windows(&[10, 13], 1, 100), vec![(9, 14)]);
        assert_eq!(windows(&[99], 5, 100), vec![(94, 100)]);
        assert_eq!(windows(&[5], 0, 100), vec![(5, 5)]);
    }

    #[test]
    fn context_is_capped_and_defaults() {
        assert_eq!(context_arg(&serde_json::Value::Null), Ok(3));
        assert_eq!(context_arg(&serde_json::json!(0)), Ok(0));
        assert_eq!(context_arg(&serde_json::json!(500)), Ok(50));
        assert_eq!(context_arg(&serde_json::json!(-4)), Ok(0));
        assert!(context_arg(&serde_json::json!("x")).is_err());
    }

    #[test]
    fn a_bad_pattern_is_one_line() {
        let e = compile("a(").unwrap_err();
        assert!(e.starts_with("error: pattern 'a(' is not a valid regex: ") && !e.contains('\n'), "{e}");
    }
}
