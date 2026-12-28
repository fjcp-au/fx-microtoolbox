//! The file session's reading primitives: file-list and file-search, for a
//! conversation with no run-shell to `ls` or `grep` with (arch's
//! file-sessions design, "File mode": a read-only search and listing, under
//! the microspace's rules, for reference). Both read only, within the
//! microspace: a path that leads outside it is refused, and the walk follows
//! no link. The sandbox's rules judge every read (a file session's tools run
//! sandboxed only); what they deny is named in a closing note, never
//! silently missing. `.gitignore` files are honoured (the root's and each
//! folder's on the way down), and `.git/` is skipped, unless `ignored` asks
//! for everything.

use std::path::{Path, PathBuf};

use microprotocol_util::pyfmt::{repr_str, truthy};
use regex::{Regex, RegexBuilder};
use serde_json::{json, Map, Value};

use super::helpers as tk;
use super::{path_arg, str_arg, Outcome, Param, Tool};

pub const LIST_DEPTH_DEFAULT: i64 = 1;
pub const LIST_DEPTH_MAX: i64 = 10;
pub const LIST_LIMIT_DEFAULT: i64 = 500;
pub const LIST_LIMIT_MAX: i64 = 5_000;
pub const SEARCH_LIMIT_DEFAULT: i64 = 100;
pub const SEARCH_LIMIT_MAX: i64 = 1_000;
/// a matching line longer than this is shown as a window around its match
pub const SEARCH_LINE_CHARS: usize = 200;
/// files past this many are left unsearched (a note says so)
pub const SEARCH_MAX_FILES: usize = 20_000;
/// denied paths named in a note, before "and N more"
const DENIED_NAMED: usize = 10;

pub fn list_tool() -> Tool {
    Tool { name: "file-list", function: "file_list",
           params: vec![Param { name: "path", default: Some(Value::Null) },
                        Param { name: "depth", default: Some(json!(LIST_DEPTH_DEFAULT)) },
                        Param { name: "limit", default: Some(json!(LIST_LIMIT_DEFAULT)) },
                        Param { name: "ignored", default: Some(json!(false)) }],
           run: run_list }
}

pub fn search_tool() -> Tool {
    Tool { name: "file-search", function: "file_search",
           params: vec![Param { name: "pattern", default: None },
                        Param { name: "path", default: Some(Value::Null) },
                        Param { name: "glob", default: Some(Value::Null) },
                        Param { name: "regex", default: Some(json!(false)) },
                        Param { name: "ignore_case", default: Some(json!(false)) },
                        Param { name: "limit", default: Some(json!(SEARCH_LIMIT_DEFAULT)) },
                        Param { name: "ignored", default: Some(json!(false)) }],
           run: run_search }
}

fn run_list(args: &Map<String, Value>) -> Result<Outcome, String> {
    let path = path_arg(args, "path")?;
    let reply = (|| {
        let depth = int(&args["depth"], "depth", LIST_DEPTH_MAX)?;
        let limit = int(&args["limit"], "limit", LIST_LIMIT_MAX)?;
        list(&path, depth as usize, limit as usize, truthy(&args["ignored"]))
    })();
    Ok(Outcome::from(reply.unwrap_or_else(|e| e)))
}

fn run_search(args: &Map<String, Value>) -> Result<Outcome, String> {
    let path = path_arg(args, "path")?;
    let reply = (|| {
        let limit = int(&args["limit"], "limit", SEARCH_LIMIT_MAX)?;
        let query = Query {
            pattern: str_arg(args, "pattern"),
            glob: str_arg(args, "glob"),
            regex: truthy(&args["regex"]),
            ignore_case: truthy(&args["ignore_case"]),
        };
        search(&path, &query, limit as usize, truthy(&args["ignored"]))
    })();
    Ok(Outcome::from(reply.unwrap_or_else(|e| e)))
}

/// a whole-number argument, at least 1 and at most `max`
fn int(value: &Value, name: &str, max: i64) -> Result<i64, String> {
    match microprotocol::to_int(value) {
        Ok(n) if !value.is_null() => Ok(n.clamp(1, max)),
        _ => Err(format!("error: {name} must be an integer")),
    }
}

/// the microspace's root, as the runner froze it (its real path)
fn root() -> Result<PathBuf, String> {
    match super::microspace_root_value() {
        Some(root) => Ok(microprotocol_util::realpath(Path::new(&root))),
        _ => Err("error: no microspace: the file tools work within one".into()),
    }
}

/// where to start: `path` (none: the microspace root), its real path, inside
/// the microspace; and its path relative to the root (`""` for the root)
fn start(root: &Path, path: &str) -> Result<(PathBuf, String), String> {
    let real = match path.is_empty() {
        true => root.to_path_buf(),
        false => tk::resolve(path),
    };
    let Ok(rel) = real.strip_prefix(root) else {
        return Err(format!("error: {} is outside the microspace ({})", repr_str(path), root.display()));
    };
    if real.symlink_metadata().is_err() {
        return Err(tk::not_found_msg(path));
    }
    Ok((real.clone(), rel.to_string_lossy().into_owned()))
}

/// a path relative to the root, as the tools take it back (`$/` and on)
fn shown(rel: &str) -> String {
    format!("$/{rel}")
}

fn join(rel: &str, name: &str) -> String {
    match rel.is_empty() {
        true => name.to_string(),
        false => format!("{rel}/{name}"),
    }
}

// ---- globs

/// a glob as a regex's body: `*` within a path part, `**` across parts
/// (`**/` none or more folders), `?` one char, `[...]` a class (`[!...]`
/// negated), `{a,b}` either (with `braces`: .gitignore has none)
pub fn glob_body(glob: &str, braces: bool) -> String {
    let chars: Vec<char> = glob.chars().collect();
    let (mut body, mut i, mut depth) = (String::new(), 0, 0);
    while i < chars.len() {
        let c = chars[i];
        match c {
            '*' if chars.get(i + 1) == Some(&'*') => {
                if chars.get(i + 2) == Some(&'/') {
                    body.push_str("(?:.*/)?");
                    i += 2;
                } else {
                    body.push_str(".*");
                    i += 1;
                }
            }
            '*' => body.push_str("[^/]*"),
            '?' => body.push_str("[^/]"),
            '[' => match chars[i + 1..].iter().position(|&c| c == ']') {
                Some(len) if len > 0 => {
                    let mut class: String = chars[i + 1..i + 1 + len].iter().collect();
                    if let Some(rest) = class.strip_prefix('!') {
                        class = format!("^{rest}");
                    }
                    body.push_str(&format!("[{}]", class.replace('\\', "\\\\").replace('[', "\\[")));
                    i += len + 1;
                }
                _ => body.push_str("\\["),
            },
            '{' if braces => {
                body.push_str("(?:");
                depth += 1;
            }
            '}' if braces && depth > 0 => {
                body.push(')');
                depth -= 1;
            }
            ',' if braces && depth > 0 => body.push('|'),
            '\\' if i + 1 < chars.len() => {
                body.push_str(&regex::escape(&chars[i + 1].to_string()));
                i += 1;
            }
            c => body.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    body.push_str(&")".repeat(depth));
    body
}

/// the search's `glob`: with a `/`, matched against the path below the
/// searched folder; without, against the file's name
struct Glob {
    regex: Regex,
    by_name: bool,
}

impl Glob {
    fn new(glob: &str) -> Result<Glob, String> {
        let by_name = !glob.contains('/');
        let glob = glob.trim_start_matches("./").trim_start_matches('/');
        Regex::new(&format!("^{}$", glob_body(glob, true)))
            .map(|regex| Glob { regex, by_name })
            .map_err(|e| format!("error: the glob {} isn't one: {e}", repr_str(glob)))
    }

    fn matches(&self, below: &str) -> bool {
        let name = below.rsplit('/').next().unwrap_or(below);
        self.regex.is_match(if self.by_name { name } else { below })
    }
}

// ---- .gitignore

/// one .gitignore line, as a regex over the path below its folder
struct Rule {
    regex: Regex,
    negated: bool,
    folders_only: bool,
}

/// one folder's .gitignore: its folder (relative to the root) and its rules
struct Ignores {
    base: String,
    rules: Vec<Rule>,
}

fn ignore_rules(text: &str) -> Vec<Rule> {
    text.lines().filter_map(|line| {
        let line = line.trim_end_matches('\r');
        let line = match line.ends_with("\\ ") {
            true => line,
            false => line.trim_end(),
        };
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let (negated, line) = match line.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, line.strip_prefix('\\').unwrap_or(line)),
        };
        let (folders_only, line) = match line.strip_suffix('/') {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        // a slash before the end anchors it to its folder; else it matches at any depth
        let anchored = line.contains('/');
        let body = glob_body(line.trim_start_matches('/'), false);
        let regex = match anchored {
            true => format!("^{body}$"),
            false => format!("^(?:.*/)?{body}$"),
        };
        Regex::new(&regex).ok().map(|regex| Rule { regex, negated, folders_only })
    }).collect()
}

/// a folder's .gitignore, when it has one it can read
fn ignores_of(dir: &Path, rel: &str) -> Option<Ignores> {
    let text = std::fs::read_to_string(dir.join(".gitignore")).ok()?;
    Some(Ignores { base: rel.to_string(), rules: ignore_rules(&text) })
}

/// whether the .gitignores in force ignore a path (relative to the root);
/// the last rule to match decides, the deeper file's after the shallower's
fn is_ignored(stack: &[Ignores], rel: &str, folder: bool) -> bool {
    if rel == ".git" || rel.ends_with("/.git") {
        return true;
    }
    let mut ignored = false;
    for ignores in stack {
        let below = match ignores.base.is_empty() {
            true => rel,
            false => match rel.strip_prefix(&ignores.base).and_then(|r| r.strip_prefix('/')) {
                Some(below) => below,
                None => continue,
            },
        };
        for rule in &ignores.rules {
            if (!rule.folders_only || folder) && rule.regex.is_match(below) {
                ignored = !rule.negated;
            }
        }
    }
    ignored
}

// ---- the walk

/// what a walk met: its entries in order, and what it couldn't read or left out
#[derive(Default)]
struct Walked {
    /// (path relative to the root, kind)
    entries: Vec<(String, Kind)>,
    denied: Vec<String>,
    ignored: usize,
    /// stopped early: the entries' cap was met
    cut: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Folder,
    File,
    /// a link, never followed: where it points
    Link(String),
}

struct Walk<'a> {
    root: &'a Path,
    everything: bool,
    depth: usize,
    cap: usize,
    found: Walked,
}

impl Walk<'_> {
    /// the .gitignores in force at a folder: the root's and each one's down to it
    fn stack_to(&self, rel: &str) -> Vec<Ignores> {
        if self.everything {
            return Vec::new();
        }
        let mut stack: Vec<Ignores> = ignores_of(self.root, "").into_iter().collect();
        let mut at = String::new();
        for part in rel.split('/').filter(|p| !p.is_empty()) {
            at = join(&at, part);
            stack.extend(ignores_of(&self.root.join(&at), &at));
        }
        stack
    }

    /// a folder's entries, sorted, its subfolders' in turn after each
    fn folder(&mut self, rel: &str, level: usize, stack: &mut Vec<Ignores>) {
        let dir = self.root.join(rel);
        let mut names: Vec<String> = match std::fs::read_dir(&dir) {
            Ok(entries) => entries.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect(),
            Err(e) if tk::is_permission(&e) => {
                self.found.denied.push(format!("{}/", shown(rel).trim_end_matches('/')));
                return;
            }
            Err(_) => return,
        };
        names.sort();
        for name in names {
            if self.found.entries.len() >= self.cap {
                self.found.cut = true;
                return;
            }
            let path = join(rel, &name);
            let Ok(meta) = dir.join(&name).symlink_metadata() else { continue };
            let kind = match meta.file_type() {
                t if t.is_symlink() => Kind::Link(std::fs::read_link(dir.join(&name))
                    .map(|to| to.to_string_lossy().into_owned()).unwrap_or_default()),
                t if t.is_dir() => Kind::Folder,
                _ => Kind::File,
            };
            if !self.everything && is_ignored(stack, &path, kind == Kind::Folder) {
                self.found.ignored += 1;
                continue;
            }
            self.found.entries.push((path.clone(), kind.clone()));
            if kind == Kind::Folder && level < self.depth {
                let pushed = match self.everything {
                    true => None,
                    false => ignores_of(&dir.join(&name), &path),
                };
                let had = pushed.is_some();
                stack.extend(pushed);
                self.folder(&path, level + 1, stack);
                if had {
                    stack.pop();
                }
            }
        }
    }
}

fn walk(root: &Path, rel: &str, depth: usize, cap: usize, everything: bool) -> Walked {
    let mut walk = Walk { root, everything, depth, cap, found: Walked::default() };
    let mut stack = walk.stack_to(rel);
    walk.folder(rel, 1, &mut stack);
    walk.found
}

/// the closing notes: what the rules denied, what .gitignore left out
fn notes(denied: &[String], ignored: usize) -> String {
    let mut notes = String::new();
    if !denied.is_empty() {
        let named = denied.iter().take(DENIED_NAMED).cloned().collect::<Vec<_>>().join(", ");
        let more = match denied.len() > DENIED_NAMED {
            true => format!(" and {} more", denied.len() - DENIED_NAMED),
            false => String::new(),
        };
        notes.push_str(&format!("\n(not read: the sandbox rules deny {named}{more})"));
    }
    if ignored > 0 {
        notes.push_str(&format!("\n(left out: {ignored} ignored by .gitignore, or .git/ --- ignored: true includes them)"));
    }
    notes
}

// ---- file-list

pub fn list(path: &str, depth: usize, limit: usize, everything: bool) -> Result<String, String> {
    let root = root()?;
    let (real, rel) = start(&root, path)?;
    if !real.is_dir() {
        return Err(format!("error: {} is a file, not a folder: file-list lists a folder (read-file reads a file)", repr_str(path)));
    }
    let found = walk(&root, &rel, depth, limit, everything);
    let mut lines = Vec::new();
    for (path, kind) in &found.entries {
        let below = path.strip_prefix(&rel).map(|p| p.trim_start_matches('/')).unwrap_or(path);
        lines.push(match kind {
            Kind::Folder => format!("{below}/"),
            Kind::File => below.to_string(),
            Kind::Link(to) => format!("{below} -> {to}"),
        });
    }
    let folder = format!("{}/", shown(&rel).trim_end_matches('/'));
    let entries = if found.entries.len() == 1 { "entry" } else { "entries" };
    let mut reply = format!("{folder}: {} {entries} (depth {depth})", found.entries.len());
    for line in lines {
        reply.push('\n');
        reply.push_str(&line);
    }
    if found.cut {
        reply.push_str(&format!("\n... cut at {limit} entries --- name a folder further down, lower depth, or raise limit \
                                 (max {LIST_LIMIT_MAX})"));
    }
    reply.push_str(&notes(&found.denied, found.ignored));
    Ok(reply)
}

// ---- file-search

pub struct Query {
    pub pattern: String,
    pub glob: String,
    pub regex: bool,
    pub ignore_case: bool,
}

pub fn search(path: &str, query: &Query, limit: usize, everything: bool) -> Result<String, String> {
    if query.pattern.is_empty() {
        return Err("error: no pattern given".into());
    }
    let body = match query.regex {
        true => query.pattern.clone(),
        false => regex::escape(&query.pattern),
    };
    let matcher = RegexBuilder::new(&body).case_insensitive(query.ignore_case).build()
        .map_err(|e| format!("error: the pattern isn't a regex: {e}"))?;
    let glob = match query.glob.is_empty() {
        true => None,
        false => Some(Glob::new(&query.glob)?),
    };
    let root = root()?;
    let (real, rel) = start(&root, path)?;
    // a file is searched alone; a folder, every file below it
    let (files, mut denied, ignored, cut_files) = match real.is_dir() {
        true => {
            let found = walk(&root, &rel, usize::MAX, usize::MAX, everything);
            let mut files: Vec<String> = found.entries.into_iter().filter(|(_, kind)| *kind == Kind::File).map(|(p, _)| p).collect();
            if let Some(glob) = &glob {
                files.retain(|p| glob.matches(p.strip_prefix(&rel).map(|p| p.trim_start_matches('/')).unwrap_or(p)));
            }
            let cut = files.len() > SEARCH_MAX_FILES;
            files.truncate(SEARCH_MAX_FILES);
            (files, found.denied, found.ignored, cut)
        }
        false => (vec![rel.clone()], Vec::new(), 0, false),
    };
    let (mut hits, mut searched, mut too_large, mut cut) = (Vec::new(), 0, 0, false);
    'files: for file in &files {
        let full = root.join(file);
        match full.metadata() {
            Ok(meta) if meta.len() > tk::READ_FILE_MAX_BYTES => {
                too_large += 1;
                continue;
            }
            _ => {}
        }
        let bytes = match tk::read_bytes(&full) {
            Ok(bytes) => bytes,
            Err(e) if tk::is_permission(&e) => {
                denied.push(shown(file));
                continue;
            }
            Err(_) => continue,
        };
        // binary: not searched
        if bytes[..bytes.len().min(tk::READ_FILE_SNIFF_BYTES)].contains(&0) {
            continue;
        }
        searched += 1;
        let text = String::from_utf8_lossy(&bytes);
        for (number, line) in text.split('\n').enumerate() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if let Some(found) = matcher.find(line) {
                if hits.len() >= limit {
                    cut = true;
                    break 'files;
                }
                hits.push(format!("{}:{}: {}", shown(file), number + 1, window(line, found.start())));
            }
        }
    }
    let wanted = if query.regex { "the regex" } else { "the string" };
    let place = match real.is_dir() {
        true => format!("{}/", shown(&rel).trim_end_matches('/')),
        false => shown(&rel),
    };
    let files_word = if searched == 1 { "file" } else { "files" };
    let mut reply = match hits.len() {
        0 => format!("no match for {wanted} {} in {place} ({searched} {files_word} searched)", repr_str(&query.pattern)),
        n => format!("{n} {} for {wanted} {} in {place} ({searched} {files_word} searched)", if n == 1 { "match" } else { "matches" },
                     repr_str(&query.pattern)),
    };
    for hit in hits {
        reply.push('\n');
        reply.push_str(&hit);
    }
    if cut {
        reply.push_str(&format!("\n... cut at {limit} matches --- name a folder further down, add a glob, or raise limit \
                                 (max {SEARCH_LIMIT_MAX})"));
    }
    if cut_files {
        reply.push_str(&format!("\n(only the first {SEARCH_MAX_FILES} files were searched --- name a folder further down)"));
    }
    if too_large > 0 {
        reply.push_str(&format!("\n(not searched: {too_large} over {} bytes)", tk::READ_FILE_MAX_BYTES));
    }
    reply.push_str(&notes(&denied, ignored));
    Ok(reply)
}

/// a matching line, trimmed at its end, and at most `SEARCH_LINE_CHARS`
/// chars: a longer one is a window starting a little before its match
fn window(line: &str, at: usize) -> String {
    let line = line.trim_end();
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= SEARCH_LINE_CHARS {
        return line.to_string();
    }
    let at = line[..at.min(line.len())].chars().count();
    let from = at.saturating_sub(SEARCH_LINE_CHARS / 4).min(chars.len() - SEARCH_LINE_CHARS);
    let to = from + SEARCH_LINE_CHARS;
    let lead = if from > 0 { "…" } else { "" };
    let tail = if to < chars.len() { "…" } else { "" };
    format!("{lead}{}{tail}", chars[from..to].iter().collect::<String>())
}

#[cfg(test)]
mod tests;
