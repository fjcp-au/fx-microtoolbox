//! Reading one file for a viewer: its bytes, what it is, and, when it can't
//! be read, which state says why (docs/viewer-protocol.md in fx-microprotocol).
//!
//! The kernel judges the open: this process is inside the viewer's seatbelt
//! profile. A refusal comes back as EPERM, with nothing about why, so the
//! rule named in a `refused` state is worked out here, from the same chain
//! the profile was compiled from.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use microprotocol_sandbox as tps;
use microprotocol_util::clock::LocalTime;
use microprotocol::viewer::{self, Detail, State};
use microprotocol_sandbox::policy::SandboxRule;
use sha2::{Digest, Sha256};

/// one reading of a file
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub bytes: Vec<u8>,
    pub media_type: String,
    pub sha256: String,
    pub modified: String,
}

/// why a file can't be shown: a state that isn't `ok`, and its detail
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub state: State,
    pub detail: Detail,
}

impl Failure {
    pub fn new(state: State, message: &str) -> Self {
        Failure { state, detail: Detail { message: message.into(), ..Detail::default() } }
    }
}

/// what changes when a file does: which file the path names, its size and its
/// times. None when there is nothing to stat
pub type Signature = Option<(u64, u64, u64, i64, i64, i64, i64)>;

pub fn signature(path: &Path) -> Signature {
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()))
}

/// read `path` whole, up to the cap. A missing file's failure carries no
/// message: the caller knows whether it was ever there
pub fn read(path: &Path, rules: &[SandboxRule]) -> Result<Reading, Failure> {
    let failed = |e: std::io::Error| failure(&e, path, rules);
    // O_NONBLOCK: opening a FIFO must not wait for a writer; a regular file ignores it
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path).map_err(failed)?;
    let meta = file.metadata().map_err(failed)?;
    if meta.is_dir() {
        return Err(Failure::new(State::Error, "Is a directory"));
    }
    if !meta.is_file() {
        return Err(Failure::new(State::Error, "Not a regular file"));
    }
    if meta.len() > viewer::SIZE_CAP_BYTES {
        return Err(too_large(meta.len()));
    }
    let bytes = read_capped(file, meta.len()).map_err(failed)?;
    if bytes.len() as u64 > viewer::SIZE_CAP_BYTES {
        // it grew while it was being read
        return Err(too_large(bytes.len() as u64));
    }
    let modified = meta.modified().map(|t| LocalTime::at(t).iso_seconds()).unwrap_or_default();
    Ok(Reading { media_type: media_type(path, &bytes).to_string(), sha256: sha256_hex(&bytes), modified, bytes })
}

/// the file's bytes, stopping one past the cap
fn read_capped(file: File, expected: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(expected as usize);
    file.take(viewer::SIZE_CAP_BYTES + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub fn too_large(size: u64) -> Failure {
    let detail = Detail {
        message: format!("{:.1} MB is over the 50 MiB cap", size as f64 / 1e6),
        size: Some(size),
        cap: Some(viewer::SIZE_CAP_BYTES),
        ..Detail::default()
    };
    Failure { state: State::TooLarge, detail }
}

/// the state an open or read error means
fn failure(e: &std::io::Error, path: &Path, rules: &[SandboxRule]) -> Failure {
    match e.raw_os_error() {
        // a missing file, or a path through something that isn't a folder
        Some(libc::ENOENT | libc::ENOTDIR) => Failure { state: State::Missing, detail: Detail::default() },
        Some(libc::EPERM) => refused(path, rules),
        _ => Failure::new(State::Error, &plain_message(e)),
    }
}

/// an io error's text without Rust's ` (os error N)` tail
fn plain_message(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.find(" (os error") {
        Some(at) => text[..at].to_string(),
        None => text,
    }
}

/// the `refused` state for a path the kernel would not open, naming the rule
/// when the chain has one that denies it
pub fn refused(path: &Path, rules: &[SandboxRule]) -> Failure {
    // the kernel judges the file a path leads to: follow its symlinks, where they can be read
    let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    match deciding_rule(rules, &real.to_string_lossy()) {
        Some(rule) if rule.action == "deny" => Failure {
            state: State::Refused,
            detail: Detail { message: "the sandbox rules refuse this file".into(), rule: rule_wording(rule), ..Detail::default() },
        },
        // an allow the kernel still refused under: nothing to name
        Some(_) => Failure::new(State::Refused, "the sandbox refuses this file"),
        None => Failure::new(State::Refused, "no sandbox rule allows reading this file"),
    }
}

/// the first rule of the chain that decides a read of `path` (first match
/// wins, as the profile compiles it): the read rules, and the ones for every
/// operation
pub fn deciding_rule<'a>(rules: &'a [SandboxRule], path: &str) -> Option<&'a SandboxRule> {
    deciding_rule_for(rules, path, "files-read")
}

/// the first rule of the chain that decides `op` (`files-read` or
/// `files-write`) on `path`: the rules for that op, for both, and for every
/// operation
pub fn deciding_rule_for<'a>(rules: &'a [SandboxRule], path: &str, op: &str) -> Option<&'a SandboxRule> {
    rules.iter().find(|rule| {
        if rule.op != op && !matches!(rule.op.as_str(), "files-*" | "*") {
            return false;
        }
        let (written, resolved) = match (rule.op.as_str(), rule.path.as_deref(), rule.resolved.as_deref()) {
            ("*", _, _) => return true,
            (_, None | Some("*"), _) => return pattern_matches(rule, path),
            (_, Some(_), None) => return false,
            (_, Some(written), Some(resolved)) => (written, resolved),
        };
        let base = match resolved.trim_end_matches('/') {
            "" => "/",
            trimmed => trimmed,
        };
        let below = || base == "/" || path.strip_prefix(base).is_some_and(|rest| rest.starts_with('/'));
        (path == base || (written.ends_with('/') && below())) && pattern_matches(rule, path)
    })
}

/// whether a rule's `pattern`, if it has one, matches `path` (the file the kernel judges: symlinks followed): a
/// rule with none matches every path. Rust's regex, where the profile has the kernel's, so this is a best reading
/// for the message a refusal gets, never what decides it; a pattern that doesn't compile here matches nothing
fn pattern_matches(rule: &SandboxRule, path: &str) -> bool {
    rule.pattern.as_deref().is_none_or(|pattern| regex::Regex::new(pattern).is_ok_and(|re| re.is_match(path)))
}

/// a rule as a `refused` state names it: what it does, to what, and the
/// config file it is in
pub fn rule_wording(rule: &SandboxRule) -> String {
    let target = match (rule.op.as_str(), rule.path.as_deref()) {
        ("*", _) | (_, None) => String::new(),
        (_, Some(path)) => format!(" {path}"),
    };
    let pattern = rule.pattern.as_deref().map(|p| format!(" matching {p}")).unwrap_or_default();
    format!("{} {}{target}{pattern}, in {}", rule.action, rule.op, tps::policy::where_label(&rule.source))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// base64: the standard alphabet, padded
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let n = group.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - group.len()));
        for i in 0..4 {
            match i <= group.len() {
                true => out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char),
                false => out.push('='),
            }
        }
    }
    out
}

/// a file's media type: by its extension, then by a sniff of its first bytes
pub fn media_type(path: &Path, bytes: &[u8]) -> &'static str {
    let extension = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    by_extension(&extension).unwrap_or_else(|| sniff(bytes))
}

fn by_extension(extension: &str) -> Option<&'static str> {
    Some(match extension {
        "pdf" => viewer::TYPE_PDF,
        "png" => viewer::TYPE_PNG,
        "jpg" | "jpeg" => viewer::TYPE_JPEG,
        "gif" => viewer::TYPE_GIF,
        "heic" | "heif" => viewer::TYPE_HEIC,
        "tif" | "tiff" => viewer::TYPE_TIFF,
        "webp" => viewer::TYPE_WEBP,
        "svg" => viewer::TYPE_SVG,
        "html" | "htm" => viewer::TYPE_HTML,
        "md" | "markdown" => viewer::TYPE_MARKDOWN,
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "txt" | "text" | "log" => "text/plain",
        "csv" => "text/csv",
        "xml" => "application/xml",
        "bmp" => "image/bmp",
        "ico" => "image/vnd.microsoft.icon",
        "avif" => "image/avif",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        _ => return None,
    })
}

/// what the first bytes say a file is; `application/octet-stream` when they don't
fn sniff(bytes: &[u8]) -> &'static str {
    let head = &bytes[..bytes.len().min(4096)];
    let at = |offset: usize, magic: &[u8]| head.get(offset..offset + magic.len()) == Some(magic);
    if at(0, b"%PDF-") {
        return viewer::TYPE_PDF;
    }
    if at(0, b"\x89PNG\r\n\x1a\n") {
        return viewer::TYPE_PNG;
    }
    if at(0, b"\xff\xd8\xff") {
        return viewer::TYPE_JPEG;
    }
    if at(0, b"GIF87a") || at(0, b"GIF89a") {
        return viewer::TYPE_GIF;
    }
    if at(0, b"RIFF") && at(8, b"WEBP") {
        return viewer::TYPE_WEBP;
    }
    if at(0, b"II*\0") || at(0, b"MM\0*") {
        return viewer::TYPE_TIFF;
    }
    if at(4, b"ftyp") && [b"heic", b"heix", b"mif1", b"heim", b"heis"].iter().any(|brand| at(8, *brand)) {
        return viewer::TYPE_HEIC;
    }
    // text: no NUL, and UTF-8 (a character cut off at the end of the head is fine)
    let text = match std::str::from_utf8(head) {
        Ok(text) => text,
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or(""),
        Err(_) => return viewer::TYPE_UNKNOWN,
    };
    if head.is_empty() || text.contains('\0') {
        return viewer::TYPE_UNKNOWN;
    }
    let lower = text.trim_start_matches('\u{feff}').trim_start().to_ascii_lowercase();
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        return viewer::TYPE_HTML;
    }
    if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
        return viewer::TYPE_SVG;
    }
    "text/plain"
}
