//! Shared helpers for the built-in file/web tools: the caps, paging, the sha
//! guard and atomic write, URL fetching, HTML conversion and the search reply.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use microprotocol_util::pyfmt::{char_len, oserror, repr_str, take_chars};
use sha2::{Digest, Sha256};

use super::confined;

pub const READ_FILE_MAX_LINES: i64 = 2_000;
pub const READ_FILE_MAX_LINE_CHARS: usize = 2_000;
pub const READ_FILE_CHAR_BUDGET: usize = 20_000;
/// display cap, same shape as fetch-url's download cap
pub const READ_FILE_MAX_BYTES: u64 = 2_000_000;
/// binary sniff window
pub const READ_FILE_SNIFF_BYTES: usize = 8_192;
pub const WRITE_FILE_MAX_CHARS: usize = 100_000;

/// download cap
pub const VIEW_PAGE_MAX_BYTES: u64 = 2_000_000;
/// paging, same shape as read-file
pub const VIEW_PAGE_MAX_LINES: i64 = 2_000;
pub const VIEW_PAGE_TIMEOUT: Duration = Duration::from_secs(30);

/// searches are small, fast POSTs
pub const WEB_SEARCH_TIMEOUT: Duration = Duration::from_secs(15);
/// the cap regardless of the requested num
pub const WEB_SEARCH_MAX_RESULTS: i64 = 10;

pub const EXA_SEARCH_URL: &str = "https://api.exa.ai/search";
pub const DDG_SEARCH_URL: &str = "https://html.duckduckgo.com/html/";

/// the configured search engine: 'exa' (default) or 'duckduckgo'; set by `[toolbox.web-search] engine` (the
/// toolbox passes it to this tool as the row `MICA_WEB_SEARCH_ENGINE`)
pub fn web_search_engine() -> Result<String, String> {
    let engine = std::env::var("MICA_WEB_SEARCH_ENGINE").unwrap_or_else(|_| "exa".into()).trim().to_lowercase();
    if engine != "exa" && engine != "duckduckgo" {
        return Err(format!("unknown [toolbox.web-search] engine {} --- expected 'exa' or 'duckduckgo'", repr_str(&engine)));
    }
    Ok(engine)
}

/// the endpoint for the engine: `[toolbox.web-search] url` (row `MICA_WEB_SEARCH_URL`) overrides, else the default
pub fn web_search_url(engine: &str) -> String {
    match std::env::var("MICA_WEB_SEARCH_URL") {
        Ok(url) if !url.is_empty() => url,
        _ if engine == "exa" => EXA_SEARCH_URL.into(),
        _ => DDG_SEARCH_URL.into(),
    }
}

/// `Path(path).expanduser()`
pub fn given_path(path: &str) -> PathBuf {
    PathBuf::from(microprotocol_util::expanduser(path))
}

/// `Path(path).expanduser().resolve()` (non-strict)
pub fn resolve(path: &str) -> PathBuf {
    microprotocol_util::realpath(&given_path(path))
}

/// `Path.suffix`: the last `.ext` of the name ('' for dotfiles and bare names)
pub fn suffix(path: &Path) -> String {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => name[i..].to_string(),
        _ => String::new(),
    }
}

pub fn is_permission(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
}

pub fn not_found_msg(path: &str) -> String {
    let given = given_path(path);
    let parent = resolve(path).parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/"));
    let mut hint = String::new();
    if let Ok(entries) = std::fs::read_dir(&parent) {
        let names: Vec<String> = entries.filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned())).collect();
        let word = given.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let close = get_close_matches(&word, &names, 3, 0.4);
        if !close.is_empty() {
            hint = format!(" (similar in {}: {})", parent.display(), close.join(", "));
        }
    }
    format!("error: file not found: {}{hint}", repr_str(path))
}

pub fn denied_by_sandbox(path: &str) -> String {
    format!("error: {} was denied by the sandbox (EPERM) --- the kernel enforces the [toolbox] rules chain against this runner",
            repr_str(path))
}

/// (offset, limit) clamped to 1..max_lines, or the error message (the wire args
/// are untyped, so junk values arrive here)
pub fn read_bounds(offset: &serde_json::Value, limit: &serde_json::Value, max_lines: i64) -> Result<(i64, i64), String> {
    let as_int = |v: &serde_json::Value| microprotocol::to_int(v).ok().filter(|_| !v.is_null());
    match (as_int(offset), as_int(limit)) {
        (Some(o), Some(l)) => Ok((o.max(1), l.max(1).min(max_lines))),
        _ => Err("error: offset and limit must be integers".into()),
    }
}

/// one numbered line as read-file shows it: the number right-aligned in six places, a tab, the text (line ending
/// dropped, clipped when long); a `marked` line (a match of `pattern`) has `>` in the first place of the number column
pub fn numbered_line(number: usize, line: &str, marked: bool) -> String {
    let mut text = line.trim_end_matches(['\r', '\n']).to_string();
    let mut suffix = String::new();
    let total = char_len(&text);
    if total > READ_FILE_MAX_LINE_CHARS {
        suffix = format!(" ... (line clipped, {total} chars total)");
        text = take_chars(&text, READ_FILE_MAX_LINE_CHARS).to_string();
    }
    if marked {
        format!(">{number:>5}\t{text}{suffix}")
    } else {
        format!("{number:>6}\t{text}{suffix}")
    }
}

/// numbered, clipped, char-budgeted paging with the read-file UX (paging hint
/// included) --- shared by read-file and fetch-url.
pub fn paginate(lines: &[&str], offset: i64, limit: i64) -> String {
    let mut out: Vec<String> = Vec::new();
    let (mut chars, mut budget_hit, mut shown) = (0usize, false, 0i64);
    let start = (offset - 1) as usize;
    let stop = ((offset - 1 + limit) as usize).min(lines.len());
    for (i, line) in lines.iter().enumerate().take(stop).skip(start) {
        let formatted = numbered_line(i + 1, line, false);
        let len = char_len(&formatted);
        if chars + len > READ_FILE_CHAR_BUDGET {
            budget_hit = true;
            break;
        }
        out.push(formatted);
        chars += len + 1;
        shown += 1;
    }
    let end = offset - 1 + shown;
    if (end as usize) < lines.len() {
        let why = if budget_hit { " (char budget reached)" } else { "" };
        out.push(format!("[showing lines {offset}-{end} of {}{why} --- call again with offset={}]", lines.len(), end + 1));
    }
    out.join("\n")
}

/// sha256 prefix (12 hex chars) --- the sha the read/write/edit chain speaks
pub fn short_sha(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))[..12].to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// a read() error carries no filename (an open() error does): keep the kind,
/// drop the errno so `oserror(e, Some(path))` prints the bare `[Errno N] text`
fn unnamed(e: std::io::Error) -> std::io::Error {
    match e.raw_os_error() {
        Some(_) => std::io::Error::new(e.kind(), oserror(&e, None)),
        None => e,
    }
}

/// the file at `path`, opened for reading; in an unsandboxed call, by the confined walk (no link in any component)
fn open_read(path: &Path) -> std::io::Result<std::fs::File> {
    if confined::active() { confined::open_read(path) } else { std::fs::File::open(path) }
}

/// the refusal of a path that has a link in any component, in an unsandboxed call (none otherwise): it names the
/// real path, which a retry passes. this is the early, readable half; the open itself is confined too
pub fn link_refusal(path: &str) -> Option<String> {
    if !confined::active() {
        return None;
    }
    let link = confined::first_link(&given_path(path))?;
    Some(format!("error: {} goes through a symlink ({}, which leads to {}) --- the unsandboxed file tools follow no link \
                  that is not declared in [toolbox.links] of microspace.local.toml, so that the path approved is the path \
                  used; the real path is {} --- call again with it",
                 repr_str(path), link.link.display(), link.target.display(), resolve(path).display()))
}

/// `Path.read_bytes()`: open errors name the file, read errors do not
pub fn read_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut f = open_read(path)?;
    let mut raw = Vec::new();
    f.read_to_end(&mut raw).map_err(unnamed)?;
    Ok(raw)
}

/// (head under the display byte budget, sha of the FULL content, size): the sha
/// must stay over the whole file (expected_sha chaining checks against it).
pub fn read_capped(resolved: &Path) -> std::io::Result<(Vec<u8>, String, u64)> {
    read_capped_at(resolved, READ_FILE_MAX_BYTES)
}

/// `read_capped` with a head of at most `cap` bytes
pub fn read_capped_at(resolved: &Path, cap: u64) -> std::io::Result<(Vec<u8>, String, u64)> {
    let mut f = open_read(resolved)?;
    let mut head = Vec::new();
    (&mut f).take(cap).read_to_end(&mut head).map_err(unnamed)?;
    let mut digest = Sha256::new();
    digest.update(&head);
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut chunk).map_err(unnamed)?;
        if n == 0 {
            break;
        }
        digest.update(&chunk[..n]);
    }
    let size = f.metadata()?.len();
    Ok((head, hex(&digest.finalize())[..12].to_string(), size))
}

/// header + paged body for a numbered view (read-file) or a fetched page
/// (fetch-url); `tail` is the header's `sha=...` / `content-type ...` suffix.
pub fn paged_file_view(source: &str, lines: &[&str], bounds: (i64, i64), tail: &str, size: Option<u64>) -> String {
    let (offset, limit) = bounds;
    let total = lines.len();
    if total == 0 {
        let empty = if tail.contains("sha=") { format!("empty file, {tail}") } else { "empty page".into() };
        return format!("{source} --- ({empty})");
    }
    if offset as usize > total {
        return format!("error: offset {offset} is past the end of {} ({total} lines)", repr_str(source));
    }
    let truncated = size.map(truncation_note).unwrap_or_default();
    format!("{source} --- {total} lines, {tail}{truncated}\n{}", paginate(lines, offset, limit))
}

pub fn truncation_note(size: u64) -> String {
    if size > READ_FILE_MAX_BYTES {
        format!(" (file truncated for display at {READ_FILE_MAX_BYTES} of {size} bytes)")
    } else {
        String::new()
    }
}

/// the overwrite precondition: an error message, or None to proceed.
pub fn sha_guard(raw: &[u8], expected_sha: &str, path: &str) -> Option<String> {
    let current = short_sha(raw);
    let expected = expected_sha.trim().to_lowercase();
    if expected.is_empty() {
        return Some(format!("error: editing {} requires expected_sha (file is currently sha={current}) --- read-file shows it",
                            repr_str(path)));
    }
    if expected != current {
        return Some(format!(
            "error: sha mismatch on {}: file is currently sha={current}, you passed sha={expected} --- re-read the file \
             with read-file, or take the sha from the latest write/edit receipt, then retry", repr_str(path)));
    }
    None
}

fn umask() -> u32 {
    // SAFETY: umask is process-wide; the built-in tools are single-threaded
    // one-shot processes, so the read-restore dance is safe
    unsafe {
        let mask = libc::umask(0);
        libc::umask(mask);
        mask as u32
    }
}

/// swap the new bytes in atomically: stage them in TMPDIR, then rename the stage
/// over the target. staging uses a fresh unpredictable O_EXCL name (never an
/// existing name a model could have planted as a symlink), and a target that IS
/// a symlink is refused outright: the approved path must be the path the bytes
/// land on. Err is an unexpected OSError (the tool's error reply).
///
/// staging in TMPDIR rather than beside the target is what lets a single-file
/// grant (`path = "$/TODO.md"`) work: the seatbelt checks the rename against
/// the stage and the target, never the target's directory. TMPDIR comes from
/// [toolbox.env], which the harness refuses to start without (run by hand,
/// the platform default applies). a target on a different filesystem from
/// TMPDIR is refused (EXDEV) --- not yet supported.
///
/// an unsandboxed call (`confined::active`) does none of that: its stage is made in the directory its fd walk
/// holds (`confined::write_atomic`), since TMPDIR is a path an agent can write.
pub fn atomic_write(resolved: &Path, new_raw: &[u8], summary: &str) -> Result<String, String> {
    if resolved.symlink_metadata().map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return Ok(format!("error: {} is a symlink --- refusing to write through it; replace the link yourself or point \
                           the call at a real file", resolved.display()));
    }
    if confined::active() {
        // an unsandboxed call stages in the directory its walk holds, never in TMPDIR (a path an agent can write)
        return match confined::write_atomic(resolved, new_raw, 0o666 & !umask()) {
            Ok(()) => Ok(format!("{summary}, sha={}", short_sha(new_raw))),
            Err(e) if is_permission(&e) => Ok(denied_by_sandbox(&resolved.to_string_lossy())),
            Err(e) if microprotocol_util::nofollow::link_refused(&e).is_some() => Ok(format!(
                "error: {} now goes through a symlink ({e}) --- the unsandboxed file tools follow no link that is not declared \
                 in [toolbox.links] of microspace.local.toml, so nothing was written; check the path and call again",
                resolved.display())),
            Err(e) => Err(format!("{}: {}", error_class(&e), oserror(&e, Some(&resolved.to_string_lossy())))),
        };
    }
    let stage_dir = std::env::temp_dir();
    let stage = match stage(&stage_dir, resolved, new_raw) {
        Ok(s) => s,
        Err(e) if is_permission(&e) => return Ok(format!("{} (staging the write in TMPDIR)",
                                                         denied_by_sandbox(&stage_dir.to_string_lossy()))),
        Err(e) => return Err(format!("{}: {}", error_class(&e), staging_oserror(&e))),
    };
    match stage.persist(resolved).map(|_| ()).map_err(|e| e.error) {
        Ok(()) => Ok(format!("{summary}, sha={}", short_sha(new_raw))),
        Err(e) if is_permission(&e) => Ok(denied_by_sandbox(&resolved.to_string_lossy())),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => Ok(format!(
            "error: {} is on a different filesystem from TMPDIR ({}) --- write-file and edit-file can't yet write across \
             filesystems; use run-shell instead", resolved.display(), stage_dir.display())),
        Err(e) => Err(format!("{}: {}", error_class(&e), oserror(&e, Some(&resolved.to_string_lossy())))),
    }
}

/// the mode a target has now, if it exists
fn target_mode(resolved: &Path) -> Option<u32> {
    std::fs::metadata(resolved).ok().map(|meta| meta.permissions().mode() & 0o7777)
}

/// the new bytes in a fresh stage file in `dir`, with the mode the target will keep
fn stage(dir: &Path, resolved: &Path, new_raw: &[u8]) -> std::io::Result<tempfile::NamedTempFile> {
    let name = resolved.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut stage = tempfile::Builder::new().prefix(&format!(".{name}.")).suffix(".mica-tmp").tempfile_in(dir)?;
    std::io::Write::write_all(&mut stage, new_raw)?;
    let mode = match target_mode(resolved) {
        // an edit must keep the original's mode, or an edited script loses its +x
        Some(mode) => mode,
        // mkstemp's 0600 would leak into every created file: the umask default instead
        None => 0o666 & !umask(),
    };
    std::fs::set_permissions(stage.path(), std::fs::Permissions::from_mode(mode))?;
    Ok(stage)
}

/// tempfile wraps a staging failure as `<strerror> (os error N) at path "<p>"`;
/// the reply says `[Errno N] <strerror>: '<p>'`
fn staging_oserror(e: &std::io::Error) -> String {
    static STAGING_ERROR: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"^(.*) \(os error (\d+)\) at path "(.*)"$"#).expect("static regex")
    });
    let text = e.to_string();
    match STAGING_ERROR.captures(&text) {
        Some(c) if e.raw_os_error().is_none() => format!("[Errno {}] {}: {}", &c[2], &c[1], repr_str(&c[3])),
        _ => oserror(e, None),
    }
}

/// the exception class an io::Error is reported under
pub fn error_class(e: &std::io::Error) -> &'static str {
    match e.kind() {
        std::io::ErrorKind::NotFound => "FileNotFoundError",
        std::io::ErrorKind::PermissionDenied => "PermissionError",
        std::io::ErrorKind::AlreadyExists => "FileExistsError",
        _ => match e.raw_os_error() {
            Some(libc::EISDIR) => "IsADirectoryError",
            Some(libc::ENOTDIR) => "NotADirectoryError",
            _ => "OSError",
        },
    }
}

pub fn user_agent() -> &'static str {
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) fx-microharness"
}

/// the scheme of a URL that names a Unix socket (`http+unix://<percent-encoded socket path>/<request path>`)
const UNIX_SCHEME: &str = "http+unix:";

/// whether this build reaches Unix sockets: only a build with the `unix-endpoint` feature, which only the tests
/// switch on. Every decision below takes it as an argument, so the refusal is tested in every build
const UNIX_ALLOWED: bool = cfg!(feature = "unix-endpoint");

/// where a request goes: the URL ureq is asked for, and the Unix socket it is
/// made over (None: the web). A build that does not allow Unix sockets
/// refuses a socket URL before it makes a connection
fn route_for(url: &str, unix_allowed: bool) -> Result<(String, Option<PathBuf>), String> {
    if !url.starts_with(UNIX_SCHEME) {
        return Ok((url.to_string(), None));
    }
    if !unix_allowed {
        return Err(format!("{} names a Unix socket, which this build does not reach (the unix-endpoint feature is off in releases)", repr_str(url)));
    }
    split_socket(url).ok_or_else(|| {
        format!("{} is not a usable Unix socket URL (http+unix://<percent-encoded absolute socket path>/<path>)", repr_str(url))
    })
}

#[cfg(feature = "unix-endpoint")]
fn split_socket(url: &str) -> Option<(String, Option<PathBuf>)> {
    ureq_unix::split(url).map(|(socket, plain)| (plain, Some(socket)))
}

/// no connector in this build: `route_for` refuses a socket URL before it gets here
#[cfg(not(feature = "unix-endpoint"))]
fn split_socket(_url: &str) -> Option<(String, Option<PathBuf>)> {
    None
}

/// the final URL of a request made over a Unix socket, as the socket's own URL (`url`'s up to its
/// request path) rather than the `http://localhost/...` it was requested by
#[cfg(feature = "unix-endpoint")]
fn socket_url(url: &str, final_url: String) -> String {
    let from = UNIX_SCHEME.len() + 2;
    let origin = &url[..url[from..].find('/').map_or(url.len(), |i| from + i)];
    match final_url.strip_prefix("http://localhost") {
        Some(rest) => format!("{origin}{rest}"),
        None => final_url,
    }
}

/// an HTTP agent honouring the proxy environment the way requests does (the
/// sandbox's only egress is the session proxy, named by HTTPS_PROXY & co.),
/// or one that connects every request to the Unix socket `socket`, with no
/// TLS and no proxy. A status of 400 or more is a response, not an error:
/// its body names the proxy's rule
pub fn http_agent(url: &str, timeout: Duration, socket: Option<&Path>) -> ureq::Agent {
    http_agent_pooled(url, timeout, socket, true)
}

/// `http_agent`, with the idle connection pool off when `pooled` is false, so no
/// request reuses an earlier one's connection (and its count at the proxy)
pub fn http_agent_pooled(url: &str, timeout: Duration, socket: Option<&Path>, pooled: bool) -> ureq::Agent {
    let timeout = Some(timeout);
    let mut builder = ureq::Agent::config_builder();
    if !pooled {
        builder = builder.max_idle_connections(0).max_idle_connections_per_host(0);
    }
    let builder = builder
        .http_status_as_error(false)
        .max_redirects(5)
        .max_redirects_will_error(true)
        .timeout_connect(timeout)
        .timeout_per_read(timeout)
        .timeout_per_write(timeout)
        .user_agent(user_agent())
        .proxy(None);
    #[cfg(feature = "unix-endpoint")]
    if let Some(socket) = socket {
        return ureq_unix::agent(builder.build(), socket);
    }
    #[cfg(not(feature = "unix-endpoint"))]
    let _ = socket; // `route` never gives a socket in a build without the feature
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::NativeTls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let proxy = microprotocol_util::net::proxy_for(url).and_then(|p| ureq::Proxy::new(&p).ok());
    builder.tls_config(tls).proxy(proxy).build().into()
}

/// a response header as text
fn header<'a>(resp: &'a ureq::http::Response<ureq::Body>, name: &str) -> &'a str {
    resp.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// a fetched page: final URL (after redirects), content type, body bytes
#[derive(Debug)]
pub struct Fetched {
    pub url: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl Fetched {
    /// the body as text: the declared charset when it is one we know, else UTF-8
    pub fn text(&self) -> String {
        decode(&self.body, &self.content_type)
    }
}

pub fn decode(body: &[u8], content_type: &str) -> String {
    let charset = content_type
        .split(';')
        .filter_map(|p| p.trim().strip_prefix("charset="))
        .next()
        .map(|c| c.trim_matches('"').to_lowercase())
        .unwrap_or_default();
    match charset.as_str() {
        "iso-8859-1" | "latin-1" | "latin1" | "windows-1252" | "cp1252" | "us-ascii" | "ascii"
            if std::str::from_utf8(body).is_err() => body.iter().map(|b| *b as char).collect(),
        _ => String::from_utf8_lossy(body).into_owned(),
    }
}

/// the schemes a fetch takes, and a Unix socket's only when the build allows it
const SUPPORTED_SCHEMES: &[&str] = &["http", "https"];

/// a URL's scheme (`^[a-z][a-z0-9+.-]*:`), lowercased
fn url_scheme(url: &str) -> String {
    let Some((head, _)) = url.split_once(':') else { return String::new() };
    let ok = head.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && head.chars().all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c));
    if ok { head.to_lowercase() } else { String::new() }
}

/// Ok for an http or https URL; Err is the error reply for any other (the
/// security boundary of every fetch, rendered or not). `who` is the tool that asks, as its subject and verb
/// ("fetch-url fetches")
pub fn check_web_scheme_as(url: &str, who: &str) -> Result<(), String> {
    check_scheme_for(url, who, UNIX_ALLOWED)
}

fn check_scheme_for(url: &str, who: &str, unix_allowed: bool) -> Result<(), String> {
    let scheme = url_scheme(url);
    if SUPPORTED_SCHEMES.contains(&scheme.as_str()) || (unix_allowed && scheme == "http+unix") {
        return Ok(());
    }
    let got = if scheme.is_empty() { "a relative URL".to_string() } else { repr_str(&scheme) };
    Err(format!("error: {got} is not supported --- {who} over the web (http/https) only; use read-file for \
                 local paths"))
}

/// the add-a-rule note for a fetch the kernel refused: the rule names this
/// URL's host and port, never a blanket grant
fn fetch_denial_note(url: &str) -> String {
    rule_note(url, "fetch", "EPERM")
}

/// the proxy refused a CONNECT (a host the network rules deny): ureq reports
/// that as a transport error, not as the proxy's 403 status
fn proxy_refused(e: &ureq::Error) -> bool {
    matches!(e, ureq::Error::ConnectProxyFailed(_))
}

/// whether the session's network rules (the runner puts them in a built-in's
/// environment) allow the URL's host and port: first match wins, no match
/// denies, as the session proxy judges it. None when the rules are not given
/// or unreadable. an approximation: the proxy's private-address guard is not
/// repeated here
fn rules_allow(url: &str) -> Option<bool> {
    let rules: Vec<microprotocol_sandbox::policy::SandboxRule> = serde_json::from_str(&std::env::var(crate::session::NETWORK_RULES_ENV).ok()?).ok()?;
    rules_allow_in(&rules, url)
}

/// `rules_allow` against given rules
fn rules_allow_in(rules: &[microprotocol_sandbox::policy::SandboxRule], url: &str) -> Option<bool> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?.trim_matches(['[', ']']).trim_end_matches('.').to_lowercase();
    let port = parsed.port_or_known_default();
    let rule = rules.iter().find(|r| {
        let pattern = r.host.clone().unwrap_or_default().to_lowercase();
        let pattern = pattern.trim_end_matches('.');
        let host_ok = pattern.is_empty() || pattern == "*" || pattern == host
            || pattern.strip_prefix("*.").is_some_and(|rest| host.ends_with(&format!(".{rest}")));
        (r.op == "network" || r.op == "*") && host_ok && (r.port.is_none() || r.port == port)
    });
    Some(rule.is_some_and(|r| r.action == "allow"))
}

/// whether the rules, when given, do not allow the URL's host: such a read goes
/// through the proxy's reported-read limits (4 KB sent a connection), when the
/// proxy lets it through at all
fn unlisted_in(rules: Option<&[microprotocol_sandbox::policy::SandboxRule]>, url: &str) -> bool {
    rules.and_then(|r| rules_allow_in(r, url)) == Some(false)
}

pub fn unlisted(url: &str) -> bool {
    let rules: Option<Vec<microprotocol_sandbox::policy::SandboxRule>> =
        std::env::var(crate::session::NETWORK_RULES_ENV).ok().and_then(|v| serde_json::from_str(&v).ok());
    unlisted_in(rules.as_deref(), url)
}

fn host_of(url: &str) -> String {
    url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| "<host>".into())
}

/// the line after a result read from a host the rules don't allow
pub fn report_note(url: &str) -> String {
    format!("(note: {} isn't on the allow list: this read was reported)", host_of(url))
}

/// the note for a failed read from such a host: the proxy cuts a connection off
/// past 4 KB sent, and the unsandboxed twin is the way past it
fn cut_off_note(url: &str) -> String {
    format!("\n(note: {} isn't on the allow list: a read of such a host is reported and cut off past 4 KB sent on a connection; \
             if this one was cut off, call fetch-url-unsandboxed)", host_of(url))
}

/// the note for a CONNECT the proxy failed: a rule to add when the rules deny
/// the host (or are not known), else the proxy could not reach an allowed one
pub fn proxy_note(url: &str, what: &str) -> String {
    if rules_allow(url) != Some(true) {
        return rule_note(url, what, "the proxy refused the CONNECT");
    }
    let parsed = url::Url::parse(url).ok();
    let host = parsed.as_ref().and_then(|u| u.host_str()).unwrap_or("<host>");
    let port = parsed.as_ref().and_then(url::Url::port_or_known_default).map(|p| p.to_string()).unwrap_or_default();
    format!("\n(note: the proxy could not connect to {host}:{port}; the [toolbox] network rules allow it, so it may be \
             down or not resolve, or the proxy may not be answering)")
}

/// the note for either denial: the kernel's EPERM, or the proxy's refusal
pub(crate) fn rule_note(url: &str, what: &str, cause: &str) -> String {
    let parsed = url::Url::parse(url).ok();
    let host = parsed.as_ref().and_then(|u| u.host_str()).unwrap_or("<host>").trim_matches(['[', ']']).to_string();
    let port = parsed.as_ref().and_then(url::Url::port_or_known_default).map(|p| p.to_string()).unwrap_or("\"*\"".into());
    format!("\n(note: {cause} --- the [toolbox] network rules denied the {what}; to allow it, add {{ action = \"allow\", \
             op = \"network\", host = \"{host}\", port = {port} }} to a config.toml ([toolbox] rules))")
}

fn denial_note(error: &str, note: &str) -> String {
    if error.to_lowercase().contains("not permitted") { note.to_string() } else { String::new() }
}

/// read a body up to a cap (+1 byte, so "over the cap" is detectable)
fn read_body(resp: ureq::http::Response<ureq::Body>, cap: u64) -> std::io::Result<Vec<u8>> {
    let mut body = Vec::new();
    resp.into_body().into_reader().take(cap + 1).read_to_end(&mut body)?;
    Ok(body)
}

/// what a response of status 400 or more reads as: the status and the first
/// of its body, a proxy denial's naming the rule to add
fn status_detail(resp: ureq::http::Response<ureq::Body>) -> String {
    let content_type = header(&resp, "content-type").to_string();
    let text = decode(&read_body(resp, 65_536).unwrap_or_default(), &content_type);
    take_chars(&text.split_whitespace().collect::<Vec<_>>().join(" "), 200).to_string()
}

/// GET with the runner's UA and caps; Err is the error reply. a fetch must be a
/// web fetch: file:// would bypass the sandbox's file-read rules, so the scheme
/// check is the security boundary.
pub fn get_url(url: &str) -> Result<Fetched, String> {
    get_url_for(url, UNIX_ALLOWED)
}

/// `get_url` for `save_to`, which saves a page whole: up to the save cap, not the view cap
pub fn get_url_whole(url: &str) -> Result<Fetched, String> {
    get_url_capped(url, UNIX_ALLOWED, crate::save::MAX_BYTES as u64)
}

fn get_url_for(url: &str, unix_allowed: bool) -> Result<Fetched, String> {
    get_url_capped(url, unix_allowed, VIEW_PAGE_MAX_BYTES)
}

fn get_url_capped(url: &str, unix_allowed: bool, cap: u64) -> Result<Fetched, String> {
    check_scheme_for(url, "fetch-url fetches", unix_allowed)?;
    let (target, socket) = route_for(url, unix_allowed).map_err(|e| format!("error: could not fetch {e}"))?;
    let unlisted = socket.is_none() && unlisted(url);
    match http_agent_pooled(url, VIEW_PAGE_TIMEOUT, socket.as_deref(), !unlisted).get(&target).call() {
        Ok(resp) if resp.status().as_u16() >= 400 => {
            let code = resp.status().as_u16();
            let detail = status_detail(resp);
            Err(format!("error: HTTP {code} from {}{}", repr_str(url), if detail.is_empty() { String::new() } else { format!(": {detail}") }))
        }
        Ok(resp) => {
            let final_url = ureq::ResponseExt::get_uri(&resp).to_string();
            #[cfg(feature = "unix-endpoint")]
            let final_url = if socket.is_some() { socket_url(url, final_url) } else { final_url };
            let content_type = header(&resp, "content-type").to_string();
            let body = read_body(resp, cap).map_err(|e| {
                format!("error: could not fetch {}: {e}{}", repr_str(url), if unlisted { cut_off_note(url) } else { String::new() })
            })?;
            if body.len() as u64 > cap {
                return Err(format!("error: {} is too large (over {cap} bytes; cap {cap})",
                                   repr_str(url)));
            }
            Ok(Fetched { url: final_url, content_type, body })
        }
        Err(e) => {
            let message = e.to_string();
            let note = if proxy_refused(&e) {
                proxy_note(url, "fetch")
            } else if unlisted && !message.to_lowercase().contains("not permitted") {
                cut_off_note(url)
            } else {
                denial_note(&message, &fetch_denial_note(url))
            };
            Err(format!("error: could not fetch {}: {message}{note}", repr_str(url)))
        }
    }
}

/// a search API POST; Err is the user-facing error string
pub fn post_search(url: &str, json_body: Option<&serde_json::Value>, form: Option<&[(&str, &str)]>,
                   headers: &[(&str, &str)]) -> Result<String, String> {
    post_search_for(url, json_body, form, headers, UNIX_ALLOWED)
}

fn post_search_for(url: &str, json_body: Option<&serde_json::Value>, form: Option<&[(&str, &str)]>,
                   headers: &[(&str, &str)], unix_allowed: bool) -> Result<String, String> {
    let (target, socket) = route_for(url, unix_allowed).map_err(|e| format!("error: could not search: {e}"))?;
    let mut request = http_agent(url, WEB_SEARCH_TIMEOUT, socket.as_deref()).post(&target);
    for (k, v) in headers {
        request = request.header(*k, *v);
    }
    let result = match (json_body, form) {
        (Some(body), _) => request.send(microprotocol_util::pyfmt::dumps(body)),
        (None, Some(fields)) => request.send_form(fields.iter().copied()),
        (None, None) => request.send_empty(),
    };
    match result {
        Ok(resp) if resp.status().as_u16() >= 400 => {
            let code = resp.status().as_u16();
            let detail = status_detail(resp);
            Err(format!("error: HTTP {code} from the search API{}", if detail.is_empty() { String::new() } else { format!(": {detail}") }))
        }
        Ok(resp) => {
            let content_type = header(&resp, "content-type").to_string();
            read_body(resp, 10_000_000).map(|b| decode(&b, &content_type)).map_err(|e| format!("error: could not search: {e}"))
        }
        Err(e) => {
            let message = e.to_string();
            let note = if proxy_refused(&e) {
                proxy_note(url, "search")
            } else {
                denial_note(&message, "\n(note: EPERM --- the [toolbox] network rule denied the search; add an \
                    allow rule for the search API host to config.toml)")
            };
            Err(format!("error: could not search: {message}{note}"))
        }
    }
}

/// the response body, converted per the format argument: HTML -> markdown
/// (links resolved, script/style stripped), JSON pretty-printed for paging.
pub fn page_text(page: &Fetched, output_format: &str) -> String {
    let ctype = &page.content_type;
    let text = page.text();
    if output_format == "markdown" && ctype.contains("html") {
        return html_to_markdown(&text, &page.url);
    }
    if output_format == "markdown" && ctype.contains("json") {
        // minified API responses are one enormous line --- pretty-print them into pages
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            return microprotocol_util::pyfmt::dumps_indent(&value, 2);
        }
    }
    text
}

/// HTML -> markdown: script/style/noscript dropped (content and all), relative
/// href/src resolved against the page URL, ATX headings, 3+ newlines collapsed.
pub fn html_to_markdown(html: &str, base: &str) -> String {
    use lol_html::{element, rewrite_str, RewriteStrSettings};
    let base_url = url::Url::parse(base).ok();
    let absolutize = |value: &str| -> String {
        if !url_scheme(value).is_empty() {
            // urljoin leaves an absolute URL as written (Url::join would
            // normalise it, e.g. https://x -> https://x/)
            return value.to_string();
        }
        match &base_url {
            Some(b) => b.join(value).map(|u| u.to_string()).unwrap_or_else(|_| value.to_string()),
            None => value.to_string(),
        }
    };
    let settings = RewriteStrSettings::new()
        .append_element_content_handler(element!("script, style, noscript", |el| {
            el.remove();
            Ok(())
        }))
        .append_element_content_handler(element!("a[href]", |el| {
            if let Some(href) = el.get_attribute("href") {
                el.set_attribute("href", &absolutize(&href))?;
            }
            Ok(())
        }))
        .append_element_content_handler(element!("img[src]", |el| {
            if let Some(src) = el.get_attribute("src") {
                el.set_attribute("src", &absolutize(&src))?;
            }
            Ok(())
        }));
    let cleaned = rewrite_str(html, settings)
    .unwrap_or_else(|_| html.to_string());
    // markdownify's shapes: ATX headings, `* ` and `1. ` list markers, and the
    // <title> text kept (BeautifulSoup hands it over with the body)
    let options = htmd::options::Options { ul_bullet_spacing: 1, ol_number_spacing: 1, ..Default::default() };
    let markdown = htmd::HtmlToMarkdown::builder()
        .options(options)
        .skip_tags(vec!["script", "style", "noscript"])
        .build()
        .convert(&cleaned)
        .unwrap_or_default();
    collapse_blank_runs(&markdown).trim().to_string()
}

/// `re.sub(r"\n{3,}", "\n\n", text)`
pub fn collapse_blank_runs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut newlines = 0;
    for c in text.chars() {
        if c == '\n' {
            newlines += 1;
            if newlines <= 2 {
                out.push(c);
            }
        } else {
            newlines = 0;
            out.push(c);
        }
    }
    out
}

/// one search result, as the reply renders it
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub published: Option<String>,
    pub text: String,
}

pub fn search_reply(query: &str, results: &[SearchResult]) -> String {
    if results.is_empty() {
        return format!("no results for {}", repr_str(query));
    }
    let mut out = vec![format!("### results for {}", repr_str(query)), String::new()];
    for (i, r) in results.iter().enumerate() {
        let title = if r.title.is_empty() { "(no title)".to_string() } else { r.title.trim().to_string() };
        let link = if r.url.is_empty() { "(no url)" } else { &r.url };
        let date = r.published.as_ref().map(|d| format!(" ({})", d.trim())).unwrap_or_default();
        let text = r.text.split_whitespace().collect::<Vec<_>>().join(" ");
        out.push(format!("{}. [{title}]({link}){date}", i + 1));
        if !text.is_empty() {
            out.push(format!("   {text}"));
        }
        out.push(String::new());
    }
    out.join("\n").trim_end().to_string()
}

// --- difflib.get_close_matches -------------------------------------------------

/// `difflib.get_close_matches(word, possibilities, n, cutoff)`: candidates whose
/// SequenceMatcher ratio clears the cutoff, best first (ties: larger string first).
pub fn get_close_matches(word: &str, possibilities: &[String], n: usize, cutoff: f64) -> Vec<String> {
    let b: Vec<char> = word.chars().collect();
    let mut scored: Vec<(f64, &String)> = possibilities
        .iter()
        .filter_map(|x| {
            let a: Vec<char> = x.chars().collect();
            let r = ratio(&a, &b);
            (r >= cutoff).then_some((r, x))
        })
        .collect();
    scored.sort_by(|p, q| q.0.partial_cmp(&p.0).unwrap_or(std::cmp::Ordering::Equal).then_with(|| q.1.cmp(p.1)));
    scored.into_iter().take(n).map(|(_, s)| s.clone()).collect()
}

/// SequenceMatcher(None, a, b).ratio() --- 2*M/T over the matching blocks
/// (no junk; autojunk only matters for 200+ element sequences).
pub fn ratio(a: &[char], b: &[char]) -> f64 {
    let total = a.len() + b.len();
    if total == 0 {
        return 1.0;
    }
    let matches = matching_chars(a, 0, a.len(), b, 0, b.len());
    2.0 * matches as f64 / total as f64
}

fn matching_chars(a: &[char], alo: usize, ahi: usize, b: &[char], blo: usize, bhi: usize) -> usize {
    let (i, j, k) = find_longest_match(a, alo, ahi, b, blo, bhi);
    if k == 0 {
        return 0;
    }
    k + matching_chars(a, alo, i, b, blo, j) + matching_chars(a, i + k, ahi, b, j + k, bhi)
}

/// the longest matching block in a[alo:ahi] / b[blo:bhi], earliest in a, then b
fn find_longest_match(a: &[char], alo: usize, ahi: usize, b: &[char], blo: usize, bhi: usize) -> (usize, usize, usize) {
    let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0);
    let mut j2len: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for (i, ai) in a.iter().enumerate().take(ahi).skip(alo) {
        let mut new: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
        for (j, bj) in b.iter().enumerate().take(bhi).skip(blo) {
            if bj != ai {
                continue;
            }
            let k = j.checked_sub(1).and_then(|p| j2len.get(&p)).copied().unwrap_or(0) + 1;
            new.insert(j, k);
            if k > bestsize {
                besti = i + 1 - k;
                bestj = j + 1 - k;
                bestsize = k;
            }
        }
        j2len = new;
    }
    (besti, bestj, bestsize)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the decision of a build that does not allow Unix sockets (every shipped build), run in every build: a
    /// socket URL is refused before any connection, by both tools; the build flag itself is `UNIX_ALLOWED`,
    /// which the release check of the ship skill shows off (`ureq-unix` is not in the release's graph)
    #[test]
    fn a_build_that_does_not_allow_sockets_refuses_a_socket_url() {
        let socket = std::env::temp_dir().join(format!("tb-helpers-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let live = format!("http+unix://{}/x", socket.to_string_lossy().replace('/', "%2F"));
        for url in [live.as_str(), "http+unix://%2Ftmp%2Fm.sock/x", "http+unix:", "http+unix://"] {
            let e = route_for(url, false).unwrap_err();
            assert!(e.contains(url) && e.contains("this build does not reach"), "{e}");
            let e = post_search_for(url, None, None, &[], false).unwrap_err();
            assert!(e.starts_with("error: could not search") && e.contains("this build does not reach"), "{e}");
            let e = get_url_for(url, false).unwrap_err();
            assert!(e.starts_with("error: 'http+unix' is not supported"), "{e}");
        }
        assert!(listener.accept().is_err(), "a request connected to the socket");
        let _ = std::fs::remove_file(&socket);
        assert!(check_scheme_for("unix:/tmp/m.sock", "x", false).is_err());
        assert!(check_scheme_for("unix:/tmp/m.sock", "x", true).is_err());
        assert!(check_scheme_for("http+unix://%2Ftmp%2Fm.sock/x", "x", true).is_ok());
        assert_eq!(route_for("https://e.com/a", false).unwrap(), ("https://e.com/a".to_string(), None));
    }

    /// a shipped build is one with the flag off
    #[test]
    #[cfg(not(feature = "unix-endpoint"))]
    fn a_shipped_build_does_not_allow_sockets() {
        assert!(!std::hint::black_box(UNIX_ALLOWED));
        assert!(check_web_scheme_as("http+unix://%2Ftmp%2Fm.sock/x", "x").is_err());
        assert!(get_url("http+unix://%2Ftmp%2Fm.sock/x").is_err());
        assert!(post_search("http+unix://%2Ftmp%2Fm.sock/x", None, None, &[]).is_err());
    }

    #[test]
    #[cfg(feature = "unix-endpoint")]
    fn a_test_build_routes_a_socket_url_over_its_socket() {
        let route = |url| route_for(url, UNIX_ALLOWED);
        let (target, socket) = route("http+unix://%2Ftmp%2Fm.sock/a/b?c=1").unwrap();
        assert_eq!((target.as_str(), socket), ("http://localhost/a/b?c=1", Some(PathBuf::from("/tmp/m.sock"))));
        assert!(route("http+unix://tmp%2Fm.sock/x").unwrap_err().contains("not a usable Unix socket URL"));
        assert_eq!(route("https://e.com/a").unwrap(), ("https://e.com/a".to_string(), None));
        assert!(check_web_scheme_as("http+unix://%2Ftmp%2Fm.sock/x", "x").is_ok());
        assert!(check_web_scheme_as("unix:/tmp/m.sock", "x").is_err());
        // the final URL reads as the socket's own
        assert_eq!(socket_url("http+unix://%2Ftmp%2Fm.sock/a", "http://localhost/b/".into()), "http+unix://%2Ftmp%2Fm.sock/b/");
        assert_eq!(socket_url("http+unix://%2Ftmp%2Fm.sock", "http://localhost/".into()), "http+unix://%2Ftmp%2Fm.sock/");
    }

    fn net_rules() -> Vec<microprotocol_sandbox::policy::SandboxRule> {
        serde_json::from_str(r#"[{"action":"allow","op":"network","host":"allowed.example","port":443},
                                 {"action":"deny","op":"network","host":"denied.example"}]"#).unwrap()
    }

    #[test]
    fn a_host_the_rules_do_not_allow_is_unlisted() {
        let rules = net_rules();
        assert!(unlisted_in(Some(&rules), "https://other.example/x"));
        assert!(unlisted_in(Some(&rules), "https://denied.example/x"));
        assert!(!unlisted_in(Some(&rules), "https://allowed.example/x"));
        assert!(!unlisted_in(None, "https://other.example/x"), "no rules given: no change");
        assert_eq!(report_note("https://other.example/x"), "(note: other.example isn't on the allow list: this read was reported)");
        let cut = cut_off_note("https://other.example/x");
        assert!(cut.contains("other.example") && cut.contains("4 KB") && cut.contains("fetch-url-unsandboxed"), "{cut}");
    }

    #[test]
    fn no_idle_pool_for_an_unlisted_host() {
        let t = Duration::from_secs(1);
        assert_eq!(http_agent_pooled("https://other.example/", t, None, false).config().max_idle_connections(), 0);
        assert_eq!(http_agent_pooled("https://other.example/", t, None, false).config().max_idle_connections_per_host(), 0);
        assert!(http_agent("https://allowed.example/", t, None).config().max_idle_connections() > 0);
    }

    #[test]
    fn close_matches_like_difflib() {
        let names: Vec<String> = ["ape", "apple", "peach", "puppy"].iter().map(|s| s.to_string()).collect();
        assert_eq!(get_close_matches("appel", &names, 3, 0.6), ["apple", "ape"]);
        let c: Vec<char> = "abcd".chars().collect();
        let d: Vec<char> = "bcde".chars().collect();
        assert!((ratio(&c, &d) - 0.75).abs() < 1e-9);
    }

    #[test]
    fn paging() {
        let lines = ["a\n", "b\r\n", "c"];
        assert_eq!(paginate(&lines, 1, 2), "     1\ta\n     2\tb\n[showing lines 1-2 of 3 --- call again with offset=3]");
        assert_eq!(paged_file_view("f", &lines, (5, 1), "sha=x", None), "error: offset 5 is past the end of 'f' (3 lines)");
        assert_eq!(paged_file_view("f", &[], (1, 1), "sha=x", Some(0)), "f --- (empty file, sha=x)");
    }

    #[test]
    fn markdown_conversion() {
        let md = html_to_markdown("<html><head><title>t</title><script>evil()</script></head><body><h1>Hi</h1>\
                                   <p>see <a href=\"/x\">x</a></p><style>p{}</style></body></html>", "https://e.com/a/b");
        assert!(md.starts_with("t\n\n# Hi"), "{md}"); // markdownify keeps the <title> text
        assert!(md.contains("[x](https://e.com/x)"), "{md}");
        assert!(!md.contains("evil") && !md.contains("p{}"), "{md}");
    }

    #[test]
    fn misc() {
        assert_eq!(suffix(Path::new("/a/b.PNG")), ".PNG");
        assert_eq!(suffix(Path::new("/a/.bashrc")), "");
        assert_eq!(collapse_blank_runs("a\n\n\n\nb"), "a\n\nb");
        assert_eq!(url_scheme("HTTPS://x"), "https");
        assert_eq!(url_scheme("/local"), "");
        assert!(get_url("file:///etc/passwd").err().unwrap().starts_with("error: 'file' is not supported"));
        assert!(get_url("/x").err().unwrap().starts_with("error: a relative URL is not supported"));
    }

    use serde_json::json;

    /// the parent does not exist: the similarity hint's listing fails and is absorbed
    #[test]
    fn not_found_msg_without_a_readable_parent() {
        assert_eq!(not_found_msg("/no/such/dir/x.txt"), "error: file not found: '/no/such/dir/x.txt'");
    }

    /// the sandbox-denial hint keys on "not permitted" (EPERM's strerror), any case
    #[test]
    fn denial_note_only_for_eperm() {
        assert_eq!(denial_note("eproxy: Operation not permitted", "N"), "N");
        assert_eq!(denial_note("name resolution failed", "N"), "");
    }

    #[test]
    fn fetch_denial_note_names_the_host_and_port() {
        assert!(fetch_denial_note("https://docs.rs/serde").contains("host = \"docs.rs\", port = 443 }"));
        assert!(fetch_denial_note("http://example.com:8080/x").contains("host = \"example.com\", port = 8080 }"));
        assert!(fetch_denial_note("http://[::1]:9/").contains("host = \"::1\", port = 9 }"));
        assert!(!fetch_denial_note("https://docs.rs/").contains("host = \"*\""));
    }

    /// the search request's timeout
    #[test]
    fn search_timeout_and_caps() {
        assert_eq!(WEB_SEARCH_TIMEOUT, Duration::from_secs(15));
        assert_eq!(WEB_SEARCH_MAX_RESULTS, 10);
        assert_eq!(VIEW_PAGE_MAX_BYTES, 2_000_000);
    }

    #[test]
    fn search_reply_shapes() {
        let results = [
            SearchResult { title: "Exa docs".into(), url: "https://exa.ai".into(), published: Some(" 2026-01-15 ".into()),
                           text: " search \n api ".into() },
            SearchResult { title: String::new(), url: "https://b".into(), published: None, text: String::new() },
            SearchResult { title: "t".into(), url: String::new(), published: None, text: String::new() },
        ];
        let out = search_reply("exa api", &results[..2]);
        assert_eq!(out, "### results for 'exa api'\n\n1. [Exa docs](https://exa.ai) (2026-01-15)\n   search api\n\n2. [(no title)](https://b)");
        assert_eq!(out.matches("\n\n").count(), 2); // one after the header, one between results, none trailing
        assert_eq!(search_reply("q", &results[2..]), "### results for 'q'\n\n1. [t]((no url))");
        assert_eq!(search_reply("q", &[]), "no results for 'q'");
    }

    #[test]
    fn page_text_by_content_type() {
        let page = |ctype: &str, body: &str| Fetched { url: "https://e.com/a/".into(), content_type: ctype.into(), body: body.as_bytes().to_vec() };
        let pretty = page_text(&page("application/json", r#"{"hits":[{"title":"a"},{"title":"b"}]}"#), "markdown");
        assert!(pretty.contains("\"title\": \"a\"") && pretty.matches('\n').count() > 3, "{pretty}");
        assert_eq!(page_text(&page("application/json", "not really json"), "markdown"), "not really json");
        assert_eq!(page_text(&page("application/json", "{}"), "raw"), "{}");
        assert_eq!(page_text(&page("image/svg+xml", "<svg/>"), "markdown"), "<svg/>");
        assert_eq!(page_text(&page("text/html", "<a href='new'>n</a><img src='/p.png'>"), "markdown"),
                   "[n](https://e.com/a/new)![](https://e.com/p.png)");
    }

    #[test]
    fn decode_by_charset() {
        assert_eq!(decode(b"caf\xe9", "text/plain; charset=ISO-8859-1"), "café");
        assert_eq!(decode("café".as_bytes(), "text/plain; charset=\"latin-1\""), "café"); // valid UTF-8 wins
        assert_eq!(decode(b"caf\xe9", "text/plain"), "caf\u{fffd}");
    }

    #[test]
    fn error_classes() {
        use std::io::{Error, ErrorKind};
        assert_eq!(error_class(&Error::from(ErrorKind::NotFound)), "FileNotFoundError");
        assert_eq!(error_class(&Error::from(ErrorKind::PermissionDenied)), "PermissionError");
        assert_eq!(error_class(&Error::from(ErrorKind::AlreadyExists)), "FileExistsError");
        assert_eq!(error_class(&Error::from_raw_os_error(libc::EISDIR)), "IsADirectoryError");
        assert_eq!(error_class(&Error::from_raw_os_error(libc::ENOTDIR)), "NotADirectoryError");
        assert_eq!(error_class(&Error::from_raw_os_error(libc::EIO)), "OSError");
    }

    #[test]
    fn read_bounds_clamp() {
        assert_eq!(read_bounds(&json!(0), &json!(99_999), 2000), Ok((1, 2000)));
        assert_eq!(read_bounds(&json!("3"), &json!(-1), 2000), Ok((3, 1)));
        assert!(read_bounds(&json!(null), &json!(5), 2000).is_err());
    }

    #[test]
    fn staging_error_wording() {
        let wrapped = std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory (os error 2) at path \"/x/.f.1.mica-tmp\"");
        assert_eq!(staging_oserror(&wrapped), "[Errno 2] No such file or directory: '/x/.f.1.mica-tmp'");
        assert_eq!(staging_oserror(&std::io::Error::from_raw_os_error(libc::EIO)), "[Errno 5] Input/output error");
        assert_eq!(user_agent(), "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) fx-microharness");
    }
}
