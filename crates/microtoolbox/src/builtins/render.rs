//! The page as headless Chrome renders it (JavaScript run), for the pages a plain GET returns
//! empty or blocked: what render-web-page returns (render_web_page.rs).
//!
//! Every use of Chrome needs a human's approval, so this runs only when the process is NOT
//! sandboxed, i.e. through `render-web-page-unsandboxed` (the tool has no sandboxed form), which
//! the human approves call by call; in a sandboxed run it is refused before any browser is
//! looked for. (The sandbox profile has no
//! rule for Chrome's or Chromium's Mach rendezvous names either, so a browser started from a
//! sandboxed shell aborts at launch: that route is closed too.) Chrome keeps its own sandbox.
//!
//! Chrome runs `--headless=new --dump-dom` on a throwaway profile folder (in the temp folder,
//! deleted afterwards), through the session proxy the plain fetch uses (when one is set), so
//! the network rules judge every request as before. The wait
//! for the page is bounded: `--virtual-time-budget` bounds the page's own timers and requests,
//! and a wall-clock timeout kills Chrome's whole process group if it still hangs. Read only:
//! no cookies of the user's (a fresh profile), no input, no script of ours --- the DOM is
//! dumped and handed to the same HTML-to-markdown path as a plain fetch.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use microprotocol_util::pyfmt::{repr_str, take_chars};

use super::helpers as tk;

/// names a browser binary to use instead of the installed ones (tests, or another Chromium)
pub const CHROME_ENV: &str = "FX_CHROME_PATH";

/// where the browser lives under an Applications folder, Google's build first
const CHROME_APPS: [&str; 2] = ["Google Chrome.app/Contents/MacOS/Google Chrome", "Chromium.app/Contents/MacOS/Chromium"];

/// the wall-clock bound on one render
pub const RENDER_TIMEOUT: Duration = Duration::from_secs(60);

/// how long, in the page's own (virtual) time, its timers and requests may run after the load
const VIRTUAL_TIME_BUDGET_MS: u32 = 10_000;

/// the throwaway profile folder, deleted when it goes out of scope
struct Profile(PathBuf);

impl Profile {
    fn create() -> std::io::Result<Profile> {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fx-render-{}-{nanos}-{n}", std::process::id()));
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Profile(dir))
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// every place a browser is looked for, in order
fn chrome_candidates(home: Option<&str>) -> Vec<PathBuf> {
    let mut folders = vec![PathBuf::from("/Applications")];
    if let Some(home) = home.filter(|h| !h.is_empty()) {
        folders.push(Path::new(home).join("Applications"));
    }
    let mut found = Vec::new();
    for app in CHROME_APPS {
        for folder in &folders {
            found.push(folder.join(app));
        }
    }
    found
}

/// the browser to run: the override when given, else the first installed one
pub(crate) fn find_chrome(override_path: Option<&str>, home: Option<&str>) -> Result<PathBuf, String> {
    if let Some(path) = override_path.filter(|p| !p.is_empty()) {
        return if Path::new(path).is_file() {
            Ok(PathBuf::from(path))
        } else {
            Err(format!("error: {CHROME_ENV} names {}, which is not a file", repr_str(path)))
        };
    }
    let candidates = chrome_candidates(home);
    candidates.iter().find(|p| p.is_file()).cloned().ok_or_else(|| {
        let looked: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
        format!("error: render-web-page needs Google Chrome (or Chromium), and none is installed (looked for {}; {CHROME_ENV} names \
                 another browser binary)", looked.join(", "))
    })
}

/// whether this process runs under a seatbelt profile (macOS's sandbox_check on itself)
#[cfg(target_os = "macos")]
pub(crate) fn in_sandbox() -> bool {
    extern "C" {
        fn sandbox_check(pid: libc::pid_t, operation: *const libc::c_char, filter_type: libc::c_int, ...) -> libc::c_int;
    }
    // SAFETY: a plain query about our own pid, with no operation and no filter
    unsafe { sandbox_check(libc::getpid(), std::ptr::null(), 0) != 0 }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn in_sandbox() -> bool {
    false
}

/// Chrome's command line (its own sandbox stays on)
fn chrome_args(url: &str, profile: &Path, proxy: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = [
        "--headless=new", "--dump-dom", "--no-first-run", "--no-default-browser-check", "--disable-gpu",
        "--disable-extensions", "--disable-sync", "--disable-background-networking", "--disable-component-update",
        "--disable-default-apps", "--disable-breakpad", "--use-mock-keychain", "--password-store=basic", "--mute-audio",
        "--hide-scrollbars",
    ].iter().map(|a| a.to_string()).collect();
    args.push(format!("--user-data-dir={}", profile.display()));
    args.push(format!("--disk-cache-dir={}", profile.join("cache").display()));
    args.push(format!("--user-agent={}", tk::user_agent()));
    args.push(format!("--virtual-time-budget={VIRTUAL_TIME_BUDGET_MS}"));
    if let Some(proxy) = proxy {
        args.push(format!("--proxy-server={proxy}"));
        // loopback goes through the proxy too, so the rules judge it like any other host
        args.push("--proxy-bypass-list=<-loopback>".into());
    }
    args.push("--".into());
    args.push(url.into());
    args
}

/// what one run of the browser left behind
struct Run {
    stdout: Vec<u8>,
    stderr: String,
    status: Option<ExitStatus>,
    timed_out: bool,
    too_large: bool,
}

/// read a pipe to its end on a thread, keeping at most `keep` bytes (and flagging the excess)
fn drain<R: Read + Send + 'static>(mut pipe: R, keep: usize, over: Arc<AtomicBool>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut chunk = [0u8; 16_384];
        while let Ok(n) = pipe.read(&mut chunk) {
            if n == 0 {
                break;
            }
            let room = keep.saturating_sub(kept.len());
            kept.extend_from_slice(&chunk[..n.min(room)]);
            if n > room {
                over.store(true, Ordering::Relaxed);
            }
        }
        kept
    })
}

fn kill_group(pgid: i32) {
    // SAFETY: signalling the process group we made for the child; an empty group is not an error here
    unsafe {
        libc::killpg(pgid, libc::SIGKILL);
    }
}

/// run the browser to its end or the deadline, in a process group of its own so that its helper
/// processes die with it
fn run_chrome(chrome: &Path, args: &[String], timeout: Duration, cap: u64) -> std::io::Result<Run> {
    let mut child = Command::new(chrome)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    let pgid = child.id() as i32;
    // the harness's abort (or its death) reaches this process as a SIGTERM to its own group, which
    // is not Chrome's: so it is caught here, and Chrome's group is ended with this process
    microprotocol_util::install_abort_handler(libc::SIGTERM);
    let over = Arc::new(AtomicBool::new(false));
    let out = drain(child.stdout.take().expect("piped"), cap as usize, Arc::clone(&over));
    let err = drain(child.stderr.take().expect("piped"), 65_536, Arc::new(AtomicBool::new(false)));
    let deadline = Instant::now() + timeout;
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (Some(status), false);
        }
        if microprotocol_util::abort_requested() {
            kill_group(pgid);
            let _ = child.wait();
            std::process::exit(128 + libc::SIGTERM);
        }
        let too_large = over.load(Ordering::Relaxed);
        if too_large || Instant::now() >= deadline {
            kill_group(pgid);
            break (child.wait().ok(), !too_large);
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    // helpers that outlived the browser would hold the pipes open
    kill_group(pgid);
    let stdout = out.join().unwrap_or_default();
    let stderr = String::from_utf8_lossy(&err.join().unwrap_or_default()).into_owned();
    Ok(Run { stdout, stderr, status, timed_out, too_large: over.load(Ordering::Relaxed) })
}

/// Chrome's own error page (a refused tunnel, a dead host) comes out of --dump-dom as an ordinary
/// DOM; its error code is the one thing worth reporting
fn error_page_code(html: &str) -> Option<String> {
    if !html.contains("id=\"main-frame-error\"") {
        return None;
    }
    let start = html.find("ERR_")?;
    let code: String = html[start..].chars().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_').collect();
    Some(code)
}

fn exit_words(status: Option<ExitStatus>) -> String {
    match status {
        None => "an unknown status".into(),
        Some(s) => match (s.code(), s.signal()) {
            (Some(code), _) => format!("exit status {code}"),
            (None, Some(signal)) => format!("signal {signal}"),
            _ => "an unknown status".into(),
        },
    }
}

/// the run's outcome as a page, or the error reply
fn into_page(url: &str, run: Run, timeout: Duration, cap: u64) -> Result<tk::Fetched, String> {
    if run.timed_out {
        return Err(format!("error: Chrome did not finish rendering {} in {:.0} s and was stopped", repr_str(url), timeout.as_secs_f64()));
    }
    if run.too_large {
        return Err(format!("error: the rendered {} is too large (over {} bytes; cap {})", repr_str(url), cap, cap));
    }
    let html = String::from_utf8_lossy(&run.stdout).into_owned();
    if html.trim().is_empty() {
        let detail = run.stderr.split_whitespace().collect::<Vec<_>>().join(" ");
        let detail = if detail.is_empty() { String::new() } else { format!(": {}", take_chars(&detail, 300)) };
        return Err(format!("error: Chrome gave no page for {} ({}){detail}", repr_str(url), exit_words(run.status)));
    }
    if let Some(code) = error_page_code(&html) {
        let note = match code.as_str() {
            "ERR_TUNNEL_CONNECTION_FAILED" | "ERR_PROXY_CONNECTION_FAILED" => tk::proxy_note(url, "browse"),
            _ => String::new(),
        };
        return Err(format!("error: Chrome could not load {}: {code}{note}", repr_str(url)));
    }
    Ok(tk::Fetched { url: url.into(), content_type: "text/html; charset=utf-8".into(), body: html.into_bytes() })
}

/// render a page with the given browser, through `proxy` when there is one
#[cfg(test)]
fn render_with(url: &str, chrome: &Path, proxy: Option<&str>, timeout: Duration) -> Result<tk::Fetched, String> {
    render_with_cap(url, chrome, proxy, timeout, tk::VIEW_PAGE_MAX_BYTES)
}

/// `render_with`, the page at most `cap` bytes
fn render_with_cap(url: &str, chrome: &Path, proxy: Option<&str>, timeout: Duration, cap: u64) -> Result<tk::Fetched, String> {
    let profile = Profile::create().map_err(|e| {
        format!("error: could not make a throwaway profile folder in {}: {e}", std::env::temp_dir().display())
    })?;
    let args = chrome_args(url, &profile.0, proxy);
    let run = run_chrome(chrome, &args, timeout, cap).map_err(|e| format!("error: could not start {}: {e}", repr_str(&chrome.display().to_string())))?;
    into_page(url, run, timeout, cap)
}

/// why a sandboxed run may not start Chrome
pub const REFUSED: &str = "error: render-web-page starts Chrome, and every use of Chrome needs a human's approval: call \
                           render-web-page with unsandboxed: true (the human approves each call); Chrome was not started";

/// the gate and the run, with the process's surroundings given: refused when `sandboxed`, before
/// any browser is looked for
#[cfg(test)]
fn render_gated(url: &str, sandboxed: bool, override_path: Option<&str>, home: Option<&str>, proxy: Option<&str>,
                timeout: Duration) -> Result<tk::Fetched, String> {
    render_gated_cap(url, sandboxed, override_path, home, proxy, timeout, tk::VIEW_PAGE_MAX_BYTES)
}

/// `render_gated`, the page at most `cap` bytes
fn render_gated_cap(url: &str, sandboxed: bool, override_path: Option<&str>, home: Option<&str>, proxy: Option<&str>,
                    timeout: Duration, cap: u64) -> Result<tk::Fetched, String> {
    tk::check_web_scheme_as(url, "render-web-page browses")?;
    if sandboxed {
        return Err(REFUSED.into());
    }
    let chrome = find_chrome(override_path, home)?;
    render_with_cap(url, &chrome, proxy, timeout, cap)
}

/// `render_url` for `save_to`, which saves the page whole: up to the save cap
pub fn render_url_whole(url: &str) -> Result<tk::Fetched, String> {
    render_url_capped(url, crate::save::MAX_BYTES as u64)
}

/// render-web-page's page: the page after Chrome has run its JavaScript
/// (only in an unsandboxed run, which the human has approved)
pub fn render_url(url: &str) -> Result<tk::Fetched, String> {
    render_url_capped(url, tk::VIEW_PAGE_MAX_BYTES)
}

fn render_url_capped(url: &str, cap: u64) -> Result<tk::Fetched, String> {
    let proxy = microprotocol_util::net::proxy_for(url);
    render_gated_cap(url, in_sandbox(), std::env::var(CHROME_ENV).ok().as_deref(), std::env::var("HOME").ok().as_deref(),
                     proxy.as_deref(), RENDER_TIMEOUT, cap)
}

#[cfg(test)]
mod tests;
