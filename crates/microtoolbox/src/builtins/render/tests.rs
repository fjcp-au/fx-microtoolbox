//! render's cases run against a fake browser (a shell script), so none needs Chrome; the real one
//! is exercised by hand (see docs/technical-design.md)

use std::sync::atomic::AtomicU32;

use super::*;

/// a fresh folder for one test
fn scratch(name: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fx-render-test-{}-{name}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// a fake browser: an executable script with the given body
fn fake_chrome(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("chrome");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn render(body: &str, proxy: Option<&str>, timeout: Duration) -> Result<tk::Fetched, String> {
    let dir = scratch("run");
    let chrome = fake_chrome(&dir, body);
    let out = render_with("https://example.com/app", &chrome, proxy, timeout);
    let _ = std::fs::remove_dir_all(&dir);
    out
}

const SECS_10: Duration = Duration::from_secs(10);

#[test]
fn args_carry_the_url_last_and_the_proxy() {
    let args = chrome_args("https://example.com/x", Path::new("/p"), Some("http://127.0.0.1:9"));
    assert!(args.contains(&"--headless=new".to_string()) && args.contains(&"--dump-dom".to_string()));
    assert!(args.contains(&"--user-data-dir=/p".to_string()));
    assert!(args.contains(&"--proxy-server=http://127.0.0.1:9".to_string()));
    assert!(args.contains(&"--proxy-bypass-list=<-loopback>".to_string()));
    assert!(args.iter().any(|a| a.starts_with("--virtual-time-budget=")));
    assert!(args.iter().any(|a| a.starts_with("--user-agent=")));
    assert_eq!(&args[args.len() - 2..], ["--".to_string(), "https://example.com/x".to_string()]);
}

#[test]
fn args_drop_the_proxy_without_one_and_keep_chromes_own_sandbox() {
    let plain = chrome_args("https://x/", Path::new("/p"), None);
    assert!(!plain.iter().any(|a| a.starts_with("--proxy")), "{plain:?}");
    assert!(!plain.iter().any(|a| a.contains("no-sandbox")), "{plain:?}");
}

#[test]
fn candidates_name_google_chrome_first_and_the_home_applications() {
    let found = chrome_candidates(Some("/Users/me"));
    assert_eq!(found[0], Path::new("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"));
    assert_eq!(found[1], Path::new("/Users/me/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"));
    assert!(found.iter().any(|p| p.ends_with("Chromium.app/Contents/MacOS/Chromium")));
    assert_eq!(chrome_candidates(None).len(), 2);
    assert_eq!(chrome_candidates(Some("")).len(), 2);
}

#[test]
fn an_override_names_the_browser_or_fails_clearly() {
    let dir = scratch("override");
    let chrome = fake_chrome(&dir, "true");
    assert_eq!(find_chrome(chrome.to_str(), None).unwrap(), chrome);
    let err = find_chrome(Some("/no/such/chrome"), None).unwrap_err();
    assert!(err.starts_with("error: FX_CHROME_PATH names '/no/such/chrome', which is not a file"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_browser_installed_says_where_it_looked() {
    // the system folder may hold one: only the message's shape is fixed
    match find_chrome(None, Some("/no/such/home")) {
        Ok(path) => assert!(path.is_file()),
        Err(err) => {
            assert!(err.starts_with("error: render-web-page needs Google Chrome (or Chromium), and none is installed"), "{err}");
            assert!(err.contains("/Applications/Google Chrome.app") && err.contains("FX_CHROME_PATH"), "{err}");
        }
    }
}

#[test]
fn error_pages_are_recognised() {
    let page = "<html><body><div id=\"main-frame-error\"><span>This site can't be reached</span><div class=\"error-code\">ERR_NAME_NOT_RESOLVED</div></div></body></html>";
    assert_eq!(error_page_code(page).as_deref(), Some("ERR_NAME_NOT_RESOLVED"));
    assert_eq!(error_page_code("<html><body>ERR_NOT_AN_ERROR_PAGE</body></html>"), None);
}

#[test]
fn a_rendered_page_comes_back_as_html() {
    let page = render("echo \"<html><body><h1>Rendered</h1>$*</body></html>\"", Some("http://127.0.0.1:9"), SECS_10).unwrap();
    assert_eq!(page.url, "https://example.com/app");
    assert!(page.content_type.starts_with("text/html"));
    let body = String::from_utf8(page.body).unwrap();
    assert!(body.contains("<h1>Rendered</h1>") && body.contains("--proxy-server=http://127.0.0.1:9"), "{body}");
    assert!(body.contains("--headless=new") && body.contains("example.com/app"), "{body}");
}

#[test]
fn the_profile_exists_during_the_run_and_is_gone_after() {
    let dir = scratch("profile");
    let mark = dir.join("seen");
    let body = format!(
        "for a in \"$@\"; do case \"$a\" in --user-data-dir=*) d=\"${{a#*=}}\"; test -d \"$d\" && echo \"$d\" > '{}';; esac; done\necho '<p>x</p>'",
        mark.display()
    );
    let chrome = fake_chrome(&dir, &body);
    render_with("https://example.com/", &chrome, None, SECS_10).unwrap();
    let profile = PathBuf::from(std::fs::read_to_string(&mark).unwrap().trim());
    assert!(profile.starts_with(std::env::temp_dir()), "{profile:?}");
    assert!(!profile.exists(), "the profile folder is deleted afterwards");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_hung_browser_is_killed_at_the_timeout_with_its_children() {
    let started = Instant::now();
    let err = render("sleep 30 &\nsleep 30\n", None, Duration::from_millis(400)).unwrap_err();
    assert!(err.starts_with("error: Chrome did not finish rendering 'https://example.com/app'"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(10), "killed promptly, children included");
}

#[test]
fn an_oversized_dump_is_cut_off() {
    let err = render("head -c 3000000 /dev/zero | tr '\\0' 'a'", None, SECS_10).unwrap_err();
    assert!(err.contains("is too large"), "{err}");
}

#[test]
fn a_save_run_lets_the_dump_pass_the_view_cap() {
    let dir = scratch("whole");
    let chrome = fake_chrome(&dir, "head -c 3000000 /dev/zero | tr '\\0' 'a'");
    let page = render_with_cap("https://example.com/app", &chrome, None, SECS_10, crate::save::MAX_BYTES as u64).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(page.body.len(), 3_000_000);
}

#[test]
fn an_empty_dump_reports_the_exit_and_stderr() {
    let err = render("echo 'boom: no display' >&2\nexit 3", None, SECS_10).unwrap_err();
    assert_eq!(err, "error: Chrome gave no page for 'https://example.com/app' (exit status 3): boom: no display");
}

#[test]
fn an_aborting_browser_is_reported_by_its_signal() {
    let err = render("kill -ABRT $$", None, SECS_10).unwrap_err();
    assert!(err.contains("signal 6"), "{err}");
}

#[test]
fn chromes_error_page_becomes_an_error() {
    let err = render("echo '<div id=\"main-frame-error\"><div>ERR_NAME_NOT_RESOLVED</div></div>'", None, SECS_10).unwrap_err();
    assert_eq!(err, "error: Chrome could not load 'https://example.com/app': ERR_NAME_NOT_RESOLVED");
}

#[test]
fn a_refused_tunnel_points_at_the_network_rules() {
    let err = render("echo '<div id=\"main-frame-error\"><div>ERR_TUNNEL_CONNECTION_FAILED</div></div>'", None, SECS_10)
        .unwrap_err();
    let bare = "error: Chrome could not load 'https://example.com/app': ERR_TUNNEL_CONNECTION_FAILED";
    assert!(err.starts_with(bare) && err.len() > bare.len(), "{err}");
}

#[test]
fn a_browser_that_cannot_start_is_named() {
    let err = render_with("https://example.com/", Path::new("/no/such/chrome"), None, SECS_10).unwrap_err();
    assert!(err.starts_with("error: could not start '/no/such/chrome'"), "{err}");
}

#[test]
fn render_url_judges_the_scheme_first() {
    assert!(render_url("file:///etc/passwd").unwrap_err().starts_with("error: 'file' is not supported"));
}

/// a sandboxed run is refused with the way round named, and no browser is started (the fake one
/// would leave a mark)
#[test]
fn a_sandboxed_run_is_refused_and_starts_no_chrome() {
    let dir = scratch("gate");
    let mark = dir.join("started");
    let chrome = fake_chrome(&dir, &format!("touch '{}'\necho '<p>x</p>'", mark.display()));
    let err = render_gated("https://example.com/", true, chrome.to_str(), None, None, SECS_10).unwrap_err();
    assert!(err.contains("unsandboxed: true") && err.contains("human's approval") && err.ends_with("Chrome was not started"), "{err}");
    assert!(!mark.exists(), "no Chrome process started");
    // the same call unsandboxed (the human approved) runs it
    let page = render_gated("https://example.com/", false, chrome.to_str(), None, None, SECS_10).unwrap();
    assert!(String::from_utf8(page.body).unwrap().contains("<p>x</p>"));
    assert!(mark.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// the refusal comes before any look for a browser, so a sandboxed run learns nothing about the install
#[test]
fn a_sandboxed_run_is_refused_before_a_browser_is_looked_for() {
    let err = render_gated("https://example.com/", true, Some("/no/such/chrome"), None, None, SECS_10).unwrap_err();
    assert!(err.contains("unsandboxed: true"), "{err}");
    // but a bad scheme is still judged first
    assert!(render_gated("ftp://x/", true, None, None, None, SECS_10).unwrap_err().contains("not supported"));
}

#[test]
fn exit_words_cover_the_cases() {
    assert_eq!(exit_words(None), "an unknown status");
    assert_eq!(exit_words(Some(ExitStatus::from_raw(2 << 8))), "exit status 2");
    assert_eq!(exit_words(Some(ExitStatus::from_raw(9))), "signal 9");
}
