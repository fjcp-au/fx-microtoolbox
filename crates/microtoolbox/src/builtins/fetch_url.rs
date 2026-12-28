//! fetch-url: fetch a URL (GET), converted to markdown by default, paged like
//! read-file. A plain GET: a page that needs its JavaScript run is render-web-page's.

use microprotocol_util::pyfmt::{repr, splitlines_keepends};
use serde_json::{json, Map, Value};

use super::helpers as tk;
use super::{str_arg, Outcome, Param, Tool};

pub fn tool() -> Tool {
    Tool {
        name: "fetch-url",
        function: "fetch_url",
        params: vec![Param { name: "url", default: None },
                     Param { name: "format", default: Some(json!("markdown")) },
                     Param { name: "offset", default: Some(json!(1)) },
                     Param { name: "limit", default: Some(json!(500)) },
                     Param { name: "save_to", default: Some(json!("")) }],
        run,
    }
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    if !str_arg(args, "save_to").is_empty() {
        return Ok(fetch_whole(&str_arg(args, "url"), &args["format"], &args["offset"], &args["limit"]).into());
    }
    Ok(fetch_url(&str_arg(args, "url"), &args["format"], &args["offset"], &args["limit"]).into())
}

/// `save_to`: the whole response as text, marked as a success for the toolbox, which saves it (an error text has no mark)
pub fn fetch_whole(url: &str, format: &Value, offset: &Value, limit: &Value) -> String {
    if offset != &json!(1) || limit != &json!(500) {
        return crate::save::NO_PAGING.into();
    }
    if url.is_empty() {
        return "error: no url given".into();
    }
    let format_name = match format.as_str() {
        Some(f @ ("markdown" | "raw")) => f,
        _ => return format!("error: format must be 'markdown' or 'raw' (got {})", repr(format)),
    };
    match tk::get_url_whole(url) {
        Ok(page) => format!("{}{}", crate::save::RAW_MARK, tk::page_text(&page, format_name)),
        Err(e) => e,
    }
}

pub fn fetch_url(url: &str, format: &Value, offset: &Value, limit: &Value) -> String {
    if url.is_empty() {
        return "error: no url given".into();
    }
    let format_name = match format.as_str() {
        Some(f @ ("markdown" | "raw")) => f,
        _ => return format!("error: format must be 'markdown' or 'raw' (got {})", repr(format)),
    };
    let bounds = match tk::read_bounds(offset, limit, tk::VIEW_PAGE_MAX_LINES) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let page = match tk::get_url(url) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let text = tk::page_text(&page, format_name);
    let ctype = if page.content_type.is_empty() { "unspecified" } else { page.content_type.as_str() };
    let view = tk::paged_file_view(url, &splitlines_keepends(&text), bounds, &format!("content-type {ctype}"), None);
    let unlisted = [url, page.url.as_str()].into_iter().find(|u| tk::unlisted(u)).map(tk::report_note);
    match unlisted {
        Some(note) => format!("{view}\n{note}"),
        None => view,
    }
}

/// the cases decided before any request; the fetched ones run against a local
/// server in tests/builtins.rs
#[cfg(test)]
mod tests {
    use super::*;

    fn fetch(url: &str) -> String {
        fetch_url(url, &json!("markdown"), &json!(1), &json!(500))
    }

    #[test]
    fn fetch_rejects_non_http_schemes() {
        let out = fetch("file:///etc/passwd");
        assert!(out.starts_with("error: 'file' is not supported") && out.contains("use read-file"), "{out}");
        assert_eq!(fetch("ftp://example.com/x"),
                   "error: 'ftp' is not supported --- fetch-url fetches over the web (http/https) only; use read-file for local paths");
    }

    #[test]
    fn fetch_rejects_relative_url() {
        assert!(fetch("not-a-url").starts_with("error: a relative URL is not supported"));
    }

    #[test]
    fn fetch_bad_format_and_empty_url() {
        assert!(fetch_url("https://x", &json!("rtf"), &json!(1), &json!(500)).contains("format must be"));
        assert_eq!(fetch_url("https://x", &json!(5), &json!(1), &json!(500)), "error: format must be 'markdown' or 'raw' (got 5)");
        assert!(fetch("").contains("no url given"));
    }

    /// the bounds check (the fetched half is fetch_url_wire_paths in tests/builtins.rs)
    #[test]
    fn fetch_url_bounds() {
        assert!(fetch_url("https://x/", &json!("markdown"), &json!("nope"), &json!(5))
            .starts_with("error: offset and limit must be integers"));
    }

    /// one way in: fetch-url takes no `render` (that is render-web-page)
    #[test]
    fn render_is_not_an_argument() {
        let err = super::super::bind(&tool(), json!({"url": "ftp://x", "render": true}).as_object().unwrap()).err().unwrap();
        assert_eq!(err, "TypeError: fetch_url() got an unexpected keyword argument 'render'");
        assert!(tool().params.iter().all(|p| p.name != "render"));
    }

    #[test]
    fn fetch_through_the_tool_entry() {
        let bound = super::super::bind(&tool(), json!({"url": "ftp://x"}).as_object().unwrap()).unwrap();
        assert!((tool().run)(&bound).ok().unwrap().result.starts_with("error: 'ftp' is not supported"));
    }
}
