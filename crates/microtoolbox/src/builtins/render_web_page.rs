//! render-web-page: a web page as headless Chrome shows it, its JavaScript run, converted to
//! markdown and paged like read-file (see render.rs). For the pages a plain fetch-url returns
//! empty or blocked. It was `browse-website` before the rename: the old name still finds this
//! tool for one release (`builtins::find`, the runner's dispatch: `scripts::current_name`).
//!
//! A tool with no sandboxed form: every use of Chrome needs a human's approval, so it is offered
//! only as `render-web-page-unsandboxed` and refused in a sandboxed run, before any browser is
//! looked for.

use microprotocol_util::pyfmt::splitlines_keepends;
use serde_json::{json, Map, Value};

use super::helpers as tk;
use super::render;
use super::{str_arg, Outcome, Param, Tool};

pub fn tool() -> Tool {
    Tool {
        name: "render-web-page",
        function: "render_web_page",
        params: vec![Param { name: "url", default: None },
                     Param { name: "offset", default: Some(json!(1)) },
                     Param { name: "limit", default: Some(json!(500)) },
                     Param { name: "save_to", default: Some(json!("")) }],
        run,
    }
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    if !str_arg(args, "save_to").is_empty() {
        return Ok(render_whole(&str_arg(args, "url"), &args["offset"], &args["limit"]).into());
    }
    Ok(render_web_page(&str_arg(args, "url"), &args["offset"], &args["limit"]).into())
}

/// `save_to`: the whole rendered page as text, marked as a success for the toolbox, which saves it
pub fn render_whole(url: &str, offset: &Value, limit: &Value) -> String {
    if offset != &json!(1) || limit != &json!(500) {
        return crate::save::NO_PAGING.into();
    }
    if url.is_empty() {
        return "error: no url given".into();
    }
    match render::render_url_whole(url) {
        Ok(page) => format!("{}{}", crate::save::RAW_MARK, tk::page_text(&page, "markdown")),
        Err(e) => e,
    }
}

pub fn render_web_page(url: &str, offset: &Value, limit: &Value) -> String {
    if url.is_empty() {
        return "error: no url given".into();
    }
    let bounds = match tk::read_bounds(offset, limit, tk::VIEW_PAGE_MAX_LINES) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let page = match render::render_url(url) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let text = tk::page_text(&page, "markdown");
    let ctype = if page.content_type.is_empty() { "unspecified" } else { page.content_type.as_str() };
    tk::paged_file_view(url, &splitlines_keepends(&text), bounds, &format!("content-type {ctype}"), None)
}

/// the cases decided before any browser: the rendered ones run through the door in tests/builtins.rs
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arguments_are_url_offset_limit_and_save_to() {
        let names: Vec<&str> = tool().params.iter().map(|p| p.name).collect();
        assert_eq!(names, ["url", "offset", "limit", "save_to"]);
        let bound = super::super::bind(&tool(), json!({"url": "https://x/"}).as_object().unwrap()).unwrap();
        assert_eq!(Value::Object(bound), json!({"url": "https://x/", "offset": 1, "limit": 500, "save_to": ""}));
        // no format and no render: the page is markdown, and this tool is the render
        for stray in ["format", "render"] {
            let err = super::super::bind(&tool(), json!({"url": "https://x/", stray: 1}).as_object().unwrap()).err().unwrap();
            assert_eq!(err, format!("TypeError: render_web_page() got an unexpected keyword argument '{stray}'"));
        }
    }

    #[test]
    fn an_empty_url_and_bad_bounds_are_refused_before_a_browser() {
        assert_eq!(render_web_page("", &json!(1), &json!(500)), "error: no url given");
        assert!(render_web_page("https://x/", &json!("nope"), &json!(5)).starts_with("error: offset and limit must be integers"));
    }

    #[test]
    fn a_non_web_scheme_is_refused_before_a_browser() {
        let out = render_web_page("file:///etc/passwd", &json!(1), &json!(500));
        assert!(out.starts_with("error: 'file' is not supported"), "{out}");
        let bound = super::super::bind(&tool(), json!({"url": "ftp://x"}).as_object().unwrap()).unwrap();
        assert!((tool().run)(&bound).ok().unwrap().result.starts_with("error: 'ftp' is not supported"));
    }

    #[test]
    fn the_old_name_finds_the_tool_for_a_release() {
        assert_eq!(super::super::find("browse-website").unwrap().name, "render-web-page");
        assert_eq!(super::super::find("render-web-page").unwrap().name, "render-web-page");
        assert!(super::super::tools().iter().all(|t| t.name != "browse-website"));
    }
}
