//! web-search: ranked results as markdown --- Exa (default, keyed) or
//! DuckDuckGo (keyless), per environment.

use std::sync::OnceLock;

use microprotocol_util::pyfmt::repr;
use regex::Regex;
use serde_json::{json, Map, Value};

use super::helpers::{self as tk, SearchResult};
use super::{str_arg, Outcome, Param, Tool};

pub fn tool() -> Tool {
    Tool {
        name: "web-search",
        function: "web_search",
        params: vec![Param { name: "query", default: None },
                     Param { name: "num", default: Some(json!(5)) },
                     Param { name: "api_key", default: Some(json!("")) }],
        run,
    }
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    Ok(web_search(&str_arg(args, "query"), &args["num"], &str_arg(args, "api_key")).into())
}

/// web search, results as markdown. exa needs the harness-injected
/// credentials.toml key (it travels only on this tool's stdin); duckduckgo
/// needs no key. The engine and endpoint come from `[toolbox.web-search] engine` and `url`.
pub fn web_search(query: &str, num: &Value, api_key: &str) -> String {
    if query.is_empty() {
        return "error: no query given".into();
    }
    let n = match num {
        Value::Number(n) if n.is_i64() && (1..=tk::WEB_SEARCH_MAX_RESULTS).contains(&n.as_i64().unwrap_or(0)) => n.as_i64().unwrap_or(5),
        other => return format!("error: num must be an integer 1..{} (got {})", tk::WEB_SEARCH_MAX_RESULTS, repr(other)),
    };
    let engine = match tk::web_search_engine() {
        Ok(e) => e,
        Err(e) => return format!("error: {e}"),
    };
    let outcome = if engine == "exa" { exa_search(query, n, api_key) } else { duckduckgo_search(query, n) };
    outcome.unwrap_or_else(|e| e)
}

fn exa_search(query: &str, num: i64, api_key: &str) -> Result<String, String> {
    if api_key.is_empty() {
        let credentials = microprotocol_util::config_dir().join("secrets").join("credentials.toml");
        return Ok(format!("error: no web-search API key --- put the Exa key in {} as [web-search] api-key = \"...\"",
                          credentials.display()));
    }
    let body = json!({"query": query, "numResults": num, "contents": {"text": {"maxCharacters": 500}}});
    let text = tk::post_search(&tk::web_search_url("exa"), Some(&body), None,
                               &[("x-api-key", api_key), ("Content-Type", "application/json")])?;
    let parsed: Value = serde_json::from_str(&text).map_err(|_| "error: search API returned unparseable JSON".to_string())?;
    let results = parsed.get("results").and_then(Value::as_array).cloned().unwrap_or_default();
    let shaped: Vec<SearchResult> = results
        .iter()
        .map(|r| SearchResult {
            title: r.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
            url: r.get("url").and_then(Value::as_str).unwrap_or("").to_string(),
            published: r.get("publishedDate").and_then(Value::as_str).map(String::from),
            text: r.get("text").and_then(Value::as_str).unwrap_or("").to_string(),
        })
        .collect();
    Ok(tk::search_reply(query, &shaped))
}

/// the html endpoint's server-rendered results, no JS and no key; the query
/// travels in the POST body. parsing is deliberately lightweight --- a
/// structural surprise degrades to fewer results, never a crash.
fn duckduckgo_search(query: &str, num: i64) -> Result<String, String> {
    let page = tk::post_search(&tk::web_search_url("duckduckgo"), None, Some(&[("q", query)]),
                               &[("Content-Type", "application/x-www-form-urlencoded")])?;
    if page.is_empty() {
        return Err("error: search engine returned an empty page".into());
    }
    let results: Vec<SearchResult> = parse_duckduckgo(&page).into_iter().take(num as usize).collect();
    Ok(tk::search_reply(query, &results))
}

fn link_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?s)<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>"#).unwrap())
}

fn snippet_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?s)<a[^>]+class="result__snippet"[^>]*>(.*?)</a>"#).unwrap())
}

/// result links (class="result__a", the //duckduckgo.com/l/?uddg= redirect
/// unwrapped) paired with the next snippet (class="result__snippet") in
/// document order.
pub fn parse_duckduckgo(html: &str) -> Vec<SearchResult> {
    let snippets: Vec<(usize, String)> = snippet_re().captures_iter(html)
        .map(|c| (c.get(0).map(|m| m.start()).unwrap_or(0), tagless(&c[1])))
        .collect();
    link_re()
        .captures_iter(html)
        .filter(|c| !c[1].starts_with("javascript:"))
        .map(|c| {
            let pos = c.get(0).map(|m| m.start()).unwrap_or(0);
            let snippet = snippets.iter().filter(|(s, _)| *s > pos).min_by_key(|(s, _)| *s)
                .map(|(_, t)| t.clone()).unwrap_or_default();
            SearchResult { title: tagless(&c[2]), url: unwrap_ddg(&c[1]), published: None, text: snippet }
        })
        .collect()
}

fn unwrap_ddg(href: &str) -> String {
    if href.starts_with("//duckduckgo.com/l/") {
        if let Ok(url) = url::Url::parse(&format!("https:{href}")) {
            if let Some((_, target)) = url.query_pairs().find(|(k, _)| k == "uddg") {
                return target.into_owned();
            }
        }
    }
    href.to_string()
}

fn tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"<[^>]+>").unwrap())
}

fn tagless(fragment: &str) -> String {
    unescape(&tag_re().replace_all(fragment, "")).split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `html.unescape` for the numeric references and the named entities search
/// snippets actually carry
pub fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let end = tail.find(';').filter(|e| *e <= 12);
        let decoded = end.and_then(|e| {
            let name = &tail[1..e];
            let ch = if let Some(num) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
                u32::from_str_radix(num, 16).ok().and_then(char::from_u32)
            } else if let Some(num) = name.strip_prefix('#') {
                num.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                named_entity(name)
            };
            ch.map(|c| (c, e + 1))
        });
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = &tail[len..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn named_entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&', "lt" => '<', "gt" => '>', "quot" => '"', "apos" => '\'', "nbsp" => '\u{a0}',
        "ndash" => '–', "mdash" => '—', "hellip" => '…', "lsquo" => '‘', "rsquo" => '’', "ldquo" => '“',
        "rdquo" => '”', "middot" => '·', "copy" => '©', "reg" => '®', "trade" => '™', "laquo" => '«',
        "raquo" => '»', "bull" => '•', "deg" => '°', "times" => '×', "eacute" => 'é', "euro" => '€',
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddg_parsing() {
        let html = r#"<a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fex.com%2Fa&rut=x">The <b>Ex</b> &amp; co</a>
            <a class="result__snippet" href="x">snip <b>one</b></a>
            <a class="result__a" href="javascript:void(0)">skip</a>
            <a class="result__a" href="https://two.org/">Two</a>"#;
        let r = parse_duckduckgo(html);
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].title.as_str(), r[0].url.as_str(), r[0].text.as_str()), ("The Ex & co", "https://ex.com/a", "snip one"));
        assert_eq!(r[1].text, "");
        let reply = tk::search_reply("q", &r);
        assert!(reply.starts_with("### results for 'q'\n\n1. [The Ex & co](https://ex.com/a)\n   snip one\n\n2. [Two](https://two.org/)"));
    }

    #[test]
    fn validation() {
        assert_eq!(web_search("", &json!(5), ""), "error: no query given");
        assert_eq!(web_search("x", &json!(11), ""), "error: num must be an integer 1..10 (got 11)");
        assert_eq!(web_search("x", &json!(true), ""), "error: num must be an integer 1..10 (got True)");
        assert_eq!(unescape("a&#39;b&#x41;&bogus;"), "a'bA&bogus;");
    }

    use crate::builtins::test_env;

    pub const DDG_SAMPLE: &str = r#"
<div class="result">
  <h2><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.python.org%2Flibrary%2Fmock&amp;rut=aa">The <b>mock</b> docs</a></h2>
  <a class="result__snippet" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.python.org&amp;rut=aa">a library for <b>testing</b></a>
</div>
<div class="result">
  <a class="result__a" href="https://direct.example.com/x">direct result</a>
  <a class="result__snippet" href="https://direct.example.com/x">plain &amp; simple</a>
</div>
"#;

    #[test]
    fn web_search_error_paths() {
        let _env = test_env::set(&[]);
        assert_eq!(web_search("", &json!(5), "k"), "error: no query given");
        assert!(web_search("q", &json!(5), "").starts_with("error: no web-search API key"));
        assert!(web_search("q", &json!(0), "k").starts_with("error: num must be an integer"));
    }

    #[test]
    fn search_no_query_and_no_key() {
        let _env = test_env::set(&[]);
        assert!(web_search("", &json!(5), "k").contains("no query given"));
        assert!(web_search("q", &json!(5), "").contains("credentials.toml"));
    }

    #[test]
    fn search_num_validation() {
        for num in [json!(0), json!(11), json!(true), json!("5"), json!(2.5)] {
            assert!(web_search("q", &num, "k").contains("num must be an integer 1..10"), "{num}");
        }
        assert_eq!(web_search("q", &json!("5"), "k"), "error: num must be an integer 1..10 (got '5')");
    }

    #[test]
    fn search_engine_env_rejects_unknown_values() {
        let _env = test_env::set(&[("MICA_WEB_SEARCH_ENGINE", Some("bing"))]);
        assert!(web_search("q", &json!(5), "k").contains("unknown [toolbox.web-search] engine 'bing'"));
    }

    #[test]
    fn search_default_engine_still_exa() {
        let _env = test_env::set(&[]);
        assert!(web_search("q", &json!(5), "").contains("no web-search API key"));
        assert_eq!(tk::web_search_engine().unwrap(), "exa");
        assert_eq!(tk::web_search_url("exa"), tk::EXA_SEARCH_URL);
        assert_eq!(tk::web_search_url("duckduckgo"), tk::DDG_SEARCH_URL);
    }

    #[test]
    fn search_engine_env_is_trimmed_and_case_folded() {
        let _env = test_env::set(&[("MICA_WEB_SEARCH_ENGINE", Some(" DuckDuckGo ")), ("MICA_WEB_SEARCH_URL", Some("https://s.internal/x"))]);
        assert_eq!(tk::web_search_engine().unwrap(), "duckduckgo");
        assert_eq!(tk::web_search_url("duckduckgo"), "https://s.internal/x");
        assert_eq!(tk::web_search_url("exa"), "https://s.internal/x");
    }

    /// the parse half of test_search_engine_env_selects_duckduckgo
    #[test]
    fn duckduckgo_sample_parses() {
        let results = parse_duckduckgo(DDG_SAMPLE);
        let shaped: Vec<(&str, &str, &str)> = results.iter().map(|r| (r.title.as_str(), r.url.as_str(), r.text.as_str())).collect();
        assert_eq!(shaped, [("The mock docs", "https://docs.python.org/library/mock", "a library for testing"),
                            ("direct result", "https://direct.example.com/x", "plain & simple")]);
        // a structural surprise degrades to no results, never a crash
        assert!(parse_duckduckgo("<html>totally different</html>").is_empty());
        // a redirect without its uddg param passes through
        assert_eq!(unwrap_ddg("//duckduckgo.com/l/?rut=x"), "//duckduckgo.com/l/?rut=x");
    }

    #[test]
    fn unescape_named_entities() {
        assert_eq!(unescape("&lt;a&gt; &quot;b&quot; &apos;c&apos; &nbsp;&ndash;&mdash;&hellip;&lsquo;&rsquo;&ldquo;&rdquo;"),
                   "<a> \"b\" 'c' \u{a0}–—…‘’“”");
        assert_eq!(unescape("&middot;&copy;&reg;&trade;&laquo;&raquo;&bull;&deg;&times;&eacute;&euro;&#X42;"), "·©®™«»•°×é€B");
        assert_eq!(unescape("a & b &#xZZ; &waytoolongentityname;"), "a & b &#xZZ; &waytoolongentityname;");
    }

    /// the curated-scripts env guard scans scripts, not helpers: the engine
    /// knobs are read in helpers.rs, never by the tool itself
    #[test]
    fn search_engine_reader_lives_in_helpers_not_the_script() {
        let script = include_str!("web_search.rs");
        let tests_start = script.find("#[cfg(test)]").unwrap();
        let code = &script[..tests_start];
        assert!(!code.contains(concat!("std::", "env")) && !code.contains(concat!("env::", "var")));
        assert!(include_str!("helpers.rs").contains("MICA_WEB_SEARCH_ENGINE"));
    }

    #[test]
    fn search_through_the_tool_entry() {
        let _env = test_env::set(&[]);
        let bound = super::super::bind(&tool(), json!({"query": "q"}).as_object().unwrap()).unwrap();
        assert!((tool().run)(&bound).ok().unwrap().result.starts_with("error: no web-search API key"));
    }
}

