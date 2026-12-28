//! The built-in file/web tools --- the shipped tier of curated unsafe scripts,
//! compiled into the toolbox binary. Each runs as a CHILD of the runner
//! (`fx-microtoolbox --builtin NAME --json`), inside the session's seatbelt
//! profile, as any curated script does: one request object on stdin
//! (`{"tool", "args"}`), one response on stdout (`{"ok": true, "result": ...}`
//! or `{"ok": false, "error": "..."}`); exit 0 either way: errors are data.
//! They are called by their own tool names only, never through
//! run-safe-script, run-unsafe-script or run-reported-script (`session::run_script`).

pub mod agents;
pub mod command;
pub mod confined;
pub mod edit_file;
pub mod fetch_url;
pub mod file_find;
pub mod file_ops;
pub mod git_rev;
pub mod helpers;
pub mod human;
pub mod macro_lines;
pub mod pacing;
pub mod read_binary;
pub mod read_file;
pub mod read_ranges;
pub mod render;
pub mod render_web_page;
pub mod save_file;
pub mod web_search;
pub mod write_file;

use microprotocol_util::pyfmt::{dumps, repr_str, type_name};
use serde_json::{json, Map, Value};

/// a tool's reply: the result text, plus attached files by NAME (transfer-
/// directory entries the harness promotes into the conversation's store)
pub struct Outcome {
    pub result: String,
    pub attachments: Vec<String>,
}

impl From<String> for Outcome {
    fn from(result: String) -> Self {
        Outcome { result, attachments: Vec::new() }
    }
}

/// one parameter of a tool function: its name and default (None = required)
pub struct Param {
    pub name: &'static str,
    pub default: Option<Value>,
}

pub struct Tool {
    pub name: &'static str,
    /// the function name a TypeError names
    pub function: &'static str,
    pub params: Vec<Param>,
    /// the implementation over bound arguments; Err is an exception reply
    pub run: fn(&Map<String, Value>) -> Result<Outcome, String>,
}

/// the microspace's root for a tool: the variable the toolbox gives a child (`child_env`), else, in the
/// process that froze it (the runner), the frozen root, since `freeze_microspace` sets no variable
pub fn microspace_root_value() -> Option<String> {
    use microprotocol_util as tpu;
    frozen_first(tpu::microspace_frozen().then(tpu::microspace_root), std::env::var(tpu::MICROSPACE_ENV_VAR).ok())
}

/// the frozen value when there is one, else the inherited variable when not empty
fn frozen_first(frozen: Option<String>, variable: Option<String>) -> Option<String> {
    frozen.or_else(|| variable.filter(|v| !v.is_empty()))
}

/// the microspace's dot directory for a tool, found the same way as [`microspace_root_value`]
pub fn microspace_dotdir_value() -> Option<String> {
    use microprotocol_util as tpu;
    frozen_first(tpu::microspace_frozen().then(|| tpu::microspace_dotdir().to_string_lossy().into_owned()),
                 std::env::var(tpu::MICROSPACE_DOTDIR_ENV_VAR).ok())
}

pub fn tools() -> Vec<Tool> {
    let mut all = vec![read_file::tool(), write_file::tool(), edit_file::tool(), fetch_url::tool(), web_search::tool(), read_binary::tool(),
                       render_web_page::tool(), file_ops::create_tool(), file_ops::duplicate_tool(), file_ops::rename_tool(), file_find::list_tool(),
                       file_find::search_tool()];
    all.extend(crate::chrome::tools());
    all
}

/// the tools the harness calls by name that the model is never offered: no shipped manifest lists them
pub fn hidden() -> Vec<Tool> {
    vec![save_file::tool()]
}

/// the script a hidden built-in is spawned as: a built-in of the shipped tier no manifest lists
pub fn hidden_script(name: &str, description: &str) -> microprotocol_sandbox::scripts::TrustedScript {
    microprotocol_sandbox::scripts::TrustedScript {
        name: name.into(),
        description: description.into(),
        path: std::path::PathBuf::from("(built in)"),
        source: "shipped".into(),
        timeout: 60,
        arguments: vec![],
        stdin: String::new(),
        stdout: String::new(),
        injected: vec![],
        builtin: true,
        report: false,
        report_key: false,
        always: false,
        when: String::new(),
        notify: false,
        approve: false,
    }
}

/// a tool by name; the old name of a renamed one (`browse-website`, for one release) finds the current tool
pub fn find(name: &str) -> Option<Tool> {
    let name = microprotocol_sandbox::scripts::current_name(name);
    tools().into_iter().chain(hidden()).chain(asking()).chain(behind_commands()).find(|t| t.name == name)
}

/// the harness's own tools that moved here and ask it (`HARNESS_TOOL_SCRIPTS`): run by name, and not in [`tools`]
/// until the shipped manifest lists them, when the toolbox and the harness that take them release together
pub fn asking() -> Vec<Tool> {
    let mut all = vec![agents::start_tool(), agents::list_tool(), agents::stop_tool(), agents::carry_on_tool(), pacing::tool(),
                   human::ask_human_tool(), human::ask_yes_no_tool(), human::progress_tool(), human::end_tool()];
    all.extend(macro_lines::tools());
    all
}

/// whether `name` is a harness tool that moved here (in [`asking`] or [`behind_commands`]): the runner runs it by name
pub fn is_asking(name: &str) -> bool {
    asking().into_iter().chain(behind_commands()).any(|t| t.name == name)
}

/// the built-in that runs behind each command's tool: found by name, and never offered under its own name
/// (it is in neither [`tools`] nor [`asking`], so the pin move that merges those two cannot offer it)
pub fn behind_commands() -> Vec<Tool> {
    vec![command::tool()]
}

/// bind a request's args to a tool's parameters: unknown keywords and missing
/// required ones are TypeErrors; defaults fill the rest.
pub fn bind(tool: &Tool, args: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    if let Some(unknown) = args.keys().find(|k| !tool.params.iter().any(|p| p.name == k.as_str())) {
        return Err(format!("TypeError: {}() got an unexpected keyword argument {}", tool.function, repr_str(unknown)));
    }
    let missing: Vec<&str> = tool.params.iter().filter(|p| p.default.is_none() && !args.contains_key(p.name)).map(|p| p.name).collect();
    if !missing.is_empty() {
        let quoted: Vec<String> = missing.iter().map(|m| repr_str(m)).collect();
        let listed = match quoted.len() {
            1 => quoted[0].clone(),
            n => format!("{} and {}", quoted[..n - 1].join(", "), quoted[n - 1]),
        };
        let plural = if missing.len() == 1 { "argument" } else { "arguments" };
        return Err(format!("TypeError: {}() missing {} required positional {plural}: {listed}", tool.function, missing.len()));
    }
    let mut bound = Map::new();
    for p in &tool.params {
        let value = args.get(p.name).cloned().or_else(|| p.default.clone()).unwrap_or(Value::Null);
        bound.insert(p.name.to_string(), value);
    }
    Ok(bound)
}

/// a path argument: a string, or null for none; anything else is a TypeError
pub fn path_arg(args: &Map<String, Value>, key: &str) -> Result<String, String> {
    match &args[key] {
        Value::String(s) => Ok(s.clone()),
        Value::Null => Ok(String::new()),
        other => Err(format!("TypeError: argument should be a str or an os.PathLike object where __fspath__ returns a str, \
                              not {}", repr_str(type_name(other)))),
    }
}

/// a string argument used as text (`str` operations would fail on others)
pub fn str_arg(args: &Map<String, Value>, key: &str) -> String {
    match &args[key] {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => microprotocol_util::pyfmt::py_str(other),
    }
}

/// the request on stdin, one reply on stdout; exit 0 either way.
pub fn serve_json(tool: &Tool) {
    use std::io::Read;
    let mut text = String::new();
    let mut show = None;
    let reply = (|| -> Result<Outcome, String> {
        std::io::stdin().read_to_string(&mut text).map_err(|e| format!("OSError: {e}"))?;
        let request: Value = serde_json::from_str(&text).map_err(|e| format!("JSONDecodeError: {}", microprotocol_util::pyjson::json_error(&text, e)))?;
        if !request.is_object() {
            // a request that is not an object
            return Err(format!("AttributeError: {} object has no attribute 'get'", repr_str(type_name(&request))));
        }
        let args = match request.get("args") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(m)) => m.clone(),
            Some(v) if !microprotocol_util::pyfmt::truthy(v) => Map::new(),
            Some(_) => return Err("ValueError: args must be an object".into()),
        };
        let outcome = (tool.run)(&bind(tool, &args)?);
        // a direct call (`direct_output`): read-file shapes its own card, the file's text as it is
        if request.get("direct").and_then(Value::as_bool) == Some(true) && tool.name == "read-file" {
            show = read_file::direct_show(&args);
        }
        outcome
    })();
    let mut response = match reply {
        Ok(Outcome { result, attachments }) if !attachments.is_empty() => json!({"ok": true, "result": result, "attachments": attachments}),
        Ok(Outcome { result, .. }) => json!({"ok": true, "result": result}),
        Err(error) => json!({"ok": false, "error": error}),
    };
    if let Some(show) = show.filter(|_| response["ok"] == json!(true)) {
        response["show"] = show;
    }
    print_out(&dumps(&response));
}

/// print a reply line; a closed stdout is not an error
fn print_out(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{text}");
}

/// `fx-microtoolbox --builtin NAME --json`
pub fn main(argv: &[String]) -> i32 {
    let usage = || {
        eprintln!("usage: fx-microtoolbox --builtin NAME --json");
        2
    };
    let Some(name) = argv.first() else { return usage() };
    let Some(tool) = find(name) else {
        eprintln!("fx-microtoolbox: no built-in tool named {} --- built-ins: {}", repr_str(name),
                  tools().iter().map(|t| t.name).collect::<Vec<_>>().join(", "));
        return 2;
    };
    if argv[1..] != ["--json"] {
        return usage();
    }
    serve_json(&tool);
    0
}

/// process-wide state for the in-process tests: env vars (and the cwd) set
/// under the workspace's global test lock, restored on drop
#[cfg(test)]
pub(crate) mod test_env {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    pub struct Vars {
        saved: Vec<(String, Option<OsString>)>,
        cwd: Option<PathBuf>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    /// `Some` sets, `None` removes; the MICA_* knobs the tools read start unset
    pub fn set(pairs: &[(&str, Option<&str>)]) -> Vars {
        let lock = microprotocol_testkit::serial();
        let mut keys: Vec<&str> = vec!["MICA_TRANSFER_DIR", "MICA_MICROSPACE_DOTDIR", "MICA_MICROSPACE_ROOT",
                                       "MICA_WEB_SEARCH_ENGINE", "MICA_WEB_SEARCH_URL"];
        keys.extend(pairs.iter().map(|(k, _)| *k));
        let saved = keys.iter().map(|k| (k.to_string(), std::env::var_os(k))).collect();
        for k in &keys {
            std::env::remove_var(k);
        }
        for (k, v) in pairs {
            if let Some(v) = v {
                std::env::set_var(k, v);
            }
        }
        Vars { saved, cwd: None, _lock: lock }
    }

    impl Vars {
        pub fn chdir(&mut self, dir: &Path) {
            if self.cwd.is_none() {
                self.cwd = std::env::current_dir().ok();
            }
            std::env::set_current_dir(dir).unwrap();
        }
    }

    impl Drop for Vars {
        fn drop(&mut self) {
            if let Some(cwd) = self.cwd.take() {
                let _ = std::env::set_current_dir(cwd);
            }
            for (k, v) in self.saved.iter().rev() {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

/// the argument binding, the front door and the runner's attachment-name gate
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frozen_value_wins_over_an_inherited_variable() {
        let s = |v: &str| Some(v.to_string());
        assert_eq!(frozen_first(s("/frozen"), s("/inherited")), s("/frozen"));
        assert_eq!(frozen_first(None, s("/inherited")), s("/inherited"));
        assert_eq!(frozen_first(None, s("")), None);
        assert_eq!(frozen_first(None, None), None);
    }

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn bind_words_type_errors() {
        let rf = find("read-file").unwrap();
        assert_eq!(bind(&rf, &args(json!({"path": "x", "bogus": 1}))).err().unwrap(),
                   "TypeError: read_file() got an unexpected keyword argument 'bogus'");
        assert_eq!(bind(&rf, &args(json!({}))).err().unwrap(),
                   "TypeError: read_file() missing 1 required positional argument: 'path'");
        let wf = find("write-file").unwrap();
        assert_eq!(bind(&wf, &args(json!({}))).err().unwrap(),
                   "TypeError: write_file() missing 2 required positional arguments: 'path' and 'content'");
        let bound = bind(&rf, &args(json!({"path": "x"}))).unwrap();
        assert_eq!(Value::Object(bound), json!({"path": "x", "offset": 1, "limit": 500, "lines": null, "pattern": null,
                                                 "context": null, "rev": null, "force": false}));
        assert!(find("teleport").is_none());
        let mut names: Vec<&str> = tools().iter().map(|t| t.name).collect();
        names.sort();
        // the shipped tier, the file primitives with the rest (since microprotocol 1.95.0)
        let shipped: Vec<&str> = microprotocol_sandbox::scripts::SHIPPED_SCRIPTS.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, shipped);
        // each primitive's parameters are its front matter's arguments
        for (name, front_matter) in microprotocol_sandbox::scripts::FILE_MODE_SCRIPTS {
            let meta = microprotocol_sandbox::scripts::parse_comment_front_matter(front_matter).unwrap();
            let declared: Vec<String> = microprotocol_sandbox::scripts::script_arguments(meta.get("args")).into_iter().map(|a| a.name).collect();
            let params: Vec<String> = find(name).unwrap().params.iter().map(|p| p.name.to_string()).collect();
            assert_eq!(params, declared, "{name}");
        }
    }

    #[test]
    fn the_tools_that_ask_are_the_harness_manifest_and_take_its_arguments() {
        // `output-show` stays in the harness (direct output retired it); every other harness tool is built here
        let mut built: Vec<&str> = asking().into_iter().chain(behind_commands()).map(|t| t.name).collect();
        built.sort();
        let mut manifest: Vec<&str> = microprotocol_sandbox::scripts::HARNESS_TOOL_SCRIPTS.iter().map(|(name, _)| *name)
            .filter(|name| *name != "output-show").collect();
        manifest.sort();
        assert_eq!(built, manifest);
        // each one's parameters are its front matter's arguments, in order
        for (name, front_matter) in microprotocol_sandbox::scripts::HARNESS_TOOL_SCRIPTS.iter().filter(|(name, _)| *name != "output-show") {
            let meta = microprotocol_sandbox::scripts::parse_comment_front_matter(front_matter).unwrap();
            let declared: Vec<String> = microprotocol_sandbox::scripts::script_arguments(meta.get("args")).into_iter().map(|a| a.name).collect();
            let params: Vec<String> = find(name).unwrap().params.iter().map(|p| p.name.to_string()).collect();
            assert_eq!(params, declared, "{name}");
        }
        // and none is offered with the shipped tier (`SHIPPED_SCRIPTS`): only the harness's manifest lists them
        let offered: Vec<&str> = tools().into_iter().map(|t| t.name).collect();
        assert!(built.iter().all(|name| !offered.contains(name)));
    }

    #[test]
    fn path_and_str_args() {
        let a = args(json!({"p": 5, "n": null, "s": "x", "b": true}));
        assert_eq!(path_arg(&a, "p").err().unwrap(),
                   "TypeError: argument should be a str or an os.PathLike object where __fspath__ returns a str, not 'int'");
        assert_eq!(path_arg(&a, "n").unwrap(), "");
        assert_eq!(path_arg(&a, "s").unwrap(), "x");
        assert_eq!((str_arg(&a, "n"), str_arg(&a, "s"), str_arg(&a, "b"), str_arg(&a, "p")),
                   (String::new(), "x".to_string(), "True".to_string(), "5".to_string()));
        // a non-string path through the tool itself is the exception reply
        let reply = (find("read-binary").unwrap().run)(&args(json!({"path": [1], "meta_only": false})));
        assert!(reply.err().unwrap().starts_with("TypeError: argument should be a str"));
    }

    #[test]
    fn main_front_door_errors() {
        assert_eq!(main(&[]), 2);
        assert_eq!(main(&argv(&["teleport"])), 2);
        // --json is the only form
        assert_eq!(main(&argv(&["read-file"])), 2);
        assert_eq!(main(&argv(&["read-file", "--path", "x"])), 2);
        assert_eq!(main(&argv(&["read-file", "--json", "--path", "x"])), 2);
    }

    #[test]
    fn runner_validates_attachment_names() {
        use crate::runner::valid_attachment_name as ok;
        assert!(ok("abc123.png"));
        assert!(!ok("../evil.png")); // no separators, no traversal
        assert!(!ok("a b.png"));
        assert!(!ok(".")); // the transfer dir itself
        assert!(!ok(".."));
        assert!(ok(".hidden.png"));
    }

    /// an invalid attachment name is refused (the reply side of the
    /// dispatch; the spawn itself runs over the wire in tests/builtins.rs)
    #[test]
    fn runner_rejects_an_invalid_attachment_name() {
        let completed = |stdout: &str| microprotocol_util::Completed {
            argv: vec![], code: 0, stdout: stdout.into(), stderr: String::new(),
        };
        assert_eq!(crate::runner::script_response(&completed(r#"{"ok": true, "result": "r", "attachments": ["../evil.png"]}"#), "read-binary"),
                   ("error: the read-binary script sent an invalid attachment name".to_string(), vec![]));
        assert_eq!(crate::runner::script_response(&completed(r#"{"ok": true, "result": "spawned", "attachments": ["abc123.png"]}"#), "read-binary"),
                   ("spawned".to_string(), vec!["abc123.png".to_string()]));
    }
}
