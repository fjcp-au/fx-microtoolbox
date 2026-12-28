//! fx-microtoolbox: the sandbox authority and one-shot tool executor.
//!
//! - `fx-microtoolbox --rules ... --env ... --shell ... --microspace ...`:
//!   the runner (a request on stdin, a reply on stdout) --- see runner.rs.
//! - `fx-microtoolbox --builtin NAME [--json | --flag value ...]`: one
//!   built-in file/web tool, run as the runner's (sandboxed) child.
//! - `fx-microtoolbox --profile --rules ... --env ... --shell ... --microspace ...`:
//!   print the seatbelt profile those spawn parameters compile to (diagnostic).
//! - `fx-microtoolbox --serve --socket PATH --rules ... --env ... --shell ... --microspace ...`:
//!   the long-lived toolbox: control on stdio, MCP on a Unix socket --- see serve.rs.
//! - `fx-microtoolbox --open-file-viewer PATH --microspace ROOT`: read one file for a
//!   human's viewer, sandboxed, and send it again when it changes --- see viewer.rs.
//! - `fx-microtoolbox --open-file-editor PATH --microspace ROOT`: hold one file's
//!   text for a human's editor, sandboxed: edits, autosave, changes on disk
//!   and the merge --- see editor.rs.
//! - `fx-microtoolbox --declared SCRIPT --microspace ROOT --python PATH [ARG ...]`: one curated
//!   Python script as a declared process of fx-macroharness, sandboxed, with no network --- see declared.rs.
//! - `fx-microtoolbox --shell --microspace ROOT --cwd DIR --rows R --cols C`:
//!   one shell of a folder session's terminal, a bash on a pseudo-terminal,
//!   sandboxed for its life --- see shell.rs. (`--shell` then a path is the
//!   runner's policy parameter, as above.)
//! - `fx-microtoolbox --check-data`: the installer's data check; the toolbox keeps no
//!   data, so it prints nothing and exits 0.
//! - `fx-microtoolbox --version`.
//! - `fx-sleep LENGTH`: a link to this binary, named for what it does: sleeps, and
//!   marks the sleep on the terminal --- see fx_sleep.rs.

mod ask;
mod builtins;
mod chrome;
mod declared;
mod editor;
mod file_mode;
mod fx_sleep;
mod mcp;
mod holder;
mod link;
mod logging;
mod queue;
mod reads;
mod reminders;
mod report;
mod runner;
mod save;
mod serve;
mod session;
mod shell;
mod shell_run;
// the writers (`keep`, `forget`, `set_stopped`) wait for the code that holds the shells
#[allow(dead_code)]
mod shell_store;
mod stop;
mod stream;
mod viewer;
mod wall_instant;

fn main() {
    // by name, before anything is taken from the argv: `fx-sleep` is a link to this binary
    if fx_sleep::wanted(std::env::args().next().as_deref()) {
        let args: Vec<String> = std::env::args().skip(1).collect();
        std::process::exit(fx_sleep::main(&args));
    }
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // first: the log level and the agent are taken out of the argv, and the subscriber is installed (logging.rs)
    let argv = match logging::start_for(&argv) {
        Ok(rest) => rest,
        Err(e) => {
            eprintln!("{}: {e}", microprotocol::TOOLBOX_BIN);
            std::process::exit(2);
        }
    };
    let code = match argv.first().map(String::as_str) {
        Some("--version") => {
            println!("{} {}", microprotocol::TOOLBOX_BIN, env!("CARGO_PKG_VERSION"));
            0
        }
        Some("--check-data") => 0,
        Some("--features") => {
            session::FEATURES.iter().for_each(|feature| println!("{feature}"));
            0
        }
        _ if shell::wanted(&argv) => shell::main(&argv),
        Some("--builtin") => builtins::main(&argv[1..]),
        Some("--chrome-broker") => chrome::main(&argv[1..]),
        Some("--serve") => {
            // first, before any thread: the link fd is claimed and kept from every child
            serve::take_shells_fd();
            serve::main(&argv[1..])
        }
        Some(declared::FLAG) => declared::main(&argv[1..]),
        Some(viewer::FLAG) => viewer::main(&argv[1..]),
        Some(editor::FLAG) => editor::main(&argv[1..]),
        Some("reminders") => reminders::main(&argv[1..]),
        Some("shells") => shell_store::main(&argv[1..]),
        Some("--profile") => match session::SessionPolicy::from_argv(&argv[1..]).and_then(|policy| {
            microprotocol_util::freeze_microspace(Some(&policy.microspace));
            session::seatbelt_profile(&policy)
        }) {
            Ok(profile) => {
                print!("{profile}");
                0
            }
            Err(e) => {
                eprintln!("{}: {e}", microprotocol::TOOLBOX_BIN);
                2
            }
        },
        _ => runner::main(&argv),
    };
    std::process::exit(code);
}
