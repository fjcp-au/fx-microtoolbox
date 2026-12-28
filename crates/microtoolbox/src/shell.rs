//! The shell process: one shell of a folder session's terminal, a
//! long-running bash on a pseudo-terminal of its own, which the agent's
//! commands and the human's `$` and `$$` lines share (docs/shells.md in
//! fx-microprotocol; the design is fx-agents-arch's
//! docs/folder-terminal-design.md).
//!
//! ```text
//! fx-microtoolbox --shell --microspace ROOT --cwd DIR --rows R --cols C [--unsandboxed]
//! ```
//!
//!   bash or zsh, else Homebrew's bash, else /bin/bash), interactive, with no line
//!   editing: the human never types at its prompt. It reads the user's login
//!   config, then sets up the shell integration (shell/session.rs, `INIT`)
//! - **The sandbox:** the microspace's profile for the shell's whole life,
//!   as `run-shell`'s (the rules from the config's tiers, or `--rules`), plus
//!   its own terminal; the network through the session proxy when
//!   `--proxy-port` names it, and none otherwise. `--unsandboxed` (shell
//!   `!`): no profile, and the open proxy listener when `--open-proxy-port`
//!   names one
//! - **Commands:** each comes as a line on the terminal (`RUN_LINE`) and its
//!   fields on a pipe the shell reads as fd 3: never echoed, the session
//!   showing the command itself
//! - **Frames:** JSON lines, down on stdout, up on stdin; stderr is free text
//! - **Ending:** stdin closed hangs the shell up (SIGHUP), and kills its
//!   process group if it outlasts `HANGUP_GRACE`; the shell ending on its
//!   own is `shell-exited`, and the process ends after it

mod colour;
mod filter;
mod session;
mod split;

use std::fs::File;
use std::io::{BufRead, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use microprotocol_sandbox as tps;
use microprotocol_util as tpu;
use microprotocol::shell as wire;

use crate::session::{child_env, sandbox_argv, seatbelt_profile, SessionPolicy};

pub use session::{Shell, HOME_ENV_VAR};

/// the command-line flag that starts it
pub const FLAG: &str = wire::PROCESS_FLAG;

/// how long a hung-up shell has to end before its group is killed
const HANGUP_GRACE: Duration = Duration::from_secs(3);

/// how long the output a shell left is read after it ends
const DRAIN: Duration = Duration::from_millis(200);
/// how long the first terminal waits for the second's end after a command's: the end is written by
/// the shell itself, so it only fails to come when the command closed the second terminal; the bound
/// is long enough for a machine under heavy load (half a second let a Done beat its stderr's text)
const ERR_GRACE: Duration = Duration::from_secs(10);

/// how long a command may outlast a ^C before SIGTERM, and again before SIGKILL
const ESCALATE_AFTER: Duration = Duration::from_secs(3);

/// where to look for the user's bash, when `$SHELL` isn't one
const BASHES: [&str; 3] = ["/opt/homebrew/bin/bash", "/usr/local/bin/bash", "/bin/bash"];

/// the fd the shell reads its commands' fields from
const COMMAND_FD: RawFd = 3;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Args {
    microspace: String,
    cwd: String,
    rows: u16,
    cols: u16,
    unsandboxed: bool,
    /// the chain as JSON, instead of the config's
    rules: Option<String>,
    /// the declared links as JSON: the path-only ones are fenced in the profile
    links: Option<String>,
    proxy_port: Option<u16>,
    open_proxy_port: Option<u16>,
    bash: Option<String>,
}

/// whether argv (after the program) starts the shell process: `--shell`
/// first, then another flag. The runner's `--shell PATH` (the policy's
/// shell) has a path after it
pub fn wanted(argv: &[String]) -> bool {
    argv.first().map(String::as_str) == Some(FLAG) && argv.get(1).is_none_or(|next| next.starts_with("--"))
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut args = Args { rows: 24, cols: 80, ..Args::default() };
    let mut rest = argv.iter().skip(1);
    while let Some(token) = rest.next() {
        let mut value = || rest.next().cloned().ok_or_else(|| format!("missing value for {token}"));
        let number = |v: String, flag: &str| v.parse::<u16>().map_err(|_| format!("{flag} needs a number from 0 to 65535, not {}", tpu::pyfmt::repr_str(&v)));
        match token.as_str() {
            "--microspace" => args.microspace = value()?,
            wire::CWD_FLAG => args.cwd = value()?,
            wire::ROWS_FLAG => args.rows = number(value()?, token)?,
            wire::COLS_FLAG => args.cols = number(value()?, token)?,
            wire::UNSANDBOXED_FLAG => args.unsandboxed = true,
            "--rules" => args.rules = Some(value()?),
            "--links" => args.links = Some(crate::session::checked_links(value()?)?),
            "--proxy-port" => args.proxy_port = Some(number(value()?, token)?),
            "--open-proxy-port" => args.open_proxy_port = Some(number(value()?, token)?),
            "--bash" => args.bash = Some(value()?),
            _ => return Err(format!("unexpected shell parameter {}", tpu::pyfmt::repr_str(token))),
        }
    }
    if !args.microspace.starts_with('/') {
        return Err(format!("{FLAG} needs --microspace, the microspace root as an absolute path"));
    }
    if args.cwd.is_empty() {
        args.cwd = args.microspace.clone();
    }
    if !args.cwd.starts_with('/') {
        return Err(format!("{} must be absolute, not {}", wire::CWD_FLAG, tpu::pyfmt::repr_str(&args.cwd)));
    }
    Ok(args)
}

/// the user's bash: `given`, else `$SHELL` when it is a bash or a zsh, else the first bash found
fn bash_path(given: Option<&str>, login_shell: Option<&str>) -> String {
    if let Some(given) = given {
        return given.to_string();
    }
    if let Some(shell) = login_shell.filter(|s| Path::new(s).file_name().is_some_and(|n| n == "bash" || n == "zsh") && Path::new(s).exists()) {
        return shell.to_string();
    }
    BASHES.iter().find(|b| Path::new(b).exists()).unwrap_or(&BASHES[2]).to_string()
}

/// the policy the shell runs under: the rules and [toolbox.env] from the
/// config's tiers (or `--rules`), and the proxy's ports as given
fn policy(args: &Args, root: &str) -> Result<SessionPolicy, String> {
    // with no `--rules` the rules, the rows and the env lists come from one load, so a repo's row expands
    // from the filtered environment, as on the serve path
    let (rules, env, env_lists) = match &args.rules {
        Some(json) => (tps::policy::rules_from_json(json).map_err(|e| format!("error: --rules: {e}"))?, Vec::new(),
                       crate::session::env_lists_from_chain(root)),
        None => tps::toolbox_config::load_toolbox_session(root)?,
    };
    Ok(SessionPolicy {
        rules,
        env: env.into_iter().map(|(name, entry)| (name, entry.value)).collect(),
        shell: bash_path(args.bash.as_deref(), std::env::var("SHELL").ok().as_deref()),
        microspace: root.to_string(),
        proxy_port: args.proxy_port,
        open_proxy_port: args.open_proxy_port,
        python: None,
        file_mode: None,
        links: crate::session::links_of(&args.links),
        env_lists,
    })
}

/// PLUMBING, not policy: the shell's own terminal, its device and
/// /dev/tty, readable, writable and controllable whatever the rules say
pub fn shell_profile(policy: &SessionPolicy, ttys: &[&str]) -> Result<String, String> {
    let mut literals = String::new();
    for tty in ttys {
        tps::policy::seatbelt_safe(tty).map_err(|e| format!("error: the terminal's path {e}"))?;
        literals.push_str(&format!("(literal \"{tty}\") "));
    }
    let profile = seatbelt_profile(policy)?;
    Ok(format!("{profile}\n\n; PLUMBING, not policy: the shell's own terminals (the commands' stderr has its own)\n\
                (allow file-read* file-write* file-ioctl {literals}(literal \"/dev/tty\"))\n"))
}

/// the environment the shell starts with: a sandboxed child's (or an
/// unsandboxed one's, with `MS` as in run-shell), its terminal's, and the
/// integration's start. No `MICA_AGENT_TMP`, `MICA_CONVERSATION_TMP`, `MICA_HOME` or `MICA_MICROAGENT_CONFIG`: the process is the folder
/// session's, started by the hub, and outlives a conversation, so it cannot
/// know the conversation's scratch folder or home, and a wrong one is worse than none
/// (an inherited value is stripped). The agent's identity (those four and
/// `MICA_AGENT`, `MICA_CONVERSATION`) comes per command instead, from the
/// `env` of each `Run`, and is unset when a `Run` has none
fn shell_env(policy: &SessionPolicy, sandboxed: bool) -> Vec<(String, String)> {
    let mut vars = child_env(policy, sandboxed);
    crate::session::set_ms_var(&mut vars, std::path::Path::new(&policy.microspace));
    vars.remove(tpu::AGENT_TMP_ENV_VAR);
    vars.remove(tpu::CONVERSATION_TMP_ENV_VAR);
    vars.remove(session::HOME_ENV_VAR);
    vars.remove(tpu::locations::MICROAGENT_CONFIG_ENV_VAR);
    let mut env: Vec<(String, String)> = vars.into_iter().collect();
    env.retain(|(name, _)| !matches!(name.as_str(), "PS1" | "PROMPT_COMMAND" | "HISTCONTROL" | "PAGER" | "GIT_PAGER" | "MANPAGER" | "GIT_TERMINAL_PROMPT"));
    env.extend([("TERM", "xterm-256color"), ("COLORTERM", "truecolor"), ("PS1", ""), ("PROMPT_COMMAND", ""),
                ("HISTCONTROL", "ignorespace"), ("BASH_SILENCE_DEPRECATION_WARNING", "1"), ("PAGER", "cat"), ("GIT_PAGER", "cat"), ("MANPAGER", "cat"),
                ("GIT_TERMINAL_PROMPT", "0")]
        .map(|(name, value)| (name.to_string(), value.to_string())));
    env
}

/// a pseudo-terminal: the master, the slave, the slave's path
fn open_pty(rows: u16, cols: u16) -> std::io::Result<(OwnedFd, OwnedFd, String)> {
    let (mut master, mut slave) = (0, 0);
    let mut name = [0 as libc::c_char; 128];
    let mut size = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
    if unsafe { libc::openpty(&mut master, &mut slave, name.as_mut_ptr(), std::ptr::null_mut(), &mut size) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    for fd in [&master, &slave] {
        // neither goes to the shell's commands
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    let path = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_string_lossy().into_owned();
    Ok((master, slave, path))
}

/// the real terminal: the master to write and size, the slave kept for its
/// modes, the second terminal's master (to size), and the pipe's writer
struct Pty {
    master: File,
    slave: OwnedFd,
    err_master: File,
    /// the second terminal's slave, kept for its modes
    err_slave: OwnedFd,
    records: Sender<Vec<u8>>,
    /// the shell's pid, which leads its own process group
    shell: i32,
    /// the modes as the prompt left them (echo off): a program that changed them
    /// (a pager going raw) keeps them when echo is turned on
    quiet: Option<libc::termios>,
}

impl session::Terminal for Pty {
    fn write(&mut self, bytes: &[u8]) {
        if let Err(e) = self.master.write_all(bytes) {
            tracing::error!(target: "shell", "couldn't write to the terminal: {e}");
        }
    }

    fn send(&mut self, record: Vec<u8>) {
        let _ = self.records.send(record);
    }

    fn type_keys(&mut self, bytes: &[u8]) {
        self.write(bytes);
        // a program that took the second terminal for its keys (a pager reads fd 2
        // when it can) is out of line mode there: the keys go to it too
        let mut modes: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(self.err_slave.as_raw_fd(), &mut modes) } == 0 && modes.c_lflag & libc::ICANON == 0 {
            let _ = self.err_master.write_all(bytes);
        }
    }

    fn set_echo(&mut self, on: bool) {
        match on {
            true => {
                if !self.quiet.as_ref().is_some_and(|quiet| changed(&self.slave, quiet)) {
                    set_echo(&self.slave, true);
                }
            }
            false => self.quiet = set_echo(&self.slave, false),
        }
    }

    fn flush_input(&mut self) {
        unsafe { libc::tcflush(self.slave.as_raw_fd(), libc::TCIFLUSH) };
    }

    fn resize(&mut self, rows: u16, cols: u16) {
        let size = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
        unsafe {
            libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &size);
            libc::ioctl(self.err_master.as_raw_fd(), libc::TIOCSWINSZ, &size);
        }
    }

    fn signal_foreground(&mut self, signal: i32) -> bool {
        // asked of the master: the slave is not this process's controlling terminal
        let mut group: libc::pid_t = 0;
        if unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCGPGRP, &mut group) } != 0 || group <= 1 || group == self.shell {
            return false;
        }
        unsafe { libc::kill(-group, signal) == 0 }
    }
}

fn changed(slave: &OwnedFd, was: &libc::termios) -> bool {
    let mut now: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut now) } != 0 {
        return false;
    }
    (now.c_iflag, now.c_oflag, now.c_cflag, now.c_lflag, now.c_cc) != (was.c_iflag, was.c_oflag, was.c_cflag, was.c_lflag, was.c_cc)
}

fn set_echo(slave: &OwnedFd, on: bool) -> Option<libc::termios> {
    let mut modes: libc::termios = unsafe { std::mem::zeroed() };
    unsafe {
        if libc::tcgetattr(slave.as_raw_fd(), &mut modes) != 0 {
            return None;
        }
        match on {
            true => modes.c_lflag |= libc::ECHO,
            false => modes.c_lflag &= !libc::ECHO,
        }
        libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &modes);
    }
    Some(modes)
}

/// what the process hears
enum Heard {
    Up(String),
    UpEnded,
    Output(Vec<u8>),
    OutputEnded,
    /// what the commands' stderr terminal wrote
    ErrOutput(Vec<u8>),
    ErrEnded,
    Exited(i64),
}

fn status_of(status: std::process::ExitStatus) -> i64 {
    use std::os::unix::process::ExitStatusExt;
    status.code().map(i64::from).or_else(|| status.signal().map(|s| 128 + i64::from(s))).unwrap_or(1)
}

/// start the shell on the terminal: its pid, and what it hears
fn start(args: &Args, policy: &SessionPolicy, cwd: &str) -> Result<(i32, Pty, Receiver<Heard>, Sender<Heard>), String> {
    let failed = |what: &str, e: std::io::Error| format!("error: {what}: {e}");
    let (master, slave, tty) = open_pty(args.rows, args.cols).map_err(|e| failed("no pseudo-terminal", e))?;
    // the prompt doesn't echo: the session shows each command itself
    let quiet = set_echo(&slave, false);
    // the commands' stderr has a terminal of its own: the shell's fd ERR_FD, above the fds it keeps
    let (err_master, err_low, err_tty) = open_pty(args.rows, args.cols).map_err(|e| failed("no pseudo-terminal", e))?;
    let err_slave = unsafe { libc::fcntl(err_low.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    if err_slave < 0 {
        return Err(failed("no terminal", std::io::Error::last_os_error()));
    }
    let err_slave = unsafe { OwnedFd::from_raw_fd(err_slave) };
    drop(err_low);
    let (reader, writer) = std::io::pipe().map_err(|e| failed("no command pipe", e))?;
    let (init, flags) = session::integration_for(&policy.shell);
    let mut argv = vec![policy.shell.clone()];
    argv.extend(flags.iter().map(|f| f.to_string()));
    if !args.unsandboxed {
        argv = sandbox_argv(&shell_profile(policy, &[&tty, &err_tty])?, argv);
    }
    let stdio = || slave.try_clone().map(Stdio::from);
    let mut command = Command::new(&argv[0]);
    command.args(&argv[1..]).env_clear().envs(shell_env(policy, !args.unsandboxed)).current_dir(cwd)
        .stdin(stdio().map_err(|e| failed("no terminal", e))?)
        .stdout(stdio().map_err(|e| failed("no terminal", e))?)
        .stderr(stdio().map_err(|e| failed("no terminal", e))?);
    let pipe = reader.as_raw_fd();
    let err_fd = err_slave.as_raw_fd();
    unsafe {
        command.pre_exec(move || {
            // a session of its own, the terminal its controlling one
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if pipe == COMMAND_FD {
                libc::fcntl(COMMAND_FD, libc::F_SETFD, 0);
            }
            let moved = pipe != COMMAND_FD && libc::dup2(pipe, COMMAND_FD) < 0;
            if moved || libc::dup2(err_fd, session::ERR_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|e| failed(&format!("cannot start {}", argv[0]), e))?;
    drop(command);
    drop(reader);
    let pid = child.id() as i32;
    let (heard, hearing) = mpsc::channel();
    // the commands' fields, in order: the integration first
    let (records, queued) = mpsc::channel::<Vec<u8>>();
    let mut writer = writer;
    std::thread::spawn(move || {
        for record in queued {
            if writer.write_all(&record).is_err() {
                return;
            }
        }
    });
    let _ = records.send([init.as_bytes(), b"\0"].concat());
    let output = File::from(master.try_clone().map_err(|e| failed("no terminal", e))?);
    let tell = heard.clone();
    std::thread::spawn(move || {
        let mut output = output;
        let mut buf = [0u8; 16384];
        loop {
            match output.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tell.send(Heard::Output(buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
            }
        }
        let _ = tell.send(Heard::OutputEnded);
    });
    let err_output = File::from(err_master.try_clone().map_err(|e| failed("no terminal", e))?);
    let tell = heard.clone();
    std::thread::spawn(move || {
        let mut output = err_output;
        let mut buf = [0u8; 16384];
        loop {
            match output.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tell.send(Heard::ErrOutput(buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
            }
        }
        let _ = tell.send(Heard::ErrEnded);
    });
    let tell = heard.clone();
    std::thread::spawn(move || {
        let status = child.wait().map(status_of).unwrap_or(1);
        let _ = tell.send(Heard::Exited(status));
    });
    let mut pty = Pty { master: File::from(master), slave, err_master: File::from(err_master), err_slave, records, shell: pid, quiet };
    session::Terminal::write(&mut pty, session::BOOT_LINE);
    Ok((pid, pty, hearing, heard))
}

/// hang the shell up: SIGHUP, then its group killed if it outlasts the grace
fn hang_up(pid: i32, hearing: &Receiver<Heard>) {
    unsafe { libc::kill(pid, libc::SIGHUP) };
    let deadline = Instant::now() + HANGUP_GRACE;
    loop {
        match hearing.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Heard::Exited(_)) => break,
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    unsafe { libc::kill(-pid, libc::SIGKILL) };
}

pub fn main(argv: &[String]) -> i32 {
    crate::logging::worker("shell", argv, || run_shell(argv))
}

fn run_shell(argv: &[String]) -> i32 {
    let fail = |message: String| -> i32 {
        microprotocol_log::critical!(target: "shell", "cannot start: {message}");
        2
    };
    let args = match parse_args(argv) {
        Ok(args) => args,
        Err(e) => return fail(e),
    };
    let root = tpu::freeze_microspace(Some(&args.microspace));
    let policy = match policy(&args, &root) {
        Ok(policy) => policy,
        Err(e) => return fail(e),
    };
    let cwd = match Path::new(&args.cwd).is_dir() {
        true => args.cwd.clone(),
        false => {
            tracing::warn!(target: "shell", "{} is no folder: starting at the microspace root", args.cwd);
            root.clone()
        }
    };
    let (pid, pty, hearing, heard) = match start(&args, &policy, &cwd) {
        Ok(started) => started,
        Err(e) => return fail(e),
    };
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if heard.send(Heard::Up(line)).is_err() {
                return;
            }
        }
        let _ = heard.send(Heard::UpEnded);
    });
    let mut shell = Shell::new(std::io::stdout().lock(), pty, &cwd).with_stderr();
    run(&mut shell, &hearing, pid)
}

/// the loop: frames up to the session, the terminal's bytes down, until the
/// input ends (the shell hung up) or the shell does (`shell-exited`)
fn run<W: Write, T: session::Terminal>(shell: &mut Shell<W, T>, hearing: &Receiver<Heard>, pid: i32) -> i32 {
    // when a ^C not obeyed is escalated next
    let mut escalate_at: Option<Instant> = None;
    loop {
        if shell.take_interrupted() && escalate_at.is_none() {
            escalate_at = Some(Instant::now() + ESCALATE_AFTER);
        }
        if !shell.running() {
            escalate_at = None;
        }
        if escalate_at.is_some_and(|at| at <= Instant::now()) {
            escalate_at = match shell.escalate() {
                Ok(true) => Some(Instant::now() + ESCALATE_AFTER),
                Ok(false) => None,
                Err(_) => {
                    hang_up(pid, hearing);
                    return 1;
                }
            };
        }
        let wait = match (shell.waiting(), escalate_at) {
            (true, Some(at)) => Some(ERR_GRACE.min(at.saturating_duration_since(Instant::now()))),
            (true, None) => Some(ERR_GRACE),
            (false, Some(at)) => Some(at.saturating_duration_since(Instant::now())),
            (false, None) => None,
        };
        let heard = match wait {
            Some(wait) => match hearing.recv_timeout(wait) {
                Ok(heard) => heard,
                Err(RecvTimeoutError::Disconnected) => return 1,
                Err(_) if !shell.waiting() => continue,
                Err(_) if escalate_at.is_some_and(|at| at <= Instant::now()) => continue,
                Err(_) => {
                    // its stderr's end didn't come: go on without it
                    if shell.stop_waiting().is_err() {
                        hang_up(pid, hearing);
                        return 1;
                    }
                    continue;
                }
            },
            None => match hearing.recv() {
                Ok(heard) => heard,
                Err(_) => return 1,
            },
        };
        let done = match heard {
            Heard::Up(line) => shell.input(&line),
            Heard::Output(bytes) => shell.output(&bytes),
            Heard::ErrOutput(bytes) => shell.output_err(&bytes),
            Heard::OutputEnded => Ok(()),
            // the second terminal is closed: its end can no longer come
            Heard::ErrEnded => shell.stop_waiting(),
            Heard::UpEnded => {
                hang_up(pid, hearing);
                return 0;
            }
            Heard::Exited(status) => {
                // what it wrote last, then its end
                let deadline = Instant::now() + DRAIN;
                loop {
                    match hearing.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                        Ok(Heard::Output(bytes)) => {
                            let _ = shell.output(&bytes);
                        }
                        Ok(Heard::ErrOutput(bytes)) => {
                            let _ = shell.output_err(&bytes);
                        }
                        Ok(Heard::OutputEnded) | Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => break,
                        Ok(_) => {}
                    }
                }
                unsafe { libc::kill(-pid, libc::SIGHUP) };
                return match shell.exited(status) {
                    Ok(()) => 0,
                    Err(_) => 1,
                };
            }
        };
        if done.is_err() {
            // the harness went away mid-frame
            hang_up(pid, hearing);
            return 1;
        }
    }
}

#[cfg(test)]
mod tests;
