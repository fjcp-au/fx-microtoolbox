# fx-microtoolbox technical design

The toolbox's place in the harness, its wire and the sandbox semantics it
enforces are designed in the fx-microharness repo (`docs/technical-design.md`,
"Trust domains" and "The tool runner protocol" --- that doc's toolbox section
is this crate's design source). This doc covers what is specific to this
crate.

**Data (fresh install, not migrations).** The toolbox keeps no data of its own, so it has no startup refusal; its `--check-data`, which the installer runs before it switches to a program, prints nothing and exits 0 (arch's `docs/fresh-install-design.md`):

- it reads the harness's config (`config.toml` of the four tiers) only through fx-microprotocol's loader, which accepts the current format alone and says why when it refuses a file; that data is the harness's, listed by its `--check-data`
- the only files it writes of its own are its log files, which the toolbox never reads back (see "Logging")
- it has no migration, old-path fallback or old-name alias: the viewer, editor and shell flags are the current ones only
  - the one exception is the old `sandbox-failures.log`, moved once into the log folder (see "Logging")


## The doors

`main` (main.rs) dispatches on the first argument; every door ends in a
process exit code, never a panic past a reply. Its doors:

- **the runner** (no flags, or any of `--rules/--env/--shell/--microspace/--python/--proxy-port/--open-proxy-port`, and a file session's `--file/--file-made`):
  one request on stdin (`runner::main`), one response on stdout, exit 0
  after a response (even a `{"ok": false, ...}` runner-level failure) and
  exit 1 for a failure so early no response was possible (bad JSON, unknown
  policy parameter). A cancelled call (`tp::install_abort_handler` on
  SIGTERM) exits `128 + SIGTERM`, killing the child's own process group on
  the way --- a child backgrounded into its own session is still reaped.
- **`--builtin NAME --json`** --- one built-in file/web tool as the runner's
  child: one request object on stdin, one reply on stdout, exit 0 even when
  the reply is an error (the error is the reply). It has no other form.
- **`--serve`** --- the long-lived toolbox (below).
- **`--features`** --- the features this build has, one per line, exit 0 (`session::FEATURES`, whose doc comment says what each one is for)
  - The harness runs it before it starts a session, and refuses to start a toolbox that lacks a feature a rule it holds needs.
  - An older toolbox fails the flag, which reads as none.
  - It would then read a pattern rule as its `path` alone, a wider rule than the one written, and a `/**/` path as a literal that exists nowhere, a deny that matches nothing.
- **`--open-file-viewer PATH --microspace ROOT`** --- the viewer process (below):
  one file read for a human's viewer, in a sandbox of its own.
- **`--open-file-editor PATH --microspace ROOT`** --- the editor process
  (below): one file's text held for a human's editor, in a sandbox of its own.
- **`--shell --microspace ROOT [--cwd DIR] [--rows R] [--cols C] [--unsandboxed]`**
  --- the shell process (below): one shell of a folder session's terminal, a
  bash on a pseudo-terminal for the process's life. `--shell` is the runner's
  policy parameter too, followed by the shell's path; `shell::wanted` takes
  this door only when no path follows it.
- **`--profile`** --- print the seatbelt profile the spawn parameters compile
  to (diagnostic; the same function the runner uses).


## The runner (runner.rs)

`parse_request` validates the envelope: `protocol` must be 1 or 2 (`true` and
`1.0` count as 1, `2.0` as 2), `stream` a boolean and only under 2, `tool` a non-empty string, `args` an object (a falsy
value means none), `sandboxed` defaulting to true, `cwd` (the conversation's working
directory, in `microprotocol_util::workdir`'s form) defaulting to `.` --- read
strictly: a value that is not a string, or that is absolute or climbs above
the root, is a runner-level `ValueError`, never quietly the root. `dispatch`
then:

1. **built-ins** (`read-file`, `write-file`, `edit-file`, `fetch-url`,
   `web-search`, `read-binary`, and, in a file session only, the file
   primitives `file-create`, `file-duplicate`, `file-rename`, `file-list`, `file-search`): always a child --- re-spawned as
   `fx-microtoolbox --builtin NAME --json` with the request object on stdin
   (web-search's injected api key would be `ps`-visible on a command line),
   so the tool runs inside the seatbelt like everything else. read-file takes
   the harness's optional `force` and ignores it (its `lines`, `pattern`, `context` and `rev` are described under "read-file: ranges, patterns and revisions"): the harness
   stubs an unchanged re-read, the toolbox always returns the text. A `path`
   argument first has its leading root expanded (`$(macrospace)/docs/x.md`),
   and is then, still relative, anchored at the request's `cwd` (below).
   - **The read record** (`reads.rs`): `--serve` notes each file a `read-file` (no `rev`), `write-file` or `edit-file` of this session handled without error, by its canonical path (`..` and symlinks resolved); a `rev` read counts only when `rev` is a non-empty string.
   - A sha error (`sha mismatch`, or `requires expected_sha`) on a file not in the record gets a note: this session has no record of reading it, so read it first and never make up a sha.
   - **A direct read** (`direct_output`, see below) makes the card in the child: `read-file` builds a `show` object from the file as it is (`format` markdown for a `.md` file, else text; `base` for links in markdown), cut at 32 KiB at a character boundary.
   - The runner passes `"direct": true` in the child request, and `show` comes back beside `result`.
   - A `pattern` or `rev` read, a binary file or an error has no card.
   - The record lives in the `Server`, as the built-ins are one-shot children with no memory; a toolbox restart forgets it, and the note says so.
   - A compaction does not restart the toolbox, so a conversation that has forgotten a read gets no note.
2. **curated scripts** (`run-safe-script`, `run-unsafe-script`, `run-reported-script`, and every
   script tool's own name): resolved through the three-tier manifest (the
   built-ins' `OWN_TOOL_NAMES`, then `$(user-config)/`, then the
   microspace's, a collision refusing to start), executed under
   `python3 -I -c <SCRIPT_RUNNER> <script>` with the front matter's
   published arguments as `--name value` flags (below). Before the spawn,
   `session::run_script` checks the call against the front matter
   (`microprotocol_sandbox::scripts::script_call_error`, the harness's own check): only the
   published and injected arguments, and stdin only when the script declares
   `stdin:` (a JSON `null` is no stdin). A refused call is the error result
   and spawns nothing: the harness checks it too, but the toolbox, looking
   the script up again, is the boundary.

A curated script's credentials (its front matter's `injected:`) never travel as arguments:

- the harness resolves them and sends them in the request's own `injected` field (`microprotocol_sandbox::scripts::INJECTED_FIELD`), an object of strings beside `name`, `arguments` and `stdin`; `script_call_error` refuses a credential passed as an ordinary argument
- `injected_call_error` refuses, before anything spawns, a key the script does not declare, a value that is not a string, and a declared credential the request leaves out (its source did not resolve); its messages name keys and sources, never values
- a script that declares `injected:` gets them as its stdin's first line --- one compact JSON object in declaration order, then `\n`, then its own stdin unchanged (`injected_stdin`) --- on every call, even with no stdin of its own
- a script that declares none refuses a request carrying the field at all (even `{}`; `null` is no field), and gets its own stdin exactly as before
- so no value reaches the child's argv or environment, the sandbox-failure log (it names the script and its flags) or the result text; tests pass a sentinel and look for it everywhere but the child's stdin
- a built-in tool with credentials (web-search) reads them from its request object instead (below)
- control protocol 6 says the toolbox takes the field: a harness gates on it
3. **run-shell**: the configured shell, hermetic (below), started in the
   request's `cwd`; its reply reports where the shell finished (below).

A curated `.py` script runs in isolated mode (`-I`: no `PYTHON*` variables, no user site-packages, neither the working directory nor the script's directory on `sys.path`), through `session::SCRIPT_RUNNER`, a small `-c` program that adds exactly one thing back --- the script's own directory, so helpers curated beside it (`_git.py`) import:

- the script's path arrives as `argv[1]`, never interpolated into code
- its directory is resolved (symlinks followed, as Python's own script directory is) and **appended** to `sys.path`, never inserted first: the stdlib and site-packages always win, so a planted `json.py` beside a script cannot shadow `json`; only names found nowhere else resolve there
- `runpy.run_path(script, run_name="__main__")` runs it: `__file__` is the path, `sys.argv` is `[path, flags...]` as before, and `if __name__ == "__main__"` holds
- a traceback gains runpy's frames above the script's own; the exit status is unchanged
- what this relies on: the sandbox must deny the model writes to every curated script directory (below)

run-shell's reply carries the shell's final directory beside `result`, so
the harness can keep the conversation's working directory:

| Reply key     | When                                                                                 |
| ------------- | ------------------------------------------------------------------------------------ |
| `cwd`         | the shell finished inside the microspace: the working directory, in `workdir`'s form |
| `cwd_outside` | it finished outside: the absolute directory (`pwd -P`), for the harness to refuse    |
| (neither)     | not known: a timeout, an `exec`, a script that replaced the EXIT trap                |

A built-in tool's `path` (any built-in with a `path` parameter), and a file primitive's `to`, is placed by the runner, before the child is spawned (`place_path`).

**First, its leading root is expanded:** config v2's long forms (fx-agents-arch's `docs/config-v2-design.md`), with fx-microprotocol's `roots::expand_leading_root`:

- `$(name)/...` for every root of the suite (`$(macrospace)`, `$(macrospace-config)`, `$(microspace)`, `$(microspace-config)`, `$(tmp)`, `$(user-config)` and the rest), and the short `$/` and `~/`; a bare root (`$(tmp)`, `$`, `~`) is the folder itself; `$(tmp)` is the agent's own tmp folder when the harness sets `MICA_AGENT_TMP` (a full path; the old name `MICA_CONVERSATION_TMP` is the fallback) in the toolbox's environment, which `call_roots` reads through `Roots::from_env`, and the microspace's `tmp/` when it is unset or empty; `$(microspace-tmp)` is always the microspace's `tmp/` (or `MICA_MICROSPACE_TMP` when set), and `$(microagent-config)` is the agent's own package, from `MICA_MICROAGENT_CONFIG` (microprotocol 7.0.0)
- the roots are this process's environment (the home folder, the XDG bases) against the policy's microspace (`runner::call_roots`)
- an unknown name, a retired `$$/` or `~$$/`, or a root with no value here (`$(macrospace)` when the microspace is in no macrospace) is the call's error result, naming the path and why; nothing is spawned. It never refuses the session
- any other path is as written: a `$` that starts no root (`costs-$5.txt`) is part of a name
- done in the runner, which is not sandboxed: finding the macrospace looks for `.macrospace/` in the folders above the microspace, which the child's rules need not let it read

**Then, still relative, it is anchored at the working directory:**

- the child sees only the absolute path, so the path the sandbox judges is
  the one opened, and the receipts and errors name where it went
- at the root (`.`) a relative path is left for the child, which starts there
- a path that climbs out of the working directory (`../x`) is not refused
  for climbing: the sandbox rules judge it, as they judge any path
- a working directory that no longer exists gets no fallback: the tool's own
  error names the absolute path it looked at

Curated scripts still run at the microspace root, with their arguments as given: neither expanded nor anchored.

A built-in is called by its own tool name only: through `run-safe-script`, `run-unsafe-script` or `run-reported-script` it is refused, pointing at its own tool (`session::run_script`), since a built-in takes its request object on stdin, never flags.

`read-binary` copies into the transfer directory by the harness's own rule: the `MICA_TRANSFER_DIR` row of `[toolbox.env]` when the config sets one, else `$MICA_MICROSPACE_DOTDIR/transfer/` (the harness, and the runner given `--microspace`, always pin the dotdir). With neither set it copies nothing and says so.

A script tool's reply may name **attachments** --- files it left in the
transfer directory. Names only travel the wire; each is validated against
`[A-Za-z0-9._-]+` (no separators, no traversal, never the directory itself)
at the protocol boundary, and the harness resolves each name against the
transfer directory and promotes the file into the conversation's store.

**Live output (runner protocol 2, `stream.rs`).** A request on protocol 2 with `"stream": true` gets run-shell's or a curated script's output as it arrives, for display only (fx-microprotocol's `docs/tool-output.md`; fx-microharness's `docs/streaming-output-design.md` is the design):

```
{"type": "output", "stream": "stdout", "text": "   Compiling foo\n"}
{"type": "output", "stream": "stderr", "text": "warning: ...\n", "dropped": 8192}
{"ok": true, "result": "..."}            the reply: last, the same bytes as without stream
```

- the spawn's sink (`microprotocol_util::spawn_child_with_sink`) feeds a forwarder thread: it coalesces, and flushes at most every 100 ms, or as soon as 8 KiB wait; the first output after a quiet spell goes at once
- a flush writes what waits in arrival order, one frame per run of one stream, at most 8 KiB of text each; a frame never ends inside a UTF-8 character (the rest waits for the next chunk; invalid bytes decode lossily)
- a writer thread puts the frames on stdout through a bounded queue: a frame that finds it full is dropped, and its bytes ride on the next frame of its stream as `dropped`; nothing blocks the child's pipes
- the reply waits for the last frames (up to 2 s after the child is done), and no frame follows it
- run-shell's final-directory report is cut out of the live stderr too (`MarkerFilter`), as `take_report` cuts it out of the result
- the built-in tools never stream: their stdout is their reply; `stream` under protocol 1 is a runner-level `ValueError`

Captures are bounded (`microprotocol_util::MAX_CAPTURE_BYTES` per stream, drained
past the cap so a flooding child cannot block) and the tool result is
truncated to the model's budget (`MAX_TOOL_RESULT_CHARS`). Filesystem
denials surface as EPERM and read "denied by the sandbox" --- the runner has
no policy knowledge, so it cannot name the offending rule. A failed sandboxed
call whose stderr reads as a kernel denial is logged as a debug line in the runner and noted for the reply's
`sandbox_denials`; the serve process logs each as a warning (see "Logging").

**Reported scripts (report.rs).** A reported script is one curated in a tier of its own, `reported-scripts/` (fx-microprotocol 4.6.0's `docs/reported-scripts.md`; the design is fx-agents-arch's `docs/reported-scripts-design.md`), apart from `safe-scripts/` and `unsafe-scripts/`. Its runs are in the audit trail for the human to see: after every run `run_named_script` writes one `script-run` entry to the audit log (below). It no longer writes the run log, `$(user-state)/reports/runs.jsonl`: the Reports views are gone from the apps, and the audit trail replaced them (the design is fx-agents-arch's `docs/audit-trail-design.md`, "What is removed"). A `runs.jsonl` an older build left behind is not touched or read here.

- the tier is the directory: `reported-scripts/` and `reported-scripts.local/` (which replaces a same-named script of its level), at the global and the microspace level, and no shipped tier. `scripts::script_dirs_for("run-reported-script")` finds the shared directories, and microprotocol's `load_scripts` (since 4.7.0) reads each one's `.local` sibling too, for all three runners; the shared script a `.local` one replaces is not loaded at all, so its warnings don't show; a name in two tier directories of one level is the collision error it always was
- a reported script runs on the host, with no approval prompt and no `-unsandboxed` twin: the harness offers each as a tool under its own name, built from its front matter as a safe script's is, and sends it to the toolbox as `run-reported-script` with the script's name. `run_named_script` forces `sandboxed` off for that tool, whatever the request says. The fallback primitive `run-reported-script` runs one by name, beside `run-safe-script` and `run-unsafe-script`
- only a reported run is audited (`report::is_reported`, from `scripts::run_tier_for(tool)`): the entry's tier is `reported` and `sandboxed` is false. A safe or an unsafe script's run has its `tool-call` entry alone, whatever its front matter says
- the front-matter `report:` key is retired and ignored: `runner::report_key_warning` gives `scripts::report_deprecation(path)` the first time this process runs a script that still has the key (once for each script, by path), the toolbox prints it to stderr, and the script runs as its tier says
- the entry carries the script's name, the published arguments (each value capped by `reports::arguments_of`), the microspace root, the agent (`MICA_AGENT`, else the old `MICA_CONVERSATION`; absent when neither is set, an empty value counts as unset; the field is still named `conversation`), the exit code, an error and the duration
- `session::run_script_outcome` (which `run_script` wraps) returns how the run ended beside its result: the exit code for a normal exit; none, with an error, for a refused call, a spawn that failed, a timeout, an abort or a death by signal
- **the audit entry** (`report::audit_logged`, fx-microprotocol 5.19.0): after every reported run a `script-run` entry goes to the audit log (`microprotocol_util::audit::append_to`, the same as `append`): the run's fields (`script`, `sha`, `helpers_sha`, `tier`, `sandboxed`, `arguments`, `exit_code`, `error`, `duration_ms`, `clock`, `notify`) and `call_id`, the id of the call that ran it (left out when none is known). It has no `run_id` (optional since fx-microprotocol 5.19.0): there is no run log for it to name, and a view joins the entry to its `tool-call` by `call_id`. `at` is the run's end, and `microspace` and `conversation` are the entry's own, so they are not repeated in the fields. The entry has no `agent` (the address, `arch/designer-3`): the environment carries the conversation's id alone. A failed write never fails the run: it is logged to stderr (`could not append the audit entry of ...`) and the result goes back as usual. In a unit test no folder is set unless the test sets one (`report::tests::audit_at`), so no test touches the real log. **`duration_ms`** is wall time, sleep included (`runner` times it with `wall_instant::WallInstant`, `CLOCK_MONOTONIC`), and **`clock`** is always `"wall"` to say so: an entry without it leaves sleep out (191031). **`sha`** (fx-microprotocol 6.9.0) is the sha256, in hex, of the script file, read just before the run (`report::sha_of_file`): evidence of the file as it was then, not a guarantee against a swap between the read and the spawn (the curated directories are not writable from the sandbox); left out when the file cannot be read. **`helpers_sha`** (fx-microprotocol 6.14.0) is the sha256 of the script's `_`-prefixed `.py` helpers, those in the folder of the script file that runs (so the `.local` folder for a `.local` script; for a script file that is a symlink, the folder of the file it points to, as the run follows it); it is taken just before the run, with `sha` (`report::helpers_sha_of`, which calls `microprotocol_util::audit::helpers_sha`, the one definition of the bytes hashed), and left out when the script has no helper or one cannot be read. maha's keeper tells the human when a script's `sha` or `helpers_sha` is new. **`notify: true`** in a reported script's front matter (`TrustedScript::notify`) is written into the entry as `notify` (only when true; 6.14.0), so maha can push every run of it, without a banner; the toolbox ends that script's result with a line saying the human is notified of each run (`report::NOTIFY_NOTE`), as it builds no tool descriptions (the harness does, from the same front matter)

**A reply's `sandbox_denials`** (fx-microprotocol 6.9.0, docs/audit-log.md "The `sandbox` entries"): when a sandboxed run failed and its stderr read as a kernel denial (`session::denial_lines`: exactly the case that adds the EPERM hint), the runner's reply carries the lines as `sandbox_denials`, a list of strings in the order found (`runner::with_denials`; at most `DENIALS_MAX` lines of `DENIAL_LINE_MAX` characters), beside whatever else it carries; a reply with none has no key. The lines are noted per call (`session::note_denials`, `take_denials`: a per-thread list, as the runner is one call per process) in `session::finalize` (run-shell and the curated scripts) and `runner::script_response` (the built-in tools). The harness writes one `sandbox` `denied` entry per line; the toolbox writes none itself, only a warning line each (target `sandbox`)
- **the `call_id`** is the core's id for the call (miha's `mica/callId`, else Claude's `claudecode/toolUseId`, from the `tools/call`'s `_meta`; the one miha's `tool-call` entry of the same call carries, so a view joins them). `serve` keeps it with the call's `Pending` entry; when an `exec` names its `call`, the runner it spawns gets it as the argument `--call-id` (`runner::flags()`, read by `report::call_id()`; no argument when the exec names no call, or the call has none), and `run_named_script` passes it to `report::after_run`. No wire changes: it is the `call` field an exec already has. A one-shot runner with no session has none (`tests/serve.rs`, `an_execs_runner_is_told_the_id_of_the_call_it_serves`)
- a run that fails to start, times out or is aborted is audited too, with no exit code and an error, as does a call its front matter refuses; a call that names no such script is not a run
- the model never sees the entry
- the tests point the audit folder at a temp path through a per-thread seam (`report::tests::audit_at`)


## The sandbox authority (session.rs)

`SessionPolicy` is the harness's frozen chain, as spawn parameters ---
`--rules` (the JSON rules), `--env` (the merged `[toolbox.env]`, already
expanded), `--shell`, `--microspace`, `--python` (the interpreter for
curated scripts), and the session proxy's `--proxy-port` /
`--open-proxy-port` when it runs one. Nothing is re-read from disk: the
microspace config is model-writable, and policy must not change under a
running session.

`seatbelt_profile` compiles the chain into the seatbelt profile: the
template asset (`assets/sandbox.sb`, `include_str!`) with its placeholders
filled --- `{{RULES}}` (one S-expression per rule, deny/allow per action,
subpath or literal per path shape), `{{TOOLBOX_EXE}}` (the toolbox's own
absolute path, allow-read and map-executable: admitted as plumbing, ahead of
the chain --- a runner outside the allowlist could not even launch its
children), and the two standing fences after the rules, which win by
seatbelt's last-match-wins: the Chrome broker's folder (`{{CHROME_DIR}}`,
`{{CHROME_SOCKET}}`), the audit log's (`{{AUDIT_DIR}}`) and FXMacroscope's audit anchor's (`{{ANCHOR_DIR}}`), both below.
Enforcement lives entirely in the kernel: no in-process policy
check on any execution path.


### How the chain's order survives the seatbelt's ranking

The chain is first-match-wins; the seatbelt is last-match-wins, so `compile_sandbox_rules` emits the chain in reverse. That alone is not enough for wildcards:

- **the seatbelt ranks a path-filtered rule above an unfiltered one**, wherever each stands; last-match-wins holds only among rules of the same kind. A file wildcard (`op = "*"`, or a files op whose `path` is `*` or absent) compiles with no filter, so emitted last it still lost to every path rule emitted before it: an `allow files-read *` in `$(user-config)/microspace.local.toml` lost to the global `deny /Users/` it comes ahead of (miha, 2026-11-11; confirmed on the real seatbelt, 2026-11-12)
- **so the compiler drops the rules a wildcard shadows**: any rule after a file verb's first wildcard in the chain, for that verb, is one first-match-wins never reaches. It is still checked (an unresolved or unsafe path is still refused), and never emitted; an `op = "*"` rule after it keeps its network part. What is left above the wildcard all comes after it in the profile, and outranks it, as the chain says
- **the wildcard stays unfiltered**, not `(subpath "/")`: filtered, a wildcard deny would also outrank `system.sb`'s own filtered allows (dyld's libraries, `/dev/null`), and every process under it would abort at launch; unfiltered, a closing catch-all deny stays harmless, as `(deny default)` already says the same
- path rules among themselves are plain last-match-wins whatever their shape (a `literal` and a `subpath` rank alike), so the reverse emission orders them as the chain does
- the template's own plumbing is unaffected: its filtered allows and denies still outrank an unfiltered wildcard from the chain, as before
- `session::tests::outside_a_wildcard_decides_where_it_stands_in_the_chain` checks the ranking and the fix under the kernel; `the_rules_a_wildcard_shadows_are_dropped_per_file_verb` checks the compiled rules


### A rule's `pattern`

A `files-read`, `files-write` or `files-*` **deny** may carry a `pattern` (microprotocol 6.11.0; the portable subset from 6.12.0), with or without a `path`; the parser and the compiler refuse it on an allow or on any other op:

- **what it is:** a regex the path the kernel sees must match (symlinks followed, the resolved absolute path), unanchored unless the pattern says `^` or `$`; with a `path`, the rule applies only at or below that path (a folder rule) or to that file
- **how it compiles:** one seatbelt rule per file verb, `(deny file-write* (regex #"..."))`; with a `path`, `(require-all (subpath "BASE") (regex #"..."))` for a folder rule or `(require-all (literal "BASE") ...)` for a file rule, `BASE` being the rule's `resolved` as for any path rule
- **the pattern goes in as written:** `#"..."` is a raw string, so `\.` stays `\.`; a doubled backslash (`\\.`) would mean a literal backslash and the deny would silently never fire (found under the kernel, 2026-11-27: the first version doubled them). A pattern with a `"` or a control character is refused by `pattern_error` before it can end the string; a pattern the `regex` crate cannot compile is refused too, since a seatbelt regex that does not compile fails the whole profile
- **the portable subset** (microprotocol 6.12.0, `pattern_error`; no unescaped brace since 6.14.0): the forms both seatbelt's engine and the `regex` crate read alike, so a pattern means the same in the kernel and in the viewer's and editor's messages. ASCII only; a backslash only before `.` `\` `/` `( ) [ ] { }` `*` `+` `?` `|` `^` `$`; no `(?`; no stacked quantifiers; no empty alternative or group; in a bracket expression no backslash, no `[` (so no `[[:alpha:]]`), and no `&&`, `--` or `~~`. Anything else is refused when the rule is parsed, before it reaches a profile. `--features` still prints `rule-pattern`. **No unescaped brace (found under the kernel, 2026-11-27; refused by the subset since 6.14.0):** seatbelt reads an unescaped `{2}` as literal text, not a count, while the `regex` crate counts, so the same pattern would deny different paths. `\{` and `\}` are literal in both, as is a brace inside a bracket expression (`[{}]`). `pattern_error` refuses an unescaped `{` or `}` ("an unescaped `{`"), and `session::pattern_refusal` passes its message on, named by the rule; toolbox 1.131.0 had a check of its own for it (`unescaped_brace`), dropped at the 6.14.0 pin. The test `an_unescaped_brace_is_refused_...` covers it. **Bytes and characters:** the kernel's `.` and `[^a]` match one byte, the `regex` crate one character, so on a non-ASCII path (`é`) they disagree; a pattern that must hold for such names should not rely on them. Each operator has its own case in `PORTABLE_FORMS`, checked under the kernel by the outside test, so a form the kernel reads differently fails by name
- **order:** the rule is path-filtered, so it ranks as the path rules do, and the chain's reverse emission orders it among them; it is not a wildcard, so it shadows nothing after it, and a wildcard ahead of it shadows it like any later rule
- **the viewer's and editor's refusal messages** match a pattern with the `regex` crate (`viewer/read.rs`, `pattern_matches`), which is not seatbelt's engine: the match is advisory, and a pattern it cannot compile matches nothing there; the kernel decides
- **the use:** the built-in rules (below) deny writes at or under any `.agent` with two of these patterns; they are microprotocol's, not this repo's
- **tests:** `session::tests` (`test_compile_pattern_deny_*`, `test_compile_a_pattern_rule_is_no_wildcard_*`, `test_compile_refuses_a_pattern_*`), the viewer's `deciding_rule` cases, and `outside_a_pattern_deny_refuses_the_paths_its_regex_matches_under_the_kernel`, which checks the escaping and the ranking under the kernel; `session::tests` also holds one example of each allowed form (`PORTABLE_FORMS`: `each_form_of_the_portable_subset_is_accepted_and_goes_into_the_profile_as_written`, `what_the_portable_subset_leaves_out_is_refused`, and `outside_each_form_of_the_portable_subset_denies_what_it_matches_under_the_kernel`, which has each form deny a name it matches and spare one it does not); `toolbox_protocol::features_lists_one_per_line_and_exits_zero` checks the flag


### The built-in rules

The built-in rules are the sandbox rules microprotocol writes in code (`toolbox_config::builtin_rules`, named `fixed_head_rules` before 7.0.0), ahead of the config's rules in every chain. The toolbox only compiles them, as pattern and path rules; it holds no copy of them.

- **what they deny:** writes at or under any `*.agent` (two any-case patterns, `\.agent/` and `\.agent$`), at any depth, with no `tmp/` exception; the old store `.microspace/agents/`; the config folder and the folders above it. Reads follow the normal rules
- **the package suffix:** a sandboxed test that makes packages uses the test suffix (`MICA_TEST_PACKAGE_SUFFIX`, set to `.agent-test` in `.cargo/config.toml`; a debug build reads it, a release build does not), which the patterns do not match
- **tests:** `outside_the_built_in_rules_refuse_every_write_at_or_under_an_agent_package_under_the_kernel` builds the chain from `builtin_rules` and checks, under the kernel, a write at each depth and under `tmp/`, any letter case, a write through a symlink, `x/../`, a hard link made out of a package then written by its outside name (it fails if the kernel allows both steps), and a hard link named inside a package, the making, renaming and deleting of a package, reads that stay open, and look-alike names (`x.agentish`, `x.agent-test`) that stay writable; `outside_the_built_in_rules_still_refuse_the_old_store_and_the_config_folder_under_the_kernel` checks the old store and the config folder
- **not checked here:** the deny on the claude core's own transcripts (`~/.claude*/projects/`) is a config rule, not a built-in one


### A `/**/` path

A rule path of `/**/` then a relative path of plain segments (`/**/.microspace/secrets/`) means that path below any directory (microprotocol 6.20.0, `PATH_ANYWHERE`, `anywhere_tail`; the design is fx-agents-arch's `2026-11-28-every-asset-every-level-design.md`). The parser and `session::anywhere_refusal` hold it to a **deny** of `files-read`, `files-write` or `files-*`, with no `pattern`; `unix-sockets`, `pty` and an allow are refused.

- **nothing is resolved:** `rule_base` returns no base for it, so the profile has no `BASE` and the rule needs no `resolved`; no symlink is followed at start, since the rule names no one path
- **how it compiles:** one seatbelt rule per file verb, `(deny file-read* (regex #"..."))`, from `session::anywhere_regex`: `^/(.*/)?`, then the tail's segments, then the end: `(/|$)` when the tail ends in `/` (the folder, and everything under it), `$` for a file tail
- **case-insensitive:** each ASCII letter is a bracket pair (`[mM]`), because the macOS disk is case-insensitive, and `(?i)` is not in the portable subset of a rule's `pattern`. APFS also folds U+017F (long s) to `s` and U+212A (Kelvin sign) to `k`, the only non-ASCII characters whose simple fold is an ASCII letter, and a bracket pair of bytes cannot hold them, so those two letters are an alternation, `(s|S|ſ)` and `(k|K|K)` (the Kelvin sign as itself). Checked under the kernel for the long s (`.microſpace` reads as `.microspace`)
- **ASCII only, for now:** `anywhere_refusal` refuses a tail with a non-ASCII character (a decomposed name or a case variant of one would get past a regex of bytes); it fails closed, with the same refusal as any malformed path. microprotocol's `anywhere_path_error` is to refuse it too
- **paths that reach it another way:** `x/../.microspace/secrets/key`, `//` and `/./` are denied, since the kernel judges the resolved path (the outside test shows it)
- **escaped:** `.` `\` `( ) [ ] { }` `*` `+` `?` `|` `^` `$` get a backslash, so `{` stays literal, as in a pattern
- **order:** path-filtered, so it ranks as a path rule and the chain's reverse emission orders it; it is not a wildcard, so it shadows nothing after it, and a wildcard ahead of it shadows it
- **what the regex judges:** the path the kernel sees, symlinks followed, so a link to a secret is denied. A hard link under another name is a different path: the deny does not match it. **Accepted limitation:** a hard link to a secret made from outside the sandbox, or before the rule, is read under its other name; no path rule can match it
- **known gap, a renamed parent:** a deny with a multi-segment tail holds only where the agent cannot rename a parent folder. `mv .../.microspace .../.m2`, then reading `.../.m2/secrets/key`, gets around it: the rename is a write to `/x/.microspace`, which the regex does not match. The agent's own microspace is safe (a subpath deny on `$(microspace-config)/` holds); it is open for a nested `.microspace` under a writable folder. A fix would also deny `file-write-unlink` on each proper prefix of the tail, if it keeps creating a `.microspace` working; it is a backlog item
- **tests:** `session::tests` (`test_compile_anywhere_*`, `an_anywhere_*`, `test_compile_refuses_an_anywhere_path_*`, which judge the regex with the `regex` crate), `toolbox_protocol::features_lists_one_per_line_and_exits_zero`, and `outside_an_anywhere_deny_refuses_another_microspaces_secrets_under_the_kernel` (another microspace's secrets, another case, a symlink, a hard link). The macrospace script tier and its clash come from `scripts::script_dirs_for` (`runner::curated_scripts`, microprotocol's own tests); `test_main_mid_session_collision_is_the_calls_error` checks the clash reaches the call


### read-file: ranges, patterns and revisions

`read-file` (microprotocol 6.12.0) takes four more arguments (`builtins/read_file.rs`, `read_ranges.rs`, `git_rev.rs`):

- **`lines`:** ranges of 1-based line numbers, `"2-3, 10, 12-"` (`N`, `N-M`, `N-` to the end); overlapping and adjacent ranges merge, and a gap between two windows shows as a line holding `…`. A range past the end is clipped with a `[note: ...]`; if every range is past the end the result is an error holding the notes. A bad range is `error: cannot read 'x' in lines '...': why --- write ranges as ...`
- **`pattern`, `context`:** the lines a Rust regex matches (per line), each with `context` lines around it (default 3, at most 50; `context` is an integer, else `error: context must be an integer`). A match line is marked `>` in the number column (`>{:>5}\t`; other lines `{:>6}\t`). With `lines` as well, only the matches within those ranges are shown. No match is `no line matches PATTERN` under the header; a regex that does not compile is `error: pattern 'a(' is not a valid regex: ...`
- **`offset` and `limit`:** the harness always sends `offset: 1` and `limit: 500` (`microprotocol::READ_FILE_PAGE`), so those two values count as not given when `lines` or `pattern` is present; any other value with `lines` or `pattern` is `error: offset and limit cannot be combined with lines or pattern ...`
- **the caps:** at most 2000 lines and the 20000-character budget of a page; what is left out is named in a hint (`[showing N lines (at most 2000 lines); the first line left out is K --- call again with lines: "K-"]`, or for a pattern the number of matches left out and the first one's line)
- **`rev`:** the file as of a git revision (a branch, a tag, `HEAD~2`, a commit id), read through `gix` (`git_rev.rs`: no `git` is spawned, the repository is opened isolated so no config or hook of it runs, and the read has a 30 s limit). The header is `PATH @ REV (short7) --- N lines, sha=...`, the sha being the blob's content. `lines`, `pattern` and `context` work on it as on a file. A `rev` that starts with `-` is refused (`error: revision '...' must not start with '-'`; no process takes it for an option, but a model's `--output=x` is no revision). The errors are one line each: not in a git repository, unknown revision, no such file in the revision, a directory
- **the read rule applies to a `rev` too:** the gix read opens no file the kernel could judge, so the sandboxed child asks the kernel about the working-tree path (`git_rev::kernel_denies_read`: `sandbox_check`, operation `file-read-data`, on a path filter) before gix opens anything, and answers `error: 'PATH' was denied by the sandbox (EPERM) ...` when it refuses. **`sandbox_check` cannot judge a path that is not there** (tested under `sandbox-exec`, 2026-11-27: it answers "denied" for a missing path whatever the operation, even `network-outbound`), so a file deleted from the working tree but committed is judged by its nearest existing ancestor (`kernel_denies_read` probes that folder): a rule on a folder above it still refuses the read, but a rule naming only the deleted file (a literal path or a pattern) cannot be asked about. The content of such a file is in the repository objects under `.git`, so what protects it is the rule on `.git`, not a rule on the file's old path. The check and the lookup use the one canonical path (`anchored`), so a symlinked parent folder cannot get round a rule on the real path. The rules chain is never consulted for this (a best-reading check such as the viewer's `deciding_rule` can disagree with the kernel, and its mistakes would let a read through). An unsandboxed call has no profile, so `sandbox_check` allows it, as every tool of an approved `-unsandboxed` call is: a `read-file-unsandboxed` with `rev` is unchecked, since the human approves each call. A `rev` read that times out (30 s) stops only the wait: the gix thread goes on until the child exits with its answer, which is harmless in a short-lived child. The `-` refusal of a revision stays as a second guard
- **tests:** `read_file::tests` and `read_ranges::tests` (ranges, merges, clipping, patterns, the caps, the conflicts), `git_rev::tests` (a repository made in a temporary folder), `toolbox_protocol::outside_a_sandboxed_read_of_a_revision_is_refused_where_the_kernel_refuses_a_read_of_the_path` (a real profile: a deny path, a deny pattern and a symlinked parent folder, each with the file deleted from the working tree) and the golden cases of `tests/builtins_golden.rs`. A path "outside any repo" in a test is `/no-such-folder/...`, since `TMPDIR` is inside this repository


### The `pty` and `unix-sockets` ops

Two ops of the rule language (since fx-microprotocol 6.2.0) open what a sandboxed command cannot do by default. Whether the shipped defaults (the harness's `microspace.toml`, miha's to set) allow either is not the toolbox's to say; a config may allow or deny either, first match wins as for every rule.

- **`{ action = "allow", op = "pty" }`:** the command may create pseudo-terminals (`openpty`, `forkpty`, Python's `pty`, `script`, a test that drives a shell on a terminal). It takes no path. It compiles to `file-read*`, `file-write*` and `file-ioctl` on the literal `/dev/ptmx` and the regex `^/dev/ttys[0-9]+$`; the `pseudo-tty` operation is not needed (checked on the real kernel). Without `file-ioctl` the open fails with `out of pty devices`
- **what a `pty` allow exposes:** the kernel cannot tell a terminal the command made from another of the user's (same owner, same mode, same name pattern; macOS has no `TIOCGPTPEER`, and `openpty`, `forkpty` and `script` open the slave by its name). So a command with this rule can open **every terminal of the user's**: Terminal windows and every harness shell. Reading one races its shell for keystrokes (a password at a `sudo` prompt is one), and writing to it puts text on the screen. TIOCSTI (typing into its input) is refused by XNU to a process whose controlling terminal it is not: `outside_a_sandboxed_command_opens_a_pty_and_uses_unix_sockets_under_its_directory_only` checks it under the kernel. No narrower form exists that still runs a pty test, so the rule belongs in the config of a repo whose tests need one, not in a default for every microspace. (A `files-write` rule that covers `/dev/`, such as `*`, opens the slaves for writing with no `pty` rule at all; the shipped defaults grant writes only under named directories, and the kernel test keeps to that)
- **`{ action = "deny", op = "pty" }`:** compiles to the same three verbs on `/dev/ptmx` only, with no slave allow under it. That closes the way to make a terminal and every other terminal, and nothing else: a terminal the toolbox gave the command is an inherited descriptor, and an ioctl deny on its tty would break `stty` and the window size. `pty` takes no path, so the chain's **first `pty` rule decides it alone**: the later ones are checked and never emitted, as a wildcard shadows the file rules after it, so a deny above an allow cannot leave the allow's slave rule behind
- **`{ action = "allow", op = "unix-sockets", path = "$/tmp/" }`:** the command may bind, listen on, accept on and connect to Unix sockets under that directory (`network-bind`, `network-inbound` and `network-outbound`, each with `(local|remote unix-socket (subpath <dir>))`), and nowhere else. The directory is absolute and ends in `/`, and the harness sends it resolved; a rule with no resolved directory is refused at session start, as a path rule is. A deny compiles to the same three verbs on its directory. A symlink in the directory to a socket outside it is refused too: the kernel judges the resolved path (`connect` to the link, and to the socket itself, are both tested)
- **the socket file itself** is a file in that directory: the files rules must let the command write there (`$/tmp/` is the microspace's scratch directory, which its rules grant). A Unix socket's path is also limited to 104 bytes (`sun_path`), so a long `$(tmp)/` is the limit of what a test can bind, not the rule
- **their own kind:** neither op is a file verb nor the network hole, so no wildcard shadows them, `op = "*"` does not stand for them (`allow *` must not open every Unix socket), and a `deny` of either never touches the session proxy's hole or the toolbox's own channels
- **what no rule can allow:** a sandbox inside the sandbox. `sandbox-exec` refuses (`sandbox_apply: Operation not permitted`, exit 71), so the `session` tests that run the real profile run outside the sandbox, through the release gate's quick mode
- **no TCP op:** the human decided against a loopback listener op (2026-11-24): seatbelt cannot tell a wildcard bind from a loopback one, so an allowed listener would also be reachable from the LAN
- **what the profile leaves out, so a shell cannot set the pacing (arch's pace F6, 2026-11-28):** with the shipped defaults' shape of chain, the profile gives a sandboxed shell:
  - **network:** the session proxy's port alone (`remote ip "localhost:<port>"`), no other port and no wildcard; the pacer has no Unix socket, its clients being stdio and HTTP over TCP, so the proxy's port is the only hole, and a second one fails the test
  - **Unix sockets:** only under the microspace's `tmp/`, to bind, accept and connect
  - **the pacer's file:** `$(user-state)/macroharness/pacing/<key>.json` is read only (the user state has a read allow and no write one), a new file beside it included
  - **the headless harness's token:** `$(user-state)/macroharness/headless/` has a deny of `files-*` ahead of the user state's read allow (as in the shipped defaults), so the folder, a file in it and a new one can be neither read nor written, while the rest of `macroharness/` (its logs, `pacing/`) stays readable; the test fails if the deny is missing
  - **the macrospace's config:** read only except `AGENTS.md`, `AGENTS.local.md`, `MEMORY.md` and `MEMORY.local.md`, so `config.toml` (`[pacing] policy`) and new files cannot be written, and a rule widened to the whole config directory fails the test.

  So, with no microspace rule naming `localhost` (the proxy reaches loopback only through an exact-host rule naming it: fx-microproxy), the pacing changes only through the approval-gated tool. Pinned by `a_sandboxed_shell_reaches_no_pacer_channel_and_writes_neither_its_file_nor_the_macrospace_config` (inside the sandbox, on the profile text, judged as the kernel does: the last rule that covers a path decides)
- tests: `the_pty_and_unix_socket_ops_compile_...` (the profile text, deny and shadowing) and, under the kernel, `outside_a_sandboxed_command_opens_a_pty_and_uses_unix_sockets_under_its_directory_only`


### What the profile allows every sandboxed process, whatever the chain says

The template's own allows are plumbing, not policy; each is a deliberate exception to `(deny default)`:

- **`system.sb`**, imported, minus its XPC lookups and its `/cores/` writes
- **two Security daemons** (`com.apple.trustd.agent`, `com.apple.SecurityServer`): without them every TLS handshake in the sandbox fails
- **exec, fork and map-executable** of anything readable, except `sudo`, `su` and `login`
- **the toolbox's own binary**, read and map-executable (above)
- **process info on itself only**, and **signals to its own sandbox** (`(target same-sandbox)`): a sandboxed shell can `kill $!` its own children, as `timeout` does, but nothing outside the sandbox. (`tests/toolbox_protocol.rs`, `outside_a_sandboxed_shell_can_signal_its_own_children`)
- **`file-read-metadata` everywhere**: `stat()` leaks existence, size and timestamps, never contents or listings (except under the fences below)

The curated-script interpreter (`--python`) gets no grant in the profile: the toolbox adds no read access the config does not show.

**The audit log's fence (write-only).** `$(user-state)/audit/` holds the audit log: one hash-chained JSON line per agent action (fx-microprotocol 5.14.0's `docs/audit-log.md`; the design is fx-agents-arch's `docs/plans/2026-11-22-audit-log-design.md`). Its writers are the harness programs, on the host, through `microprotocol_util::audit::append`; a sandboxed command may read it, as the chain's read rules allow (the shipped defaults allow `files-read` on `$(user-state)/`; the toolbox grants no read of its own), but may never write it, so an agent can read what the log says of it but not tamper with it. Until 1.125.0 the fence also denied reads (the human, 2026-11-24: agents may read the audit log; every write stays denied). The last rule of every profile about the log is `(deny file-write* (subpath "{{AUDIT_DIR}}"))`, after the chain, beside the Chrome broker's, so no config rule opens it for writing: a write, an append, a truncate, a create or `mkdir`, a hard link to a file in it (the kernel refuses `ln` from the log with `file-write*` denied there, so no second name outside the fence is made to write through; proved by the test below, with a hard link elsewhere as its control), a rename over a file in it or away from it, a delete, `chmod`, an xattr change, and a rename or removal of the folder itself are all refused by the kernel (the subpath covers the folder's own entry). Reads, listings and `stat()` are as the chain has them.

- the path is `session::audit_fence_dir`: the folder is made (on the host, where the log's writers would make it anyway) and then resolved itself (`realpath`: symlinks followed, the on-disk spelling), so the fence names the real folder whoever made it first; if it can't be made, the state folder resolved with `audit` joined. `XDG_STATE_HOME` moves it
- **the folders above it are fenced too** (`session::fence_ancestors`, `{{FENCE_ANCESTORS}}`): a rename is checked on the path being renamed, not on what lies beneath it, so if a rule allows writes to a folder above the log (`~/.local/state/`, `~/.local/`, `~`), a sandboxed `mv` of that folder would carry the log to a name no fence names. After the fences, the profile denies `file-write*` on each folder above the fenced ones, each as a `literal` (its own entry only: writes inside it are untouched; renaming, removing, `chmod` and `utimes` of the folder itself are refused), from the state folder up to and including `$HOME` (a state folder outside `$HOME`: up to, not including, `/`). The Chrome broker's folder is covered by the same lines, as it sits in the same state folder. `tests/toolbox_protocol.rs`, `outside_a_sandboxed_command_cannot_rename_a_folder_above_the_audit_log`, checks it under the kernel
- it is in the tools' profile (`sandbox.sb`: every sandboxed tool, script and shell), the viewer's and the editor's (`viewer.sb`, `editor.sb`: after the chain's read rules and, in the editor's, after its own writes), so none of the three processes can write it. The three placeholders of the two fences (`{{AUDIT_DIR}}`, `{{ANCHOR_DIR}}`, `{{FENCE_ANCESTORS}}`) are filled by one `session::Fence` (`Fence::new(&[more fenced folders])` then `apply(profile)`), so the profiles can't disagree about them
- `session::tests::the_audit_log_folder_is_write_fenced_after_the_rules_so_no_rule_opens_it`, `viewer::tests::the_viewer_profile_fences_the_audit_folder_last` and `editor::tests::the_editor_profile_fences_the_audit_folder_last` check the profile text (a write fence, and no read fence); under the kernel, with rules that allow the whole tree and a made-up log line, `tests/toolbox_protocol.rs`, `outside_a_sandboxed_command_can_read_but_not_write_the_audit_log` (a read, a listing and a `stat` work; an append, overwrite, truncate, create, `mkdir`, hard link, rename over and away, `chmod`, xattr, delete and a move or removal of the folder are refused), and `tests/open_file_viewer.rs` and `tests/open_file_editor.rs`, `outside_the_audit_log_reads_under_the_viewers_profile_and_is_never_written` and `outside_the_audit_log_reads_under_the_editors_profile_and_is_never_written`. No test prints real audit content: each points `XDG_STATE_HOME` at a temp folder. The same kernel refusal holds for a read-denied folder generally: `tests/toolbox_protocol.rs`, `outside_a_sandboxed_command_cannot_hard_link_a_file_out_of_a_read_denied_folder`, proves that `ln` of a file out of a folder denied `files-read` (a credential folder such as `~/.ssh`) or `files-*` (a `secrets/` folder) is refused, as is a read of it, and a symlink to it, while a hard link of an ordinary file works; a link made inside the read-denied folder itself is allowed, where the writes are, and stays as unreadable as the folder

**The audit anchor's fence.** FXMacroscope keeps its own copy of the audit log's heads (the anchor it checks the log against) in `$XDG_STATE_HOME/fx-macroscope/audit-anchor.json` (else `~/.local/state/fx-macroscope/`; macs's `AppModel+Audit.swift`), outside `$(user-state)`, so the audit fence does not cover it; a command that could delete or rewrite the anchor, and the log with it, would leave the Mac seeing nothing wrong (the phone's anchor still would).

- **write-deny, not read-deny:** `(deny file-write* (subpath "{{ANCHOR_DIR}}"))`, after the chain's rules and beside the audit log's fence, in `sandbox.sb`, `viewer.sb` and `editor.sb` (the Chrome broker's fence is part of `sandbox.sb`, so it has no separate one). A read of the anchor stays as the chain has it; a write, an append, a temporary file renamed over it, a rename away, a delete and a move or removal of the folder are all refused
- **the folder, not the file:** `session::anchor_fence_dir` (`$XDG_STATE_HOME`, else `~/.local/state`, `/fx-macroscope`; the folder is made on the host, empty, which is harmless to the app that writes into it, and then resolved itself, as the audit log's is: a symlink already at that name comes out as its target, and a folder of another case, which the case-insensitive disk takes for the same one (a sandboxed `mkdir ~/.local/state/FX-Macroscope` would otherwise be made, written into by the app, and every later path into it resolve to a name the fence doesn't hold), as the spelling on disk. If it can't be made, the base resolved with the name joined). The app saves by writing a temporary file beside the anchor and renaming it over, so a fence on the file alone would not stop a sandboxed rename over it. Nothing else of the suite is written in that folder: the harness's state is under `fx-agents/`, the Mac's config is `~/.config/fx-macroscope/`, its caches `~/.cache/fx-macroscope/`, and the folder is empty but for the anchor, so nothing is lost by fencing it whole
- **coupled to macs's anchor location** (`fx-macroscope/audit-anchor.json` under the state base, `AppModel+Audit.swift`): if the app's anchor moves (one per app, the Keychain), `anchor_fence_dir` and `sandbox.sb`'s comment move with it; neither side moves alone
- the folders above it get the same `literal` denies as the audit log's (`{{FENCE_ANCESTORS}}`: `~/.local/state`, `~/.local`, up to `$HOME`), so a rename of one can't carry the anchor's folder away
- `session::tests::the_audit_anchor_folder_is_write_fenced_after_the_rules`, `the_audit_anchor_folder_is_fx_macroscope_beside_the_suites_state_folder`, `the_audit_anchor_folder_is_resolved_itself_a_symlink_or_another_case_comes_out_as_the_real_folder`, `the_audit_anchor_folder_falls_back_to_the_unmade_path`, `a_fence_fills_the_placeholders_of_a_profile`, the viewer's and editor's fence tests, and under the kernel `tests/toolbox_protocol.rs`, `outside_a_sandboxed_command_cannot_write_delete_or_rename_the_audit_anchor`

**Chrome and Chromium are deliberately not allowed to start.** The human's rule (2026-11-18) is that every use of Chrome, Chromium included, needs a human's approval. Chromium's Mojo IPC registers and looks up global Mach names with the `org.chromium.` prefix, and Google Chrome names its rendezvous ports after its bundle id (`%s.MachPortRendezvousServer.%d`, so `com.google.Chrome.MachPortRendezvousServer.<pid>`). The profile allows neither, so inside the sandbox the kernel refuses the name and the browser aborts at launch (SIGABRT, exit 134, nothing on stderr; a `bootstrap_check_in` probe of the Google name answered 1100 in the sandbox). A `run-shell` therefore cannot get round the gate by starting a browser itself, and `render-web-page` runs only as `render-web-page-unsandboxed` (below). History: until 1.110.0 the profile allowed the `org.chromium.` prefix (mach-register and mach-lookup), accepted as low risk by mito's code review of 2026-11-06 so that headless Chromium could run sandboxed; 1.111.0 stopped Google Chrome from being added (a rule for its name, 6ffb3fc, was written and then removed before release), and 1.111.1 removed the `org.chromium.` rule.

- its home --- the parent of its `bin/`, symlinks followed (`session::python_home`) --- must be readable under the rules: the user-level config (`$(user-config)/microspace.toml`) allows `files-read` on it (for a uv-managed Python, `~/.local/share/uv/`, where `python-path` points)
- a sandboxed `.py` script whose interpreter cannot start --- dyld refused its libraries (`Library not loaded` ... `file system sandbox blocked open()`: what a uv Python does with its home denied, seen on the host), its exec refused (`execvp()` of it, `Operation not permitted`), or `Fatal Python error` before the script ran --- gets a note naming the rule to add: `{ action = "allow", op = "files-read", path = "<home>/" }` in the user-level config's `[toolbox]` rules

The curated script directories are protected by the config chain alone --- nothing in the profile asset names them:

- every microspace's config denies `files-write` on `$(microspace-config)/`, so its `safe-scripts/`, `unsafe-scripts/` and `reported-scripts/` (and their `.local` siblings) are write-denied there (checked 2026-11-06; `tests/toolbox_protocol.rs` checks it under the kernel for the reported directories). A reported script runs on the host with no prompt, so the same must hold at the user level: the shipped `microspace.toml` (misk's) reads and protects `$(user-config)/reported-scripts/`, as it does `safe-scripts/`; nothing in the toolbox does
- the user-level `$(user-config)/safe-scripts` and `unsafe-scripts` are symlinks into the fx-microskills checkout, and **fx-microskills' own config allows the model to write both** (its `$/safe-scripts/` and `$/unsafe-scripts/` rules): a model in a fx-microskills session can change scripts that every microspace runs unsandboxed, without a prompt. Filed for the human as a high-priority security item (arch, 2026-11-06); until then, git review is the only gate there
- safe scripts run unsandboxed, so a write path into any curated directory is a write path out of the sandbox; `SCRIPT_RUNNER` appends the directory to `sys.path` so that such a write cannot at least shadow the stdlib

A path rule compiles from its `resolved` (`microprotocol_sandbox::policy::SandboxRule`), never from `path`:

- the harness resolves each rule's path once, at its startup (symlinks followed, `config::toolbox::resolve_rules`), and sends it in `resolved` on every spawn's `--rules`
- the toolbox never re-resolves: a symlink the model plants or re-points mid-session cannot redirect a rule
- `path` still gives the rule's shape: a trailing `/` makes it a directory rule (literal + subpath)
- a path rule with no `resolved` is refused, naming the rule (its number in the chain, action, op, path and config file); it is refused when the spawn parameters are parsed, so `--serve` and the one-shot runner fail to start, and again by the compiler
- `resolved` passes the seatbelt-safe check (no `"`, `\` or control characters) before it reaches the profile, as the harness checks it too
- `resolved` must be absolute, and a trailing `/` is dropped (whether a rule is a directory rule comes from `path`; `(subpath "/x//")` would match nothing)
- every rule's action and op must be in the shared vocabulary (`SANDBOX_ACTIONS`, `SANDBOX_OPS`): the harness validates them at load, and the toolbox refuses an unknown one rather than compile it (an unknown op would otherwise compile as read+write)
- network rules and `*` paths carry no `resolved` and need none

`$/` and the `$(name)` roots work in the **user-level** config's rules too: microprotocol expands them as it parses every chain (`parse_sandbox_rules`), against the session's frozen microspace root, before the harness resolves the path. So one global rule can name whatever root a session has, a real microspace's or an anonymous session's plain folder (`mica --anonymous`, which has no microspace config, so the global rules alone apply):

- `{ action = "allow", op = "files-read", path = "$/" }` grants reads of the root and everything under it, and no writes
- first match wins, and the chain is the microspace's rules, then the global ones; so a microspace rule still overrides it, and within the global rules it must sit **after** the denies it must not override (the secrets deny) and **before** the `/Users/` deny it must win over
- an anonymous folder has no `.microspace/`: its `$(microspace-config)/` is its anonymous state dir (`$(user-state)/anonymous/<slug>/`), from microprotocol's `find_microspace_dotdir` (1.73.0), in rule paths, the microspace script tier and the `MICA_MICROSPACE_DOTDIR` tools see; the toolbox computes no dotdir of its own
- `tests/global_root_rule.rs` checks it under the kernel, for a real microspace and for a plain folder: reads anywhere under the root, nothing beside it, an earlier deny under the root still wins, no writes

`run_shell` and `run_script` compose the child the same way: the hermetic
shell (rc files suppressed --- `--noprofile --norc` for bash, `--no-rcs` for
zsh --- and, for bash, `BASH_ENV`/`BASHRC`/`ENV` stripped, so a dotfile
cannot re-import behavior past the flags; `[toolbox.env]` is the sanctioned
way to export), `child_env` (the frozen env rows, plus the proxy variables
pointing sandboxed children at the enforcing port and unsandboxed ones at
the open listener), `sandbox_argv` (`sandbox-exec -p <profile> -- <argv>`)
for the sandboxed ones, and one process group per child, SIGKILLed when the
call ends (a backgrounded grandchild cannot outlive its call). A child's
stdout/stderr are captured whole-and-capped; `finalize` shapes the result
(cwd row first, exit code, both streams) and logs kernel denials.

`run_shell` runs in the conversation's working directory, inside the shell
itself (`shell_script`), since the spawn has no cwd of its own:

- `cd -- <dir> || exit` first: the directory the working directory names
  under the canonical root, or the root itself, with a note on the result,
  when it is no longer a directory (the reported final directory then brings
  the harness back)
- then an EXIT trap that prints `pwd -P` to stderr between two copies of a
  marker made fresh for each call (`__mica_cwd_<uuid>__`); it does not call
  `exit`, so the command's exit status stands, and `take_report` cuts the
  last report back out of stderr before the result is shaped, so the streams
  are the command's own
- then the multi-line ERR trap, and the command
- `final_dir` judges the report against the canonical root
  (`workdir::relative`): inside, outside, or unknown when there is none
- the result's cwd row names the directory the command started in, not the
  toolbox's own
- the sandbox profile does not change: it stays anchored to the microspace
  root, whatever the working directory
- the short variable (`set_ms_var`, in every run-shell, sandboxed or not, and
  in the shell process below): `MS` is the microspace root (no trailing
  slash, so `$MS/x` reads as one). It is the shell's form of the file tools'
  `$/`, which a shell cannot expand; it is always set, overriding a value
  from outside. There is no `MS_TMP`: the shell process outlives a
  conversation and cannot know its scratch folder, and a variable on one path
  and not the other is a trap for the AI; the harness's prompt names the
  conversation's tmp path instead
- the `$/` hint (`dollar_slash_slip`): a command with `$/` at the start of a
  word (at its start, or after whitespace, a quote, `=` or `(`) still runs
  unchanged, and its result ends with one `DOLLAR_SLASH_HINT` line naming the
  shell form; `$/` inside a word (`sed 's/a$/b/'`) is no slip. The command is
  never rewritten: a shell cannot expand `$/`, and an unsandboxed command
  must stay what the human approved

The spawn seam (`microprotocol_testkit`) substitutes the actual `posix_spawn` for
tests; the kernel still judges the real end-to-end runs (`tests/protocol.rs`
under the host's `sandbox-exec`).


## A file session's toolbox (file_mode.rs)

A file session is a file's view and its own conversation side by side; the conversation is an editor for that one file (fx-microprotocol's `docs/file-sessions.md` is the wire's spec; fx-agents-arch's `docs/file-sessions-design.md`, "File mode: MICA as an editor", the design). MICA in file mode spawns its toolbox with two more policy parameters:

| Parameter          | Meaning                                                                               |
| ------------------ | ------------------------------------------------------------------------------------- |
| `--file PATH`      | the session's file, relative to the microspace root                                   |
| `--file-made PATH` | a file the conversation made (created, duplicated to, renamed to); one each, in order |

Without `--file` nothing below applies. With it, the toolbox narrows nothing: the sandbox's rules alone decide what a file session may do, as for a folder session (fx-microprotocol's `docs/file-sessions.md`, "No rule overlay"). What the session may do is what the harness offers it and what the rules allow:

- **No check, no overlay:**
  - every tool runs as in a folder session, sandboxed or as its `-unsandboxed` twin (the human's approval is the harness's); on any file the rules allow
  - the seatbelt profile is the compiled rules and nothing after them; a file session's profile equals a folder session's
- **What it keeps track of** (`file_mode::making`): a call to `file-create` (its `path`), `file-duplicate` (its `to`) or `file-rename` (its `to`, a move of `path`) is noted by name, inside the microspace only
- **The reply** of a primitive that succeeded (its result starts `created `, `duplicated ` or `renamed `; its errors are results too) carries the session's files as they are now, and, when it renamed the session's own file, the move:

  ```json
  {"ok": true, "result": "renamed ...", "file_mode": {"file": "docs/meeting-notes.md", "made": []},
   "file_moved": {"from": "docs/notes.md", "to": "docs/meeting-notes.md"}}
  ```

  A one-shot runner has no memory: the caller passes the files on its next spawn. `--serve` does that itself (below), and passes the reply on to the harness, which sends MICA's `file-moved` and moves the view

**The file primitives** (`builtins/file_ops.rs` and `builtins/file_find.rs`; their front matter is fx-microprotocol's `scripts::FILE_MODE_SCRIPTS`, in the shipped tier, `SHIPPED_SCRIPTS`, since 1.95.0; none has an `-unsandboxed` twin, `scripts::has_twin`):

| Tool             | Arguments                                                             | Does                                                                                               |
| ---------------- | --------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `file-create`    | `path`, `content`                                                     | a new text file, opened `O_EXCL`; the umask's mode                                                 |
| `file-duplicate` | `path`, `to`                                                          | a copy, opened `O_EXCL`, the source's mode kept; a source leading out of the microspace is refused |
| `file-rename`    | `path`, `to`                                                          | `renamex_np` with `RENAME_EXCL`: no window between a check and the rename; a file, not a folder    |
| `file-list`      | `path`, `depth`, `limit`, `ignored`                                   | a folder's entries, sorted, folders with a trailing `/`, links named and never followed            |
| `file-search`    | `pattern`, `path`, `glob`, `regex`, `ignore_case`, `limit`, `ignored` | `$/path:line: text` per matching line, in the text files below a folder, or in one file            |

The reading primitives (`file_find.rs`):

- `path` omitted is the microspace's root; one leading outside it (a link too) is refused, and the walk follows no link, so nothing outside is read
- a listing goes `depth` levels down (1, capped at 10), up to `limit` entries (500, capped at 5000); a search reads every file below its folder (a `glob` narrowing them, by name without a `/`, by path below the folder with one), up to `limit` matching lines (100, capped at 1000), over at most 20000 files; a fixed string by default, a Rust regex with `regex`, either `ignore_case`; binary files (a NUL in the first 8 KiB) and files over 2 MB are not searched; a line over 200 chars is shown as a window on its match
- what `.gitignore` ignores is left out, and `.git/`, unless `ignored` (the root's `.gitignore` and each folder's on the way down, read as git does: `!` negation, a trailing `/` for folders, a `/` before the end anchoring; no global excludes), with a note of how many; a folder named is walked even when it is ignored itself
- what the sandbox's rules deny is named in a closing note (`not read: the sandbox rules deny $/secret/`), never silently missing: a denied folder is listed by name (its parent shows it) but not entered
- every cut is a note naming the cap and how to narrow

- each works within the microspace (`MICA_MICROSPACE_ROOT`): both paths are placed (their folder's real path, their own name) and must be inside it; the new path's folder must exist; nothing is ever overwritten (`exists already`), even when a file appears between the check and the write
- the sandbox's rules judge every open and rename, as for every built-in: a refused one reads `denied by the sandbox (EPERM)`
- they are tools only in a file session (the harness offers them only there), the rules alone judging them; outside one, each is an unknown tool. They are never found by name through `run-unsafe-script`, in any session, nor listed among its scripts (`find_curated_script`)

**Tests:** `src/file_mode/tests.rs` (the files, what a call makes or moves, a profile with no overlay), `src/runner/tests.rs` (any tool runs as in a folder session, the profile of a primitive, the reply; the spawn faked), `src/builtins/file_ops.rs` (each primitive in process), `src/builtins/file_find/tests.rs` (the listing and the search in process: depth, caps, globs, regexes, `.gitignore`, the microspace's edge, and a refused read, its mode standing in for the sandbox's EPERM), and `tests/file_mode.rs` under the kernel: the primitives in a file session, inside and outside the rules, and no tools outside one, the listing and the search naming what the rules deny, the rules alone judging a shell, a write and a read as in a folder session, and `--serve` keeping the files between execs.


## The long-lived toolbox (serve.rs)

`--serve --socket PATH <policy params>`, the session token in
`MICA_TOOLBOX_TOKEN`. Two faces, one process:

- **control** on stdio, JSONL with the harness: `ready` first (its protocol
  says how much of an exec request's `cwd` is honoured: 3, run-shell starts
  in it and reports its final directory; 4, the built-in tools anchor a
  relative `path` at it too; 5, an unasked `tools` list is taken, below;
  6, a curated script's credentials come in the `injected` field;
  7, an exec may ask for `stream`, below;
  8, a file session's toolbox: `file_mode` and `file_moved`, below;
  9 (10 for OAuth servers: `mcp_auth` brings an `Authorization` header, see `docs/mcp-client-design.md`), the toolbox hosts MCP servers: `mcp_servers`, `mcp_call` and `mcp_cancel` come down, `mcp_tools`, `mcp_status` and `mcp_result` go up (see "The MCP client", below, and `docs/mcp-client-design.md`, which holds the design's decisions);
  2 or less, it is ignored), then
  `list_tools` / `call` / `cancel` / `exec_output` / `exec_result` / `log` going up (`log`: a line the harness writes to its own log, miha's; the toolbox keeps no log of the conversation) and
  `tools` / `result` / `exec` /
  `exec_cancel` / `file_moved` coming down. The harness owns the human surfaces --- banners,
  gates, credentials --- so every MCP call is forwarded to it, and its
  executor requests come back here to run: the toolbox still spawns every
  tool process, sandboxed or not.
- **MCP** on the Unix socket, for the core (directly or through
  fx-nano-mcp): a connection's first line must be `{"token": ...}`, read
  with a bound (`HELLO_LIMIT`, 4096 bytes) and compared in constant time; a
  refused hello (wrong or missing token, not JSON, too long, no line) is hung
  up on with no reply --- nothing goes on the wire before auth --- and its
  reason goes up the control wire as `log`; then JSON-RPC --- `initialize` answered
  in place, `tools/list` and `tools/call` forwarded to the harness as
  `list_tools` / `call` (the core's own call id --- microloop's or Claude's
  `toolUseId` --- rides along in `call_id`), `ping` answered in place,
  anything else `method not found`.

A script added mid-session reaches the core through MCP's `listChanged`:

- `initialize` declares `"tools": {"listChanged": true}`, and registers the connection as one to tell
- every `tools` list from the harness is recorded, whether it answers a `list_tools` or arrives unasked (`{"type": "tools", "tools": [...]}`, no `id`)
- when a list differs byte for byte from the one before it, every registered client gets `notifications/tools/list_changed`, except the one the list just answered (it has the new list already); its next `tools/list` fetches the new list from the harness as usual
- the first list, and a list the same as the last, announce nothing: a client re-fetching rewrites its whole tool cache, which sits ahead of its system prompt
- so the harness sends an unasked `tools` list whenever its manifest may have changed; the toolbox decides whether it did

Tool search (the harness decides which tools are deferred; the toolbox only carries the facts):

- a tool's `_meta` goes to the client exactly as the harness sent it, unknown keys included; `mica/defer` and `mica/when` are the harness's (`microprotocol::mcp::META_DEFER`, `META_WHEN`)
- a tool's MCP result is built from miha's `result` message: `content` and `isError`, then `_meta["mica/attachments"]` and `_meta["mica/show"]`
  - each key is written only when the message has it, and they sit beside each other in one `_meta`
  - the wire is in mitp's `docs/core-protocol.md` (the toolbox leg of `show`)
- **Direct output** (`direct_output`, an optional boolean the model may set on a call):
  - **The tools list:** `with_direct_output` adds the option, with its description, to each tool's `inputSchema`
  - **Left off:** tools that only change something or ask something (`NO_DIRECT_OUTPUT` in `serve.rs`: edit-file, write-file, mail-send and the like; also the bookkeeping tools mail-check, mail-archive, mail-keep, git-push and git-switch), and a tool whose own schema already has a `direct_output`
  - **A compiled-in list:** it is not read from the scripts' front matter, as mitp has no flag for it; moving it there is a change in mitp first
  - **On a call:** the option comes off the arguments, per tool, from the last list sent, and rides on the `call` as `"direct": true`
  - **Kept as it is:** a tool that was left off the option keeps `direct_output` in its arguments, whatever its value
  - **Refused:** a value that is not true or false, and `direct_output` beside a non-empty `save_to`, are error results
  - **The card:** miha attaches it, from the result and the `show` the child sent, so `mcp_result` no longer copies `show`
- a client whose `initialize` `clientInfo.name` contains "claude" (case-insensitive) is Claude Code, which defers every tool that lacks `_meta["anthropic/alwaysLoad"]`: its `tools/list` answers carry `anthropic/alwaysLoad: true` on every tool without `mica/defer` (a `_meta` that is not an object is left alone)
  - **The result limit:** the same list carries `anthropic/maxResultSizeChars: 200000` on every tool, deferred ones too
  - **Why:** Claude Code drops a tool result over its default cap, and the harness attaches the re-sent instruction set (about 90 KB) to a result (094847, parent 071319)
  - **Other clients:** no other client's list is touched, and the recorded list (the byte comparison above) is always the harness's own
- `initialize` sets `instructions` to the catalogue: one `name: when` line per deferred tool of the last list the harness sent, in list order (just `name` when it has no `when`); with none deferred the key is left out, so a session without tool search answers `initialize` as before; the catalogue is fixed at `initialize`, so a list that arrives later does not change it for a client already connected
- an `initialize` that comes before any list was recorded asks for one first: the toolbox sends the harness a `list_tools` (its own id, not a client's), the harness answers with an ordinary `tools` line, the toolbox records it (`note_tools`, no change announced: it is the first list) and builds the catalogue from it; the wait is bounded (`INIT_LIST_WAIT`, 5 s), and a harness that does not answer in time gets an `initialize` with no catalogue, never a failed one; every connection after the first finds a list recorded, so the harness is not asked again
- the same list gives the same bytes

An exec runs in its own one-shot runner, a child of the toolbox (the policy params it was spawned with, the request on the runner's stdin, the reply on its stdout), watched by its own thread:

- `exec_cancel` SIGTERMs exactly that exec's runner; the runner's abort path kills its tool's process group and exits, and the toolbox answers `{"ok": false, "aborted": true}`
- so execs that overlap (parallel tool calls) can neither cancel each other nor swallow each other's cancel
- an exec is registered when it arrives, so a cancel that comes before its runner is spawned still lands; the runner is reaped under the same lock that a cancel signals it under, so a cancel never signals a reused pid
- the price is one more process per call (a few ms)
- the exec's optional `home` (an absolute path) and `agent` are the runner's `MICA_HOME` and `MICA_AGENT` (and the old name `MICA_CONVERSATION`, the same value) for that call (`serve::exec_identity`); `MICA_MICROAGENT_CONFIG` is not on the exec either: `run_runner` sets it from the package `shells_identity` last named; the agent's tmp variables (`MICA_AGENT_TMP`, `MICA_CONVERSATION_TMP`) are not on the wire and keep the spawn's, so after an agent switch they lag until the wire carries them. These come ahead of the environment the toolbox was spawned with: the harness's long-lived toolbox host reads that environment once, so it lags a `/home` or an agent switch. Each is optional; absent, empty, or (for `home`) not absolute, it is ignored and the spawn environment shows through, so a toolbox serves a harness that does not send them. The tools the runner starts see both as their environment (`MICA_HOME`, with `MICA_AGENT`, is the agent's home and identity for the call; it is not set for the shells, which take it per command, below)

A file session's toolbox (control protocol 8; file_mode.rs, above) keeps its files between execs:

- spawned with `--file` (and any `--file-made`), it holds them, and gives each exec's runner them as they are now, in place of the ones it was spawned with
- an exec's reply that carries `file_mode` replaces them; the reply goes up unchanged, its `file_moved` with it
- `{"type": "file_moved", "from": P, "to": Q}` from the harness is a move it followed from elsewhere (a rename outside, a relink): the file, or one it made, is at `Q` from then on. It is answered with nothing

An exec's live output (control protocol 7):

```
harness -> toolbox   {"type": "exec", "id": E, "request": {...}, "stream": true, "call": N}
toolbox -> harness   {"type": "exec_output", "id": E, "stream": "stdout", "text": "...", "dropped": B}
                     {"type": "exec_result", "id": E, "response": {...}}
```

- with `"stream": true` the toolbox runs the request on runner protocol 2 with `stream` (it sets both), and relays each `output` frame as `exec_output` with the exec's id; `dropped` only when the runner dropped some; every `exec_output` comes before its `exec_result`, and the result is the same as without `stream`
- without it, nothing changes: a harness sends it only to a toolbox whose `ready` says 7 or more
- `call` (optional) is the id of the forwarded `call` the exec serves: its heartbeat quotes the exec's output (below)
- the throttle per call, ANSI stripping, the tail for a late watcher and the `tool-output` event are the harness's

A waiting call's MCP heartbeat:

- a `tools/call` whose `params._meta.progressToken` is a string or a number gets `notifications/progress` (`progressToken`, `progress` counting from 1) every 30 s while it waits for its result, whether on an approval or a running exec; `message` is the last line of output of the exec that names it in `call` (a `\r` ends a line, so a progress bar's latest state), when there is one
- why: fx-nanomcp is a stdio server to Claude Code, which aborts a call with no response and no progress for 30 minutes; the heartbeat resets that. Claude Code shows the message in `/tasks` for a backgrounded call; the model never sees it
- never in the last second before the result: a result that comes within a second of a heartbeat waits out the rest of the second (a Claude Code issue reports a progress notification written just before the result being rejected, over stdio). A call is taken out of the pending table before its result is sent, under the lock the heartbeat sends under, so no heartbeat can follow a result
- `MICA_TEST_TOOLBOX_PROGRESS_MS` overrides the interval, for tests
- the micro core's MCP client reads responses only, and ignores the notifications

A client that hangs up, or a `notifications/cancelled`, cancels what it was
waiting for. EOF on stdin is the shutdown: the socket file is removed and
the process ends --- a harness that dies takes its toolbox with it. Before the MCP connections' shutdown (whose grace can delay the exit), the toolbox SIGTERMs every runner in flight, exactly as an `exec_cancel` does, so each kills its tool's group and exits: a harness that was killed mid-call (a restart) leaves no runner or tool running on, holding its stderr pipe. An exec whose runner is not spawned yet is marked `cancelled` too, so `run_runner` ends its runner as it spawns it. A runner's own abort reaches a built-in's group but not a Chrome in a group of its own, so `render-web-page` (`render::run_chrome`) catches the SIGTERM, ends Chrome's group and exits.

The toolbox is also an MCP *client* (control protocol 9): it hosts the connections to the third-party MCP servers the harness names, and the harness owns their config, tiers, naming, gating and banners. That is a separate part of the long-lived toolbox, with its own section below ("The MCP client"); its decisions are in `docs/mcp-client-design.md`.


## The MCP client (mcp.rs, mcp/conn.rs)

The toolbox is also an MCP client: it runs the external MCP servers a session's config names, for the harness (docs/mcp-client-design.md has the design and, under "As built", the wire details). The harness owns the config, the tiers, the credentials, the names, the gates and the banners; the toolbox spawns, sandboxes, speaks and restarts.

```text
harness -> toolbox   {"type": "mcp_servers", "servers": [McpServerSpec...]}        once, at the session's start
                     {"type": "mcp_call", "id": M, "server": S, "tool": T, "arguments": {...}, "call": N}
                     {"type": "mcp_cancel", "id": M}
toolbox -> harness   {"type": "mcp_tools", "server": S, "tools": [...], "offered": N, "hash": H, "previous_hash": P}
                     {"type": "mcp_status", "server": S, "state": "started"|"failed"|"restarted"|"down", "detail": D, "stderr": E, "spec": V}
                     {"type": "mcp_result", "id": M, "content": [...], "is_error": B, "aborted": B, "truncated": B}
```

- the types are `microprotocol::mcp` (`McpDown`, `McpUp`); the control `ready` line says protocol 9, `TOOLBOX_MCP_PROTOCOL`
- **`Manager`** (mcp.rs) is made on the first MCP line, holding the session's `SessionPolicy`, and sends its lines up through a sink that writes to the control channel. It keeps one `Entry` per server (spec, phase, connection, restart count, the tool list last sent) and one `Active` per call in flight
- **`Conn`** (mcp/conn.rs) is one stdio connection: a child in its own process group, a reader thread for its stdout (newline-delimited JSON-RPC, lines capped), a reader thread for its stderr (a bounded ring of the last lines), and a table of pending requests by id, each waiting on a channel. Requests, notifications and the answers to a server's own requests share the one write lock. `handshake` probes `server/discover` and falls back to `initialize`; `list_tools` follows the pages; `call_tool` and `wait` are a request and its answer with a timeout, and a timeout or a cancel sends `notifications/cancelled`
- **An HTTP server** has no process: its `Conn` has a `Wire::Http` (mcp/conn/http.rs) in place of the child's stdin. Each message is a POST on its own thread through the session's enforcing proxy (`ureq`, `redirects(0)`, the proxy passed explicitly), answered as JSON or as an event stream; the answers go to the same `Shared::dispatch` the stdio reader uses, so pending requests, notifications and a server's own requests need nothing different. The headers by message, `x-mcp-header`, sessions, errors, cancel and `list_changed` are in docs/mcp-client-design.md, "As built: streamable HTTP". `connect` (mcp.rs) refuses an HTTP server when the session has no proxy port
- **A server's process:** `launch` builds argv the way the session's runner does: the seatbelt profile from the session's rules (the server's own `rules` first) and `sandbox_argv`, or the plain command for `trust = "host"`; the environment is `child_env` plus the spec's `env`, with no toolbox token
- **Threads:** one per server at the start, one per call, one per tool-list refresh; no thread blocks the control reader. A call registers itself before its thread starts, so a cancel that follows at once finds it
- **Failure, in order:** a spawn that fails, a handshake or list that fails or times out (`failed`, the process killed, the stderr read after the kill so its last lines are in); a server that dies (the next call restarts it, with a doubling backoff, up to a run of three that did not hold: `down`); a call that times out (cancelled at the server, an error result)
- **Shutdown:** `Manager::shutdown`, after the control stdin ends: every connection is stopped on its own thread (close stdin, wait, SIGTERM the group, wait, SIGKILL), and the toolbox waits for all of them; the escalation is tested with the fixture's `--ignore-eof` and `--ignore-sigterm`
- tested end to end by tests/mcp.rs against the fixture server of microprotocol-testkit (built from the local fx-microprotocol checkout into `tmp/fixture-target/`, or `MCP_FIXTURE_SERVER`); the HTTP cases put a bridge in front of it that is both the session proxy (the toolbox sends an http:// server's requests to it by absolute URI; a CONNECT is for https) and the server (each POST goes to a fixture over stdio), so they see the headers; the result mapping and the limits by unit tests in mcp.rs, the header encoding and `x-mcp-header` rules by unit tests in http.rs


## Saving a result to a file (save.rs, builtins/save_file.rs)

`save_to` writes a tool's whole result to a file and returns a short note in its place. The design is `fx-agents-arch/docs/2026-12-02-tool-output-to-file-design.md`.

- **Who has it:** MCP calls (`mcp_call`'s `save_to`, answered with `mcp_result`'s `saved`), `fetch-url`, `render-web-page` and `chrome-read`
- **The routine (`save.rs`):** `from_mcp` or `from_text` turn a result into `Parts` (a body, blobs, links); `save` names and writes the files through a `Put` closure and builds the note
- **What is written:**
  - JSON (`structuredContent`, or text that parses whole as an object or array) is pretty-printed
  - A `.csv` path given a list of records (or an object with one such list) is converted; columns are the keys in first-seen order, a nested value is compact JSON in its cell
  - A `.csv` path given anything else is saved as `<stem>.json`, and the note says why
  - Text is written as it came; blobs are decoded, the first part is the main file, the rest are `<stem>-2.png` and on
  - A `resource_link` is listed, never fetched
- **Names:** a path ending `/` is a folder, and the file is `<tool>-<HHMMSS>.<ext>` (local time), or the next free `-2`, `-3`; a named file that exists is refused
- **Caps:** 100 MiB a file, checked before any write; the preview is the first 20 lines or 2 KB
- **A refusal loses nothing:** the reason, then today's result (the MCP result as mapped; the page text cut to 50,000 characters)
- **An error result** (a server's `isError`, or a tool's `error:` text) is not saved
- **The writer:** the hidden built-in `save-file` (path, base64 data), always spawned sandboxed by `sandboxed_put` through `run_tool_script`, so the kernel judges the path
  - It opens with `create_new` (O_EXCL), so a file that exists, or a symlink at the name, is never written through; a partial write is removed
  - The folder must exist
  - What guards a link in the path is the kernel's write rules on the resolved path, not `link_refusal`, which acts only in an unsandboxed run
  - A folder that links out of the allowed tree is refused by the kernel, and nothing is written at the link's target
  - The data travels as base64 in the writer's stdin: a 100 MiB file is about 133 MiB encoded, within the script's timeout only on a fast disk
- **MCP:** `Manager::save_result` saves the raw result from `tools/call`, before `map_call_result`'s caps
- **The three built-ins:** with a non-empty `save_to` the child returns the whole page with a leading `RAW_MARK` (an unmarked reply is an error or notice, returned as it is); the runner strips it and saves
  - `offset` and `limit` beside `save_to` are refused
  - A `chrome-read` that moved hosts is an error in this mode
  - The note about a read off the allow list (`fetch-url`) is not added in this mode
  - Size: all three read up to the save cap (100 MiB) in this mode; without `save_to` each keeps today's limit (`render_url_whole` lifts `render-web-page`'s)
  - **Audit:** a save that wrote a file adds `"saved": {"path", "bytes"}` to the runner's reply (`Dispatched::Saved`); a refused save has none; the harness reads it for the audit entry
- **Paths:** `target_for` expands `$(tmp)/`, `$/` and `~/`
  - A relative path of a built-in is joined to the agent's working directory (`place_path`), as the file tools do
  - A relative path of an MCP call is resolved by fx-microharness, from the agent's working directory, before the call reaches the toolbox (`McpCall` has no cwd)
  - `target_for` refuses one that still arrives relative: "the path ... is relative ... give an absolute path" (a guard; the save is refused and the result comes back as today)
- **The note** shows the absolute path
- **Tested:**
  - `save/tests.rs` (an in-process writer on a temporary folder) and `builtins/save_file/tests.rs`
  - `runner/tests.rs` (a built-in's page written by the writer, an unmarked reply, a refusal)
  - `tests/mcp.rs`, outside the sandbox, through the real writer and the fixture server: a 200 KB result saved whole, a path the rules deny, a folder or a name that is a link


## The viewer process (viewer.rs, viewer/)

```
fx-microtoolbox --open-file-viewer <path relative to the microspace root> --microspace <absolute microspace root>
```

fx-macroharness starts one per viewer session, to show a human a file of a microspace in a window. It reads the one file, and the files that file links to, from inside a sandbox, and sends the file again whenever it changes. The frames are fx-microprotocol's `viewer` (its `docs/viewer-protocol.md` is the wire's design): JSON lines, down on stdout, up on stdin. It ends when stdin closes, or on SIGTERM.

**The one door that reads the config.** Nothing froze a policy for this process, so it loads the chain itself, with `microprotocol_sandbox::toolbox_config::load_toolbox_rules`: the `[toolbox]` rules of the config tiers, most specific first (`$(microspace-config)/config.local.toml`, `$(microspace-config)/config.toml`, `$(user-config)/microspace.local.toml`, `$(user-config)/microspace.toml`; an anonymous folder has the last two), in the order and with the path expansion MICA gives the AI's tools. A tier may hold any table; the viewer reads only the rules. A file without config v2's header (`format` and `version`) refuses the whole chain: the viewer's state is the error, with the loader's words. It reads them once, at start: a rules change applies when the viewer is opened again. Further parameters, for tests and diagnosis:

- `--rules <JSON>`: the chain in the runner's wire form, in place of the config files
- `--profile`: print the seatbelt profile it would run under, and stop
- `--sandboxed` and `--load-error <text>` are the second step's own (below), not for callers

**Two steps, one process:**

- **outside the sandbox** it gets the chain, compiles the viewer profile from it, and replaces itself (`exec`) with `sandbox-exec -p <profile>` running this binary again with `--sandboxed`, the chain passed along as `--rules`. This step opens no file but the config files
- **inside it** it reads, watches and serves (`viewer/session.rs`). Every file is opened here, under the kernel's judgement

**The viewer profile** (`assets/viewer.sb`) is its own, not the tools':

- `(deny default)`, then macOS's `system.sb`, and the toolbox binary itself (to start it; nothing else can be started)
- `stat()` on any path, as in the tools' profile: it tells a missing file from a refused one
- the chain's **read** rules only (`read_rules`: `files-read` kept, `files-*` and `*` taken as `files-read`, every write and network rule dropped), compiled by the same `compile_sandbox_rules` as the tools' profile
- last, so that nothing above can undo them: `(deny file-write*)` and `(deny network*)`, then the audit log's fence (`(deny file-write* (subpath ...))`, above): the log is never writable (it reads as the chain allows)

So it has no network and no writes whatever the rules say, and with no rule matching a path it can't read it: a missing or mistyped config can only make a viewer show less. (`system.sb` itself lets any sandboxed process read some of the operating system's own files, such as `/System` and `/usr/lib`; the process never opens them, since it opens only paths that stay inside the microspace.)

**A chain that can't be had** (a config file that doesn't parse, a rule that doesn't compile) doesn't stop the process: it enters the sandbox with no rules at all, and its state is `error` with the loader's message, until it ends.

**States** (`viewer-state`, first and on every change; content only while `ok`):

| State       | When                                                                                 | Detail                                                                            |
| ----------- | ------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- |
| `ok`        | the file was read                                                                    | none                                                                              |
| `missing`   | no such file                                                                         | `No such file`, or `File removed` once it has been shown                          |
| `refused`   | the kernel refused the open (EPERM), or the path leaves the microspace               | the message and, when a rule decided it, `rule` (below); `outside the microspace` |
| `too-large` | over `SIZE_CAP_BYTES`                                                                | `size`, `cap` and a message                                                       |
| `error`     | anything else: a folder, not a regular file, an I/O error, a chain that can't be had | the reason                                                                        |

**How `rule` is worded.** The kernel says only "refused", so the process finds the rule itself (`read::deciding_rule`): the first rule of the chain's read side that covers the path, as first-match-wins has it. It is worded `<action> <op> <path>, in <where>`: the rule as the config has it, with its path expanded, and the file it is from (`where_label`), e.g. `deny files-* /Users/me/dev/thing/secret/, in the microspace's .microspace/config.toml`. The messages:

- a deny rule covers it: `the sandbox rules refuse this file`, with `rule`
- no rule covers it: `no sandbox rule allows reading this file`, with no `rule`
- an allow rule covers it and the kernel refused all the same (the two disagree, e.g. over a symlink): `the sandbox refuses this file`, with no `rule`

**Content** (`viewer-content`) is the whole file in `CHUNK_BYTES` chunks under one `seq`, with its `media_type` (the extension, then the first bytes: `read::media_type`), `sha256` and `modified`. A new `seq` goes out only when the bytes or the media type differ from what was last sent.

**Live reload** (`viewer/watch.rs`, `session::run`):

- **The watch:** a kqueue watch (`EVFILT_VNODE`, descriptors opened `O_EVTONLY`) on the file, its folder, and each served resource and its folder
- **The debounce:** a sign of change is looked at once things have been quiet for 50 ms, or 150 ms after the first sign, whichever is sooner
- **The folder's watch:** it catches a file swapped in by rename, deleted, or created; a renamed file isn't followed (the path is what is shown)
- **The 1 s poll:** when a watch can't be placed (the folder isn't there, or the rules refuse it) it looks every second instead
- **A dead watcher:** if the watcher thread dies (a `kevent` error other than EINTR) it logs an error line with the errno (target `viewer`)
- **After a death:** the session sees the watcher is no longer alive, counts the watch as not covering and polls every second
- **The 30 s safety poll:** while a watch does cover, a poll looks every 30 s anyway, so a missed event costs at most that
- **The info log lines** (target `viewer`): the watcher starting, each change of coverage with its reason, and a summary every 10 minutes (watch events, looks by event and by poll, changes sent, last seq)
- **The debug log line:** one per look, with why, the path, whether it changed, seq, size and the first 8 characters of the sha

**Resources** (`viewer-resource-request`): a path relative to the document's folder, read under the same profile; one that leaves the microspace is `refused` without being opened. Each one served is watched, and when one changes the document is sent again under a new `seq` (the viewer asks for its resources afresh, so the served set starts again).

**Refresh** (`viewer-refresh`): the state, then (while `ok`) the current reading under its same `seq`, both carrying the request's `tag`.

### Wiki links (viewer/wiki.rs)

- **This section is the rule's one home:** which file `[[target]]` names, by the unique ending of its path (item 175745)
- **The wire:** `viewer-link-request` asks, and one `viewer-link` answers, under the request's `id` and `tag`

- **The target:** the link's file part as the front end sends it, trimmed; no `|label` or `#heading`
- **The root:** the document's work tree, the nearest folder at or above the document's that holds `.git` (a folder, or a worktree's file), no higher than the microspace root; else the microspace root
  - the main checkout's root is the microspace root, and a worktree's is the worktree
- **Root-anchored,** a target starting `$/`: the path from the root, as written or with `.md` added, checked on the disk (not the index); no ending match
  - case-sensitive on every segment, even on a disk that ignores case
  - a symlink is not followed, as in the walk
- **Otherwise, a path ending:** split on `/`; an empty, `.` or `..` segment matches nothing
  - a file matches when its path's last segments equal the target's, or equal them with `.md` added to the last
  - whole segments only: `z/AAA.md` matches `x/y/z/AAA.md`, never `x/y/xz/AAA.md`
  - case-sensitive, and the document's folder plays no part
- **A folder,** only when no file matches: a folder whose path ends so and holds `index.md` (else `_index.md`) matches as that file
- **The answer:** one match is `path`; two or more are `matches`, sorted; none is neither (missing)
  - paths are relative to the microspace root, not the work tree's, so a front end opens them as any other path
- **The files:** every file under the root, walked with the `ignore` crate
  - it honours `.gitignore` and the repository's `info/exclude` (a worktree's too), not the global ignore file
  - a folder without git still honours its `.gitignore`
  - the outer checkout's `.gitignore` is not read
  - it skips dot-prefixed files and folders, `__`-prefixed folders (the walk itself) and `node_modules`, and follows no symlink
  - it reads only what the sandbox lets the process read
- **The index:** built at a reading's first link request, kept for that reading, dropped on a new reading or a `viewer-refresh`
  - it is keyed by last segment, so a lookup filters a few paths
  - a file made while the viewer is open is found at the next reading or refresh
  - debug log (target `viewer`): `wiki index: N files in M ms`

**Tests:**

- `tests/open_file_viewer.rs` runs the compiled binary under the kernel (a deny rule, no rule, the config files, no write and no network through the viewer profile, the cap, resources, the signals)
- `src/viewer/tests.rs` runs the session in process, without a sandbox, since a process that can't write can't record coverage
- `src/viewer/wiki/tests.rs` covers the rule: the examples, whole segments, `$/` and its case, folders, ignored and dot folders, a worktree


## The editor process (editor.rs, editor/)

```
fx-microtoolbox --open-file-editor <path relative to the microspace root> --microspace <absolute microspace root>
```

fx-macroharness starts one per editor session, to hold the text of one file for a human's editor. It reads the file, applies the writer's edits, autosaves, and takes in or merges changes made on disk. The frames are fx-microprotocol's `editor` (its `docs/editor-protocol.md` is the wire's spec, and wins over anything here): JSON lines, down on stdout, up on stdin; stderr is free text. It ends when stdin closes, saving first what waits, or on SIGTERM. The design is fx-agents-arch's `docs/editor-sessions-design.md`.

**Started much as the viewer is:** the same parameters (`--rules`, `--profile`; `--sandboxed`, `--load-error`, `--temp-id` and `--resume` are the second step's own), the same chain from the four config tiers, the same two steps, and the same refusals of a path that leaves the microspace. A chain that can't be had is the state `error`. Unlike the viewer's, the outside step doesn't `exec`: it stays, as a supervisor.

**The supervisor** (`editor.rs`, `supervise`), outside the sandbox:

- works out the writes and compiles the profile, then starts `sandbox-exec` running the second step as its child, with the chain frozen (`--rules`, and any `--load-error`) and `--temp-id` its own pid
- relays frames line by line, up from stdin to the child and down from the child to stdout, and reads nothing in them but an `editor-retarget`; an `editor-handoff` from stdin is refused, on stderr
- closes the child's stdin when its own closes, and ends with the child's exit code once the child's stdout closes
- passes SIGTERM on to the child, then dies of it

**The file moved** (`editor-retarget`, the harness's own: fx-microprotocol 1.95.0). The process keeps its text, revision, selection and history, and watches the new path; but a sandbox can't be widened from inside, and the profile names the old path's writes, so the editor moves to a new process:

- the supervisor passes the `editor-retarget` on, and holds back every frame arriving after it
- the child hands everything on in one internal `editor-handoff` line (`session::Handoff`: the new path, the old, the tag, the text and its format, `rev`, `saved_rev`, the file as last read or written, the problem, a waiting merge, the state last sent, the selection, the history) and stops without saving; it takes no frame after it
- the supervisor starts the next child at the new path, under that path's profile, with `--resume`, writes it the handoff as its first line, then the frames held back. The handoff never goes past the supervisor
- the next child (`Editor::resume`, `arrive`) answers `editor-retargeted` (`from`, `path`, `rev`, the tag) to every watcher, then looks at the file there: the same SHA-256 is no change; a different file is a change from elsewhere, taken in as edits, or a merge when edits wait. It then saves the edits waiting to the new path (`editor-saved`; not while a merge waits, nor where it may not write), and sends `editor-state` if the new path's rules change it (a `read-only` folder)
- a chunked resolve half-received and the autosave's timer are not handed on: the next child saves at once what waits

**What it may write** (`editor/session.rs`, `Access`), worked out from the chain as the AI's tools would have it decided (`read::deciding_rule_for`, `files-write`):

- **the file**, at the path it leads to (symlinks followed: a save replaces the file, never the link), when the chain lets the microspace's AI write it; otherwise the editor is **read only**, its detail naming the rule (`deny files-write ..., in ...`) or saying no rule allows it
- **its temporary file**, beside it (`.<name>.<pid>.fx-editor.tmp`, the supervisor's pid, passed to each child as `--temp-id`, so the profile and the process name the same file), when the chain allows that too: a save is then atomic (the temporary file is made through the folder's descriptor, held open by `nofollow::Dir` and opened without following a link, with `O_EXCL`, written whole with the file's permissions, and renamed over the file by name in that folder; a failed write removes it; sl-mito-2); otherwise it is written in place

**The editor profile** (`assets/editor.sb`) is the viewer's, plus the writes above: the chain's read rules, the standing `(deny file-write*)` and `(deny network*)`, then `(allow file-write* (literal ...))` for each path it may write. A path filter outranks the unfiltered deny, so those two paths, and no others, can be written; the chain's own write rules are never compiled into it. The audit log's write fence (above) comes after them all: the very last line, so even the file the editor holds can't be written if it is one in the log's folder.

**The text** (`editor/text.rs`): UTF-8 with `\n` line ends, as the wire has it. The file's shape is kept: a byte-order mark; CRLF line ends, when every line end is CRLF (a file with any bare `\n` is taken as LF, its `\r`s left in the text, so nothing is lost either way); the final newline or its absence (the text keeps it); and the permissions. Not UTF-8, or a NUL byte in it, is `not-text`; over `editor::SIZE_CAP_BYTES` (5 MiB) is `too-large`, before it is read. The text is a `String`, edited by microprotocol's `editor::apply_changes` (the wire's reference); a 5 MiB cap keeps a copy per step cheap, so no rope is needed.

**Revisions:** `rev` is 1 for the text as first read, one more for each step of edits (the writer's, or the disk's taken in) and each resolved merge; 0 while there is no text. `saved_rev` is the revision the file holds.

**Edits** (`editor-edit`): applied when the state takes edits (`State::editable`, a text, and the file writable) and `base_rev` is `rev`; then sent back to every watcher as `editor-changes` (`origin` `writer`). Otherwise `editor-edit-refused`: `not-editable`, `stale`, or `invalid` (a change that doesn't fit: `apply_changes`'s error).

**The file's conversation's edits** (fx-microprotocol's `docs/file-sessions.md`): an `editor-edit` with `origin` `conversation`, which only the harness sets (it strips any `origin` from a front end's frame), is applied the same way, whoever is the writer, and goes out as `editor-changes` with `origin` `conversation`; the writer's front end makes it one undo group. The revision orders the two: one against a revision the writer has moved past is refused `stale`, with its `tag`, and the conversation reads again. Any other `origin` reads as the writer's.

**The selection** (`editor-selection`, up from the writer as it moves, or the conversation's with `origin` `conversation`):

- kept in the process, in the current revision's offsets, with who set it; sent to every watcher as `editor-selection` (`rev`, `selection`, `origin`, the frame's `tag`)
- one set against an older revision is mapped to the latest through the steps since (`editor::map_span`; the last 64 steps are kept); one for a revision ahead or older than those, with no text, backwards, or outside the text (or inside a character) is dropped, on stderr
- mapped through every later step: the writer's, the conversation's and the disk's `editor-changes`; a resolved merge maps it through the line diff from the old text to the merged one, and sends it again after the new content (every watcher's text is new)
- last in the answer to an `editor-refresh` while one is set, with the refresh's `tag`

**Saving:**

- **autosave** 1 second (`editor::AUTOSAVE_DELAY_MS`) after the last edit, each edit restarting the wait; paused while a merge waits; never for a removed file, even one whose removal the watch has not yet seen: autosave saves `if_present` (Save Again is the human's)
- **`editor-save`** saves at once, and is always answered: `editor-saved` (the current revision again when nothing waits, or when the file may not be written), `editor-state` `save-failed` (the edits kept; the next edit's autosave, or the next `editor-save`, tries again), or, while a merge waits, `editor-state` `merging` with its `tag` (nothing is saved until the merge is resolved). With `if_present` (since mitp v4.5.0) the process checks, at the moment of writing, that the file is still on disk: gone, nothing is written, the text and revision are kept, and the answer is `editor-state` `missing` with the `tag`; without it a save writes a removed file back (Save Again)
- **the end of input** saves what waits, as autosave would: as an `editor-save` with `if_present`, so a file that is gone is not recreated

**Changes on disk** (`viewer/watch.rs`'s kqueue watch on the file and its folder, settled as the viewer's): a new signature is read, and told from its own saves by the SHA-256 of the bytes.

- **nothing waiting:** the difference is sent as `editor-changes` (`origin` `disk`), worked out line by line (`similar`'s Myers diff, bounded at 2 s), so a view keeps its cursor and scroll outside the lines that changed; then `editor-saved`
- **edits waiting** (or a merge already): `editor-state` `merging`, then `editor-merge`: the disk's text, and the differences as spans of whole lines in UTF-16; a later change replaces the merge. If the disk's text turns out to be the editor's own, there is nothing to merge: it is `editor-saved`
- **`editor-resolve`** (in chunks, naming the merge by its `sha256`; an older merge's is dropped) makes the merged text the next revision, written as the disk's file writes it: `editor-content`, `editor-saved`, `editor-state` `ok` to every watcher
- **removed:** `missing` (`File removed`), the text kept and still editable; it is taken in as above if it returns; an `editor-save` without `if_present` writes it back. A file missing at opening is `missing` (`No such file`) with no text, until it appears

**Refresh** (`editor-refresh`): the state, then the content (while there is a text), then the merge (while one waits), then the selection (while one is set), each carrying the `tag`, and last `editor-refreshed` with the revision and the `tag`, so the asker knows the answer is whole: the file's conversation reads the text this way. The harness's own `editor-take-over`, and any frame it doesn't know, are refused on stderr.

**Tests:** `tests/open_file_editor.rs` runs the compiled binary under the kernel (autosave through the sandbox with the file's shape kept, changes on disk and a merge, a removed file saved again, a read-only and a refused rule, no other write and no network through the editor profile, a retarget moving the editor to a new sandboxed process that saves the waiting edit at the new path, and SIGTERM ending both processes); `src/editor/tests.rs` runs it in process, without a sandbox (the text, the edits, autosave's timing, saves and their failures, a save with `if_present` and the end of input never recreating a removed file, changes on disk, the merge, the caps, a conversation's edit while the writer writes, the selection mapped through edits, a change on disk and a merge, and a retarget: the edit waiting landed at the new path with the revision, selection and history kept, a different file there taken in or merged, new rules there a new state, and the loop stopping at the handoff and resuming from it).


## The shell process (shell.rs, shell/)

One shell of a folder session's terminal (fx-microprotocol's `shell` frames, `docs/shell-protocol.md` there): a bash or zsh on a pseudo-terminal, for the process's whole life, so a `cd`, a variable or an activated venv carries from one command to the next. The human types into it, and the AI's commands run in it, one at a time; the frames tell each command's output, status and working directory apart from the prompts and from each other.

**The process** (`shell.rs`):

- The rules are the chain's: `--rules` when the caller froze them (MICA's), else the `[toolbox]` rules of the four config tiers, loaded once at start as the viewer and editor do.
- The shell is the user's `$SHELL` when it is a bash or a zsh (their login shell), else Homebrew's bash or `/bin/bash`; `--bash` names one, and a zsh by that name is driven by its own integration (`INIT_ZSH`: `--no-rcs -o no_zle`, the login config (`$ZDOTDIR` or `$HOME`: `.zshenv` first, so it can move `ZDOTDIR`, then `.zprofile`, `.zshrc`, `.zlogin` from wherever it points) read by the integration in a login shell's order less `/etc/zshrc`, `PATH` restored after `/etc/zprofile`, `precmd` hooks for the marks, `print -s` for the history, `PROMPT_EOL_MARK` empty and `no_prompt_sp`/`no_prompt_cr` so no fill is drawn).
- `openpty` gives the terminal, at `--rows` by `--cols` (24 by 80 by default). bash starts in its own session with the terminal as its controlling one (`setsid`, `TIOCSCTTY`), and a pipe as its fd 3: the command pipe.
- Sandboxed, bash runs under `sandbox-exec` with the AI's tools' profile (`session::seatbelt_profile`), plus plumbing: its own terminal device and `/dev/tty`, readable, writable and controllable whatever the rules say. Its environment is the tools' (`session::child_env`: the proxy variables when `--proxy-port` comes; no network otherwise), plus a terminal's (`TERM=xterm-256color`, `COLORTERM`) and `MS` (the microspace root). It starts with no `MICA_AGENT_TMP` or `MICA_CONVERSATION_TMP` (an inherited one is stripped) and no `MS_TMP` anywhere: the hub starts the process for the folder session and it outlives an agent, so nothing on its command line names the agent's scratch folder. The agent's identity comes per command instead (fx-microprotocol 5.11.0): see "The agent's identity" below. `--unsandboxed` runs it on the host, the human's own shell.
- **The `$/` hint** (`Running.hint`): an agent's `shell-run` whose command has `$/` at the start of a word (`session::dollar_slash_slip`, as in run-shell) ends its output, once the command is done and before `shell-done`, with the `DOLLAR_SLASH_HINT` line, carrying the run's id so the result has it. On a filtered run the line carries the sent mark, so the model gets it whatever the filter. A run with `head` and no `tail` keeps only its first marked lines, so a line at the end would be cut: its hint comes first instead (at the output mark, before the command's own output), marked sent, and spends one of the `head` lines (`Judge::spend`). A run with a `tail` (or only a filter) has the hint last. The command is never rewritten; the human's own commands get no hint.
- **stderr has its own terminal.** A second `openpty` gives the commands' stderr a pty, `isatty(2)` true, kept at the main terminal's size through every `shell-resize` (both masters get TIOCSWINSZ). Its slave is bash's fd 4 (moved above fd 10, then `dup2`ed in `pre_exec`); `RUN_LINE` runs the command with `2>&4 3<&- 4>&-`. The profile allows both tty devices. A third reader thread reads its master.
- Threads read the terminal and stdin and wait for bash; the main loop is the session (below). When stdin ends, the shell is hung up (SIGHUP, then its process group killed after a grace); when bash ends, what it wrote last is drained, then `shell-exited`.

**The integration** (`shell/session.rs`, `INIT`, `BOOT_LINE`, `RUN_LINE`): bash starts with `--noprofile --norc --noediting -i`, an empty `PS1` and `PROMPT_COMMAND`, so nothing is drawn before the integration is in. The process types `BOOT_LINE` (its leading space keeps it out of the history), which reads `INIT` from the command pipe and runs it:

- It loads the human's own config as a login bash would (`/etc/profile`, then the first of `~/.bash_profile`, `~/.bash_login` and `~/.profile`), so their prompt and aliases are there; `PATH` is put back to what the shell started with after `/etc/profile` (whose `path_helper` puts the system folders first), so the harness's order wins and their own profile adds to it.
- It wraps their `PROMPT_COMMAND`: it keeps `$?` first, runs theirs, then marks the prompt: OSC 7 (the directory, `pwd -P`), OSC 133 D with the status, OSC 133 A, and an OSC 133 B added to the end of their `PS1`.
- Each command is `RUN_LINE` typed on the terminal and its fields (directory, stdin, command) sent NUL-separated on the pipe. `__fx_take` reads them, puts the command in the history as typed, marks OSC 133 C, and `cd`s to the directory; the command then runs by `eval` at the top level, with `</dev/null` for `stdin: none`, and never with the pipe. Neither line is echoed or kept in the history (the space, `HISTIGNORE`).

**The session** (`shell/session.rs`, `Shell`, over a `Terminal`: the real one or a test's fake):

- The scanner finds the marks in the terminal's bytes, cut across reads or not (an OSC ends at BEL or ESC \\); every byte still goes out in order, base64, in `shell-output`.
- The first A is `shell-ready`. Bytes from a command's C to its D carry its `id`; the rest (prompts, the shown command, the human's own typing) carry none.
- A `shell-run` is queued; at a B (the prompt drawn) the next one starts: `shell-started`, the command shown as typed (after a `cd` to its `cwd`, shown too, when the shell is elsewhere), `RUN_LINE` and its fields (folder, stdin, the identity, the first command, how many follow, those). At the next A, `shell-done` with the D's status and the OSC 7's directory.

**The agent's identity** (`env` on `shell-run`, fx-microprotocol 5.11.0; `Run.env`, `IDENTITY_VARS`, the integration's `__fx_env`): the harness sends `MICA_AGENT`, `MICA_CONVERSATION`, `MICA_AGENT_TMP`, `MICA_CONVERSATION_TMP`, `MICA_MICROAGENT_CONFIG` (the agent's package, an absolute path) and `MICA_HOME` (the agent's home directory as an absolute path, so `cd "$MICA_HOME"` goes home from any shell; `IDENTITY_VARS`, `HOME_ENV_VAR`) for that one command; any other name is dropped. A shell never starts with `MICA_HOME` or `MICA_MICROAGENT_CONFIG` (an inherited value is stripped, as the scratch folders are): the hub's process cannot know an agent's home. Before each command the integration unsets all of them, then exports those the run carries, so a run with none (or an empty map) finds none and a stale identity never lingers. The values travel as NUL-separated fields on the command pipe (a count, then a name and a value each), read whole with `read -r -d ''` and exported as `export "$name=$value"`: data, never evaluated, so quotes, spaces, newlines and `$(...)` come through intact. A value holding a NUL refuses the run (status 2), as a command does. Nothing is shown: the human sees the command as typed, with no `export` and no values. The variables are the shell's until the next run replaces or unsets them, so a command the human types at the prompt in between sees the last agent's identity (accepted, design decision D3): `fx-macromail` typed there acts as that agent, and has `--force` for the rare case that is wrong.
- The terminal's echo is off at the prompt (the session shows the command) and on while a command runs, for the human's keys (`shell-input`, written only then); at each prompt, what was typed and not read is dropped, so it can never run as a command line.
- `shell-interrupt` is a typed ^C while a command runs, so the terminal sends SIGINT to the foreground process group; idle, it does nothing. `shell-cancel {id}` drops a queued command, answered at once with `shell-done` and status 130, never started; for the running command it is a `shell-interrupt`; for one ended or unknown, nothing. A command holding a NUL can't be sent: it ends at once with status 2.

**The kind marks** (`microprotocol::shell`, fx-microprotocol's `docs/shells.md`, "The kind mark"): where the kind of the bytes changes, the session writes `ESC ] 7717 ; kind=K BEL` into `shell-output` (none when it has not changed): `prompt` at the A, `command` (with the run's `origin`) before the shown command, `stdout` at the C, `stderr` before a chunk from the stderr terminal, `stdout` again before the next main chunk. An agent's command is shown in `ESC[1;97m` ... `ESC[0m`; a human's as typed. The AI's results are unchanged.

**The filter** (`shell/filter.rs`; fx-microprotocol's `docs/shells.md`, "The filter"): a `shell-run` with `filter` (a regex, Rust `regex` syntax) is a filtered command.
- **The marks:** its command marks carry `filter=1` (`command_mark_bytes`); the shell judges each line of its output, stdout and stderr alike, as the line ends, and writes `SENT_MARK` just before the `\n` (after a `\r` of `\r\n`) of each that matched, so the cursor is still on that row. Nothing is held back: the bytes go down live, as without a filter
- **The judging:** the line's text with colour and other escape sequences stripped (`plain_text`); a `\r` rewrite (a progress bar) is judged by its last text, once, when the line ends; each stream keeps its own line, so a line cut between reads is judged whole
- **A last line with no `\n`** is judged at the command's prompt mark, and its sent mark goes down then; when both streams end on an unfinished line, both marks come at the end, after the stderr text
- **A bad regex:** the run is refused, never run unfiltered: an error line as the command's output, and `shell-done` with status 2
- **Head and tail:** a `shell-run` with `head` or `tail` above 0 is a filtered run too (`filter=1`); with no `filter`, every line matches. With `head` and no `tail`, only the first `head` matching lines get the sent mark (counted across both streams, and the unfinished last lines), so the terminal dims exactly what the model does not get; with `tail`, alone or with `head`, every matching line is marked, since which are last is known only at the end, and the harness picks the first `head` and last `tail` of the marked lines. 0 or absent is no limit; a run with only 0s is not filtered
- **Not here:** the one-shot runner's `run-shell` (no shell process, no marks, its own result format) takes no `filter`; the harness builds a filtered result from the marks, and miha filters the output it collects itself

**Multi-line commands** (`shell/split.rs`): a command of several top-level commands is shown one at a time, each just before its own output.

- `split_commands` cuts the text at newlines (and only there) that end a top-level command; a conservative scanner, so a quote, heredoc, `if`/`for`/`case`/function body, parenthesised group or a line ending in `\` stays whole. When unsure (backticks, `$'`, unclosed quotes, unbalanced keywords, a trailing operator) it returns the whole text as one chunk, which looks exactly as a one-line command does.
- The record on fd 3 is `dir NUL in NUL first NUL N NUL` then the N remaining chunks, each ending in NUL. `RUN_LINE` loops: it evals a chunk, and while it succeeded and chunks remain, `__fx_next` reads the next one, writes `ERR_END` to fd 4 and prints the OSC `7718;next`. A failure ends the loop, and the status of the last command run is the run's (kept by `__fx_ret`; an interrupt reads as 130). Each chunk is an `eval` at top level of the one shell, so state carries across.
- At a next mark the session holds the main output until the stderr sentinel is seen (`err_seen` against `err_need`, one more need for each End and Next mark), then shows the chunk: the command mark with its origin, the text (in `AGENT_COMMAND_SGR` for the agent), `\r\n`, and the stdout mark. The first chunk is shown at the start, as before. The model's result is unchanged.
- Leftover fields of an interrupted run are drained by the next `__fx_take`.

**No colour** (`shell/colour.rs`, `Decolour`): the only colour in the panes is the agent command's own (`AGENT_COMMAND_SGR`).

- Each terminal's bytes (stdout and stderr, each with its own `Decolour`) pass through it before the scanner, the backlog, the prompt replay and the events see them, so the AI's result is uncoloured too.
- In every SGR sequence (`ESC [ ... m`) it drops the colour parameters: `30`–`39`, `40`–`49`, `90`–`97`, `100`–`107`, `59`, and `38`/`48`/`58` with their arguments (`;5;n`, `;2;r;g;b`, and the colon forms). The rest stays (bold, dim, underline, reset...); a sequence left with no parameters is dropped, but a bare `ESC [ m` or an empty parameter (a reset) stays.
- Every other sequence (cursor, OSC including the margin's marks, the alternate screen) passes untouched. A CSI cut between two reads is held back, up to a limit, and stripped when the rest comes. The agent's command text is written by the session after the strip, so it keeps its colour.
- There is no setting, and `TERM` and `NO_COLOR` are not touched: programs still see a terminal.

**Never a pager.** The shell starts with `PAGER=cat`, `GIT_PAGER=cat`, `MANPAGER=cat` and `GIT_TERMINAL_PROMPT=0`, replacing any inherited values, so `git diff` and `man` write straight through.

**An interrupt always ends the command.** `shell-interrupt` (and `shell-cancel` of the running command) types ^C. The process loop then starts a clock (`ESCALATE_AFTER`, 3 s); if the command is still running when it ends, `Shell::escalate` sends SIGTERM to the terminal's foreground process group (`TIOCGPGRP` on the master; never the shell's own group), and after another `ESCALATE_AFTER` SIGKILL. Each signal is noted in the command's output (`[shell-interrupt: the command did not end on ^C: sent SIGTERM]`). The shell then reports the command's end as usual and goes on with the queue.

**Keys for programs that read fd 2.** Some programs (`less`) take their keys from stderr's terminal when it is one. A `shell-input` goes to the main terminal, and also to the second terminal when a program has taken it out of line mode (`ICANON` off). Turning echo on at a command's start leaves the main terminal alone when a program has already changed its modes.

**Ordering.** The two terminals are read by different threads, so the prompt function writes `ERR_END` (`ESC ] 7719 ; end BEL`) to fd 4 just before the D and A marks. At the D the session holds later main bytes until `ERR_END` has come from the stderr terminal (or `ERR_GRACE`, 500 ms, passes, or the shell exits), so stderr lands in its place and `shell-done` follows all of it. An `ERR_END` cut between two reads is not lost: the stderr side holds back a tail that could start one and joins it to the next read (a tail that never completes goes down with the next text, or when the wait stops). The stderr reader can also run ahead of the main one, so stderr read past an end whose mark the main side has not reached is held with the number of ends before it; a piece goes down when the main side reaches the command it belongs to (its show, or the D mark of the last command, before `shell-done`), never later than that.

**Tests:** `src/shell/tests.rs` runs the session in process over a fake terminal (the marks cut across reads, a command's output told apart from the prompt and its echo, queued commands run in order, an interrupt only while busy, a cancel dropping a queued command or interrupting the running one, input dropped when idle, a `cd` reported and a run elsewhere `cd`ing there first, a run's `env` sent in name order, filtered and never shown, a NUL in it refusing the run, the end, the parameters, the profile and the environment); `tests/shell.rs` runs the compiled binary with a real bash on a real pseudo-terminal (and again with a real zsh) (queued commands one at a time with their output, status and folder, the human's profile and prompt command kept, a clean history, an interrupt, a cancel of a queued and of the running command, a terminal command reading keys and a `none` one reading nothing, a run's `env` exported for that command with awkward values intact and unset for the next run without it, and, under the kernel, a sandboxed shell writing only where the rules allow). Those need a pseudo-terminal, which the sandbox refuses, so they run outside the sandbox.


## The built-in tools (builtins/)

The shipped tier of curated unsafe scripts, compiled in: `read_file`,
`write_file`, `edit_file`, `fetch_url`, `web_search`, `read_binary`, and
the file primitives (`file_ops`, `file_find`: above, "A file session's toolbox"). Each
defines a `Tool` (name, published params, CLI switches, its `run`), and the
table is the manifest the harness synthesizes tool definitions from. They
run as children of the runner (`--builtin NAME`), never in the runner
process' own authority --- one code path for every tool. Shared plumbing
(`helpers.rs`): path resolution and pagination, the sha guard `edit-file`
and `write-file` refuse-on-drift with, atomic writes staged in `TMPDIR`,
the fetch pipeline (HTML to markdown via htmd, JSON pretty-printed, raw
otherwise, size caps), the web-search clients (Exa's JSON API; DuckDuckGo's
server-rendered HTML regex-parsed, a structural surprise degrading to fewer
results, never a crash), and the attachment outcome.

**edit-file's `anchor`** (UX wave 3, backlog `20261121061009-edit-file-not-sed`). Agents were changing files with `sed -i` and `perl -pi` through `run-shell`, with no sha check, no receipt and no rule text for the path, and mostly to anchor a match to the line (`s/^status: wip$/status: done/`): a scan of the agents' transcripts (read only) found that anchoring (`^`, `$`, or both) in most of the non-plain uses, beside plain substitutions (which `edit-file` already covers), line-number edits and several expressions at once (a batch `edits` covers those). So an edit takes one more optional field, `anchor`, and no regex:
- `"line_start"`: `old_string` must start at the start of a line; `"line_end"`: it must end at the end of a line; `"whole_line"`: both, so it is whole lines (a multi-line `old_string` is whole lines from its first line's start to its last line's end; a trailing newline in `old_string` is part of it and ends the line by itself; the end of the file and a `\r\n` both end a line, so CRLF files work)
- the same exactly-once rule, counted over the matches where the anchor holds: `status: wip` that also sits inside `note: status: wip` is still one match with `whole_line`. No match where it must sit says where the text does occur (`old_string occurs on line 2 but never at the start of a line`); more than one lists the lines (`matches 2 locations at the start of a line (on lines 1, 3)`); the receipt, the sha check, the all-or-nothing batch and the UTF-8 refusal are unchanged
- it is a field of the single form (`anchor` beside `old_string`) and of each edit in `edits` (so each can differ); `anchor` beside `edits` is refused; an unknown value is refused naming the three; an unknown key in an edit object is refused (`edits[N] has an unknown field 'x'`), never dropped, so a field a toolbox doesn't know can't run its edit unanchored on a newer client's say; null or empty is no anchor, the plain rule (every existing call is unchanged)
- the tool's published schema and description are mitp's (`microprotocol-sandbox/shipped/edit-file.frontmatter`), so the toolbox accepts `anchor` ahead of the schema listing it; until mitp lists it a model can't pass it. Tests: `builtins::edit_file::tests::anchor_*`, `no_anchor_is_the_plain_exactly_once_rule`

**The confined handle of the `-unsandboxed` file twins** (`builtins/confined.rs`; arch's sym-mito-1, 2026-11-28). A sandboxed `read-file`, `write-file`, `edit-file` or `read-binary` has the seatbelt profile, which judges where a path really leads; the `-unsandboxed` twin runs on the host after the human's y/N, and the prompt shows the path as typed. A link in a path (`/tmp/x` is `/private/tmp/x`, and the human's folders link into fx-microskills) would let the approved path differ from the path used, and a background shell can swap a link in between the prompt and the write. So an unsandboxed built-in walks its path by file descriptor and refuses a link in any component, the last included:
- **the marker:** `session::script_env` sets `MICA_CONFINED_PATHS=1` in the child's environment for a built-in run unsandboxed, and removes it for every other run, whatever the environment or `[toolbox.env]` brought; an agent cannot set the toolbox's own environment. `confined::active()` reads it (a test forces it, per thread, with `confined::forced`)
- **the early check** (`helpers::link_refusal`, first in each tool): a readable refusal, `error: 'PATH' goes through a symlink (LINK) --- ... the real path is REAL --- call again with it`. The retry with the real path passes. A dangling link, and a link whose target is inside the same root, are refused alike. It does not guard the open: the walk does
- **the walk** (`confined::open_parent`): open `/`, then each directory of the path with `openat(..., O_NOFOLLOW)` (macOS: `O_SEARCH`, so a parent need not be readable: a sandbox that denies `file-read-data` on it still lets a path through), `..` as the physical parent. A failed open whose name is a link (`fstatat` with `AT_SYMLINK_NOFOLLOW`) is `Stop::Link`; the walk is at execution, at the open itself, so there is no check-then-open gap in the parents
- **reads** (`open_read`): the leaf is opened `O_NOFOLLOW` in the directory the walk holds, and size and bytes come from that descriptor. **Writes** (`confined::write_atomic`, from `helpers::atomic_write`): the stage is made in the directory the walk holds (`.NAME.<random>.mica-tmp`, `openat` with `O_CREAT | O_EXCL | O_NOFOLLOW`), written, `fchmod`ed to the target's mode (or the umask default for a new file) and renamed with `renameat` within that directory. It is never staged in `TMPDIR`: that is `$/tmp`, which a sandboxed background shell can write, so a stage there named by path could be swapped for the agent's own file or a link between the write and the rename (arch/reviewer's F1). A link at the leaf is refused (`ELOOP`), a link swapped into a parent after the early check is `ELOOP` too, and nothing is written (`atomic_write` says so); a failed rename unlinks the stage. If the parent is a folder an agent can write, it could write the target already, so nothing is widened. That holds while no single file is write-denied inside a writable folder (today's denies are all folders); a file-level write deny inside a writable folder is not covered, since an agent watching the folder could swap the visible stage in the window. The sandboxed twin keeps the `TMPDIR` stage, which the seatbelt's single-file grants need; an unsandboxed write has no seatbelt and so no `EXDEV` refusal
- **`rev`:** `read-file` with `rev` reads git on the resolved path, which is not race-free; the early check still applies
- **tests:** `confined::tests` (a link in a parent, at the leaf, with a target inside the root, dangling; swapped in after the early check, for a write, a read and a leaf, by `confined::after_the_check`; the stage beside the target and none in `TMPDIR`, with an agent's swap of `TMPDIR` in the window (`confined::after_the_stage`); the mode kept; a failed write leaves no stage; macOS's `/tmp`, `/etc` and `/var`, refused with the resolved path and then passing; a plain path, `..`; off by default) and `session::tests::only_an_unsandboxed_builtin_is_confined`

A denied network host reaches the fetch and search clients two ways, and both get a note naming the host, the port and the `[toolbox]` allow rule to add: the kernel's EPERM (message contains "not permitted"), and the session proxy's refusal of the CONNECT, which ureq reports as a `ConnectProxyFailed` error, not as the proxy's 403 status.

The fetch and search clients are ureq 3, pinned exactly (`=3.5.2`: `ureq-unix` is built on its `unversioned` transport traits, which do not follow semver, and its pin is this one); a status of 400 or more is a response, not an error (its body names a proxy's rule), and at most five redirects are followed. The MCP HTTP client is still ureq 2 (the `ureq2` dependency), as its tests are behind a fake proxy and need no socket.

**The `unix-endpoint` feature** (the human and arch, 2026-11-24): with it on, fetch-url's and web-search's URL may be `http+unix://<socket path, every byte but A-Za-z0-9-._~ as %XX>/<request path>`, which is requested as plain HTTP for its path over that Unix socket (`ureq-unix`: no TLS, no proxy, `Host: localhost`; the page's final URL reads as the socket's own, so relative links resolve against it). It exists only so the tests can run a fake server on a Unix socket inside the sandbox; the gate passes `--features microtoolbox/unix-endpoint`, and **every shipped build has it off**, where `ureq-unix` is not compiled at all: `check_web_scheme` refuses `http+unix` and `unix:` for fetch-url (the scheme is not `http` or `https`), `route` refuses a socket URL in web-search's configured endpoint, and neither makes a connection. A socket can be any local service (a container runtime's), so no URL a model supplies may reach it. The decision is separate from the build flag (`UNIX_ALLOWED`, from the feature), so the refusal is tested in every build, the gate's included: `a_build_that_does_not_allow_sockets_refuses_a_socket_url` (helpers) runs `route_for`, `get_url_for` and `post_search_for` with sockets not allowed, and a listener on the socket sees no connection. The flag itself is checked two ways: `fetch_url_refuses_a_socket_url_without_connecting`, `web_search_refuses_a_socket_url_without_connecting` (`builtins`) and `a_shipped_build_does_not_allow_sockets` run only without the feature (a plain `cargo nextest run`), and the ship skill's release build is followed by `! cargo tree -p microtoolbox -e normal -i ureq-unix`, which must find no `ureq-unix` in the release's graph. With the feature, `a_test_build_routes_a_socket_url_over_its_socket` checks the routing. `ureq-unix` is fx-microloop's crate, read from its local checkout by release tag (`v1.109.0`), as the shared crates are.

A failed CONNECT is not always a denial: an allowed host that is down or does not resolve fails it too. So the runner puts the chain's network rules, as JSON, in a built-in's environment (`MICA_NETWORK_RULES`, `session::script_env`; no other child gets it), and the client judges the host against them, first match wins and no match denies, as the proxy does (without the proxy's private-address guard). Denied, or rules not given or unreadable: the add-a-rule note. Allowed: a note that the proxy could not connect, and no rule to add.

**`render-web-page`** (`builtins/render_web_page.rs` and `builtins/render.rs`; arguments `url`, `offset` and `limit`, like fetch-url's without `format`: the page is always markdown) returns the page as Chrome shows it, JavaScript run, for pages a plain `fetch-url` GET returns empty or blocked. fetch-url has no `render` argument (one way in). **Every use of Chrome needs a human's approval**, so `render-web-page` is an unsandboxed-only tool (fx-microprotocol 4.2.0, `scripts::UNSANDBOXED_ONLY_SCRIPTS`): the harness offers it only as `render-web-page-unsandboxed`, which the human approves with y/N on each call, and sends it to the toolbox under its bare name with `sandboxed: false`. The runner (`dispatch`) refuses a sandboxed call (`is_unsandboxed_only`) with an error naming `render-web-page-unsandboxed` and the human's approval, before any script or browser is looked for; the tool refuses again if it finds itself sandboxed (`sandbox_check(getpid(), NULL, 0)`); and in a file session it is an unknown tool, as the harness does not offer it there. `run-unsafe-script` and `run-safe-script` cannot run it by name (`find_curated_script` hides it, as it hides the file primitives): it is not among the scripts they list. Chrome is never started in a refused call. The toolbox's profile also has no rule for Chrome's or Chromium's Mach rendezvous names, so a browser started from a sandboxed shell aborts at launch and `run-shell` cannot get round the gate. Unsandboxed, it runs `Google Chrome` (else `Chromium`, in `/Applications` then `~/Applications`; `FX_CHROME_PATH` names another binary) with its own sandbox on (no `--no-sandbox`), `--headless=new --dump-dom --virtual-time-budget=10000`, on a throwaway `--user-data-dir` (a folder in `std::env::temp_dir()`, mode 0700, deleted afterwards). When a session proxy is set (`proxy_for`), its network goes through it (`--proxy-server`, loopback included), so the `[toolbox]` network rules judge every request as before, and a refused CONNECT (Chrome's `ERR_TUNNEL_CONNECTION_FAILED` error page) gets the same add-a-rule note; with none set, Chrome connects directly. The wait is bounded twice: the virtual-time budget bounds the page's own timers and requests, and a 60 s wall clock kills Chrome's whole process group (it runs in one of its own). Stdout is capped at the fetch size cap. The DOM then takes the plain fetch's path (HTML to markdown, paging). Read only: a fresh profile (none of the user's cookies), no input, no script of ours. Not installed: an error naming the places looked in. To try it by hand, unsandboxed: `echo '{"protocol":1,"tool":"render-web-page","args":{"url":"https://example.com/"}}' | fx-microtoolbox --builtin render-web-page --json`. **The old name:** the tool was `browse-website` until fx-microprotocol 6.7.0; for one release the old name still reaches it (`--builtin browse-website`, a door request, the runner's dispatch: all through `scripts::current_name`), so anything persisted under it keeps working; the harness compares persisted names by `current_tool_name`. The alias goes in the release after.

The tools' error strings (`ValueError:`, `TypeError: ...` for a bad
argument, `[Errno N] ...`) are part of the tools' spec: the model reads
them, and the builtins golden (`tests/golden/builtins.txt`) pins them.


## Reminders (reminders.rs)

- **What:** an agent's own `reminders.json`, in its package (`<slug>.agent/`)
- **Tools:** `reminder-set` and `reminder-cancel` run in the runner, which is not sandboxed; the sandbox refuses writes under `*.agent/`, and this is the one narrow exception
- **Which package:** found per call from the stamp in `MICA_AGENT`, looked for in `MICA_HOME` and in its `agents/` folder, never from an argument
- **Store:** `{"version": 1, "reminders": [...]}`, written whole through `reminders.json.tmp` and a rename, under a `flock` on `reminders.json.lock`
- **Unreadable file:** moved aside to `reminders.json.bad`
- **Offered only when** miha lists them; the toolbox adds no wire
- **Command:** `fx-microtoolbox reminders ran|skip|enable|exit|cancel|import --package P ...`, for miha (`ran`, `exit`) and maha (`skip`, `enable`, `cancel`, `import`)
  - `exit --id X --code N` sets `last_exit` only; a gone id is no error
  - `skip --id X`: a due time passed with the agent inactive; moves `next_due` after now as `ran` does, leaves `last_ran` alone, removes a one-off
- **The off switch:** `enabled` is a bool, default true, written only when false, so an old file reads as on
  - `enable --id X --off` sets it false and leaves `next_due`
  - `enable --id X --on` sets it true and `next_due` to the next slot after now, so no burst of missed runs
  - `--on` for a one-off whose time has passed is refused as `error: passed:` and it stays off
  - the agent's listing (`reminder-cancel` with no id) marks an off reminder `(off)`
- **A call reminder:** `reminder-set` may take `call` (`{tool, args}`) and `timeout`, in place of a `prompt`
  - The store holds and checks them; miha and maha run the call
  - `tool` is `run-shell`, or the tool name of a curated script of any tier
  - `args` is an object; for `run-shell`, `command` is needed, and `timeout`, `shell`, `name` and `resume` are refused
  - An `unsandboxed` that is not `true` is stored as `false`, so a stored call never widens the live call
  - `timeout` is 1 to 600 seconds, only with a `call`, and unset means 60 at the reader
  - `prompt` is optional with a `call`; a call with neither prompt nor label is labelled by what it runs
  - A bad call is refused as `error: bad-call`
  - `last_exit` is the last run's exit code (`-1` for a timeout or a lost run)
  - `reminders import` skips an entry that holds a call
  - `--features` lists `reminder-calls`
- **Limits on `reminder-set`:** `Schedule::check_reminder()` (an `every` of 1 minute or more, not the 1 hour of a scheduled prompt), and a first firing at least 1 minute ahead for `at`, `every` and `calendar`
  - A nearer time is refused as `too-soon`, never moved
  - `reminders import` drops an entry that fails `check_reminder()`
- **Schedule forms and next-due maths** are `microprotocol::scheduled_prompt`'s


## The shells' package files (shell_store.rs)

- **What:** `shells.json` and `stopped.json` in the agent's package; shapes in fx-microprotocol's `docs/agent-shells.md`, "The package files"
- **`shells.json`:** the `resume` shells, `{label, cwd, command}`, rerun at every start; one per label, at most 8; a `resume` command that ends is dropped, whoever waits for it or none does (the holder's end hook, `Store::forget`; also `Store::forget_ended` for its call's answer), so a command that is over is not rerun; a clean stop keeps every record; a command stopped by ^C or a kill also ends, so its record is dropped (a stopped command is not rerun)
- **`stopped.json`:** the commands a clean stop interrupted, replaced whole at each stop; the micro harness reads and deletes it
- **Writer:** `--serve` alone, never a sandboxed runner child (the sandbox refuses writes under `*.agent/`)
- **Written like reminders:** one `flock` on `shells.json.lock`, a `.tmp` file and a rename; an empty list removes the file; an unreadable file is moved aside to `<name>.bad`
- **Command:** `fx-microtoolbox shells import --package P --file F`, for maha's migration; skips entries with no label or command, a label already kept, or past the limit


## Driving Chrome (chrome/)

The tools `chrome-open`, `chrome-read`, `chrome-screenshot`, `chrome-act`, `chrome-tabs` and `chrome-close` drive a real, visible Google Chrome on a dedicated profile (design: arch's `docs/chrome-driving-design.md`). They are built-ins like the others (`--builtin NAME --json`, children of the runner), and like `render-web-page` they have no sandboxed form: `runner::dispatch` refuses a sandboxed call (`chrome::REFUSED`) before anything is touched. Their names, front matter and the no-sandboxed-form rule come from microprotocol (`UNSANDBOXED_ONLY_SCRIPTS`, `is_unsandboxed_only`, since 5.7.0); a test holds the tool parameters to the front matter's arguments.

- **Off unless enabled:** the settings are the typed `[toolbox.chrome]` section (`enabled`, `allow`, `deny`; microprotocol-sandbox 5.9.0, `chrome_config`), resolved across the user, macrospace and microspace levels: `allow` and `deny` are unions, `enabled` is the most specific level's. `SessionPolicy::from_argv` loads it once (`toolbox_config::load_chrome`) and sets the three internal env rows `FX_CHROME_ENABLED`, `FX_CHROME_ALLOW` and `FX_CHROME_DENY` from `ChromeConfig::env_rows()`, last, over anything else in the env (the config files may not name them), and `chrome/policy.rs` reads only those, so a page or an agent cannot change them. **Safe mode:** if any config level fails to load, Chrome is off (`chrome_rows`), never a shorter deny list. A call with it off says so and starts nothing. The shipped deny list (`platform.claude.com`, `claude.ai`, `console.anthropic.com`, `accounts.google.com`) is in the code: a microspace adds to it, never removes from it. A deny entry is a host (and its subdomains) or `host/path-prefix`; the host is compared without case and a trailing dot on the URL's host is ignored (`https://claude.ai./` is claude.ai), as is one on an entry's host; the path of both the URL and the entry is percent-decoded once, repeated slashes are made one, and the result is compared without case (`/%73ettings/tokens` and `//settings/tokens` match `github.com/settings`, and `%c3%a9` matches `%C3%A9`); write a deny prefix without a trailing slash, and know that a prefix does not cover matrix parameters (`/settings;x=1`) or a route carried in the query; `allow` entries skip the per-site prompt, never the per-call one.

- **The broker** (`chrome/broker.rs`; `fx-microtoolbox --chrome-broker [--stop]`): the one process that holds Chrome. The first `chrome-open` starts it detached; it listens on the 0600 Unix socket `<state dir>/chrome/broker.sock` (the folder, 0700, also holds `profile/`, Chrome's user-data dir, and `broker.stderr`, the broker's stderr, which holds only a crash before its logger starts). A request is one line `{"tool","args","agent","owner","tmp","transfer"}` (one with no `agent` is refused; an `owner` of 0 or 1 never replaces a real owner already held), the reply `{"ok":true,"result","attachments"?}` or `{"ok":false,"error"}`. One agent holds it at a time (another is refused); it exits, quitting Chrome, when the owner process is gone (the serve process, whose pid `serve` hands every runner as the argument `--owner-pid` (a built-in gets it as the row `FX_TOOLBOX_OWNER_PID`; no other child sees it): a tool's own parent is its runner, which ends with the call; with no session the owner is 0, none), after 30 minutes without a request, on `chrome-close` of the last tab, on `--stop`, or when Chrome dies. The profile's deny rules (`assets/sandbox.sb`, `{{CHROME_DIR}}` and `{{CHROME_SOCKET}}`, after the rules so they win) keep a sandboxed command out of the folder and the socket; the profile names them from the resolved state folder (`chrome::resolved_paths`: realpath of the state dir, then `chrome` and `chrome/broker.sock` joined).

- **Chrome over a pipe** (`chrome/cdp.rs`): `--remote-debugging-pipe` (NUL-terminated JSON on fds 3 and 4: no port to find), raw JSON, no CDP crate. Every method goes through `cdp::ALLOWED` (Target, Page, Accessibility, DOM, Input, Fetch and a few of Browser); `Runtime.*`, cookies, storage and network bodies are never sent, so no script is evaluated. Chrome runs in a process group of its own, ended with `killpg`. Main-frame documents are held at the request (`Fetch`), and a navigation to a host that is neither allowed nor approved is refused and reported in the result. A tab whose last main-frame request was refused is `(blocked)` (in `chrome-tabs` and every head line) and refuses read, screenshot and act until a later navigation succeeds. At attach the broker asks `Page.getFrameTree` and refuses the tab when the main frame's id is not the target id (the gate tells the main frame by that). Chrome starts with `--allow-browser-signin=false`.

- **The pages** (`chrome/page.rs`): the accessibility tree as an indented snapshot with element refs (`e1`...), noise (empty `paragraph`, `InlineTextBox`) dropped, and a diff of two snapshots for what an action changed. Page text is prefixed with the untrusted-content line, and token-shaped strings are redacted.

- **`host` on every read and act:** `chrome-read`, `chrome-screenshot` and `chrome-act` take the page's host, and the broker compares it, before anything is read or done, with the live tab's: the URL's hostname, lower-cased, no scheme or port, compared exactly (no `www.` or subdomain matching). A missing, empty, non-string or different `host` is refused. Every result names the tab and its live host, so the harness's read pass (one approved host, read-only calls) is checked against the tab and not the model's claim; `chrome-tabs` has no host, and lists each tab's. (The per-site approval list is looser: `www.` is the same site there.)

- **Acting:** `click`, `type`, `key`, `select`, `scroll` and `back`. Before an action the element is re-resolved from its ref, its role and name checked against the `element` the model named (a mismatch refuses), and it is scrolled into view; nothing is typed into a password, one-time-code or hidden field (nor one whose autocomplete is `current-password`, `new-password`, `cc-number` or `cc-csc`), and the snapshot never shows such a field's value, named or not (a secret field's children are not visited; every field past the first 300 on a page is treated as secret). `key` with one character types into whatever has focus, a password field included: the result says so. After a navigation the page's load is awaited. Downloads from an action end in `$(tmp)/chrome-downloads/`, never opened; the result names the final path, its size and type. Chrome does not save there: `Browser.setDownloadBehavior` `allowAndName` (per request, so Chrome names each file by its guid) points at a staging folder in the state dir, `<state dir>/chrome/downloads/` (mode 0700, a place sandboxed commands cannot write), and when the download completes the broker moves the file from there to a free name in the agent's folder (`name (1).ext` when it is taken; see below). So nothing the agent does to its own scratch directory can redirect what Chrome writes. The folder must still be a real one: the scratch directory must be a real directory (not a link), and a `chrome-downloads` that is a symlink (or that resolves anywhere but under `$(tmp)/`) gets `deny` instead, with a note in the result; and the move itself is made relative to an open folder (`place_download`): the scratch directory and `chrome-downloads` are opened with `O_DIRECTORY | O_NOFOLLOW`, and each name (`name`, `name (1)`, ...) is tried with `linkat` into that descriptor (it fails with `EEXIST` on a name that is taken, a link included), else, if the hard link cannot be made (another file system), with `openat(O_CREAT | O_EXCL | O_NOFOLLOW)` and a copy, the half-written copy removed if the copy fails, then the staged file is removed. So a swap of the folder for a link after the open, or a file that appears under a name meanwhile, can neither send the file elsewhere nor replace another; a swap before the open is refused ("no longer a plain folder"). On any failure the file stays in the staging folder and the result says so. **Known limits:** staged files that are never moved (a failure, a canceled download) are not cleared; and if the staging folder cannot be made, downloads are silently off (`deny`). The page chooses the name, so it is cut to a plain file name, control characters and the bidirectional overrides and isolates (U+202A to U+202E, U+2066 to U+2069) are dropped (a newline would let a page write its own lines into the result) and it is capped at 200 bytes, keeping its extension.

- **A page that moves under a call:** after a read, a screenshot or an action, the live host is looked at again; when it is not the host the call named (a redirect, the back-forward cache, a service worker), or the tab is `(blocked)`, none of the page is returned: only the head line (tab, host, url, title), what was done, the notes, and `the tab is now on H: chrome-read with host=H`. Urls and titles in every head line and in `chrome-tabs` go through `redact_tokens`.

- **A screenshot** is written to the request's `transfer` folder and returned as an attachment, as `read-binary` does.

The tests drive a fake Chrome (`cdp::fake`) for the broker; the socket round trip and the builtins' off-by-default test bind a Unix socket, so they run outside the sandbox (the release gate).


### Live test, 2026-11-21

Run by hand on real Google Chrome, with the human at the screen, from the built binary (the chrome tools called as `--builtin NAME --json`), against a local server on `127.0.0.1:8731` (allowed) and `localhost:8732` (not allowed), at 11c5b1c. Every item passed.

| Item                           | Result                                                                                                                                                               |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sign-in window                 | opened on the dedicated profile with no debugging switches and no infobar; the human signed in to Google by hand (nothing read, logged or screenshotted) and quit Chrome |
| Driven window                  | visible, on the same profile, no automation infobar                                                                                                                  |
| Main frame id equals target id | the tab was accepted (it is refused otherwise, broker.rs)                                                                                                            |
| Read and snapshot              | text and refs right; the password field shows `blanked: a secret field`                                                                                              |
| Screenshot                     | PNG of the real page attached                                                                                                                                        |
| Download by guid               | `report.txt` placed in `$(tmp)/chrome-downloads/`, content right, the staging folder empty afterwards                                                                |
| Popup                          | `a popup was closed unseen`; only the opening tab left, page untouched                                                                                               |
| Held cross-host 302            | `127.0.0.1` to `localhost:8732` held before the page saw a byte: `(blocked)` in the tab, read refused, Chrome's own "blocked" page on screen                         |
| Deny rules                     | `platform.claude.com`, `claude.ai`, `console.anthropic.com` and `accounts.google.com` each refused (`Chrome was not asked`), also with the host on the allow list    |
| Socket rule                    | from a sandboxed shell `nc -U` on `broker.sock` exits 1 and `connect()` fails with `Operation not permitted`                                                         |


### Known behaviour

- **Keychain prompt:** when the human signs in in the sign-in window, macOS may ask whether the app Chrome runs under (here "macroscope", FXMacroscope) may use Chrome's Safe Storage keychain item; answering is the human's choice, and nothing in the tools reads it.
- **The window:** Chrome comes forward on `chrome-open` and when a call switches to another tab, and stays put otherwise
  - the broker keeps `front`, the target it last raised (`Page.bringToFront`; on macOS that activates Chrome), cleared when that tab is dropped
  - `chrome-screenshot` and `chrome-act` raise only when their tab is not `front`; `chrome-read` never raises
  - a screenshot of the `front` tab waits `CAPTURE_TIMEOUT` (5 s); with no answer or an empty image it raises once, tries again, and notes it, for a tab the human hid by hand
  - an act is never repeated: one that changes nothing clears `front` and says so, so the next act raises
  - whether typing lands while Chrome is not the front application is checked with the human at the screen
- **The proxy:** the broker's Chrome and the sign-in window both get the session proxy (`--proxy-server`, loopback included), as `render-web-page` does
- **The profile's name and colour:** `ensure_profile`, which both launches call, merges them in unless `SingletonLock` is there
  - the name `MICA` goes in `Local State` (`profile.info_cache.Default`) when it has none or `is_using_default_name` is true, which then becomes false
  - the colour (orange) goes in `Default/Preferences` (`browser.theme.user_color`) when unset, and in a fresh profile's first preferences
  - a file that is not a JSON object is left as it is, with a warning, and the launch goes on
  - each write is a temporary file renamed over the original
- **The shipped deny list in a live run:** the live test used explicit `FX_CHROME_ALLOW` and `FX_CHROME_DENY` values; the shipped list is covered by unit tests, not by a live run.
- **A popup's opener** is not observed: the popup is closed unseen.


## Layout

```
crates/microtoolbox/
  src/main.rs            the doors (argv, then a module's main)
  src/runner.rs          the one-shot executor: parse, dispatch, capture caps
  src/stream.rs          runner protocol 2's live output: coalescing, frames
  src/session.rs         the sandbox authority: policy, profile compile, spawn
  src/serve.rs           the long-lived toolbox: control wire, MCP socket
  src/mcp.rs             the MCP client's connection manager: servers, calls, restarts, results
  src/mcp/conn.rs        one MCP connection, stdio or HTTP: spawn, handshake, requests, stderr ring, stop
  src/mcp/conn/http.rs   the HTTP wire of a connection: POSTs, event streams, headers, sessions
  src/file_mode.rs       a file session's toolbox: its files, what a call makes or moves
  src/reminders.rs       an agent's reminders.json: the two tools and the `reminders` command
  src/shell_store.rs     an agent's shells.json and stopped.json, and the `shells import` command
  src/viewer.rs          the viewer process: the chain, the profile, the exec
  src/viewer/            its reading, watching and session
  src/editor.rs          the editor process: the chain, the profile, the supervisor
  src/editor/            its text, and its session: edits, saves, the merge
  src/shell.rs           the shell process: the terminal, the profile, the spawn
  src/shell/             its session: the integration, the marks, the queue
  src/builtins.rs        the built-in tool table and the JSON door
  src/builtins/          the built-in tools + shared helpers
  src/builtins/confined.rs  the confined handle of the -unsandboxed file twins (walk by fd, refuse links)
  src/builtins/read_ranges.rs, git_rev.rs  read-file's lines, pattern and rev
  src/builtins/file_ops.rs, file_find.rs   the file session's primitives (create, duplicate, rename; list, search)
  src/builtins/render.rs, render_web_page.rs  the headless-Chrome tool (render-web-page)
  src/builtins/web_search.rs, fetch_url.rs    the web tools
  src/file_mode/         the file session's tests (the files, what a call makes or moves)
  src/runner/            the runner's tests
  src/chrome/            the Chrome-driving tools: policy, cdp, page, broker
  assets/sandbox.sb      the seatbelt profile template
  assets/viewer.sb       the viewer process's profile template
  assets/editor.sb       the editor process's profile template
  tests/                 integration: the compiled binary end to end
  tests/golden/          the builtins golden (regenerated deliberately)
```

`microprotocol` and `microprotocol-testkit` are git dependencies pinned to a
fx-microprotocol release tag (`tag = "vX.Y.Z"` in the workspace `Cargo.toml`), read
from the checkout beside this repo in fx-agents through a `file://` URL; `Cargo.lock` is
committed and records the tag's commit. Cargo's git cache is `~/.cargo/git/`,
which the sandbox rules don't let a build write: a pin move to a tag not yet
cached needs one build on the host. This
repo versions on its own (the release flow bumps `[workspace.package]`
version here); the harness checks its siblings for presence only --- the
compatibility check is the handshakes: the runner wire's `PROTOCOL` (1, or
2 for `stream`) on the one-shot path and the control `ready` line's protocol (9) on the
`--serve` path. A wire change is an fx-microprotocol change first, and a
bumped handshake protocol must land on both ends in step.

Each release also publishes its release build on the tag's GitHub release (`fx-microtoolbox-<version>-aarch64-apple-darwin.tar.gz` and `SHA256SUMS`), for laptops without the source; the README's releasing section, `.microspace/AGENTS.md` ("Releasing") and the shared `ship` skill have the steps. The tarball is built at ship time, from the tree just tagged, never rebuilt from the tag later. A release is installed from that published tarball (`install-release`, through `fx-agents-install`), on this laptop as on any other; `install-binaries` builds and installs the checkout, for development only.


## Building and testing it

```bash
cargo clippy --workspace --all-targets   # warnings are errors (.cargo/config.toml)
cargo nextest run --workspace --profile inside    # most of the tests, inside the sandbox
cargo nextest run --workspace --profile outside   # the tests that must run outside the sandbox (the human's approval)
cargo llvm-cov nextest --workspace --profile ci --summary-only --fail-under-lines=95   # both, outside the sandbox
```

The dev profile (which the test profile inherits) keeps line tables only for this workspace's crates and no debug info for dependencies (`[profile.dev]` in `Cargo.toml`), to keep `tmp/target/` small; backtraces still show file and line, but a debugger sees no variables.


### Where the tests run

The human, 2026-11-24: get the most tested inside the sandbox, and only what cannot run there goes in the outside suite, each run outside the sandbox with his approval. `.config/nextest.toml` has two profiles that partition the tests, and `.microspace/release-gate.toml` names them (`inside-profile`, `outside-profile`):

- **`inside`:** every test but the outside ones; the plain `release-gate` runs it, inside the sandbox, with no prompt
- **`outside`:** the tests that must run outside the sandbox; `release-gate-unsandboxed` runs it, behind the human's y/N
- **On GitHub:** `.github/workflows/ci.yml` (started by hand) runs `inside`, then `outside`, with `--features microtoolbox/unix-endpoint`, on a macOS runner with no sandbox round it; it clones fx-microprotocol beside the repo, at the pinned tag, for `tests/mcp.rs`, and runs `outside` even when `inside` fails; the coverage floor stays a Mac-side gate
- **Partition by construction, by name:** a test runs outside the sandbox when its function is named `outside_...` (in a module, the last part of its path), or when it is in one of the whole binaries whose every test must run outside it (`shell`, `file_mode`, `global_root_rule`; they are not renamed). The `outside` profile's `default-filter` selects those, and the `inside` profile's is the same expression negated, so no test falls between them and none is in both; the gate checks it too, on every call (a test in neither fails the call). There is no list to keep: a new test runs inside the sandbox unless it is named `outside_...`, and one that must run outside and isn't fails inside the sandbox with the kernel's refusal; rename it. To see the outside suite: `cargo nextest list --profile outside`
- **The `ci` profile** (30 s period, killed after 4) bounds every test, and both inherit it, so a hang is named, not awaited
- **The start test (122618):** `tests/serve.rs`, `a_started_toolbox_serves_a_microspace_with_a_current_config_and_stays_up`, starts the shipped `--serve` as the harness does (`toolhost.rs:195` in fx-microharness) on a microspace whose `config.toml` header comes from `microprotocol_sandbox::config_tiers` (`CONFIG_VERSION`, `MICROSPACE_FORMAT`, `HEADER_KEYS`), runs one exec, and fails if the toolbox has exited 5 s later; it runs inside the sandbox
- **The exe seam:** the holder and the server name the program their children run (`Holder::with_exe`, `Server::new`'s `exe`, and `out` for its control lines); `main` gives the toolbox itself and stdout, and a unit test gives a fake program and a channel, so the holder and the control loop are tested in process, inside the sandbox (item 120616)
- **The fake shell and the fake toolbox:** small `/bin/sh` scripts a test writes to its own temp directory, which goes when the test ends: `FAKE_SHELL` (`holder/tests.rs`) speaks the shell process's frames and runs nothing, and `FAKE_TOOLBOX` (`serve.rs`) is a one-shot runner that answers by its tool (`hang`, `silent`, any other) and hands a shell process on to the fake shell
- **Counts of the sort on 2026-11-24:** 713 tests inside the sandbox, 70 outside it (783 in all, with the `unix-endpoint` feature on, as the gate runs); the outside profile's list is the set that failed when the whole suite first ran in the sandbox, less the tests that then moved to a Unix socket
- **The `unix-endpoint` feature:** the fetch and search tests, and `builtins_golden`, are built only with it (`#[cfg(feature = "unix-endpoint")]`; the gate's `quick-args` and `full-args` pass `--features microtoolbox/unix-endpoint`), so by hand pass it too, or they are not run

What cannot run inside the sandbox, and so runs outside it:

| Reason                                                                                                                | Tests                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| --------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| a TCP listener (the sandbox allows no loopback bind; the human decided on no TCP op, as a wildcard bind can't be refused) | a fake proxy, reached by `http://127.0.0.1:<port>`, so not a socket: `builtins`: `outside_a_failed_*`, `outside_fetch_through_a_refusing_proxy_...`, `outside_search_through_a_refusing_proxy_...`; `mcp`: the tests of an HTTP server (it always goes through the session proxy), `outside_an_http_server_...`; `mcp::conn::tests`: the `outside_` tests of an HTTP server                                                                                                                                                                                                                                                                                                                                                                                 |
| the nested sandbox (`sandbox_apply` is refused inside a sandbox, so a child can't be sandboxed again)                 | `file_mode` and `global_root_rule` (all); `open_file_viewer` and `open_file_editor` (all but `the_command_line_is_checked`: the viewer and editor sandbox themselves); `toolbox_protocol`: the `outside_a_sandboxed_*` tests; `session::tests`: the `outside_` tests that run `sandbox-exec` (`outside_a_sandboxed_script_runs_only_when_the_rules_allow_its_interpreters_home`, `outside_a_wildcard_decides_where_it_stands_in_the_chain`, `outside_a_pattern_deny_refuses_the_paths_its_regex_matches_under_the_kernel`, `outside_each_form_of_the_portable_subset_denies_what_it_matches_under_the_kernel`, `outside_sandboxed_run_shell_starts_in_the_working_directory_and_reports_the_final_one`, `outside_test_sandbox_exec_enforcement_end_to_end`) |
| a pty (no ptys in the sandbox: it can't narrow them to the test's own) and the nested sandbox                         | `shell` (all, bash and zsh); `session::tests::outside_a_sandboxed_command_opens_a_pty_and_uses_unix_sockets_under_its_directory_only`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |

The `file_mode` tests were tried in the sandbox for a possible move (arch/reviewer, 2026-11-24): the five that call the file primitives fail there too (`file-create script failed (exit 71): sandbox-exec: sandbox_apply: Operation not permitted`), as the primitives run as scripts under `sandbox-exec`, so all six stay outside the sandbox.

Why not move them across:

- **Fetch and search tests:** moved (the human, 2026-11-24): their fake server is on a Unix socket under `$/tmp/` (the `unix-sockets` rule), reached through the `unix-endpoint` feature above; the golden test too, with its own small server
- **Fake-proxy tests:** the client reaches a proxy by `http://host:port` and sends it `CONNECT`; a proxy URL has no Unix form, and the MCP HTTP client always goes through one
- **Kernel tests:** their point is the kernel's judgement of a profile the test applies with `sandbox-exec`, which a sandbox can't do; the profile text is checked by tests that run inside the sandbox (`session::tests`, `viewer::tests`, `editor::tests`: the compiler's output), and the kernel run of it is the outside test
- **Pty tests:** by rule

The coverage reports the spawned-child tests under the binary, not the integration files: `--serve` runs only in the child, so its coverage lands in `serve.rs` only when the test shuts the child down cleanly (EOF on the control stdin) rather than SIGKILLing it --- `tests/serve.rs` does, and a new test that kills its toolbox drags `serve.rs`'s lines back under the floor. The floor (95%) counts both profiles: the plain `release-gate` in `full` mode reports coverage of the inside suite with no floor; `release-gate-unsandboxed` in `full` mode runs both and checks the floor, and only when arch sends the regression run.

The release gate, `quick` mode, runs plain `cargo nextest run` on the workspace packages with files changed since the last `v*` tag (the working tree included; a changed root `Cargo.toml` or `Cargo.lock` counts as every package), narrowed by an optional nextest `filter`; with no changed package and no filter it runs no tests and says so.


## The macrospace script tier and `approve:` (fx-microprotocol 7.3.0)

- **The tier loads by itself:** `script_dirs_for` (microprotocol) puts `$(macrospace-config)/{safe,unsafe,reported}-scripts/` between the user's and the microspace's folders, in a macrospace that is not anonymous; the toolbox adds no code for it
- **Installed package folders (`[level] packages`, 050104):** microprotocol's `script_dirs_for` reads each level's `config.toml` key itself and puts a level's package folders just before the level's own; the toolbox only turns its `Err` into the call's error
  - a missing package folder is an error naming the key and the file; a name in a package and at any level is the collision error
  - tests: `a_script_in_an_installed_package_folder_is_a_tool`, `a_script_in_a_macrospace_level_package_folder_is_a_tool`, `a_package_folder_that_is_missing_refuses_naming_the_key_and_the_file` (`runner/tests.rs`)
  - no `packages` key is set in fx-agents yet
- **No new sandbox rule:** the shipped `deny files-write $(macrospace)/` covers those folders; the test `outside_a_sandboxed_run_cannot_write_in_the_macrospaces_script_folders` (`tests/macrospace_script_dirs.rs`) shows it
- **`approve: true`** in a script's front matter is `TrustedScript::approve`: the harness raises that script's gate to y/N on every call, so the toolbox keeps the field and gates nothing itself
- **Messages name the one tool:** the refusals and the EPERM hint say `run-shell` or `render-web-page` "with `unsandboxed: true`", not a `-unsandboxed` twin; the old twin names still work as aliases in the harness for one release


## Declared links

- **Rule:** an unsandboxed file tool follows no symlink unless it is a system link or a declared one (see the functional design).
- **Walk:** `microprotocol_util::nofollow` opens `/` and each component with NOFOLLOW; a refusal is `LinkRefused {path,target}`.
- **`--links`:** the session passes `[{path,target?,secret?}]` JSON; the `declared-links` entry in `--features` says the toolbox takes it.
- **Path-only links** (microprotocol 7.18.0): an entry with no `target` is declared by its path alone, and the walk follows it wherever it leads (`Declared::with_path_only`; a trailing `/` on the path marks a folder).
  - The `path-only-links` entry in `--features` says the toolbox reads them and fences them.
  - **The fence:** each path-only link gets `(deny file-write* (literal LINK))`, and each folder above it a `literal` deny, so nothing sandboxed can re-point it or rename a folder above it. Writes inside the folder it leads to are untouched.
  - It is emitted with the audit log's fence, after the chain, in every profile that uses `session::Fence`: the session's, the shell's, the viewer's and the editor's.
  - The shell, the viewer and the editor take `--links` too (the same JSON), and pass it on to the sandboxed step; the editor keeps it across a retarget.
  - A link with a target is not fenced.
  - **Self-loaded links** (microprotocol 8.10.0, `self-loaded-links` in `--features`): each profile loads the links itself, with mitp's loader (`toolbox_config::load_toolbox_links`), and fences them with the ones `--links` gave (`session::fence_links`).
    - So a shell, viewer or editor started with no `--links` still fences every path-only entry.
    - **A links config that fails to load fails every profile.** This is intended: a safe failure, never a shorter fence.
    - Only the fence takes the loaded links: what a process follows is `--links` alone.
    - A config that does not load makes the profile fail, so no fence is built short.
  - **The records' folder** (`$(user-state)/macroharness/fenced/`, `session::records_fence_dir`) is write-fenced in every profile as the audit log's folder is, with the folders above it, so no sandboxed command can write or delete a harness's record of what it fences.
- **Within links** (microprotocol 7.20.0): an entry with a `within` (an absolute folder, never with a `target`) is followed to any direct child of that folder, for a link the installer moves between releases.
  - `confined::declared_from` maps each entry to `Leads`: `To` for a target, `Within` for a `within`, `Anywhere` for neither. A `within` entry read as path-only would follow anywhere.
  - The `within-links` entry in `--features` says the toolbox reads them.
  - A `within` entry has no target, so the path-only fence covers it too.
- **The `current` fence:** `Fence::new` always fences `~/.local/share/fx-microskills/current` (`session::current_fence_path`): the literal deny and a `literal` deny on each folder above it.
  - It fences the `last-known-good` link beside it the same way (`session::last_known_good_fence_path`, 175405): the link a harness started from last known good reads, in production's profiles as well.
  - It fences wow's `current` link, `~/.local/share/fx-agents/wow/current`, the same way (`session::wow_current_fence_path`, 014537): the way of working's release.
    - The `installer-links-fenced` entry in `--features` says the toolbox does; a harness follows wow's `current` only with a toolbox that has it.
    - The fenced list is fixed in code, not derived from mitp's `installer_links`: that function declares a link only while it stands as one, and the fence must hold before the first install makes it.
    - Test: `a_fence_denies_writes_to_wows_current_link_and_the_folders_above_it`.
  - It needs no `--links`: it holds in every profile, whatever a microspace's rules allow, so one microspace can't re-point it for the others.
  - A shell started before this release lacks it until it restarts.
  - Tests: `a_fence_denies_writes_to_the_installers_current_link_and_the_folders_above_it`. Its kernel test, `outside_a_sandboxed_command_cannot_repoint_the_current_link_or_move_its_folders_under_the_kernel` (a sandboxed `ln -sfn`, `rm` and renames, under a rule allowing every write, in a temp `$HOME`), runs with the outside tests.
  - The `last-known-good` link has its own kernel test, `outside_a_sandboxed_command_cannot_plant_or_repoint_the_last_known_good_link_under_the_kernel`:
    - with no link yet, a sandboxed `ln -s` is refused and creates nothing (the seed makes it later, on the host)
    - with it in place, `ln -sfn`, `rm` and `mv` are refused
  - The declared-as-well check covers it too.
  - The share folder is made before it is resolved, as the audit folder is, so the fence names a folder that exists.

- **`--env-lists`:** the session passes the frozen environment lists as JSON (`EnvLists`: `default`, `pass`, `user_named`); the `env-lists` entry in `--features` says the toolbox takes it.

- **No flag:** the toolbox reads the lists from the config chain itself (`session::env_lists_from_chain`, over mitp's `tier_files`, the chain serve reads); a file that fails to load gives empty lists, so a sandboxed child inherits nothing.
- **The folder shell:** with no `--rules`, `--shell` takes the rules, the rows and the lists from one `load_toolbox_session`, so a repo's `[toolbox.env]` row expands from the filtered environment and cannot carry a secret into the shell.

- **`child_env`:** a sandboxed child starts from `env_lists::filter_env` over the toolbox's own environment, then the `RESERVED` names, `MICA_CONVERSATION`, `MICA_CONVERSATION_TMP`, `MICA_MICROSPACE_TMP`, and `MICA_TRANSFER_DIR` are put back from the parent; then the frozen microspace pairs (`MICA_MICROSPACE_ROOT`, `MICA_MICROSPACE_DOTDIR`) in both modes.
- **`MICA_CWD` (curated scripts only):** the agent's working directory, from the request's `cwd`
  - set by `run_script_outcome` for every safe, unsafe and reported script, sandboxed or not
  - a lexical join of the canonical root and the request's checked relative `cwd`, never `realpath`'d; the root when that folder is gone
  - an inherited value is dropped first (`child_env_of`), so only the toolbox sets it
  - it is data for a script to check, never a directory to start a host process in
  - the script itself starts at the canonical root (`spawn_in`: a plain `sh` does `cd` then `exec`s the argv, outside any profile)
  - without it (an older toolbox), a script acts on the root, as before
- **Settings that moved to config keys:** `from_argv` makes the rows `MICA_WEB_SEARCH_ENGINE` and `MICA_WEB_SEARCH_URL` from `[toolbox.web-search] engine` and `url`, and `FX_CHROME_PATH` from `[toolbox.chrome] path`; each falls back to its old variable, with a deprecation line on stderr (`session::setting_rows`).
- **`--transfer-dir`:** becomes the built-ins' `MICA_TRANSFER_DIR` row; the old variable is a deprecated fallback.
- **In-process readers:** the file tools and read-binary take the root and dot directory from the frozen Locations (`builtins::microspace_root_value`), else from the variables a child is given.

- **Then:** the `[toolbox.env]` rows and the proxy variables apply, as before; the host's own proxy variables are dropped.

- **Unsandboxed children:** the unsandboxed shell, the `-unsandboxed` twins and safe scripts keep the whole environment.
- **`MICA_DECLARED_LINKS`:** `script_env` sets it, with `MICA_CONFINED_PATHS=1`, only for an unsandboxed built-in; the shell, viewer and editor get none.
- **Tests:** the walk opens `/` with `O_SEARCH` (mitp 7.9.0), so the sandbox allows it and these tests run inside; one that opens a system link (such as `/tmp`) as its last step would need `outside_...`.


## Reads off the allow list

- **Judged by:** `unlisted` in `builtins/helpers.rs`, from `MICA_NETWORK_RULES`; no rules given means no change.
- **Pool:** `get_url_for` builds its agent with `http_agent_pooled(.., false)` (`max_idle_connections` 0) for an unlisted host.
- **Note:** `fetch_url` appends `report_note` when the URL or its final URL is unlisted.
- **Cut off:** `cut_off_note` is added to a failed fetch (not a proxy refusal or EPERM) of an unlisted host.
- **Tests:** `a_host_the_rules_do_not_allow_is_unlisted` and `no_idle_pool_for_an_unlisted_host`, inside.


## The shell holder (holder.rs)

- **What:** the `--serve` toolbox spawns and holds the agent's shells (design 122005).
- **Process:** `fx-microtoolbox --shell` as its own process group leader.
- **Argv:** from the serve policy (`--rules`, `--links`, the proxy ports); `--rules`, `--links` and `--proxy-port` are left out for `!`.
- **Environment:** `MICA_SHELLS_FD` and the toolbox token are removed.
- **Reader thread per shell:** frames become `Event`s for the shell's `Queue`; an exit is synthesized when the process ends without one.
- **Tick:** every 200 ms, `Queue::due` answers calls whose timeout has come.
- **`stop_all`:** drains the shells, refuses waiting calls, runs `stop::stop_tree` on all at once.
- **Stop order:** each tree is snapshotted while the shell's stdin is still open, then stdin closes.
- **Writes:** each shell has a writer thread and a channel, so a full pipe never holds the map's lock.
- **Its result:** the running commands, each under its shell's label (its id when it has none), for `stopped.json`.
- **A result's directory:** relative inside the microspace, else absolute (`place`).
- **`run` (the agent's `run-shell`):** takes a `Job`, routes it, opens the shell if needed, queues the command with the call waiting, and sends the run frame.
- **Routing:** `1` when idle or absent, else the first idle sandboxed shell, else a new one up to four, else `busy`.
- **Labelled shells are reserved:** a call with no name never lands in one, idle or not.
- **A name:** an id, or a label (reused if open, else a new shell with it); an invalid label is `bad-label`.
- **Refusals:** `!` named by a sandboxed call is `sandboxed-host`; an unsandboxed call takes no name but `!`; `resume` needs a sandboxed shell with a label.
- **The answer:** comes through the sink as a `shell-result` (done, or running or queued at the timeout) or a `shell-refused`.
- **In `serve.rs`:** once `shells_identity` sets `agent_shells`, an `exec` of `run-shell` goes to the holder (call `exec-<id>`); the sink answers it as an `exec_result`. `shell_run.rs` reads the arguments and words the reply.
- **`resume`:** `Store::keep` records it in the package before the command is sent (`run`'s `before`); a failure is a note at the end of the result.
- **Cancel:** `exec_cancel` of a holder exec drops the call's wait (the command runs on) and answers `aborted` at once; an exec is answered once.
- **Arguments:** `shell_run::job` checks `cwd` (inside the microspace) and `sandboxed` (a boolean) as the runner does.
- **At shutdown:** `stop_all`, then the running commands go to `stopped.json`.
- **`wait` (the agent's `shell-wait {shell, timeout}`):** `shell` is an id or a label.
  - A command the agent's call left behind (`uncollected`, no call waiting) is collected: answered at once if it has ended, else the call waits on it until the timeout.
  - `no-shell` for a shell not open, `idle` when nothing is left for the agent in it.
- **`interrupt` (`shell-interrupt {shell, timeout}`):** types ^C (`Queue::interrupt`), then waits as `wait` does.
- **`busy`:** the shells with a command running or queued (`BusyShell`: shell, label, command, resume), answered to `busy_shells {id}` as `busy_shells`.
- **Identity:** `shells_identity {agent, home, tmp, package, agent_shells}` sets `MICA_AGENT`, `MICA_CONVERSATION`, `MICA_HOME`, `MICA_AGENT_TMP` and `MICA_MICROAGENT_CONFIG` (the package) for every command sent from then on; a runner gets `MICA_MICROAGENT_CONFIG` too, from the package last named.
- **`reopen`:** the first `shells_identity` with `agent_shells` on reruns `shells.json`.
  - Each shell comes back with its label, in its saved directory (the microspace root if that is gone).
  - Its command is queued `uncollected`, with `resume` set, so `shell-wait` collects it.
  - The ones that came back go to MICA as `shells_resumed`, a failure as a note.
- **Protocol 11:** the ready line says 11, and the feature `agent-shells` is listed.
- **The link fd:** `serve::take_shells_fd`, called first in `main` before any thread starts, reads `MICA_SHELLS_FD`, removes it from the environment and sets close-on-exec on the fd, so no child inherits either; `link.rs` builds the link on it.
- **Arguments:** `shell` wins over `name` for `run-shell`; `whole: true` keeps the result from being cut to `RESULT_CAP_BYTES` (`output-show`).
- **Head and tail cap (161443):** `queue::text_of` cuts a result over `RESULT_CAP_CHARS` (6,000 characters) to its first 1,500 and last 4,500, at line ends, with a note of what was left out; `whole` is exempt; filtered calls, `shell-wait` and `shell-interrupt` are cut too; each cut is logged (see "Logging").
- **`shell-interrupt`:** the ^C goes only when one of the agent's own commands runs in the shell, never to a human's `$` line.
- **A cancelled `run-shell`:** its command runs on and is left for `shell-wait`, as after a timeout.
- **A second `shell-wait`** on a command another call waits on is refused `busy`.
- **The link up (`link.rs`):** JSON lines of `LinkUp` on that fd, written by one thread fed from a queue, so a sender never blocks.
  - `shells-reset` is the first frame at every start.
  - The fd must be a socket above stderr; anything else is no link.
  - The holder emits `shell-opened` on open, `shell-output`, `shell-command` and `shell-done` from shell events, and `shell-closed` on exit or `stop_all`.
  - `shell-done` goes up only for a command whose `shell-command` went up (one that ran), never for a queued or cancelled one.
  - `shell-info` goes up whenever the shell's summary differs from the last one sent (`Held.last_info`, `Holder::sync_info`).
    - Checked after: open, run, reopen, every event but output, `shell-wait` and `shell-interrupt` (a collected command), `tick` (a timeout) and `with_queue`.
  - The queue for the socket is bounded (`QUEUE_CAP`, 4 MiB).
    - Over it, `shell-output` frames are dropped; state frames never are, and a stalled maha is not a dead link.
    - Dropped bytes are counted per shell; the shell's next frame of any kind (an output frame that fits, or `shell-done`, `shell-closed` and the like) is preceded by one `shell-output` frame, `[N bytes of output dropped]`.
    - The agent's tool result is built from the shell's queue, not from the link, so it never depends on a dropped frame.
  - A failed write ends the writer; later frames are dropped and the shells go on.
  - With no fd (a one-shot runner, a test) there is no link.
- **The link down:** `Link::listen` reads maha's lines on a thread; bad and unknown lines are skipped. `Holder::on_down` acts on each:
  - `open`: a sandboxed shell takes the lowest free number up to `MAX_SANDBOXED`, or `!` for the host; at the limit, or with `!` already open, `shell-open-refused` (`busy`, with the `req`) goes up.
  - `close`: stops the shell's process tree on a thread of its own; shell `1` is never closed.
  - `take-control` and `resize` send the size to the process; `input` sends keys.
  - `stop`: a Ctrl-C, only if `id` is the running command.
  - `line`: dropped for an agent origin, an unknown shell or a known id; otherwise queued as the human's and run where the shell is (the `shell-run` has an empty `cwd`, so the process does not `cd`).
  - A human's command leaves the queue when it ends and buffers no output; its output goes up the link only.


### Sleeping (queue.rs, shell/session.rs, fx_sleep.rs)

- **What:** a command says it is sleeping with a mark on the terminal, and the shell's worker status is `sleeping` (Resting) meanwhile; the marks are in fx-microprotocol's `docs/shells.md`, "The sleep mark".
- **The shell process:** the `Scanner` finds `ESC ] 7717 ; sleep[=SECONDS] BEL` and `ESC ] 7717 ; wake BEL`, also across reads, with `microprotocol::shell::parse_sleep_text`.
  - A mark is acted on only between OSC 133 C and D of a running command; at the prompt, before the output or after the end it is dropped.
  - It goes up as `shell-sleep {id, seconds}` or `shell-wake {id}`.
  - The mark's bytes still go down in `shell-output`, under no command's id, so the output is never changed by it.
- **The queue:** `Command.sleep` is `Some(None)` for no length, `Some(Some(t))` for a wake time `t`.
  - **Sleeping starts** at a `shell-sleep` for a running command.
  - **Sleeping ends** at the first of:
    - a `shell-wake`
    - any output of the command (stdout or stderr); the 7717 marks go under no id, and the shell's kind marks go only with real output
    - the next line of a multi-line run: the shell process sends a `shell-wake` at the next-line mark
    - the wake time plus one second's grace (`WAKE_GRACE`)
    - a ^C the toolbox sends (the status is `stopping`, which wins)
    - the command's end
  - A wake for a command that does not sleep is ignored.
- **The status order:** `starting`, `stopping`, `sleeping`, `running`, `idle`; the first that holds wins (`Queue::status_at`).
- **No timer:** `Queue::status_at` compares the wake time with the time now; `Holder::tick` (200 ms) runs `sync_info`, which sends `shell-info` when the status changed.
- **`wakes`:** `ShellCommandInfo.wakes` is the wake time (RFC 3339, local offset, to the second), present while the status is `sleeping` and a length was given.
- **Busy:** the shell stays `busy`, so `end-agent`'s check and `busy-shells` are as before.
- **`fx-sleep LENGTH`:** `argv[0]`'s name picks it in `main` before anything else is read.
  - The length is seconds with decimals, or a number then `s`, `m` or `h`; anything else exits 2.
  - It opens `/dev/tty`, writes the sleep mark, sleeps, writes the wake mark; with no terminal it just sleeps.
  - Signals keep their defaults, so a ^C ends it with no wake mark.
  - The release tarball holds `fx-microtoolbox` and a relative link `fx-sleep` to it.


## The ask channel (ask.rs)

- **What it is:** a built-in tool that needs the harness (start an agent, ask the human, show progress) asks over a socket, not the control wire.
- **Which tools:** `may_ask` is true for the harness-command tool, for any tool in `TOOL_ASKS` (microprotocol `tool_ask`) and for any command the harness offered in a `commands` frame; the toolbox only relays, and the harness checks what each tool may ask.
- **The socket:** `run_runner` makes a socket pair per call (`Asks::open`), keyed by the call id, and the runner inherits its end as fd 3 (`ASK_FD`, by `pre_exec` dup2); the built-in inherits it from the runner.
- **Up:** each line the built-in writes is `{"kind", "body"}`; it goes up as an `ask` frame with the call id; an unknown kind goes up as `unknown`, for the harness to refuse.
- **Down:** an `answer` frame (`call_id`, `ok`, `body`) is written to the built-in as one line; for a call that has ended, it goes nowhere.
- **The end:** `Asks::close` runs when the runner is reaped, or the spawn fails; a built-in still reading sees end of file.
- **Protocol 12:** the ready line says 12 (`TOOLBOX_TOOLS_PROTOCOL`, microprotocol v8.12.0); the harness sends `answer` and `commands` only to a toolbox that says 12, and then drops the tools the toolbox owns.
- **The manifest:** `HARNESS_TOOL_SCRIPTS` in microprotocol lists them; a test checks that `asking()` and `behind_commands()` match it (minus `output-show`) in names and arguments.
- **Not in `tools()`:** `tools()` stays equal to `SHIPPED_SCRIPTS`; the harness sends the moved tools down in its own list.
- **The wiring test:** `tests/serve.rs` runs `ask-human` through the real runner, so the ask goes up on the control line and the answer comes back as the result.
- **A line that is no JSON object** goes up as `unknown` with no body, so the harness refuses it and the built-in gets `ok: false`.
- **fd 3 stays occupied:** `--serve` opens `/dev/null` (close-on-exec) on fd 3 at start when nothing holds it (`reserve_ask_fd`), so no spawn's own pipe lands on 3 and a child's `dup2` onto 3 replaces only the child's copy.
- **An answer** is written outside the map's lock, with a 5 s write timeout, so a built-in that never reads cannot block the control thread.


## The agent tools (builtins/agents.rs)

- **What they are:** `start-agent`, `list-agents`, `stop-agent-after-turn` and `carry-on-agent`, moved from the harness; each asks over the ask channel and words the answer.
- **The ask:** a `line` ask whose body is the request event (`start-agent`, `list-agents`, `stop-after-turn`, `carry-on`); the harness decides, approves and answers.
- **The answer:** the body is the harness's answer event, or a text shown as it is; `ok: false` shows as `error: <body>`.
- **A tier** goes up with an empty provider and model; the harness resolves them.
- **A lost channel** adds a hint that the action may have happened, so the model checks `list-agents` before repeating it.
- **Not yet offered:** they sit in `asking()`, which `find` reaches but `tools()` leaves out, until the manifest lists them (the next microprotocol minor) and the protocol moves to 12.
- **The channel check:** `ask_up` needs fd 3 open and a socket, else "no channel"; a one-shot run may hold something else there.
- **Tests:** the runners take their channel as a parameter (`Up`), so tests use a stand-in and need no fd 3.
- **A refusal** (`ok: false`) shows as the harness's own words, with `error: ` before them unless they already begin with `error`.


## Pacing and the macro lines (builtins/pacing.rs, builtins/macro_lines.rs)

- **What they are:** `set-pacing`, and the macro slash commands (`microspace-list`, `microspace-new`, `agent-sleep`, `agent-sleep-idle`, `agent-wake`, `mail-recipient`, `agent-relink`, `mail-deliver`, `mail-mover-restart`, `resume-start`, `agent-archive`), moved from the harness with their texts unchanged (`resume-start` is new, since microprotocol v8.34.0).
- **The ask:** a `line` ask, as for the agent tools; the line has no `req`, the harness sets it.
- **`set-pacing`:** takes exactly one of `policy`, `override` (with `for`) or `back`; anything else, or an unknown policy or length, is refused here and nothing is sent. The line is `{"type": "pacing-set", ...}`; the answer is a `pacing-answer`.
- **The macro lines:** built from the arguments: `pause` (`agent`, or `idle` and `microspace`), `unpause`, `nominate`, `relink` (or `repair` with no file), `make-microspace` (`location`, `address`), `microspaces`, `mover-deliver`, `mover-restart`, `resume-go` (`agent`, or `all: true` with none named), `archive-conversation` (`agent`). The answer is the harness's `tool-answer` JSON, worded as `[/command: detail]`, or `[ERROR: /command refused: why]`.
- **Approval:** none here. The harness's ask path gives every relayed line of a gated tool its y/N, and fails closed on a decline, a gate that ended or a silence; the toolbox only shows the refusal text.
- **A lost channel** says the change may still have happened (the pacing as unchanged, until checked in FXMacroscope).
- **Not yet offered:** in `asking()` with the agent tools, so the manifest has them only at the pin move.


## The human tools (builtins/human.rs)

- **What they are:** `ask-human`, `set-progress` and `end-agent`, moved from the harness, and `ask-yes-no`, new with 175821.
- **The ask:** one ask of the tool's own kind: `human` (`{"request"}`), `yes-no` (`{"question"}`; the answer is `yes`, `no` or `cancel`, with `: TEXT` after it when the human typed some), `progress` (`{"done","total","label"}` or `{"clear":true}`) and `end` (`{}`, plus `reason` as a trimmed line and `keep: true` when given; 175658).
- **The answer:** a text, shown as it is; `ok: false` shows through the refusal text, so a question with no answer reads "error: interrupted: the human gave no answer".
- **What the harness keeps:** showing the question, validating the progress, and checking unread mail, running shells and a pending restart before an end.
- **A lost channel** adds a hint that the question, the bar or the end may have happened.
- **Tests:** the runners take the channel as a parameter (`UpKind`), so a stand-in serves.
- **The kinds are checked against mitp:** a test sends each human tool's ask and compares its kind with the one `TOOL_ASKS` lists for that tool, so a drift fails a test.
- **`output-show` does not move:** direct output (backlog item 084235) retires it, so no `show` field is added.
- **Not yet offered:** in `asking()`, like the others.


## The command tools (builtins/command.rs, ask.rs)

- **What they are:** one tool per entry of the harness's `commands` table, under the command's own name (`agent-rename`, `model`, and the rest); the harness lists them, the toolbox runs them.
- **The run:** `ask::command_request` rewrites a call of one in `run_runner`: the tool becomes `harness-command`, its args `{command: <name>, arguments: <the call's args>}`; the rest of the request stays.
- **A name clash:** a command takes precedence over a built-in or script of the same name, since the harness sent the table; `command_request` rewrites any tool the table names.
- **Never offered:** `harness-command` is in `builtins::behind_commands()`, which `find` chains but neither `tools()` nor `asking()` holds; the pin move that merges those two cannot offer it.
- **Bad arguments:** `command_request` checks the call's arguments against the command's schema (an object, the required keys, the property types and enums, unknown keys when the schema forbids them); a failure is the call's error, with no ask.
- **Text arguments:** the built-in also takes `arguments` as JSON text; bad JSON, or text that is not an object, is a tool error.
- **The ask:** `harness-command` asks with kind `command`, body `{"command", "arguments"}`; the harness runs the command as the agent's typed line, through its own gate.
- **The answer:** a text, shown as it is; a refusal shows through the refusal text; a lost channel says the command may still have run.
- **No approval here:** the gate class in the table is the harness's to apply.
- **Open (mitp):** the runner's dispatch accepts a tool only if it is in `OWN_TOOL_NAMES` with a shipped front matter; `harness-command` needs one (an entry in `HARNESS_TOOL_SCRIPTS`), or the runner an arm of its own, before a command tool runs end to end.


## Logging (logging.rs)

- **Where it comes from:** `microprotocol-log` (fx-microprotocol 8.14.0); files go to `<state dir>/logs/fx-microtoolbox/`, one line per event, as that crate's design says.
- **The sink by mode:**
  - `--serve` and `--chrome-broker` write the log file, with a copy on stderr.
  - Every other mode (the runner, `--builtin`, the viewer, editor and shell processes, reminders) writes no file: it calls `init_stderr`.
  - `--version`, `--check-data`, `--features` and `--profile` start no logger.
- **The harness sets `FX_LOG_LEVEL` and `FX_LOG_AGENT`** in the toolbox's own env; the serve process reads them.
- **Level and agent reach the children** as internal flags `--log-level` and `--log-agent` (serve to runner, stripped by `logging::take_flags` before anything else parses).
  - They also reach a built-in as env rows `FX_LOG_LEVEL` and `FX_LOG_AGENT`, so the broker gets them.
  - `script_env` removes them from every other child's env.
  - The level is the flag, then the row, then info; an unknown level is refused naming its value.
- **Sandbox denials** are warning lines, target `sandbox`, one per entry of a reply's `sandbox_denials`.
  - The serve process writes them (`logging::log_denials`), since the runner child writes no file.
  - The command is left out, as it is a call's content.
- **Long-lived workers:** the viewer, the editor and a shell each log an info line when they start and when they end, with the exit code (`logging::worker`, to stderr, target `worker`).
  - The `--profile` diagnostic says nothing.
- **Runners:** the serve process logs a debug line when a runner starts and when it ends, with the exec id and the tool.
  - A runner is one per call, so these are not info lines.
- **Trimmed results (105113):** `queue::text_of` logs an info line, target `queue`, when it cuts a result (the head and tail cap, or the byte cap): `result-trimmed: tool=run-shell command=ID bytes_before=N bytes_after=M`.
  - It covers the results of all the shell tools (`run-shell`, `shell-wait`, `shell-interrupt`), so `tool` is always `run-shell`.
  - The command is its id only, never its text.
- **Debug lines:** each call's end (`serve::log_call`), the command and denial cut short (`session::log_denial`), and each broker request (tool and agent, never arguments).
- **The old file:** at start, `sandbox-failures.log` is moved once into the log folder (`logging::move_in_old_failures`), named for its first line's time.
  - A name already taken leaves it in place.
