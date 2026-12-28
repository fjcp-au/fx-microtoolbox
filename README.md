# fx-microtoolbox

<img src="docs/images/logo.svg" alt="microtools logo" width="128">

The **sandbox authority and tool runner** of fx-microharness (MICA):
`fx-microtoolbox`, the process that compiles the seatbelt profile from the
session's frozen policy and wraps every tool call in it. The harness performs
no policy checks of its own --- enforcement is the kernel's job, and this
binary is the only thing that hands the kernel its orders.

fx-microharness spawns the toolbox in two shapes:

- **the runner** --- one process per tool call: one JSON request on stdin,
  one response on stdout. Every tool is a child of this process ---
  `run-shell`'s shell, a curated script under `python3 -I` (its own directory appended to `sys.path`, nothing else), a built-in
  file/web tool (`--builtin NAME`) --- (a script curated in `reported-scripts/`, a tier of its own that runs on the host with no prompt, has each run written to
  the audit trail as a `script-run` entry; `run-reported-script` is its fallback primitive) and sandboxed calls go through
  `sandbox-exec -p` with the compiled profile. Sandboxed or not is the
  request's `sandboxed` field, defaulting to true (fail closed).
- **the long-lived toolbox** (`--serve`) --- one per session: control on
  stdio (JSONL with the harness), MCP on a Unix socket for the core. MCP
  calls are forwarded to the harness over the control wire (the harness owns
  banners, gates and credentials), and its executor requests come back here
  to run --- the toolbox still spawns every tool process itself.

fx-microharness spawns it in further shapes, for a human rather than the AI:

- **the viewer process** (`--open-file-viewer PATH --microspace ROOT`) --- one per viewer session: it reads one file of a microspace, and the files that file links to, and sends it again whenever it changes (JSON lines on stdio, fx-microprotocol's `viewer` frames). It runs in a sandbox of its own: the read side of the microspace's rules, and no writes and no network whatever they say
- **the editor process** (`--open-file-editor PATH --microspace ROOT`) --- one per editor session: it holds one file's text for a human's editor, applies the writer's edits, autosaves a second after the last one, and takes in a change made on disk, or offers a merge when edits wait (fx-microprotocol's `editor` frames). The file's own conversation edits it too: its edits, marked by the harness, go out with their origin, so the writer's front end makes each one undo group; and it keeps the selection, the writer's or the conversation's, mapped through every edit. When the file moves, the harness says so (`editor-retarget`) and the editor follows it, keeping its text, revision, selection and undo, and saving what waits at the new path. Its sandbox is the viewer's, plus writes to that one file and its temporary file, only where the rules let the microspace's AI write them; otherwise it is read only. A sandbox can't be widened from inside, so a small supervisor outside it starts a new sandboxed process for a new path, and hands the editor on to it
- **the shell process** (`--shell --microspace ROOT --cwd DIR --rows R --cols C [--unsandboxed]`) --- one per shell of a folder session's terminal: the human's bash or zsh on a pseudo-terminal for the process's life, their own config loaded, under the microspace's sandbox (or on the host, `--unsandboxed`), with the network through the session's proxy when its port is given (`--proxy-port`) and none otherwise. The human types into it and the AI's commands run in it, one at a time and queued, each in the folder it names; shell integration marks (OSC 133 and OSC 7) let it tell each command's output, exit status and final folder apart from the prompts (fx-microprotocol's `shell` frames). An interrupt is a ^C to the running command. A command can say it is sleeping, with a mark on the terminal (`ESC ] 7717 ; sleep=SECONDS BEL`, then `wake`); the process tells the toolbox (`shell-sleep`, `shell-wake`), and the shell's status is `sleeping` (with the wake time when a length was given) until the first of a wake, the command's own output, the wake time and a second, a ^C or the command's end
- **`fx-sleep`** --- a link to `fx-microtoolbox` that sleeps and writes those marks to `/dev/tty` (`fx-sleep 90`, `1.5`, `5m`, `1h`): the binary acts as it by `argv[0]`'s name

The functional design, [docs/functional-design.md](docs/functional-design.md), says what each of these does for the human and the AI; the technical design, [docs/technical-design.md](docs/technical-design.md), has the detail of each.

**A file session's toolbox** (`--file PATH`, fx-microprotocol's `docs/file-sessions.md`): MICA in file mode is an editor for one file, and the sandbox's rules alone decide what it may do, as in a folder session: the toolbox narrows nothing, and its profile has no overlay. The harness offers it the file primitives (`file-create`, `file-duplicate`, `file-rename`: within the microspace, under the rules, never overwriting; and, for reading, `file-list` and `file-search`: a folder's entries and a string or regex search, read only, honouring `.gitignore` and naming what the rules deny) (outside a file session the primitives are no tools). The primitives' replies say what it made or where its file moved, and `--serve` keeps track between calls.

For the AI's tools the policy is never read from config here: the harness freezes it at startup
and passes it as spawn parameters (`--rules`, `--env`, `--shell`,
`--microspace`, and the session proxy's ports when it runs one), so policy
cannot change under a running session, and a profile that cannot compile is
rejected (fail closed). The web-search API key rides one request's stdin,
injected by the harness: the runner reads no credentials.

The viewer, editor and shell processes are the exception: no harness froze a policy for them, so each loads the `[toolbox]` rules of the four config tiers itself (fx-microprotocol's shared loader, the chain MICA gives the AI's tools), once, at start; the shell process takes a frozen chain (`--rules`) when its caller has one.

The wire formats, the policy types and the rule compilation live in `microprotocol` (the wire), `microprotocol-util` and `microprotocol-sandbox`, git dependencies pinned to one fx-microprotocol release tag, read from the checkout in fx-agents/_common. This repo versions on its own; the harness checks its siblings for presence only, and the handshakes' protocols (the runner wire's and the control `ready` line's) are the compatibility check.

```
mica → toolbox  {"protocol": 1, "tool": "read-file", "args": {...}, "sandboxed": true, "cwd": "docs"}
toolbox → mica  {"ok": true,  "result": "..."}                  (a result may itself be an "error: ..." string)
                {"ok": true,  "result": "...", "attachments": ["a1b2.png"]}
                {"ok": true,  "result": "...", "cwd": "docs"}   (run-shell: where its shell finished)
                {"ok": true,  "result": "...", "cwd_outside": "/tmp"}  (run-shell: finished outside the microspace)
                {"ok": false, "error": "..."}                   (runner-level failure)
```

`cwd` is the conversation's working directory (fx-microprotocol's `docs/working-directory.md`): run-shell starts in it, and reports the shell's final directory; a built-in tool's `path` has its leading root expanded (config v2's long forms: `$(macrospace)/docs/x.md`, `$(tmp)/a`, `$/`, `~/`; an unknown root, or one with no value here, is that call's error; `$(tmp)` names the agent's own tmp folder when the harness sets `MICA_AGENT_TMP` (or, failing that, the old `MICA_CONVERSATION_TMP`) in the toolbox's environment, else the microspace's `tmp/`) and, still relative, is anchored at it; the sandbox stays anchored to the microspace root whatever it is. A shell cannot expand `$/`, so every shell, run-shell or the shell process, has `MS` (the microspace root) set; there is no variable for `$(tmp)` (the shell process outlives a conversation and cannot know its tmp folder); an agent's command that starts a word with `$/`, in either, runs unchanged and its result ends with one hint line naming `$MS/`. The control `ready` line's protocol says how much of it the toolbox honours: 3 for run-shell, 4 for the file tools too. Protocol 5 takes an unasked tool list and announces a change to the MCP clients; 6 takes a curated script's credentials in the request's own `injected` field and writes them as the first line of the script's stdin, never its argv; 7 streams a running command's output to the harness as it arrives (`exec_output`, from the runner's protocol 2 `output` frames), for display only, and sends a waiting MCP call that carries a `progressToken` a heartbeat every 30 s; 8 is a file session's toolbox (`--file`): an exec's reply may carry `file_mode` and `file_moved`, and the harness's `file_moved` follows the file.

**The audit log is fenced against writes:** `$(user-state)/audit/`, the hash-chained record of what agents did (fx-microprotocol's `docs/audit-log.md`), can be read by a sandboxed command as the rules allow (the toolbox adds no read of its own), but never written, appended to, truncated, renamed, deleted or added to, whatever the rules say: the last rule of the tools', the viewer's and the editor's profiles denies every write to it. Each run of a reported script also adds a `script-run` entry to it, carrying the `call_id` of the call that ran it (the id miha's `tool-call` entry of the same call carries). FXMacroscope's copy of the log's heads (its audit anchor, in `$XDG_STATE_HOME/fx-macroscope/`, else `~/.local/state/fx-macroscope/`) is fenced the same way against writes, renames and deletes (it can still be read), so a command can't take the Mac's check of the log away.

Path rules compile only from each rule's `resolved` (the harness's one resolution at startup): a path rule without one is refused, and the toolbox will not start.

**The script interpreter's home must be allowed in the config:** the profile grants nothing on the curated-script interpreter's home (the parent of its `bin/`), so the user-level config (`$(user-config)/microspace.toml`) must allow `files-read` on it, e.g. `~/.local/share/uv/` for a uv-managed `python-path`. A sandboxed script whose interpreter cannot start gets a note naming the rule to add.

**`render-web-page`:** (called `browse-website` until fx-microprotocol 6.7.0; the old name still works for one release) the page as headless Chrome shows it, JavaScript run, as markdown paged like read-file (`url`, `offset`, `limit`), for pages a plain `fetch-url` returns empty or blocked (`fetch-url` has no `render` argument). Every use of Chrome needs a human's approval, so it is a tool with no sandboxed form: the harness offers it only as `render-web-page` (approved y/N per call); a sandboxed call is refused and Chrome is never started, and the shipped profile has no rule for Chrome's or Chromium's Mach names, so a browser started from a sandboxed shell aborts at launch. It needs Google Chrome (or Chromium) installed, runs it with its own sandbox on, read only, on a throwaway profile folder (deleted afterwards), through the session's proxy when one is set so the network rules apply as for a plain fetch, with a bounded wait (60 s, then Chrome is killed), and pages the rendered DOM like any fetched page. `FX_CHROME_PATH` names another browser binary. To try it by hand, unsandboxed: `echo '{"protocol":1,"tool":"render-web-page","args":{"url":"https://example.com/"}}' | fx-microtoolbox --builtin render-web-page --json`. See `docs/technical-design.md`. A cancelled or orphaned call ends its Chrome with it.

**The Chrome tools** (`chrome-open`, `chrome-read`, `chrome-screenshot`, `chrome-act`, `chrome-tabs`, `chrome-close`): drive a real, visible Chrome on a dedicated profile, for pages that need a click or a login the human does. Off unless a config level sets `[toolbox.chrome] enabled = true`, with the hosts it may open without asking in `allow = [...]` and the ones it may never open in `deny = [...]` (a host and its subdomains; in `deny` also `host/path-prefix`); the lists add up across the user, macrospace and microspace levels, and the shipped deny list can only be added to. If any config level fails to load, Chrome stays off. Every call needs a human's approval (no sandboxed form); `chrome-read`, `chrome-screenshot` and `chrome-act` take the page's `host` and are refused when the live tab is on another; page text is marked as untrusted web content; no script is run in a page and no cookies or storage are read. A broker process (`fx-microtoolbox --chrome-broker`, started by the first `chrome-open`, ended with the session) holds Chrome. Good to know: the window comes forward when a page is opened and when a call switches tab, and stays put for reads, screenshots and acts on the tab in front; the profile is named `MICA` and coloured orange, so it is easy to tell from your own Chrome; and Chrome may ask a macOS keychain question about its saved passwords, which you answer "Always Allow" once. See `docs/technical-design.md`.

## Layout

The shared crates live in fx-microprotocol (beside this repo in fx-agents) and are
git dependencies pinned to one of its release tags (`file://` URL of the
checkout), so that checkout must exist beside this repo, in the layout
below:

```
fx-agents/
  fx-microprotocol/    the shared crates (microprotocol, microprotocol-util, microprotocol-sandbox, microprotocol-testkit)
  fx-microharness/     the harness, the cores and the shipped bins
  fx-microtoolbox/     this repo
```

The toolbox builds into `tmp/target/` (set in `.cargo/config.toml`): `tmp/`
always exists and is gitignored, so a sandboxed first build works and
`cargo clean` leaves `tmp/` in place. It is tested end to end by installing
it (the `install-binaries` script) and running the installed
`fx-microharness`.

## Install

There is no install-from-git: the `microprotocol` crates are read from a local `file://` checkout, so
`cargo install --git` of this repo cannot work. Install from a checkout of
this repo with fx-microprotocol checked out beside it in fx-agents --- the
`install-binaries` script, which puts `fx-microtoolbox` in `~/.cargo/bin/`
beside the harness binaries. The harness finds its toolbox beside its own
executable (never PATH, never the cwd) and warns when it is missing; the
handshakes' protocols are the compatibility check, so the two repos release
separately.

The harness's own `install-binaries` installs the toolbox **from this
checkout**, so a release of fx-microharness ships whatever is checked out
here. That makes this repo's `install-binaries` the way to test a change
before the harness ships it: install from here, restart a session, try it.

**Without the source** (e.g. the work laptop): every release carries its built binary on its GitHub release, as `fx-microtoolbox-<version>-aarch64-apple-darwin.tar.gz` (the release build, `fx-microtoolbox` at the tarball's top level) plus `SHA256SUMS`; `fx-agents-install` (fx-microskills) downloads, checks and installs it into `~/.cargo/bin/`.


## Releasing

The shared `ship` skill (fx-microskills) plus `.microspace/AGENTS.md`, "Releasing", are the release process: test (the release gate), commit, tag, push, **publish**, **install**. Publishing builds the release binary, packs it into the tarball above in a fresh `tmp/release/<version>/` holding only that tarball, and attaches it to the tag's GitHub release with the `publish-release` safe script (fx-microskills), which writes `SHA256SUMS` beside it.

- Build the tarball at ship time, from the tree being tagged: the dependency pin is in `Cargo.toml` and `Cargo.lock`, but pack the binary you built and tested, not a later rebuild
- Pack with `COPYFILE_DISABLE=1 tar --no-mac-metadata`, or macOS's tar adds `._*` AppleDouble files; `tar -tzf` must list only `fx-microtoolbox`
- Install the published release with the `install-release` safe script (fx-microskills), right after `publish-release`: it waits for the version to be the latest release and installs it with `fx-agents-install`, so what is installed is exactly what is published. `install-binaries` (above) is for development builds only, never a release


## Build and test

```bash
cargo clippy --workspace --all-targets   # warnings are errors (.cargo/config.toml)
cargo nextest run --workspace --profile inside --features microtoolbox/unix-endpoint    # most tests, inside the sandbox
cargo nextest run --workspace --profile outside --features microtoolbox/unix-endpoint   # the tests that must run outside the sandbox (the human's approval)
```

The tests are in two nextest profiles that partition them (`.config/nextest.toml`): `inside` runs inside the
sandbox, and `outside` holds those that run a fake proxy on a TCP port, run a nested `sandbox-exec` or open a pty (list and
reasons: docs/technical-design.md, "Where the tests run"). The fetch and search tests talk to a fake server on a
Unix socket (`http+unix://...`), a URL form that fetch-url and web-search take only in a build with the `unix-endpoint`
feature: the gate switches it on, and every shipped build has it off (without it, `cargo nextest run` runs the tests
that check such a URL is refused instead). The release gate's plain call runs the first, inside the sandbox, with
no prompt; `release-gate` with `unsandboxed: true` runs the second, behind the human's y/N. It has two modes: `quick` (the
default, for daytime releases) runs plain `cargo nextest run` on the packages changed since the last `v*` tag,
narrowed by an optional nextest `filter`; `full` --- `cargo llvm-cov nextest`, a
line-coverage floor --- runs the whole suite under instrumentation, and only
for arch's end-of-day regression run; `docs/technical-design.md` has the details.

GitHub runs both profiles, with the feature on, on a macOS runner (`.github/workflows/ci.yml`), started by hand from the Actions tab. It clones fx-microprotocol beside the repo, at the pinned tag, for `tests/mcp.rs`. The coverage floor stays a Mac-side gate: CI does not run `cargo llvm-cov`.

The build goes to `tmp/target/` (`target-dir` in `.cargo/config.toml`): `tmp/` is git-ignored (the CI workflow makes it; a local checkout has it), and the sandbox can write it. For the same reason `xcrun`'s lookup cache goes in `tmp/xcrun_db` (`[env] xcrun_db` in `.cargo/config.toml`): rustc and the `/usr/bin/cc` shim look their tools up through `xcrun`, whose default cache in `/var/folders/` the sandbox denies, so sandboxed builds would print `couldn't create cache file`.
