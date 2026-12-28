# fx-microtoolbox functional design

fx-microtoolbox is the sandbox authority and tool runner of fx-microharness
(MICA). It runs every tool the AI calls, wraps each in the sandbox the
microspace's rules allow, and gives the human the viewer, editor, shell and
Chrome processes that share that sandbox model. This document says what it
does for the people who use it. The wire, the process layout and the
sandbox details are in [technical-design.md](technical-design.md).


## Who uses it

- **The AI agent**, through the harness's tools: file reads and writes, web
  access, shell commands, curated scripts, MCP servers and Chrome.
- **The human**, through the viewer, editor and shell processes, and by
  approving each unsandboxed call and each Chrome use.
- **The maintainer** (the human), who builds, releases and installs the binary.


## What it does for the AI

- **Runs every tool:** each call is a child process of the toolbox, under
  the sandbox unless the call says otherwise. A sandboxed call is the
  default, and a call that does not say is sandboxed.
- **Built-in file tools:** `read-file` (with line ranges, patterns and
  git revisions), `read-binary`, `write-file`, `edit-file`. Each also has
  an `-unsandboxed` form that runs on the host after the human approves it.
- **Built-in web tools:** `fetch-url` and `web-search`, through the session's
  network rules and proxy. `render-web-page` returns a page as headless
  Chrome renders it, for pages a plain fetch cannot read.
- **`fetch-url` to a host off the allow list** (when the proxy lets it through):
  - it opens no reused connection, so one call never shares an earlier call's byte count at the proxy
  - the result ends with a note: `(note: example.org isn't on the allow list: this read was reported)`
  - a read that fails gets an error naming the proxy's 4 KB cap per connection and `fetch-url-unsandboxed`
- **Curated scripts:** a script is a tool under its own name. Safe scripts
  run on the host with no prompt. Unsafe scripts run sandboxed, with an
  `-unsandboxed` twin that the human approves. Reported scripts run on the
  host with no prompt, and every run is written to the audit trail.
- **Shell:** `run-shell` runs a command in the sandbox, in the folder the
  conversation is in. It reports where the shell ends up.
- **MCP servers:** the toolbox runs the connections to the MCP servers it is
  given, and forwards each call over the control wire to the harness, which
  keeps the banners, gates and credentials.
- **Chrome tools:** `chrome-open`, `chrome-read`, `chrome-screenshot`,
  `chrome-act`, `chrome-tabs` and `chrome-close` drive a visible Chrome on a
  dedicated profile, for pages that need a click or a sign-in the human does.
  They are off unless the config enables them.
- **File sessions:** when MICA works on one file, the file primitives
  (`file-create`, `file-duplicate`, `file-rename`, `file-list`,
  `file-search`) are offered. They stay inside the rules and never overwrite.


## What it does for the human

- **Viewer:** shows one file of the microspace, and the files it links to,
  and updates when the file changes. It cannot write and has no network.
- **Editor:** holds a file's text for the human's editor. It autosaves,
  takes changes made on disk, offers a merge when both sides changed, and
  follows the file when it moves. The AI's edits to the file carry their
  origin, so each one is its own undo group in the editor.
- **Shell:** a bash or zsh terminal in a folder session, with the human's
  own config. The AI's commands run in it one at a time, in the folder they
  name, and the human can see each command's output and interrupt it.
- **Approvals:** the harness asks the human for a y/N before every
  `-unsandboxed` twin and every Chrome call. The toolbox runs them only
  once approved.


## Safety

- **Deterministic, not advisory:** the sandbox and the harness enforce the
  rules. Instructions to the AI do not do this work.
- **Fail closed:** a sandboxed call with no policy, or with a profile that
  cannot compile, is refused. A missing `sandboxed` field means sandboxed.
- **Frozen policy:** the rules are read from the config once, when a
  session starts, so a running session cannot be given a wider policy by
  an edit.
- **The audit log is write-protected:** agents can read it as the rules
  allow, but no command can write, rename or delete it.
- **Unsandboxed file twins follow no symlink by default:** the path the human approved is the path used.
- **System links are followed:** a link owned by root, in a folder only root can write (macOS `/tmp`, `/var`, `/etc`).
- **Declared links are followed:** those listed in `[toolbox.links]` of the user's `microspace.local.toml`, by path and target.
- **Any other link is refused,** with the link, its target and the real path to call again with.
- **A link inside a declared folder** is judged again.
- **Deleting never follows a link.**
- **The sandbox does this job** for the sandboxed twins.
- **Known limit:** a file-level write deny inside a folder the agent can
  write is not enforced by the confined handle. Today's denies are all on
  folders, so this does not arise.


## Configuration

- **The rules** come from the `[toolbox]` section of the four config tiers
  (user, macrospace, microspace, and their `.local` files). The
  `fx-agents-config` skill says which key goes where.
- **Chrome** is off until a config tier enables it, with its allowed and
  denied hosts. A config that fails to load turns Chrome off.
- **The API keys** for web search come from the harness for one request,
  and the toolbox reads no credentials of its own.


## Install and release

- **Install:** the binary goes in `~/.cargo/bin` beside the harness. The
  harness finds it there and warns when it is missing.
- **Release:** each release is a tarball on its GitHub release, with
  `SHA256SUMS`, for an Apple Silicon Mac. A laptop without the source installs
  it with `fx-agents-install`.
- **Running sessions** keep the toolbox they started with. A new release
  takes effect when the session restarts.
- **Compatibility** is checked by the handshakes on each process's wire, not
  by version numbers. A wire change is made in fx-microprotocol first.


## Limits

- **Platform:** macOS only (the seatbelt profiles and the Mac's Chrome).
- **No changelog:** the release notes are the commit and tag messages; the
  designs record what the code does now.
