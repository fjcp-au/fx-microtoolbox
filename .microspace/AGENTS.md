# Microspace-level instructions for AI agents

This microspace develops `fx-microtoolbox`: the toolbox of the 'fx-microharness' harness (MICA), in fx-agents. fx-microharness spawns one per session (`--serve`: control on stdio, MCP on a Unix socket), or one per call without a session (the one-shot runner); it builds the seatbelt profiles and spawns every tool, sandboxed or, approved, on the host, and holds the built-in tools.

fx-microharness is ALSO the agent harness used to do work in this microspace.

Keep the two uses clear: this repo builds one *part* of the harness (the toolbox binary), and the work here is *done with* the harness (the installed `fx-microharness` from its last release, which spawns the installed `fx-microtoolbox`).

- The shared crates (`microprotocol`, `microprotocol-testkit`) are git dependencies read from the checkout in `../fx-microprotocol/`; this repo cannot build without that checkout beside it in fx-agents
- The toolbox's control wire and the rule types live in `microprotocol`, so a change to them is a change in fx-microprotocol first; ask its agent (`mitp`) by macromail, and tell fx-microharness's (`miha`), which speaks the other end
- The tests are sorted into two nextest profiles (`.config/nextest.toml`, named in `.microspace/release-gate.toml`): `inside` runs inside the sandbox, `outside` holds the tests that must run outside it: a fake proxy on a TCP port, a nested sandbox or a pty (the list and the reasons: `docs/technical-design.md`, "Where the tests run"). A test that must run outside the sandbox is named `outside_...` (no list to keep; some whole binaries run outside it too)
- fetch-url and web-search reach a Unix socket (`http+unix://...`) only in a build with the `unix-endpoint` feature, which only the tests switch on (the gate passes `--features microtoolbox/unix-endpoint`; `.microspace/release-gate.toml`); every shipped build has it off, and no URL a model supplies may ever reach it. The feature's dependency, `ureq-unix`, is fx-microloop's crate, read from its local checkout by release tag (`Cargo.toml`), as the shared crates are
- Run the `release-gate` unsafe script (sandboxed, no prompt) before a release, with the `quick` mode (the default: plain `cargo nextest run` on the packages changed since the last `v*` tag, narrowed by an optional nextest `filter`); run `release-gate` with `unsandboxed: true` (the outside profile, the human's y/N) only when outside tests changed or touch the change, and for the end-of-day regression run, which arch sends: `full` (everything, with coverage and its floor)
- The toolbox builds into `tmp/target/` (set in `.cargo/config.toml`); it is tested end to end by installing it (`install-binaries`) and running the installed `fx-microharness`


## Releasing

What the shared `ship` skill needs from this repo:

- **Version source:** `$/Cargo.toml`, `[workspace.package] version`; every crate inherits it; run `cargo build --workspace` after the bump so `Cargo.lock` follows
- **Gate:** `release-gate` in `quick` mode; `unsandboxed` only as above
- **Release build:** `cargo build --release --locked -p microtoolbox`, with no `--features`; run with `TMPDIR=$MICA_AGENT_TMP`, or the linker is refused a temp file
- **Extra check:** `! cargo tree -p microtoolbox -e normal -i ureq-unix` must fail with "did not match any packages"; if it prints `ureq-unix`, the `unix-endpoint` feature is on: do not publish
- **Binary to pack:** `tmp/target/release/fx-microtoolbox`, plus a relative symlink `fx-sleep` to it (the binary acts as `fx-sleep` by its name)
- **Tarball:** `fx-microtoolbox-X.Y.Z-aarch64-apple-darwin.tar.gz` in `tmp/release/X.Y.Z/` (only the tarball there: `publish-release` uploads the whole folder), made with `COPYFILE_DISABLE=1 tar --no-mac-metadata -czf ... -C tmp/stage/X.Y.Z .` from a stage folder outside it; its listing must be `./`, `./fx-microtoolbox` and `./fx-sleep` only
- **Build from the tree just tagged:** `microprotocol` is a path dependency, so a later rebuild from the tag may differ
- **Install:** `install-release` after `publish-release`, never `install-binaries`
- **Updating the checkout:** the shared crates are read from `../fx-microprotocol/`; a build failing on a `microprotocol` mismatch means that checkout needs updating (tell the human, don't touch it); there is no `cargo install --git` shortcut
