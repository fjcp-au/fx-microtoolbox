# MCP client support: design

- Status: approved by arch, 2026-11-19, with the decisions recorded under Decisions; docs only, nothing built
- Backlog item: 20261026204858 ("Support MCP")
- Scope: MICA as an MCP *client*, so a microspace can use the tools of external MCP servers
- Related: [technical-design.md](technical-design.md) (the toolbox's own design)


## Summary

- **The toolbox hosts the connections; the harness owns the tool list.** arch's idea is right about the first half and wrong about the second: the toolbox spawns every process, so it must spawn and hold the MCP server connections, but it does not own the list it serves, so `fx-microharness` (miha) must change
- **milo and micl probably need no change**; both cores already take the list afresh from the harness each turn (the `list_changed` path), so MCP tools arrive as ordinary tools; a "from MCP server X" label in the front ends is optional and additive
- **Recommendations in one line each:**
  - config: a top-level `[mcp.servers.NAME]` table; servers are *defined* only in the user tiers, and a microspace may only enable them by name and narrow their tools
  - transports: stdio first, streamable HTTP second; target spec 2026-07-28 first, falling back to 2025-11-25 for servers that answer with it
  - lifecycle: connect at session start, in parallel, with a timeout; restart on the next call after a crash; a config change waits for a restart, like all config
  - trust: stdio servers run inside the seatbelt by default and need no prompt; a host-run stdio server or a remote HTTP server asks y/N per call unless the user tier trusts it
  - names: `<server>__<tool>`, after all the curated tiers, in a deterministic order
  - token cost: a per-server tool allow-list now; deferral later
  - resources and prompts: later
  - wire: additive; one new control protocol version in mitp first


## Testing the starting idea against the code

arch's idea: the toolbox becomes an MCP client, connects to the servers a microspace's config names, folds their tools into the list it already serves, and both cores get them with no change in miha, milo or micl.

What holds:

- **The toolbox is the one process that spawns tools.** The harness never spawns a tool process; it sends an `exec` request to the toolbox, which builds the seatbelt profile and runs the child. An MCP stdio server is a tool-side process, so spawning it, sandboxing it and routing its network through the session proxy belong in the toolbox, with no new authority anywhere else
- **The toolbox already speaks MCP to the cores.** `serve.rs` answers `initialize`, `tools/list`, `tools/call` and `ping` on its Unix socket, and sends a progress heartbeat for long calls. It has the JSON-RPC plumbing; the client half is the same codec turned round

What is wrong:

- **The toolbox does not own the tool list.** Both `tools/list` and `tools/call` on its socket are forwarded to the harness as control `list_tools` and `call`. The harness builds the list (`dispatch::model_tools` re-synthesizes it from disk every turn: builtins, the shipped tier, safe scripts, reported, unsafe) and the order is held byte-stable for the prompt cache. The toolbox only compares the harness's unasked push at each turn start with the last one, and sends `notifications/tools/list_changed` on a real change. A tool the toolbox "folds in" by itself would be invisible to the model's list, to the byte-stability guarantee and to the gates
- **The harness owns everything around a call.** The y/N gates, the banners, ask-human, slash commands and credential injection are all in miha. The toolbox reads no credentials (the seatbelt denies it `credentials.toml`), so a server needing a token cannot get it from the toolbox side
- **The harness owns the config.** It reads the tiers, freezes them at startup and hands the toolbox its rules; the toolbox has no loader of its own for a new table (1.114.1 removed its last `.local` loader)
- **So miha changes.** At least: reading `[mcp]`, passing server definitions to the toolbox, folding the servers' tools into `model_tools`, naming, gating and injecting credentials. The toolbox is the host of the connections; the harness is the owner of the policy and the list

The resulting split:

- **fx-microprotocol (mitp):** config types, new control messages, a tool-source field
- **fx-microtoolbox (mito):** spawns and sandboxes stdio servers, runs the HTTP client through the proxy, speaks MCP as a client, keeps connections alive, reports each server's tools and status to the harness, and runs `mcp_call` requests
- **fx-microharness (miha):** reads and tier-checks the config, resolves credentials, tells the toolbox what to start, builds the model's tool list from the harness-side tiers plus the servers' reported tools, names them, gates calls, shows banners
- **Cores and front ends:** no change needed; the claude core still reaches the toolbox through fx-nanomcp, which passes tool names and schemas through as it does today

How a call flows:

1. The model calls `github__create_issue` (a name from the harness's list)
2. The core sends `tools/call` to the toolbox's MCP socket; the toolbox forwards it to the harness as control `call`
3. The harness resolves the name to server `github` and tool `create_issue`, applies the gate, then sends the toolbox an `mcp_call`
4. The toolbox sends `tools/call` on the server's connection, relays progress, and returns the result to the harness
5. The harness returns the result up the existing path

This mirrors how an `exec` works today, with the toolbox's long-lived connection in place of a one-shot runner child.


## Config

**Recommendation:** a top-level `[mcp.servers.NAME]` table, read by the harness through the shared config loader (types in mitp), in the same tiers as the rest of the config.

```toml
[mcp.servers.github]
command  = "npx"
args     = ["-y", "@modelcontextprotocol/server-github"]
cwd      = "$/"
env      = { LOG_LEVEL = "warn" }
env-from = { GITHUB_TOKEN = "credentials/github" }
trust    = "sandbox"
tools    = ["create_issue", "get_*", "list_*"]

[mcp.servers.docs]
url         = "https://mcp.example.com/mcp"
headers-from = { Authorization = "credentials/docs" }
```

- **Entry shape:**
  - a stdio server has `command`, optional `args`, `cwd` and `env`
  - a streamable-HTTP server has `url`, and optional `headers` and `headers-from`
  - exactly one of `command` and `url`; the entry is refused otherwise
  - `enabled = false` switches a server off without deleting it
- **Credentials by reference, never inline:** `env-from` and `headers-from` name a `credentials/<table>` source, the form the harness already resolves for its own tools; the harness injects the value when it starts the server (as it does for an `exec`), and `credentials.toml` stays out of the toolbox's reach. A literal secret in `env` or `headers` is refused with the same error as `api-key` today. The exact key naming inside a credentials table is settled with miha
- **Placeholders:** `$/` and `${NAME}` work today only in `[toolbox]`; they must be allowed in `command`, `args`, `cwd` and `url` here, or a project server cannot name its own directory
- **Tiers, and the threat model that decides them:**
  - a microspace's config sits inside the microspace and may be writable by the model (a lock-down config grants no write, but a carve-out config is safe only while its deny stands). A server `command` there is code that runs at session start with no prompt
  - so: **server definitions (`command`, `url`, `env`, `env-from`, `headers-from`, `trust`) are honoured only from the user tiers** (`microspace.toml` and `.local`); a space tier is ignored for them, with a banner naming the file and server
  - a space tier may **enable or disable a server by name, narrow `tools`, and set `defer`**; it may never widen `tools` or raise `trust`
  - the narrower tier wins, as everywhere, but only inside those limits
- **Decided (arch, 2026-11-19):** user tiers only, for now. When the config hierarchy work (miha's draft, backlog item 20261118205113) gives the macrospace level its own config, the macrospace tier may define servers too; a microspace tier still only enables a server by name and narrows its `tools`
- **Alternative, not taken:** let a space tier define servers, forced to `trust = "sandbox"` and per-call approval. It is no more power than a model-run sandboxed tool, but it persists code across sessions with no prompt, and a user who wants a project server can put it in their own `microspace.local.toml`


## Transports and spec version

- **stdio first.** The spec says clients SHOULD support stdio whenever possible, it covers the large installed base of local servers, and it fits the toolbox: a child process with two pipes, the sandbox wrapper, and no network of its own beyond the proxy
- **Streamable HTTP second**, in its own step after stdio works end to end:
  - the toolbox makes the requests through the session proxy, so the existing domain rules decide which hosts a server may reach
  - auth is a static header from `headers-from` only; OAuth flows are out of scope for now (they need a browser and a callback, which the toolbox has no place for)
  - the deprecated HTTP+SSE transport is not supported
- **Spec version.**
  - the newest revision is 2026-07-28. It removes the `initialize` handshake and protocol-level sessions (`Mcp-Session-Id`), adds `server/discover`, carries the protocol version and client capabilities in each request's `_meta`, replaces server-initiated requests with multi-round-trip results, and requires `ttlMs` and `cacheScope` on list results. Its stdio binding is unchanged in kind: newline-delimited JSON-RPC, no embedded newlines, server logs on stderr, shutdown by closing the stream
  - **decided (arch): target 2026-07-28 first**, the stable current revision (released 2026-07-28), **and fall back to 2025-11-25** (`initialize` handshake, `notifications/tools/list_changed`) for a server that answers with it: try `server/discover` first and fall back to `initialize` on a method-not-found error. Both go behind one internal trait so the rest of the toolbox sees only "list tools" and "call tool"
  - the client declares **no capabilities** (no roots, sampling or elicitation), so a conforming server sends no requests to us; any server request that arrives anyway is answered with a method-not-found error
- **Checked against the spec text (step 2):** the handshake as built is under "As built" below; two points of the research above were wrong, so read that section, not these bullets, for the details of the wire


## Lifecycle

- **Connect at session start**, in parallel, once the config is frozen:
  - the model's tool list has to name the tools before the first turn, and that needs each server's `tools/list`; a lazy first-use connection cannot give a stable list
  - each server gets a start timeout; one that fails or times out is left out of the list, and a banner says why, with the last lines of its stderr
  - the harness waits for all servers (or their timeouts) before the first list; session start is slower by the slowest server, bounded by the timeout
- **Lazy servers later:** a `lazy = true` server would be listed from an on-disk cache of its last tool list (`$(user-cache)/mcp/`, keyed by its definition), connected on first call. 2026-07-28's `ttlMs` and `cacheScope` fit this. Not v1
- **A crash:**
  - a call in flight fails with an error result naming the server
  - the server's tools stay in the list (the list stays byte-stable); the next call restarts the server, with a backoff and a cap on consecutive failures, after which calls fail fast with "server down" until the session restarts
  - each (re)start and each failure is a banner
- **A server changes its tools** (`notifications/tools/list_changed`, or on 2026-07-28 a `subscriptions/listen` notification): the toolbox refreshes the list and reports it to the harness; the harness folds it in at the next turn start, like a script change today
- **A config change mid-session does nothing.** The config is frozen at startup and changes apply on restart; that holds here. (A hot reload would also change the list mid-conversation and the trust boundary with it)
- **Shutdown:** the toolbox closes each server's stdin, waits briefly, then terminates the process group, then kills it. Servers are children of the long-lived toolbox in their own process groups, so a toolbox exit takes them with it
- **A new process kind.** Today a tool call is a one-shot runner child. A server connection is long-lived and stateful, owned by the serve toolbox itself. It needs its own module, a clear owner of the child handles, and tests with a fixture server


## Trust and the sandbox

An MCP server's tools are curation by a third party, and the server's own descriptions and results go straight into the model's context. Two separate risks follow: what the server's *process* can do, and what its *tools* can make the model do.

**Where a stdio server runs. Recommendation: inside the seatbelt, by default.**

- the toolbox wraps it in `sandbox-exec` with the session's compiled policy, as for a sandboxed script: the same file rules, and the network only through the session proxy (the kernel allows only `localhost:PROXYPORT`)
- a server usually needs more than a script does (its runtime, a package cache, a place to write state), so a server may carry **its own extra rules**, `[mcp.servers.NAME.toolbox]`, in the shape of the `[toolbox]` rules; honoured from the user tiers only, added to the session policy for that process only
- **host-run:** `trust = "host"`, user tiers only, runs the server unsandboxed for the one that cannot work in the seatbelt (it needs the keychain, say). The backlog item's note "MCP servers run on the host, outside the seatbelt" is the situation to avoid as a default, and the exception to name loudly in a banner
- the server's stderr is captured by the toolbox (parent side), with a bounded ring buffer, not written into the sandbox

**Which calls need the human's y/N. Recommendation: by what bounds the effect.**

| Server kind             | Default      | Why                                                                          |
| ----------------------- | ------------ | ---------------------------------------------------------------------------- |
| stdio, in the seatbelt  | no prompt    | the sandbox bounds what it can do, as for any sandboxed tool                 |
| stdio, `trust = "host"` | y/N per call | like the `-unsandboxed` twins; nothing bounds it                             |
| streamable HTTP         | y/N per call | the call's effect happens on a remote system the sandbox cannot see or bound |

- `approval = "none"` on a server (user tiers only) turns the prompt off for a server the user trusts; a space tier can never lower the approval, only raise it
- the gate shows the server name, the tool and the arguments, and the server's annotation hints (`readOnlyHint`, `destructiveHint`); the hints are **display only**, because a server's annotations are not a security boundary unless the server is trusted
- there is no per-call "5" pass today for unsandboxed calls; the same applies here until that exists

**Content is untrusted.** Tool descriptions are prompt text the third party wrote, and results are data it chose. Treat both like fetched web content:

- the per-server `tools` allow-list is also the control against a server that adds a tool the user did not ask for
- the toolbox records a hash of each server's tool list in `$(user-state)` and the harness shows a banner when it changed since the last session (a "rug pull" notice); it blocks nothing
- a result is capped in size like exec output. **Decided:** text and images; miha already carries image attachments, so MCP image content maps to them. Any other content type (audio, embedded resources, and so on) becomes a text note naming the type

**Network.** The proxy's domain rules apply to a sandboxed stdio server and to every HTTP server unchanged. The shipped defaults may need the package hosts a server's launcher uses (npm or PyPI), which is an `fx-microharness` shipped-config question, not a proxy code change.


## Names

- **Recommendation: `<server>__<tool>`**, with the server name restricted to `[a-z0-9-]` (the config key) and the tool name passed through unchanged where it already fits `[A-Za-z0-9_-]`, else sanitized
- **Why a double underscore:** builtins and curated scripts use hyphens (`read-file`, `release-gate`), so an `x__y` name cannot collide with them in practice. A real collision (a script literally named `x__y`) resolves for the builtin or script, and the MCP tool is dropped with a banner
- **Length:** the claude core adds its own `mcp__mica__` prefix (a name the model sees is `mcp__mica__github__create_issue`), and API tool names are capped in length. The budget for `<server>__<tool>` is therefore the cap minus that prefix; a name over budget is dropped with a banner naming it, and the user shortens the server key. **Decided:** the Anthropic API caps a tool name at 64 characters and the claude core's `mcp__mica__` takes 11 of them, so `<server>__<tool>` must fit in 53
- **Order, for the prompt cache:** the MCP tools go **last** in the list, after every curated tier, so a change to a server rewrites the cache only from that point on. Within the block: servers sorted by name, and each server's tools sorted by name (do not trust the server's own order; only 2026-07-28 says servers SHOULD be deterministic). The list stays byte-stable between turns when nothing changed
- **Dropped tools do not reappear mid-turn:** a list refresh is applied only at a turn start, as for scripts


## Token cost

Every listed tool costs its name, description and schema on every request. A server can carry a great many tools.

- **v1: a per-server `tools` allow-list** (names or `*` globs). Simple, deterministic, needs no change in either core, and the narrowing is also a safety control. Without a list a server contributes all its tools, with a banner at start naming how many it listed so a large one is noticed
- **Later: deferral**, listing only names until the model asks for one's schema. Two ways to get there, not exclusive:
  - the claude core's own deferred-tool mechanism may already defer MCP tools reached through fx-nanomcp; to be tested, since it costs nothing in MICA if it works
  - a core-independent harness mechanism: a builtin that searches and describes a deferred server's tools, then makes the described tools callable; it changes the tool list mid-turn, so it must be designed against the byte-stability rule first. Not v1
- **Recommend both in order:** the allow-list first, then testing what the claude core does for free, and only then a harness-level deferral if the micro core needs it


## Resources and prompts

- **Later, not in the first version.** Tools are the part of MCP people use; the rest widens scope and the trust surface
- **Resources:** natural fit is a small read-only builtin pair per server (list and read) rather than a tool per resource; resource contents are untrusted content, like results
- **Prompts:** a natural fit for harness slash commands (a prompt becomes `/server:name`), since the harness already owns slash commands; a prompt's text becomes a user message
- Neither needs a different transport or lifecycle, so the first version leaves room (the client trait has room for more methods) without building any of it


## The wire

All of it changes in mitp first, additively; miha and the toolbox then speak the new version.

- **Config types:** `McpServer`, `McpTransport`, the trust and approval enums, and the `[mcp]` section in the shared loader, including the tier rule (definitions from user tiers only) and the `enabled`, `tools` narrowing across tiers
- **Control, harness to toolbox:**
  - `mcp_servers`: the set to run, with the credentials resolved and injected, sent once at startup after the config freeze
  - `mcp_call`: a call (an id, the server, the tool, the arguments), answered like an `exec` result, with a cancel path that becomes `notifications/cancelled` on the server's side
- **Control, toolbox to harness:**
  - `mcp_tools`: a server's tools (name, description, input schema, annotations) on connect and on each refresh
  - `mcp_status`: started, failed (with the stderr tail), restarted, down
- **Tool definitions:** an optional `source` (`{ "kind": "mcp", "server": "github" }`) on a tool in the list and on a gate, so front ends can show where a tool came from; optional, so a front end that ignores it works as before. If a gate's kind is a closed set on the wire, a gate for an MCP call needs a member; mitp decides
- **Progress and heartbeat:** the toolbox's existing 30-second progress heartbeat for calls with a `progressToken` covers MCP calls with no new design (the claude core aborts a call after 30 minutes without a response or progress)
- **Version:** a control protocol bump (it was 8; it is 9 with step 2, microprotocol's `TOOLBOX_MCP_PROTOCOL`). The harness and toolbox are installed and released as a pair, so a bump is a lock-step change; ask mitp whether it is a minor or a major under the semver rules in force (a new required message is breaking for the toolbox control wire, an optional one is not)


## Steps

| Step | Repo                     | Work                                                                                                                            | Depends on |
| ---- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------- | ---------- |
| 1    | fx-microprotocol (mitp)  | config types and loader section; control messages; optional tool `source`; the fixture MCP server in the testkit                | (none)     |
| 2    | fx-microtoolbox (mito)   | stdio client and connection manager: spawn in the seatbelt, lifecycle, `mcp_tools` / `mcp_status` / `mcp_call`, tests           | 1          |
| 3    | fx-microharness (miha)   | read `[mcp]` and the tier rule; credentials; send `mcp_servers`; fold tools into `model_tools` in order; naming; gates; banners | 1          |
| 4    | fx-microharness, toolbox | end-to-end through the installed pair, with the fixture server, in both cores                                                   | 2, 3       |
| 5    | fx-microtoolbox (mito)   | streamable HTTP through the proxy; static headers                                                                               | 4          |
| 6    | milo, micl (front ends)  | show a tool's `source`; optional, can be skipped                                                                                | 3          |
| 7    | fx-microharness (miha)   | shipped config: package hosts in the network rules, if needed; docs (config reference, technical design)                        | 3          |
| 8    | fx-microtoolbox (mito)   | docs: this document's decisions into the technical design, a pointer from "The long-lived toolbox"                              | 2          |
| 9    | later                    | lazy servers and the cache; deferral; resources and prompts                                                                     | 4          |

- steps 2 and 3 run in parallel once step 1 is released
- no change is needed in fx-nanomcp, the proxy code, milo or micl for the first working version; step 6 is a nicety
- the proxy needs rules, not code (step 7); arch schedules the builds and releases, as usual


## Decisions

arch's decisions on the draft's open questions, 2026-11-19:

- **Spec version:** 2026-07-28 first, with a fall back to 2025-11-25; check the negotiation against the spec text when the client is built
- **Definitions:** from the user tiers only, for now; the macrospace tier may define servers once the config hierarchy work gives it its own config; a space tier only enables by name and narrows `tools`
- **Read-only HTTP servers:** y/N per call, unless the user tier sets `approval = "none"` for that server; annotations stay display only
- **Sandbox rules:** per-server extra rules in the server's own user-tier entry (`[mcp.servers.NAME.toolbox]`); a space tier never widens the session's rules; the user's own entry may, for that server's process alone (as built, a server's extra rules go ahead of the session's; see "As built")
- **Results:** text and images; other content types become a text note naming the type
- **Name length:** `<server>__<tool>` must fit in 53 characters; longer names are dropped with a banner


## As built: the toolbox's client (step 2)

src/mcp.rs is the connection manager and src/mcp/conn.rs one stdio connection; the decisions above stand except where this section says otherwise.

- **Handshake, checked against the 2026-07-28 spec text:**
  - there is no `initialize`; each request's `params._meta` carries `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` (`{}`: none declared)
  - `server/discover` returns `resultType`, `supportedVersions`, `capabilities`, `ttlMs`, `cacheScope` (`public` or `private`) and the server's name and version in `_meta["io.modelcontextprotocol/serverInfo"]`; a missing `resultType` is read as `complete`
  - an unsupported version is error -32022 with `data.supported` and `data.requested`: the connection fails, with no fallback to an older revision
  - **any other error or no answer to `server/discover` means a pre-2026 server**: the client sends `initialize` (offering 2025-11-25, accepting an older revision the server names) and `notifications/initialized`
  - `ping`, `logging/setLevel` and the roots-changed notification are gone in 2026-07-28; the client answers a server's `ping` with `{}` all the same, and any other server request with -32601
  - `notifications/tools/list_changed` reaches a 2026 client only on a `subscriptions/listen` stream, which the client opens when the server's capabilities say tools can change; it also takes the notification whenever it arrives
  - a result whose `resultType` is `input_required` (the server wants input: elicitation, sampling) is an error result, as the client declares no capabilities
  - `tools/list` is followed through its pages (a bounded number of pages and tools)
- **Starting:** `mcp_servers` (the first only) starts every server on its own thread, in parallel; the start timeout covers spawn, handshake and tool list together (30 s). A server that connects sends `mcp_tools` and then `mcp_status` `started` (with `spec`: the revision it speaks); one that does not, `failed` with the detail and its stderr tail, and its process is killed. A spec the toolbox cannot read is `failed` under its name
- **The sandbox:** a stdio server is spawned as the session's `exec` is: under `sandbox-exec` with the session's policy, its environment the session's child environment (no toolbox token; the session proxy's variables) plus the spec's `env`; `trust = "host"` runs it with no seatbelt. Its working directory is the spec's `cwd`, else the microspace. It is the leader of its own process group
- **A server's extra `rules` go ahead of the session's**, because the chain is first-match-wins, so a rule the server's own entry gives wins over the session's rule on the same path. That lets the server be allowed what the session denies, for that process alone: the one place this client widens the session's policy, and why `rules` come from the user tier only (the harness enforces that). Rules the session does not mention are unaffected
- **Calls:** one thread per `mcp_call`, answered by `mcp_result`; calls overlap, on one server and across servers. The call timeout is 300 s: the call is cancelled at the server and the result is an error. A tool outside the server's `tools` is refused whatever the harness sent. `mcp_cancel` sends `notifications/cancelled` and answers `aborted`
- **Results:** text and images pass; any other type is the note `dropped_content_note(type)`; `structuredContent` stands in when there is no content. Text is cut at 50,000 characters in all (exec's tools cut at 10,000: a tool result here is data the model asked for, not a log), images at 4 MiB of base64 in all; a cut sets `truncated`
- **OAuth (protocol 10):** a server whose spec says `auth: "oauth"` is not connected at start: it is `needs_sign_in` until `mcp_auth` brings an `Authorization` value
  - the header goes on every request after the static headers, and a new `mcp_auth` replaces it on the live connection with no reconnect; a null drops the server back to `needs_sign_in` and ends its connection
  - the header is a secret: it is never logged or shown, and the `ready` line says protocol 10
  - a 401 on a request that carried the header: `mcp_status` `unauthorized`; a call in flight is held up to 30 s for a newer `mcp_auth`, then retried once; else it fails "NAME is signed out; the human must sign in again (FXMacroscope, MCP Servers)"
  - after the wait runs out, the refused header's generation is kept: later calls fail at once, with no new wait, until a newer `mcp_auth` arrives
  - **Known limit:** a refusal is noted per connection, not per request: two calls in flight at once can take each other's 401, or one left over from the other
    - the cost is small: both are real refusals of the same header, and each call then waits for the same newer `mcp_auth`
    - a stale note can send one extra call into that wait; it is not tied to the request, by choice
  - a 403 whose `WWW-Authenticate` says `insufficient_scope`: `mcp_status` `insufficient_scope` with the challenged `scope`, and the call fails "NAME needs more permissions; the human must sign in again"
  - a 401 while connecting leaves the server `unauthorized`, waiting for `mcp_auth`; a call on a server with no header fails at once
- **Crash and restart:** a server that has exited stays in the list. The next call restarts it (`mcp_status` `restarted`, with the stderr tail of the one that died), after a backoff of 0.5 s that doubles with each attempt in a row. A call that gets an answer ends the run of attempts. After three attempts in a row that did not hold, the server is `down`: calls fail at once with `microprotocol::mcp::server_down_result` until the session restarts. A call in flight when the server dies is an error result that quotes the stderr tail
- **The tool list:** `mcp_tools` narrows the list by `tools` and says how many the server offered; `hash` is a digest of the offered tools (sorted by name, so order does not matter) and `previous_hash` the last session's digest for the same microspace and server, kept in `<state dir>/mcp-tools/<microspace key>-<server>.sha256`. A later list (from `list_changed`) is sent only when the narrowed list differs from the one sent last
- **Shutdown:** EOF on the control stdin stops every server together: its stdin is closed, then after 2 s (the grace) SIGTERM goes to its process group, then after another grace SIGKILL. The escalation is tested on both revisions with the fixture's `--ignore-eof` (SIGTERM ends it, after one grace) and `--ignore-eof --ignore-sigterm` (SIGKILL, after two)
- **Streamable HTTP:** see "As built: streamable HTTP (step 5)", below
- **Knobs for tests:** `MICA_TEST_TOOLBOX_MCP_START_MS`, `_CALL_MS`, `_BACKOFF_MS` and `_GRACE_MS`


## As built: streamable HTTP (step 5)

src/mcp/conn/http.rs is the HTTP wire of a `Conn`; the handshake, the tool list, calls, restarts and results are the stdio connection's, over it.

- **The proxy:** an HTTP server is reached only through the session's enforcing proxy (`--proxy-port`), whatever its `trust`; the open proxy is never used, and the proxy is passed to the client, never read from the environment. With no proxy port the server is `failed`: "no session proxy is running, so the network rules cannot be applied to an HTTP server". `trust` and `rules` of the spec are ignored for HTTP: there is no process to sandbox, and the network rules are the only gate
- **The URL:** `http` or `https` with a host. Redirects are off, so the static headers cannot leak to another host: a 3xx is an error. The URL in an error text has no query, credentials or fragment
- **Static headers** (`headers` of the spec, which hold secrets): checked as header names and values; an error never shows a value; the toolbox's own headers win over a static one of the same name
- **Each message is one POST** with `Content-Type: application/json` and `Accept: application/json, text/event-stream`, answered on its own thread
  - `MCP-Protocol-Version`: the version in the message's `_meta` when it has one, else the version the handshake settled on
  - 2026-07-28: `Mcp-Method` on every message; `Mcp-Name` for `tools/call` and `prompts/get` (`params.name`) and `resources/read` (`params.uri`); `Mcp-Param-<Name>` for each parameter of a `tools/call` that the tool's schema marks `x-mcp-header`
  - 2025-11-25: `Mcp-Session-Id`, taken from the `initialize` response and sent on every later request
  - a header value that is not plain printable ASCII (or is shaped like the encoding itself) is sent as `=?base64?<base64 of the UTF-8>?=`; a `x-mcp-header` parameter's value is a string as it is, an integer within ±(2^53−1), or `true` or `false`, and any other value sends no header
- **`x-mcp-header` in a 2026 tool list:** the mark names a header; a tool is dropped, with a note in the server's ring, when the name is not a header token or repeats one (compared without case), when the parameter is not a string, integer or boolean, or when the mark is not reached through `properties` alone (nor on the schema's root)
- **Answers:** `application/json` is one response or a batch; `text/event-stream` is read until the response to the request's id (other events are the server's notifications and requests, dispatched as on stdio); 202 or 204 to a request, or any other content type, is an error. A 4xx or 5xx whose body is a JSON-RPC error counts as that error (so -32022 keeps its code); other statuses are an error with a hint (401 or 403: check the headers; a 403 or 407 from the proxy: the network-rule note; a 400, 404 or 405 to the handshake: the older HTTP+SSE transport is not supported). A transport failure is a network error and, with the handshake, fails the server at once, with no fallback to `initialize`; any other error to the `server/discover` probe falls back as on stdio
- **A session that ended (2025-11-25):** a 404 to a request with a session id, other than `initialize`, whose body is not JSON-RPC, fails that request, clears the session and marks the connection dead; the next call reconnects, as after a crash (`restarted`). The 2026 revision has no session
- **Timeouts:** connect and write by the start timeout; a read by the call timeout and 30 s
- **Cancel:** the call is dropped as soon as the toolbox answers `aborted`. A 2025 server is sent `notifications/cancelled`; a 2026 server is not (the 2026-07-28 cancellation page: over Streamable HTTP, closing the response stream is the cancellation, and "no `notifications/cancelled` message is required or expected"; the notification is for stdio). **A blocked read cannot be interrupted**: the exchange's thread and connection linger until the response, an event or the read timeout, and then drop the answer
- **`list_changed` (2026):** a thread keeps a `subscriptions/listen` stream open for as long as the connection lives, and reopens it after a failure with a backoff of 1 s that doubles to 30 s (back to 1 s after a stream that lived longer than 30 s)
- **The proxy's limits** (read from fx-microproxy's source): it relays a plain `http://` reply as it arrives, in reads of up to 64 KiB written at once, so event streams and the long-held listen stream are not buffered. It abandons an upstream that is silent for 300 s: the reply simply ends, with no error. A CONNECT tunnel (`https://`) is closed after 600 s of silence both ways. The client's read timeout (call timeout plus 30 s) is longer than the first, so for an `http://` server the proxy cuts a silent stream first; the listen thread takes the cut as a failed stream and reopens it, so a quiet listen stream is recycled about every 5 min (10 min for `https://`). A call that is silent for 300 s over `http://` is cut at the same moment its own timeout fires
- **Shutdown:** a 2025 session is ended with a best-effort `DELETE` (with its session id) within the grace; then the connection is closed
- **Not supported:** the older HTTP+SSE transport; resumption of a stream (`Last-Event-ID`); a retry on `HeaderMismatch` (-32020), which is an error result like any other; trust and rules for HTTP


## Open questions

- **Credentials key naming** within a `credentials/<table>` for `env-from` and `headers-from`: settle with miha
