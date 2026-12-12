# Smart SSH Console — code outline for section-by-section review

A desktop SSH client for network engineers (Tauri 2: Rust backend in `src-tauri/`, plain-JS UI in `ui/`), built so a person and an
AI (Claude via MCP, or any CLI via `sshctl`) work in the same live sessions, gated by a user-written command policy. It also has an
encrypted vault, NetBox sync, Python plugins, a TFTP server, CDP/LLDP discovery, an HTTPS web interface, and a headless server mode.

Version at time of outline: 0.4.22 (commit `be9735a`). About 21,000 lines in all; `README.md` (1,456 lines) is the user-facing spec.

## How to use this outline

Review one section per session. Each section lists its files (with line counts), what the code is for, and what to look at hardest.
Sections are ordered so later ones build on earlier ones. Sections 2, 5, 7, 8, 10 and 11 hold the security-critical code.

Suggested prompt for each review:

> Review section N of `outline.md` in this repo. Read every file listed for that section in full, plus anything it calls that you
> need in order to judge it. Report bugs, security problems, race conditions, error-handling gaps, and places where the code
> disagrees with README.md, ranked by severity with file:line references. Note `shortcut:` comments as known, deliberate
> limits rather than findings, unless the shortcut is unsafe. Do not change any files.

Conventions to know before reviewing:
- `*_cmds.rs` files hold the `#[tauri::command]` functions the UI calls; the matching non-`_cmds` file holds the logic.
- `ui/*.js` files are classic scripts loaded in order by `ui/index.html` and share one global scope (load order matters).
  Exceptions: `app-control.js`, `netbox-sync.js`, `session-tools.js` are pure logic, also loaded by Node tests in `scripts/`.
- The same UI runs in three places: the desktop window, a browser (via `src-tauri/web/shim.js`), and a remote window (via
  `src-tauri/web/remote-shim.js`). Any command the UI can call may therefore arrive from a web user, so role checks matter.
- `// shortcut:` comments mark known, intentional simplifications.

---

## Section 1 — App entry, startup and process wiring (~1,150 lines) — ✅ DONE (2026-12-11)

**Review done; fixed:** the AI config file now lives in the settings folder as `mcp-PORT.json` (was a fixed name in the shared temp folder; a failed write no longer aborts startup); the Windows console attach no longer overrides redirected stdin/stdout; the `web ...` setup commands hold the lock for the whole run and refuse if it cannot be taken; the settings folder is created owner-only (0700) on Unix; the app, the lock and the setup commands use one rule for the settings folder; a failed folder migration no longer looks finished; headless message names `smart-ssh-console`; a failed Ctrl+C handler no longer stops the server; auto-lock survives a poisoned mutex; README updated.
**Not fixed (open):** no CSP and every window can call every command (needs testing in the running app); a second desktop copy still runs without the lock; headless message for a damaged `web.json`; `web-problem` toast lost at startup; CLI passwords not zeroized; `app_reply` has no owner check (likely by design).

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/main.rs` | 514 | Module list, app setup, Tauri command registration (`generate_handler!`), headless mode, misc commands (TFTP, discovery, NetBox fetch, app info) |
| `src-tauri/src/lock.rs` | 59 | One running copy per settings folder (exclusive lock on `app.lock`) |
| `src-tauri/src/cli.rs` | 346 | Command-line setup for headless servers: `web add-user / enable / status`, config dir location and migration |
| `src-tauri/Cargo.toml` | 66 | Dependencies and features |
| `src-tauri/tauri.conf.json`, `tauri.bundle.conf.json`, `capabilities/default.json`, `build.rs`, `Info.plist` | ~40 | Tauri config and permissions |

Look at: what the window/webview is permitted to do (capabilities, CSP); startup ordering and failure handling; the headless path;
password handling in `cli.rs` (never on argv); lock correctness when the app crashes; config directory permissions.

## Section 2 — Session core and transports (~1,540 lines) — security-critical — ✅ DONE (2026-12-12)

**Review done; fixed:** host keys checked on every path (direct, proxy, jump host and target each separately, before any login), no change needed; a screen size from the window or a web page is capped at 500x500 (a huge size could exhaust memory); opening the shell channel and the jump host's tunnel now time out instead of leaving the tab on "Connecting..."; a command whose echo ends in a prompt character (`show run | i #`) no longer returns on its own echo; `run` on a closed session fails at once instead of waiting out its timeouts; telnet sent its break twice (hold and release), now once; telnet/raw TCP writes time out after 10 s, so a device that stops reading no longer hangs typing or the reader; an HTTP CONNECT proxy refuses a host name with spaces or control characters (header injection); a port forward opens each tunnel in its own task (one slow open held up the rest) and no longer spins on a failed accept; tests added.
**Not fixed (open):** the SSH login itself has no time limit (an agent key may wait for a touch); the user typing during an AI `run` lands in its capture (`run_lock` only serializes runs); a cancelled `run` leaves the pager off; prompt/pager detection reads the last non-empty line, not the cursor line; telnet's window size sent on first request is the size at connect, not after a resize; telnet replies and typing are two unsynchronized writers on one socket; `known_hosts.json` lock is per process only; no IPv6 in port forwards; HTTP CONNECT accepts only status 200; telnet/TCP use only the first resolved address.

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/ssh.rs` | 888 | `Session`: one SSH shell or console feeding a vt100 screen; auth (password, key, agent), jump hosts, port forwards, keepalive, command capture, pager handling, prompt detection, `run`/`run_patient`/`wait_for` |
| `src-tauri/src/hostkeys.rs` | 109 | Trust-on-first-use host key store; refuse changed keys before any password is sent |
| `src-tauri/src/proxy.rs` | 128 | SOCKS5 / HTTP CONNECT proxy dialing |
| `src-tauri/src/serial.rs` | 170 | Serial ports: list, open with line settings, hand to `ssh::Session` |
| `src-tauri/src/tcp.rs` | 246 | Telnet (option negotiation) and raw TCP consoles |

Look at: host key verification on every path (direct, via jump host, via proxy); whether credentials can be sent before the key is
checked; command capture and prompt/pager detection on odd output (timeouts, partial lines, ANSI codes); concurrency between the UI
writer and AI `run`; reconnect behaviour; telnet IAC parsing on untrusted bytes; port-forward parsing; unbounded buffers.

## Section 3 — Session commands, local terminals, logging, SFTP (~1,120 lines)

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/session_cmds.rs` | 286 | Tauri commands for SSH/serial/TCP tabs: connect, write, resize, rename, close, logging, send login, list |
| `src-tauri/src/pty_cmds.rs` | 191 | Local terminals (shell, AI CLI): spawn, write, resize, kill, list |
| `src-tauri/src/shell.rs` | 182 | Choosing the shell per OS, quoting and building the command line, putting `sshctl` on PATH |
| `src-tauri/src/log.rs` | 359 | Session logging to file (text or raw), file-name tokens (`&N &H &Y...`), ANSI cleaning |
| `src-tauri/src/sftp_cmds.rs` | 103 | SFTP browser; local paths only from native dialogs |

Look at: shell-command injection in `shell.rs` quoting (Windows and POSIX); whether a web user can reach `pty_*` or `sftp_*`;
log file-name expansion producing paths outside the intended folder (a hostile session name or host); path traversal in SFTP
rename/remove; PTY lifetime and leaks.

## Section 4 — AI access: MCP server, sshctl, Claude prompt (~1,230 lines) — security-critical

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/mcp.rs` | 911 | The `Hub` of open sessions; local HTTP server with `/mcp` (MCP streamable HTTP) and `/send /screen /sessions` for `sshctl`; access tokens; batch runs; policy check before sending |
| `src-tauri/src/bin/sshctl.rs` | 66 | CLI client for the local HTTP API |
| `src-tauri/examples/ssh_cli.rs` | 53 | Example/dev CLI |
| `src-tauri/src/prompt.rs` | 110 | Claude's system-prompt file: create, resolve, reset with `.bak` |
| `src-tauri/src/prompt_cmds.rs` | 92 | Tauri commands for the prompt file |

Look at: bind address and token check on every endpoint (including `/mcp`); DNS-rebinding / browser CSRF against the localhost
port (Origin/Host checks); that every path that sends text to a device goes through the policy; secret placeholders never
resolved into AI-visible output; JSON-RPC parsing robustness; request size limits; token storage and rotation.

## Section 5 — Policy engine and AI/app-control approvals (~1,850 lines) — security-critical

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/policy.rs` | 496 | Rules (allow / confirm / block), first-match evaluation, presets, read-only detection, multi-line sets |
| `src-tauri/src/policy_cmds.rs` | 78 | Load/save/test the policy |
| `src-tauri/src/bridge.rs` | 192 | Request/response bridge from the AI server to the window (app-control requests and the approval prompt) |
| `ui/app-control.js` | 349 | Pure logic: what an AI may ask the app to do, and the approval text shown to the user |
| `ui/ai-control.js` | 161 | App-control UI, review boxes for pasted text and suggested commands |
| `ui/command-review.js` | 82 | Editable review box for non-read-only AI commands |
| `ui/policy.js` | 123 | Policy editor UI |
| `scripts/test-app-control.mjs` | 366 | Node tests for `app-control.js` |

Look at: bypasses of the policy (line splitting, `\r`, control characters, Unicode lookalikes, aliases, `;` chaining on device
CLIs, pasted multi-line text); "read-only" classification that is too generous; the approval text matching what is actually sent
(edit-after-approve, TOCTOU); bridge timeouts and what happens when no window answers; test coverage gaps.

## Section 6 — Local encrypted vault and biometric unlock (~1,170 lines) — security-critical

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/vault.rs` | 450 | Encrypted file: Argon2id master key, wrapped data key, logins and NetBox token, atomic writes |
| `src-tauri/src/vault_cmds.rs` | 320 | Create/unlock/lock, change password, credentials CRUD, reveal, backup, auto-lock, biometric enable/disable |
| `src-tauri/src/biometric.rs` | 138 | Windows Hello / Touch ID key sealing |
| `ui/vault.js` | 266 | Vault UI, applying a login to many sessions |

Look at: crypto construction (KDF parameters, nonce generation/reuse, AEAD use, key zeroization); password change re-wrapping;
biometric copy invalidated when the password changes; `vault_reveal` and other secret-returning commands reachable from web or AI;
atomic write and backup file permissions; auto-lock timing.

## Section 7 — External secrets: HashiCorp Vault, providers, placeholders (~930 lines) — security-critical

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/secrets.rs` | 352 | `{{secret:path#field}}` placeholders: shape/layout without values, declared-ref checks, resolve only at send time |
| `src-tauri/src/secret_cmds.rs` | 180 | HashiCorp sign-in/out/status, resolve, local secret copies in the vault |
| `src-tauri/src/hashicorp.rs` | 249 | HashiCorp Vault client: OIDC login via `vault` CLI, KV v2 reads, in-memory token with expiry |
| `src-tauri/src/provider.rs` | 150 | External secret-provider helper programs (`providers/<name>/provider.json`) |

Look at: any path where a resolved secret value can reach a plugin, the AI, a log, the screen snapshot or an error message;
placeholder path validation; provider command execution (who can create a provider folder, argument injection); token lifetime
and revocation; TLS verification against Vault.

## Section 8 — Plugins (~1,600 lines)

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/plugins.rs` | 877 | Plugin folders, `plugin.json`, data requests (NetBox, vault), running `python script` with JSON in/out, repo sync |
| `src-tauri/src/plugin_cmds.rs` | 99 | list / run (with data requests and policy check) / read / write / remove / sync |
| `ui/secrets-plugins.js` | 244 | Secrets and plugin UI |
| `plugins/README.md`, `plugins/*/plugin.json`, `plugins/*/main.py` | ~300 | Bundled example plugins: `example`, `dns`, `site_baseline`, `snmp` |

Look at: plugin name validation and path traversal in read/write/remove; who may write a plugin (web roles, the AI) given that a
plugin is code that runs on this computer; subprocess handling (timeouts, output size, stdin deadlock, env leakage); plugin output
always passing through the policy; `sync_repo` (where it fetches from, integrity).

## Section 9 — Web interface server (~1,150 lines) — security-critical

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/web/mod.rs` | 481 | Config, TLS certificate, start/stop, users CRUD, audit log, visibility settings |
| `src-tauri/src/web/http.rs` | 278 | Router, sign-in/out, `/api/invoke`, WebSocket event stream, static page files |
| `src-tauri/src/web/auth.rs` | 146 | Password hashing, user record, sign-in rate limiting, session tracking |
| `src-tauri/src/web/access.rs` | 36 | Client address allow-list (CIDR) |
| `src-tauri/src/web/roles.rs` | 55 | viewer / operator / admin: which commands and events each role gets |
| `src-tauri/web/shim.js`, `src-tauri/web/login.html` | 111 | Browser shim for `invoke`/`listen`; sign-in page |

Look at: session cookies (flags, expiry, fixation, sign-out invalidation); CSRF on `/api/invoke` and WebSocket origin checks;
rate limiting; CIDR parsing edge cases (IPv6, mapped IPv4, proxies); the role table as a deny-by-default allow-list (any new
Tauri command missing from it?); static-file path traversal; private-key file permissions.

## Section 10 — Web authorization, visibility and audit (~1,060 lines) — security-critical

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/web_backend.rs` | 335 | `web_dispatch`: what a signed-in web user may run, by role; saved-session restrictions; desktop-only web settings |
| `src-tauri/src/scope.rs` | 239 | Owners of sessions and terminals; who sees which (visibility modes); event filtering |
| `src-tauri/src/connlog.rs` | 94 | Optional connection logs for TFTP and the web server, with input sanitising |
| `src-tauri/src/web/tests.rs` | 395 | Tests for the web server and roles |

Look at: every command reachable from `web_dispatch` versus the full `generate_handler!` list in `main.rs`; operators acting on
sessions they cannot see (IDs guessed); events leaking another user's screen output; visibility mode changes applied to
already-open sessions; log injection; which risky paths the tests miss.

## Section 11 — Remote servers (~660 lines) — security-critical

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/remote.rs` | 318 | Desktop app as a client of another copy's web interface: certificate pinning, sign-in, invoke, event stream |
| `src-tauri/src/remote_cmds.rs` | 61 | Probe a server's certificate, open its sessions in a window, send commands |
| `src-tauri/web/remote-shim.js` | 42 | Routes the remote window's `invoke`/`listen` through the desktop app |
| `ui/web-remote.js` | 242 | Web interface settings/users UI and remote server list |

Look at: fingerprint pinning actually enforced on every connection and reconnect; whether a remote (possibly hostile) server's
responses or events can trigger local commands in the desktop app (the remote window must not get local `invoke`); credential
storage for remote servers.

## Section 12 — NetBox sync (~1,480 lines)

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/netbox.rs` | 593 | Read-only NetBox client: devices, VMs, console-server ports; flattens to records; token stays in Rust |
| `ui/netbox-sync.js` | 235 | Pure logic: filters, templates, overrides, diff against saved sessions |
| `ui/netbox-ui.js` | 325 | NetBox sync window, session file import/export |
| `scripts/test-netbox-sync.mjs` | 331 | Node tests for `netbox-sync.js` |

Look at: pagination and large result sets; TLS verification settings; template expansion with hostile NetBox field values
(names becoming paths, commands or HTML); diff correctness (sessions deleted or overwritten unexpectedly, hand-applied logins
kept, console-server `+portNN` / `:portNN` handling from recent commits).

## Section 13 — Saved sessions, config file and imports (~1,340 lines)

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/config_cmds.rs` | 100 | `config.json` load/save, import/export sessions, SecureCRT import, quit |
| `src-tauri/src/securecrt.rs` | 134 | SecureCRT Sessions folder `.ini` parser |
| `ui/saved-sessions.js` | 598 | Sidebar tree: folders, select, drag and drop |
| `ui/context-menus.js` | 158 | Right-click menus on saved sessions and tabs |
| `ui/session-tools.js` | 170 | Pure logic: bulk-apply a vault login to many sessions |
| `scripts/test-session-tools.mjs` | 172 | Node tests for `session-tools.js` |

Look at: config save atomicity and concurrent saves from several windows or web users; import of untrusted files (size, depth,
names); HTML injection where session names and folders are rendered; drag-and-drop edge cases (moving a folder into itself).

## Section 14 — Network utilities: TFTP server and CDP/LLDP discovery (~850 lines)

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/tftp.rs` | 408 | Built-in TFTP server (RFC 1350, blksize, tsize), one flat folder, off by default |
| `src-tauri/src/discovery.rs` | 444 | Passive CDP/LLDP listener via libpcap/Npcap, parses neighbour frames |

Look at: TFTP filename validation (traversal, Windows device names, ADS `:`), overwrite rules on write, transfer size limits,
amplification, timeouts and per-transfer resources; CDP/LLDP TLV parsing of untrusted frames (bounds checks, lengths, panics);
runtime loading of libpcap.

## Section 15 — UI frame and shared helpers (~980 lines)

| File | Lines | Purpose |
|---|---|---|
| `ui/index.html` | 124 | Page and script load order |
| `ui/core.js` | 204 | Tauri bridge, roles, DOM helpers, modal, pager presets, terminal factory, layout |
| `ui/start.js` | 44 | Keyboard shortcuts and start-up (runs last) |
| `ui/status-bar.js` | 56 | Status bar |
| `ui/appearance.js` | 218 | Menu bar, colours, fonts |
| `ui/term-options.js` | 67 | Per-session terminal options and colour schemes |
| `ui/app.css` | 267 | Styles |

Look at: XSS (any `innerHTML` with device output, session names, NetBox data or remote-server data); load-order dependencies;
the role helpers in `core.js` being UI hints only (the server must enforce).

## Section 16 — UI tabs, terminals, macros, file browser (~900 lines)

| File | Lines | Purpose |
|---|---|---|
| `ui/ssh-tabs.js` | 313 | SSH/serial tabs, sessions shared between windows, reconnect |
| `ui/terminals.js` | 283 | Terminal panel, terminals shared between windows |
| `ui/macros.js` | 224 | Keyword colours, auto-login rules, wait-for-output scripts, command library, send-to-many |
| `ui/sftp.js` | 81 | SFTP file browser window |
| `ui/claude-prompt.js` | 77 | Editing Claude's instruction file |

Look at: auto-login rules sending a password to the wrong prompt or wrong host; send-to-many skipping the policy; event listener
leaks when tabs close or move windows; xterm handling of hostile escape sequences (OSC 52 clipboard, links).

## Section 17 — Build, release, deployment and test scripts (~1,030 lines)

| File | Lines | Purpose |
|---|---|---|
| `.github/workflows/release.yml` | 108 | CI release build |
| `package.json`, `package-lock.json` | 278 | JS tooling and xterm dependency |
| `scripts/vendor.mjs`, `scripts/deploy.mjs` | 45 | Copy xterm bundles; collect release artifacts |
| `scripts/smoke-ui.mjs` | 65 | Click-through smoke test of the real window |
| `scripts/smoke-web.py` | 132 | End-to-end check of the web interface against a running server |
| `.gitignore`, `LICENSE`, `SECURITY.md` | 83 | Repo hygiene |

Look at: workflow permissions, third-party action pinning, secret use in CI; signing; whether the tests run in CI at all;
anything sensitive not ignored by `.gitignore`.

## Section 18 — Documentation versus behaviour

| File | Lines | Purpose |
|---|---|---|
| `README.md` | 1,456 | User guide: features, AI access, `sshctl`, vault, NetBox, plugins, TFTP, discovery, web, remote, headless, storage, security notes |

Best done last, with the findings from earlier sections in hand: check the README's security claims ("the AI never sees a
secret", "closed to the web", "off by default", storage locations, roles) against the code.
