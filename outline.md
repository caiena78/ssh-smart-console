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

## Section 3 — Session commands, local terminals, logging, SFTP (~1,120 lines) — ✅ DONE (2026-12-12)

**Review done; fixed:** web reach checked, no change needed (`sftp_*` never over the web, `pty_*` and `log_start` admin only, every session/terminal command checks the caller can see the id; SFTP rename/remove act on remote paths with the user's own login, local paths only from dialogs); PowerShell quoting doubled only `'`, but PowerShell also ends a string at `‘ ’ ‚ ‛`, so a `{mcp}`/`{prompt}` path like `O’Brien` broke out of its quotes (now doubled); cmd mangled every `"` in a terminal command (portable-pty writes it as `\"`), so `{mcp}`/`{prompt}` and any quoted argument were broken under Command Prompt (cmd now gets its quotes from a variable, with `/s`); fish quoting did not escape `\`; a POSIX command ending in `&` or a `# comment` broke or swallowed the `exec` back to the shell (now a new line); one invalid UTF-8 byte from a local terminal stopped its output for good and grew memory without limit, and in a text log it threw away the rest of that read (both now show it as �); terminal size capped at 500x500 like SSH; a closed terminal whose shell ignores SIGHUP is now reaped after the SIGKILL (was a zombie on macOS/Linux) and the list lock is not held while it is killed; the child is killed if the terminal's reader/writer cannot be set up; a session or host name of only dots (`..`) in a log name template like `logs/&N/x.log` stepped out of the folder; a log line with no newline grew without limit (cut at 64 KB); new log files are owner-only (0600) on macOS/Linux; a refused SSH setting (bad forward, proxy, jump host) or a failed telnet/TCP task no longer leaves the log file registered and open; tests added; README updated. All quoted paths here are set by the desktop user or an admin, so the quoting bugs were correctness bugs on the user's own paths, not a lower-role injection.
**Not fixed (open):** a `%NAME%` inside a `{mcp}`/`{prompt}` path is still expanded by cmd (marked `shortcut:`); `pty_write` does a blocking write under the global terminal lock (a program that stops reading input can freeze every terminal, and the window, since it is a sync command); a terminal whose program exits by itself stays in the list (and unreaped) until its tab is closed; `log_start` racing a session close can leave a logger for a gone id; an unterminated OSC from the device silences the text log until a BEL/ST; a template name equal to a Windows device name (`&N.log` with `CON`) is not refused; rotation numbers append to an old `name.2.log` even when overwrite is chosen; the log folder itself is created with default permissions; SFTP download/upload call blocking dialogs inside async commands and leave a partial file on error; `log_start` takes the name and host for `&N`/`&H` from the caller, not the open session (admin only); `ssh_connect`/`serial_connect`/`tcp_connect` accept any tab name (control characters, any length) while `ssh_rename` validates it, and `is_saved_session` does not compare names, so an operator picks the label the AI sees.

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

## Section 4 — AI access: MCP server, sshctl, Claude prompt (~1,230 lines) — security-critical — ✅ DONE (2026-12-12)

**Review done; fixed:** bind (127.0.0.1 only), token check (every route incl. `/mcp`, constant time, per-launch random, config file owner-only) and body size (axum's 2 MB default) checked, no change needed; a request whose `Host` or `Origin` is not local is refused with 403 (DNS rebinding hardening, as the MCP spec asks; the token already stopped it); a session name with non-ASCII letters sent by `sshctl` (`X-Session: zürich`) was unreadable and the command went to the **active tab** instead (now that session, or an error); an MCP `session` given as a number (an id) did the same (now used as the id); `sshctl send ping 10.0.0.1 -s 2` took `-s 2` as the session option (session id 2, another device) — an option after the command's first word is now refused; the session's pager commands, which the AI can set through an approved `app_control edit`, were typed with no policy check (one the policy blocks is now left out); a vault password typed by `ssh_send_login` was not added to the scrub list, so a device that echoed it showed it to the AI (`session_cmds.rs`); `app_control` replies (prompt text, plugin output) were not scrubbed; a secret that starts a longer one left the longer one's tail visible (scrub longest first); `tftp_status` was answered with AI app control turned off (README says every request is refused); `max_wait_ms` was unbounded (capped at 10 minutes, a never-ending command held the run lock); malformed JSON-RPC got an axum plain-text 400/415, a batch array or a client response got a silent 202 or "unknown method" (now -32700 / -32600 / 202); tests added; README updated.
**Not fixed (open):** `initialize` echoes whatever `protocolVersion` the client sends and `MCP-Protocol-Version` is not checked; a web user's AI token outlives a role change or deletion of that user until the terminal closes; `prompt_info` accepts any path from the caller and `prompt_write`/`prompt_reset` then write there (admin only over the web, and admins already have terminals) and `prompt_open` hands that path to `explorer`/`open`; `tftp_text` does blocking DNS/UDP and folder reads inside async code; scrubbing is plain substring replacement (a vault password like `cisco` also blanks `cisco` in output, a secret split by control or ANSI codes in the output is not caught); pager commands the policy marks confirm are still typed without a box; `prompt::reset` writes in place (a crash mid-write leaves a truncated file, the `.bak` survives); `examples/ssh_cli.rs` is a dev harness that panics on missing arguments (fine for its use).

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

## Section 5 — Policy engine and AI/app-control approvals (~1,850 lines) — security-critical — ✅ DONE (2026-12-12)

**Review done; fixed:** line splitting checked, no change needed (every path splits on `\r` and `\n` before the rules: `clean_batch`, `policy_test`, plugin output, and a lone `\r` is a control character); `;`/`&`/`$`/backtick/redirect chaining and pipes into non-filter words are kept out of the read-only rule, no change needed; the built-in read-only rule allowed any non-ASCII text after `show`/`ping`, but a 7-bit serial line drops the high bit (`Í` arrives as `C` + carriage return, a second command with no box), so it is now printable ASCII only (its words also fold case in ASCII only, since Unicode folding let `ſhow`/`diſplay` through, and a tab after a pipe now asks); the control-character rule now also blocks invisible format characters (bidi overrides that make the review box show something other than what is sent, zero-width spaces, BOM) and U+2028/U+2029; the rules saw lines after `trim()`, which dropped a trailing VT, FF, NEL or U+2028 that a paste still sends (now only spaces are trimmed, and `policy_test` no longer trims, so a leading or trailing tab on the paste and plugin paths also reaches the rules: `\tshow version` asks); text the user edited in the review box was re-checked against the policy as it was when the box opened (now the current one, so a rule added meanwhile applies); `ssh_send_commands` naming a single session always failed with "unticked every session" (the box sends no tick list for one session); an approval prompt shown in two places (desktop and an admin's browser) let one user Deny and the other then Approve, so the change was made while the AI was told it was denied, or made twice (new `app_claim`: the first answer wins, admin-only over the web); an `open` prompt planned before an approved `edit` of the same session's host in the queue connected to the new host with the saved login while showing the old one (now refused); `apply_login`/`netbox_sync` applied a re-plan that could differ from the approved counts (now refused); `prompt_set` showed only 8+8 clipped changed lines (now also the full text) and overwrote a file changed meanwhile (now refused); `propose_commands` and the AI's text fields (session host, name, pager, scope) refused only C0 controls (now also C1, bidi and zero-width characters); `vault_layout` path traversal (`..`) checked, no change needed (`secret_doc` validates the path); tests added; README updated.
**Not fixed (open):** a policy saved before these changes keeps its old rules 1 and 4 (README says to reload the starting point); a box shown in a second window stays open after the first window answered, and a second window's late Send in a review box or Paste in a proposal box is ignored silently or still pastes (the user's own action, policy-checked); with no window that answers (headless with no admin browser, or only detached windows) an AI request waits out its full 30–200 s; a slow `commit` (an `open` that waits on a password prompt) can outlive the server's wait, so the AI is told "no answer" although it was done; `bridge.ask` leaves a pending entry if the AI's request is dropped mid-wait; Unicode lookalikes and case folding can still match a user's own rule (`ſhow` matches a `show *` glob case-insensitively), but the device receives the different text and rejects it; a queued `delete`/`edit` prompt can show a stale name, host or old value after an earlier approved edit (only `open` is rechecked, and its recheck does not cover `key`); `plugin_save`'s title and description and the keyword-colour `re` strings reach the prompt without the invisible-character check; the read-only rule trusts `show`/`display`/`ping` on any device (on a Unix shell `| grep pattern file` reads files, `!` history expansion still applies); `policy_test` with a draft policy lets any web viewer compile up to 500 regexes per call (bounded, CPU only); keyword-colour regexes the AI proposes are not checked for catastrophic backtracking (the user approves them); `prompt_set`'s summary is set-based (reordering is shown only in the full text).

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

## Section 6 — Local encrypted vault and biometric unlock (~1,170 lines) — security-critical — ✅ DONE (2026-12-12)

**Review done; fixed:** crypto checked, no change needed (Argon2id 64 MiB/3 passes/1 lane with a ceiling on a doctored header, a fresh random 24-byte XChaCha20-Poly1305 nonce on every seal, the KDF settings, salt, version and purpose bound into each tag, master key, data key and plaintext held in `Zeroizing`, temp file and `.bak` owner-only on Unix); `vault_reveal`, `vault_unlock`, `vault_change_password` and the credential commands are admin-only over the web, the biometric commands and `vault_backup` desktop-only, the AI reaches only `vault_layout`, and the web audit log records no arguments, no change needed; a password change kept the data key, so the old password with any old copy of the file (a synced folder's history, a backup) opened every later save: it now makes a new data key (the file format is unchanged, existing vaults open), and so turns the Windows Hello / Touch ID copy off (it sealed the old key) and removes the OS key, with a toast saying so; a password change whose file write failed left the new password in memory, so the next credential save quietly switched to it (now nothing changes); `vault_unlock` / `vault_unlock_bio` over an already open vault replaced it with a copy read half a second earlier, so a save made meanwhile was lost at the next save (an open vault is now kept); unlock set the vault before marking activity, and the auto-lock read the idle time before taking the vault lock, so a vault idle past its limit could be locked right after unlock or right after a use; on macOS and Linux time asleep did not count as idle (an `Instant` stops during sleep), so after a night asleep the vault was still open (the wall clock is now also checked); replacing a login's password or passphrase now wipes the old one; a leftover `vault.tmp` kept its old (possibly wider) permissions on Unix (now removed first); Argon2's internal hash values are wiped (`zeroize` feature of the existing `argon2` crate; its memory blocks are not); tests added; README updated.
**Not fixed (open):** every vault use counts as activity (`with_vault`): a connect with a saved login (including an AI `open` the user approved and a web operator's connect), `ssh_send_login`, remote servers and plugin secrets, so the vault does not auto-lock while those keep happening; two `vault_create` calls at once can both pass the "exists" check and the second overwrites the first; `vault_bio_enable` can leave the OS key enrolled if the vault locks during the prompt; a manual `vault_lock` sends no event, so other windows show it unlocked until they refresh; the clipboard clear 30 s after Copy overwrites whatever is there by then, and Windows clipboard history keeps the password; `vault_list` gives notes to operators over the web; Argon2 runs while the vault mutex is held in `vault_change_password` (blocks other vault use for ~1 s); a password passed to a command arrives as a plain `String` (copies in the IPC/JSON layers are not wiped), and `serde_json::to_vec` of the content may leave plaintext in reallocated memory; a NetBox URL change keeps the stored token (admin-only); the vault, its `.tmp` and `.bak` rely on the folder's permissions on Windows; no directory fsync after the rename; the wall-clock idle check locks early if the clock jumps forward (fails closed) and has no test, nor do the unlock/auto-lock race fixes; the macOS Touch ID path and the Windows Hello path were not run (no hardware in this review, macOS does not compile here).

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/vault.rs` | 450 | Encrypted file: Argon2id master key, wrapped data key, logins and NetBox token, atomic writes |
| `src-tauri/src/vault_cmds.rs` | 320 | Create/unlock/lock, change password, credentials CRUD, reveal, backup, auto-lock, biometric enable/disable |
| `src-tauri/src/biometric.rs` | 138 | Windows Hello / Touch ID key sealing |
| `ui/vault.js` | 266 | Vault UI, applying a login to many sessions |

Look at: crypto construction (KDF parameters, nonce generation/reuse, AEAD use, key zeroization); password change re-wrapping;
biometric copy invalidated when the password changes; `vault_reveal` and other secret-returning commands reachable from web or AI;
atomic write and backup file permissions; auto-lock timing.

## Section 7 — External secrets: HashiCorp Vault, providers, placeholders (~930 lines) — security-critical — ✅ DONE (2026-12-12)

**Review done; fixed:** TLS against Vault checked, no change needed (native-tls with the OS store and default verification, `https://` required except for this computer); a plugin never gets a secret value, a resolved value never goes into an error message (only path and field), values are added to the AI scrub list at resolve time, and no web command below admin can write the providers folder (plugin names and plugin file names are plain words, so `plugin_write`/`plugin_sync` cannot reach it; a plugin's Python code, and `prompt_write` with an admin-given path, can write anywhere the user can), no change needed; the Vault token (`X-Vault-Token`) followed HTTP redirects to any address, even `http://` on another host (ureq strips only `Authorization`), so README's "sent only to the address you signed in to" was not true: redirects are now refused with a message naming the cause; a plugin's `vault` request read any path, and its path can come from `{args.x}`, which the AI picks, so `plain` fields of any secret the token could read reached the AI: only the Allowed paths are read now (`plugin_cmds.rs`); a secret path starting with `-` went to a provider helper as `read --something` (an option, not a path), and a `.` segment was rewritten away in the Vault URL: both are refused by `valid_path` (and `.`/`..` segments in the KV mount, which turned `../sys` into another Vault endpoint); a provider could name itself `hashicorp`, `local` or `typed` (the review box then claimed a different source) and any provider was shown as "HashiCorp Vault" in the review box (now its own name; a name must be a plain word and not a built-in one); a helper's stderr line in the error now has its control characters removed (it reaches the AI through `plugin_run`, scrubbed only of values already filled in); a filled-in value that itself looked like a placeholder was filled in again by the next replace (now one pass); signing in again (either button) dropped the previous token without revoking it (now revoked, unless it is the same token); the token's 8-hour limit used only an `Instant`, which stops while macOS/Linux sleeps (the wall clock is now also checked); a timed-out or failed sign-in killed the `vault` CLI without reaping it; tests added; README updated.
**Not fixed (open):** providers are not documented in README, and a helper runs for any secret read not answered by HashiCorp Vault, including an AI `plugin_run` with no prompt (the helper is the user's own program); no permission check on the providers folder or `provider.json`, and a killed helper's own children are not killed; the local copy is used on any HashiCorp failure (403/404 too, not only when Vault is unreachable), and a `manual` local copy shadows Vault for its path; *Sign out* after *Use my vault CLI login*, and now also *Sign in* after it, revokes the terminal's own CLI token too (README says Sign out revokes it); every redirect is refused, so an address pointing at a standby node that redirects must be changed to the active node's; a token minted by Sign in is not revoked if `lookup-self` then fails, nor at app exit, and a locally expired session keeps its token in memory until the next sign-in or sign-out; a failed revoke is silent; Vault responses are read with no size limit; `login()` polls without sleeping once the CLI's stderr closes; resolved values are checked only for `char::is_control` (bidi/zero-width characters and non-ASCII are let through; the user reviews them); typed form values (`Typed`) are not zeroized, and an `ask/<id>` is usable by any operator who learns the id (64-bit random, shown to the AI that ran the plugin); `secret_layout` shows key names, which a secret could itself use as values; the scrub list and the session log are as noted in Section 4; a real OIDC sign-in, the `vault` CLI and macOS/Linux were not run.

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/secrets.rs` | 352 | `{{secret:path#field}}` placeholders: shape/layout without values, declared-ref checks, resolve only at send time |
| `src-tauri/src/secret_cmds.rs` | 180 | HashiCorp sign-in/out/status, resolve, local secret copies in the vault |
| `src-tauri/src/hashicorp.rs` | 249 | HashiCorp Vault client: OIDC login via `vault` CLI, KV v2 reads, in-memory token with expiry |
| `src-tauri/src/provider.rs` | 150 | External secret-provider helper programs (`providers/<name>/provider.json`) |

Look at: any path where a resolved secret value can reach a plugin, the AI, a log, the screen snapshot or an error message;
placeholder path validation; provider command execution (who can create a provider folder, argument injection); token lifetime
and revocation; TLS verification against Vault.

## Section 8 — Plugins (~1,600 lines) — ✅ DONE (2026-12-12)

**Review done; fixed:** name and file validation checked, no change needed (plugin names are plain words, file names plain names with a known extension, no `/`, `\`, `:` or leading dot, so read/write/remove stay in the folder); who may write checked, no change needed (`plugin_write`/`plugin_remove`/`plugin_sync` admin only over the web, the AI only through `plugin_save`/`plugin_delete` with the full code shown, `plugin_run` operator, `plugin_list` viewer); the plugin's environment is cleared to a short list, stdin is written on its own thread, every result goes through `evaluate_set` and again through `policy_test` at paste, and a vault request is limited to the Allowed paths, no change needed; a process the plugin started that kept its stdout/stderr open made the app wait for ever after the plugin exited (the run now ends at the 30 s limit); output past the 1 MB cap was no longer read, so a plugin that wrote more than that (say to stderr) blocked on the full pipe and was reported as a 30 s timeout (now read on and dropped); on Windows `python` is often only the Microsoft Store shortcut, which runs, prints "Python was not found" and exits 9009, so `py` was never tried and every plugin failed (now that exit counts as not found); a synced plugin that the user, or Claude with approval, saved through the app stayed in `.synced.json`, so the next sync replaced the approved code with the repo's (README: "never touches a plugin you wrote"), now it is the user's from then on (a deleted one is forgotten too, so it comes back at the next sync only if the user has not made one with that name); a sync that failed halfway left the plugins it had started looking like the user's own for good (the marker is now written before copying); `git` had no time limit on a stalled download (now gives up below 1 KB/s for 30 s); `plugin_write` accepted two file names differing only in case (`main.py`, `MAIN.py`), one file on Windows and macOS, so which approved text landed was not obvious; `plugin_save` let the AI put bidi overrides and zero-width characters in code and manifest text (literal or as `\u` escapes in `plugin.json`), so the code the user read in the approval could differ from the code that runs; `plugins/README.md` named the wrong settings folder and menu, README missed the reserved names `answers` and `netbox`, and the example's comment described an old request format; tests added; README updated.
**Not fixed (open):** sync pulls GitHub `main` with no pin or signature, and the AI can `plugin_run` that code with no prompt (README says `plugin_run` runs "code you already approved"); hand edits made on disk to a synced plugin are still overwritten by the next sync (no `.bak`), and files or plugins removed from the repo stay; a changed repo URL keeps the old `origin` in the cache, and two syncs at once race; a timeout kills only the direct child, not processes it started, and the output reader threads then stay until those exit (in that case the error says the plugin "was stopped" although it had exited); the lingering-process path, the failed-halfway sync and the git speed limit have no test; the stderr tail and a plugin's `error` text reach the AI with no length limit or control-character stripping; `plugin_read` gives `config.json` to operators and to the AI with no prompt; a manifest whose NetBox `path` uses `{args.x}` lets the AI read any NetBox `/api/` endpoint the token can (only what the user approved in the manifest); web `plugin_run` takes the session name and host from the caller (it touches no session; Section 10); Windows device names (`CON`, `nul.json`) are not refused, and `plugin_save` says "Add" for a name that differs from an existing one only in case; `write` is not atomic (a failure halfway leaves a mixed plugin) and a second replace overwrites the first `.bak`; the bundled `snmp` needs both the ios and nxos `acl.tag` even for one platform, NetBox or Vault text with a line break becomes extra command lines (the review box and policy still apply), and malformed data gives a Python traceback; a plugin that exits 9009 on purpose with no output is run again with the next Python name; the git sync against the real repo, the web path and macOS/Linux were not run.

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/plugins.rs` | 877 | Plugin folders, `plugin.json`, data requests (NetBox, vault), running `python script` with JSON in/out, repo sync |
| `src-tauri/src/plugin_cmds.rs` | 99 | list / run (with data requests and policy check) / read / write / remove / sync |
| `ui/secrets-plugins.js` | 244 | Secrets and plugin UI |
| `plugins/README.md`, `plugins/*/plugin.json`, `plugins/*/main.py` | ~300 | Bundled example plugins: `example`, `dns`, `site_baseline`, `snmp` |

Look at: plugin name validation and path traversal in read/write/remove; who may write a plugin (web roles, the AI) given that a
plugin is code that runs on this computer; subprocess handling (timeouts, output size, stdin deadlock, env leakage); plugin output
always passing through the policy; `sync_repo` (where it fetches from, integrity).

## Section 9 — Web interface server (~1,150 lines) — security-critical — ✅ DONE (2026-12-12)

**Review done; fixed:** cookies checked, no change needed (HttpOnly, Secure, SameSite=Strict, Path=/, Max-Age = the 12 h limit, a fresh 256-bit id made at every sign-in so no fixation, removed at sign-out and dropped when the user is disabled, deleted, given a new password or another role); CSRF checked, no change needed (`/api/invoke`, `/api/login` and `/api/logout` need `X-Requested-With`, which forces a CORS preflight the server never answers; the WebSocket refuses an `Origin` other than its own host and port); the role table is deny-by-default and every command in `generate_handler!` is either given a role with a `web_dispatch` arm or in the test's closed list (the commands not in it: `tftp_*`, `discovery_*`, `remote_*`, `open_repo`, `web_status/configure/set_log/set_visibility`, are closed), no change needed; static files come from Tauri's embedded asset map (no `devUrl`; `get_asset` percent-decodes, then looks the name up in that map, never the disk), and `..` and `\` are refused besides, so no traversal, no change needed; `web-key.pem` and `web.json` (password hashes) are written owner-only on Unix, no change needed; sign-in rate limiting checked (per address and per user name, hashing limited to 4 at once), no change needed; an allow-list entry written as a mapped IPv4 address (`::ffff:10.1.2.3`, or `::ffff:10.0.0.0/104`) kept its IPv6 length after being turned into IPv4, so the range check subtracted past zero: in the release build (no overflow checks) it then matched **every IPv4** address, opening the web server (and the TFTP server, which uses the same check) to any IPv4 client, and in a debug build it panicked in the middleware (the release behaviour is reasoned from `[profile.release]`, not run); such an entry now means that IPv4 address or range (length minus 96, a wider one is refused) and a too-long length matches nothing; the live event stream (WebSocket) checked its session only every 30 s, so a user signed out, disabled, deleted, demoted or given a new password kept receiving screen output (an admin demoted to viewer kept the local terminals' output) for up to 30 s, while README says "at once": every event now checks the session first; sessions expired by `Instant` only, which stops while macOS/Linux sleeps, so a session idle through a night asleep was still good (the wall clock is now also checked, as in Sections 6 and 7); `web-audit.log` removed only `\n`, `\r` and `|` from the user name a stranger types at sign-in, so escape sequences, bidi overrides and U+2028 reached the file (control characters are now replaced as in `connlog.rs`, plus a short list of bidi, zero-width and line-separator characters, not all of `\p{Cf}`); a password reset changed the user's "created" date; the audit log wrote a mapped IPv6 form of the address for commands and sign-out but the IPv4 form for sign-in (now the same); tests added. README unchanged (it already described the fixed behaviour).
**Not fixed (open):** this computer (loopback) is always allowed, so a reverse proxy on the same machine bypasses the allow-list and puts every client under one address for the rate limit; IPv6 clients are rate-limited per full address, not per /64, and a successful sign-in to any account clears that address's failure count (the per-user limit still applies); each refused sign-in during a lockout writes an audit line with no hash cost, so one allowed address can rotate `web-audit.log` and its single `.1` copy away; the cookie has no `__Host-` prefix and, like every cookie, is sent to any other service on the same host name whatever the port (renaming it breaks `remote.rs` against older servers); the allow-list is checked after the TLS handshake; Argon2 runs under the `cfg` lock and on the async thread when users are added or a password set; a user change stays in memory when the save fails; a page that only watches counts as idle (signed out after 2 h); a WebSocket's inbound message size is the default; errors from the serve task are dropped; no CSP header (Section 1); HSTS is sent for `localhost` too; a password change during a sign-in's hash can let that sign-in through with the old password; `secret_resolve` returns filled-in values to operators (documented in README; Section 10); `web-audit.log` is created with default permissions (relies on the folder's); the wall-clock expiry signs users out early if the clock jumps forward (fails closed); a session that expired but was not yet removed keeps its stream until the 30 s tick; an unknown page path gets Tauri's `index.html` fallback without the shim (a broken page, not a leak); `smoke-ui.mjs` (needs a built app), macOS/Linux (0600, sleep), a real browser (preflight, cookie flags) and the release-build CIDR behaviour were not run.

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

## Section 10 — Web authorization, visibility and audit (~1,060 lines) — security-critical — ✅ DONE (2026-12-12)

**Review done; fixed:** the role table against `generate_handler!` checked, no change needed (every registered command is either given a role with a `web_dispatch` arm or on the test's closed list, `web_users_*`/`web_audit` admin-only through `web_users_cmd`, nothing closed is dispatched); every session and terminal command reachable from the web checks visibility, no change needed (`ssh_write`/`ssh_resize`/`ssh_send_login`/`serial_break`/`log_start` through `hub.get`, `ssh_close`/`log_stop`/`ssh_rename`/`set_active`/`set_pager`/`ssh_snapshot`/`ssh_list` and every `pty_*` check the owner, an invisible id acts as if it were not there); events checked, no change needed (`ssh-*`, `log-error` and `pty-*` follow the owner registered at `alloc_id`, before the login banner; `app-request` follows the AI's owner; the stream reads the mode on every event, so a visibility change applies at once to open streams, AI tokens and lists); a web user's AI token after a role change or deletion is dropped with their terminals (`user_gone`; the Section 4 item); an operator's `ssh_connect` could send `opts` as a JSON **array**: `is_saved_session` looked its options up by name (all empty on an array, so it matched a plain saved session) while `ssh_connect` reads an array by position, so an operator could add the agent, a jump host, port forwards or a proxy of their own to a saved session (and its saved login), which is what the check is for; `opts` must now be absent or an object; `app_reply`/`app_claim` took any request id (they are sequential), so in an own-* setting a web admin could answer an approval or a review box (with their own command text) for an AI whose sessions they may not see, although README says the box goes only to those who may: the bridge now records whose AI asked and both commands refuse anyone who may not see that owner; `plugin_run`'s "blocked by the policy" notice was sent from a blocking thread with no viewer, so it was marked as the desktop's (in own-strict the desktop got a web user's blocked lines and session name, and in own-desktop a web admin who ran the plugin did not get their own notice); `user_gone` killed a gone user's terminals while holding the terminal list's lock and without reaping them (a zombie on macOS/Linux; now the same code as `pty_kill`); `web_set_visibility` whose save failed left the new setting in memory and on screen but not enforced (now enforced, and the error shown); the TFTP and web connection logs (`connlog.rs`) removed only control characters and `|`, so a TFTP file name, which any address may send, could carry U+2028 (a line break in many editors, forging an entry) or bidi overrides (now the same cleaning as `web-audit.log`, one function); tests added (array options, telnet/raw TCP swap, request owner, log cleaning). README unchanged (it already described the fixed behaviour).
**Not fixed (open):** a read-only AI `app_control` request (`status`, ...) is answered by whichever window gets it first with that window's own open tabs, so in own-desktop a web admin's AI answered by the desktop window learns the names and hosts of sessions it may not see (`ui/ai-control.js` `appEnv().open` lists the window's tabs unfiltered; a fix needs the window to filter by the request's owner); approvals and `close`/`open` done for a web user's AI by the desktop window act as the desktop (a session it opens is the desktop's); admins in own-desktop/own-strict are not really separated anyway (`pty_start` gives a shell on this computer that can read the app's own AI token file); the owner list keeps only the newest 2000 ids per kind and `alloc_id` registers failed connects too, so ~2000 failed connects by an operator make an older open session read as the desktop's (in own-strict the desktop then sees it, in own-desktop its owner loses it); a deleted or disabled user's SSH sessions stay open and owned by that name (in own-strict nobody can see or close them; a new user with that name gets them); `unique_name` on connect and rename looks at every session, so a returned `core (2)` reveals a hidden session named `core`; operators choose the tab name (Section 3) and web `plugin_run` takes the session name and host from the caller (Section 8; it touches no session); `secret_resolve` returns filled-in values to operators and `vault_list` gives them notes (documented; Sections 7 and 9); a command whose page disconnects mid-run leaves no audit line; `web-audit.log` and the connection logs are created with default permissions and rotated without a lock (two writers at the size limit can race); a user change or visibility change stays in memory when `web.json` cannot be saved (Section 9); the `plugin_run` owner fix, `user_gone`, the `may_answer` check in `app_reply`/`app_claim` (only the recorded owner is tested) and the `web_set_visibility` ordering have no test (they need a running app); the web path end to end (`smoke-web.py`, `smoke-ui.mjs`), macOS/Linux and a real browser were not run.

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/web_backend.rs` | 335 | `web_dispatch`: what a signed-in web user may run, by role; saved-session restrictions; desktop-only web settings |
| `src-tauri/src/scope.rs` | 239 | Owners of sessions and terminals; who sees which (visibility modes); event filtering |
| `src-tauri/src/connlog.rs` | 94 | Optional connection logs for TFTP and the web server, with input sanitising |
| `src-tauri/src/web/tests.rs` | 395 | Tests for the web server and roles |

Look at: every command reachable from `web_dispatch` versus the full `generate_handler!` list in `main.rs`; operators acting on
sessions they cannot see (IDs guessed); events leaking another user's screen output; visibility mode changes applied to
already-open sessions; log injection; which risky paths the tests miss.

## Section 11 — Remote servers (~660 lines) — security-critical — ✅ DONE (2026-12-12)

**Review done; fixed:** pinning checked, no change needed (`connect`, every later call and sign-in again on the same `ureq` agent, and every WebSocket reconnect in `open_socket` build the TLS config from the saved pin; the certificate is compared before anything is sent and the handshake signature is still verified against it; redirects are off; *Ignore certificate* / *Connect anyway* are documented choices); the password stays in the vault (by id, never in `config.json`) and the remote commands are closed to the web, no change needed; a remote window (the normal page, filled with the other computer's session output, names and plugin text) still had every local command through `__TAURI_INTERNALS__.invoke`, since the shim only wrapped `window.__TAURI__` and the capability covers `remote-*`, so any slip that let that data run script was a shell on this computer (`pty_start`) and the vault (`vault_reveal`): the app's command handler now refuses every command from a `remote-*` window except `remote_invoke` (`remote_cmds::gate`; window/dialog/event plugin commands are unaffected); `remote_invoke` took the connection id from the page, so one server's window could drive another server's connection (now only its own, checked against the window label); a page's event listeners hear `emit_to` events aimed at other windows (a JS `listen` has target `Any`), so with two remote windows open each showed the other server's session output and answered its AI approval requests against the wrong server (reasoned from Tauri's source, `match_any_or_filter` and the `Any` default target in `bundle.global.js`, not run with two windows; each `remote-event` now carries its id and the shim drops others); *Edit server* → *Ignore certificate...* → *Cancel* left the saved entry set to ignore in memory (the dialog edited the list's own object), so the next *Open* skipped the check and the next save kept it (now a copy); after the server turned the password down (changed, user disabled) the reconnect loop sent it again every 10 s for as long as the window stayed open, keeping that address locked out (and the user name, for addresses it has not signed in from) and filling the audit log (now not sent again after a refusal); reply bodies were read with no size limit (now 64 MB, the event stream's own limit); the About box in a remote window opened whatever URL the server gave (now `https://` only, `ui/terminals.js`); test added; README updated.
**Not fixed (open):** the `remote-*` capability still grants `core:default` and `dialog:default`, and there is no CSP (Section 1); a remote window can still `emit` events to the other windows (`event.emit` is a plugin command): only script running in it could, and a forged `app-request` in the desktop window is then refused at `app_claim` for approvals, its review box's reply is dropped by the bridge (unknown id), but an `ask` box (a paste proposal) is shown and pastes into a local session if the user presses Paste (policy-checked); local `app.emit` events (local screen output) still reach it, unheard; after a refused password the event stream still retries every 10 s and the window keeps saying "Trying again..."; the window's local settings prefix is the connection counter, not the server, and the window shares localStorage with the desktop page; IPv6 literals do not work (`check_target` allows `:` but the URL has no brackets); with the check ignored every reconnect re-sends the password to whatever certificate is presented (documented); the password copy in `Conn` stays in memory after the vault locks, and `json!` makes an unwiped copy at each sign-in; closing the window does not sign out on the server (its session lives to the 12 h limit); the WebSocket has no read timeout or ping, so a silently dead link is noticed only by TCP; a pin-mismatch error is told apart by matching the text "not the one you trusted", and the UI offers *Connect anyway* for any error containing "certificate" (including "has not been confirmed yet"); two windows racing a 401 both sign in; the gate, the id check and the shim filter were compiled and unit-tested but not run in a window (no running app here), nor were the *Edit server* copy and the About link; `ic()`/`btn()` callers (icon names) and whether `signOut` is reachable in a remote window other than through the status bar were not traced; macOS/Linux not run.

| File | Lines | Purpose |
|---|---|---|
| `src-tauri/src/remote.rs` | 318 | Desktop app as a client of another copy's web interface: certificate pinning, sign-in, invoke, event stream |
| `src-tauri/src/remote_cmds.rs` | 61 | Probe a server's certificate, open its sessions in a window, send commands |
| `src-tauri/web/remote-shim.js` | 42 | Routes the remote window's `invoke`/`listen` through the desktop app |
| `ui/web-remote.js` | 242 | Web interface settings/users UI and remote server list |

Look at: fingerprint pinning actually enforced on every connection and reconnect; whether a remote (possibly hostile) server's
responses or events can trigger local commands in the desktop app (the remote window must not get local `invoke`); credential
storage for remote servers.

## Section 12 — NetBox sync (~1,480 lines) — ✅ DONE (2026-12-12)

**Review done; fixed:** TLS checked, no change needed (native-tls with the OS store and default verification, no way to turn it off; ureq's default sends no `Authorization` on a redirect, so the token never follows one); paging checked, no change needed apart from the two items below (every `next` link is cut to its `/api/...` path on the configured address, 25,000-item cap); template expansion checked, no change needed (single-pass `render`, a `/` or `\` inside a value is not a folder level, the folder is a sidebar label and not a file path, log names from session names are cleaned by `log.rs`, pager commands come only from presets, and the NetBox window builds every value as text: `h()`'s `html` is used only by `ic()`); an empty page whose `next` link kept pointing on made the fetch, or a plugin's NetBox request, loop for ever (now it ends there); a page was read with no size limit (now 256 MB, far above a real page); NetBox text (names, tags, custom fields, every flattened field) went into session names, hosts and folders with control, bidi and zero-width characters, so a NetBox value could put a line break or a bidi override into a tab name the AI and the approval boxes show (now spaces, with the `connlog.rs` character list, shared through `connlog::hidden`); a `matches`/`not_matches` filter lowercased the pattern, so `\D \S \W \B` became `\d \s \w \b` and the filter picked the opposite devices while the editor said the regex was fine (the `i` flag ignores case instead); with a tree copy and a moved copy of a device, the hand-applied login of one was given to the other (each now keeps its own); the "no login" warning counted sessions that kept a hand-applied login; a saved login deleted from the vault but still chosen in NetBox settings (or an override) was set on every synced session, replacing hand-applied logins with an id that fails at connect (now treated as none); a device NetBox listed twice (offset paging while NetBox changes) became two sessions, one of which no later sync updated or removed (now one); a console port set by hand on a device's synced session showed as "to update" on every sync and was never removed (`apply` used `Object.assign`; the "syncing twice changes nothing" promise); a `{constructor}`/`{toString}` placeholder rendered JavaScript internals instead of nothing; a ticked "Also remove the N sessions that no longer match" (and "These names are right. Apply anyway") stayed ticked after a rule change, a new fetch or an undo, even while hidden, so a box ticked for 3 removals could apply 1,400 (now unticked on each of those, `netbox-ui.js`); `+portNN`/`:portNN` handling checked, no change needed (the port comes from NetBox as a number, `loginFor` replaces an old suffix, the backend keeps only a digits suffix); tests added; README updated (the console port among the fields a sync owns, test counts). Side effects: an existing filter using `\D`, `\S`, `\W` or `\B` now selects other devices, and a name with hidden characters shows once under "to update".
**Not fixed (open):** `vault_netbox_set` accepts `http://` (its error text says https), so the token can go out in clear; a redirect (say http to https) drops the token and then reads as "refused the token"; console-server ports are fetched for the whole NetBox, not narrowed by the query, so a large NetBox can hit the 25,000 cap with a narrow query and the error then says to narrow the query; a console port cabled through a patch panel (front/rear port) gets a session named after the patch panel (`link_peers` is not followed past it, nor `link_peers_type` checked; reasoned from the code), and a port whose name does not end in a bare number (`1/0/12`, `Port 12 (rear)`) is skipped silently; sites are fetched in full; two saved sessions with the same NetBox id in the tree or among the moved (imported config, a second move) are handled as one, the other never updated or removed; a hand-applied login is kept only while the sync sets none, and a key set in NetBox settings with no username is replaced by the existing session's key; README is stale: "Not included yet: console-server port sync" (lines ~804, ~1447) and line ~679 says a hand-applied login is always replaced; the session file import (`importSessions`, Section 13) copies `poff`/`pon` from an untrusted file, which are typed around AI commands with only the block check (Section 4), and a `key` path from the file (a `\\host\share` path on Windows makes the app reach that host when it reads the key at connect); the hidden-character cleaning does not apply to a plugin's raw NetBox data (it goes through the review box); NetBox templates and regexes are the user's own (catastrophic backtracking not checked); the 256 MB limit and the untick fix have no test; the real NetBox, the window itself and macOS/Linux were not run.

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
