// Click-through smoke test of the real window: auto-login, then drop the connection and check the tab comes back.
// Run: node scripts/smoke-ui.mjs   (needs a built app; close any running copy first)
// shortcut: telnet stands in for SSH (same tab, rule and reconnect code in ui/), Windows only (WebView2); upgrade if SSH-specific UI breaks.
import assert from "node:assert/strict";
import net from "node:net";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const EXE = process.argv[2] || "src-tauri/target/release/smart-ssh-console.exe", PORT = 9223;
const sleep = ms => new Promise(r => setTimeout(r, ms));

// Fake device: asks for a password, welcomes the right one. `conns` collects every connection so the test can drop them.
const conns = [];
const dev = net.createServer(c => {
  conns.push(c); c.write("Password: ");
  c.on("data", d => { if (String(d).includes("secret")) c.write("\r\nWELCOME\r\n"); });
  c.on("error", () => {});
}).listen(0, "127.0.0.1");
await new Promise(r => dev.once("listening", r));

// a throwaway settings folder too, so your sessions, vault and web/AI servers are not loaded and nothing of yours is saved over
const dirs = [], tmp = p => { const d = mkdtempSync(join(tmpdir(), p)); dirs.push(d); return d; };
const app = spawn(EXE, [], { env: { ...process.env, SSH_CLAUDE_CONFIG_DIR: tmp("smoke-ui-config-"), WEBVIEW2_USER_DATA_FOLDER: tmp("smoke-ui-"), WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${PORT}` }, stdio: "inherit" });
const done = async code => {
  spawnSync("taskkill", ["/T", "/F", "/PID", String(app.pid)]); app.kill(); dev.close(); // /T: WebView2's own processes too, which keep its folder open
  if (app.exitCode === null && app.signalCode === null) await new Promise(r => app.once("exit", r));
  for (const d of dirs) for (let i = 0; ; i++) { // WebView2's processes hold its folder for a few seconds after they are killed
    try { rmSync(d, { recursive: true, force: true }); break; } catch (e) { if (i === 40) { console.error(`could not remove ${d}: ${e.message}`); break; } await sleep(500); }
  }
  process.exit(code);
};
try {
  let page;
  for (let i = 0; i < 60 && !page; i++) { // wait for the window to exist
    await sleep(500);
    page = await fetch(`http://127.0.0.1:${PORT}/json`).then(r => r.json()).then(t => t.find(x => x.type === "page" && /index\.html|tauri/.test(x.url))).catch(() => null);
  }
  assert.ok(page, "the app window never opened");
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(r => ws.addEventListener("open", r));
  let n = 0; const waiting = new Map();
  ws.addEventListener("message", e => { const m = JSON.parse(e.data); waiting.get(m.id)?.(m); });
  const js = expression => new Promise((res, rej) => {
    const id = ++n; waiting.set(id, m => m.error || m.result.exceptionDetails ? rej(new Error(JSON.stringify(m.error || m.result.exceptionDetails))) : res(m.result.result.value));
    ws.send(JSON.stringify({ id, method: "Runtime.evaluate", params: { expression, awaitPromise: true, returnByValue: true } }));
  });
  const until = async (what, expr, ms = 30000) => { for (const end = Date.now() + ms; Date.now() < end; await sleep(300)) if (await js(expr)) return; assert.fail("timed out: " + what); };

  await until("the page to load", "typeof connect === 'function' && ssh instanceof Map");
  const cfg = { type: "telnet", name: "smoke", host: "127.0.0.1", port: String(dev.address().port), reconnect: true, expect: "Password: => secret" };
  assert.equal(await js(`connect(${JSON.stringify(cfg)})`), true, "connect failed");
  await until("auto-login to answer the password prompt", "[...ssh.values()].some(s => s.out.includes('WELCOME'))");
  console.log("ok - auto-login");

  // per-area look: an override reaches an open SSH tab (and the session manager), and clearing it puts the app-wide look back
  assert.equal(await js(`settings.areas = { ssh: { fg: "#ff0000", size: 20 }, side: { bg: "#102030" } }; applyLook(); const x = [...ssh.values()][0]; x.term.options.theme.foreground + x.term.options.fontSize + $("side").style.getPropertyValue("--bg1")`), "#ff000020#102030");
  assert.notEqual(await js(`settings.areas = {}; applyLook(); [...ssh.values()][0].term.options.theme.foreground`), "#ff0000");
  console.log("ok - per-area look");

  // right-clicking a command library button offers Edit and Delete (nothing is saved here: the real config stays as it is)
  assert.equal(await js(`const keep = settings.library; settings.library = [{ name: "smoke-btn", script: "show clock", button: true }]; renderCmdBar();
    $("cmdbar").querySelector("button").dispatchEvent(new MouseEvent("contextmenu", { bubbles: true, cancelable: true, clientX: 50, clientY: 50 }));
    const t = $("menu").textContent; settings.library = keep; renderCmdBar(); $("menu").hidden = true; /Edit/.test(t) && /Delete/.test(t)`), true);
  console.log("ok - library button menu");

  conns[0].destroy(); // the device drops us
  for (let i = 0; conns.length < 2 && i < 100; i++) await sleep(400); // the app dials again after a pause
  assert.equal(conns.length, 2, "the app never reconnected");
  await until("the tab to reconnect", "[...ssh.values()].some(s => !s.closed && s.out.includes('WELCOME')) && ssh.size === 1", 40000);
  console.log("ok - auto-reconnect");
  await done(0);
} catch (e) { console.error(e); await done(1); }
