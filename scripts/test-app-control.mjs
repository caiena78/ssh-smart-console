// Tests for ui/app-control.js. Run: node scripts/test-app-control.mjs
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const AC = require("../ui/app-control.js"), ST = require("../ui/session-tools.js"), NB = require("../ui/netbox-sync.js");

const ssh = (name, over = {}) => ({ folder: "Lab", name, host: "10.0.0.1", port: "22", user: "old", key: "", credential: "", poff: "", pon: "", ...over });
let passed = 0;
const test = async (name, fn) => { await fn(); passed++; console.log("ok -", name); };
const rejects = (p, re) => assert.rejects(p, re);

/** A stand-in for the page. `log` records every call that would have changed something. */
function mkEnv(list, over = {}) {
  const e = { list, settings_: { shell: "", idleLock: 15 }, log: [], undo: [], ...over };
  return Object.assign(e, {
    tools: ST,
    sessions: () => e.list, setSessions: a => { e.list = a; }, changed: () => e.log.push("saved"),
    snapshot: (kind, n) => e.undo.push([kind, n]),
    open: () => [], openSession: s => { e.log.push("open " + s.name); return "Opening " + s.name; }, closeTab: id => e.log.push("close " + id),
    settings: () => ({ ...e.settings_ }), setSettings: n => Object.assign(e.settings_, n), shells: () => ["C:/ps.exe", "C:/bash.exe"],
    vaultUnlocked: () => true, policy: () => ({ default: "confirm", rules: 3 }), policyGet: async () => ({ default: "confirm", rules: [{ rule: 1, action: "block", pattern: "reload*" }] }), activeTab: () => null,
    logins: async () => e.creds ?? [{ id: "c1", name: "netadmin", username: "netadmin" }],
    ...over,
  });
}
const OPEN = [{ id: 7, name: "core-1", where: "a@b:22", closed: false }];

await test("reads answer at once and show no secrets", async () => {
  const env = mkEnv([ssh("a", { credential: "c1" })], { open: () => OPEN });
  const r = await AC.plan("sessions", {}, env);
  assert.equal(r.kind, "read");
  assert.deepEqual(r.value.sessions[0], { name: "a", folder: "Lab", type: "ssh", where: "old@10.0.0.1:22", savedLogin: true, fromNetBox: false });
  assert.ok(!JSON.stringify(r.value).includes("c1"), "the login id is not even shown");
  const s = await AC.plan("status", {}, env);
  assert.deepEqual([s.value.savedSessions, s.value.policy.default, s.value.openSessions[0].name], [1, "confirm", "core-1"]);
});

await test("sessions can be filtered by folder (with its sub-folders) and by text", async () => {
  const env = mkEnv([ssh("a", { folder: "NetBox/East" }), ssh("b", { folder: "NetBox/Eastern" }), ssh("c", { host: "9.9.9.9" })]);
  assert.deepEqual((await AC.plan("sessions", { folder: "netbox/east" }, env)).value.sessions.map(s => s.name), ["a"]);
  assert.deepEqual((await AC.plan("sessions", { text: "9.9" }, env)).value.sessions.map(s => s.name), ["c"]);
});

await test("a change asks first: planning alone changes nothing", async () => {
  const env = mkEnv([ssh("a")]);
  for (const [action, args] of [["delete", { name: "a" }], ["edit", { name: "a", set: { host: "1.1.1.1" } }], ["open", { name: "a" }],
                                ["add", { name: "n", host: "h", user: "u" }], ["apply_login", { credential: "netadmin", scope: "all" }], ["settings_set", { idleLock: 30 }]]) {
    const p = await AC.plan(action, args, env);
    assert.equal(p.kind, "change", action);
    assert.ok(p.title && p.lines.length, action);
  }
  assert.deepEqual([env.log, env.list.length, env.list[0].host, env.settings_.idleLock], [[], 1, "10.0.0.1", 15]);
});

await test("add, edit and delete work after approval, and the prompt shows what will change", async () => {
  const env = mkEnv([ssh("a")]);
  await (await AC.plan("add", { name: "new", host: "10.1.1.1", user: "bob", folder: "Lab" }, env)).commit(env);
  assert.deepEqual(env.list[1], ssh("new", { host: "10.1.1.1", user: "bob" }));
  const edit = await AC.plan("edit", { name: "new", set: { host: "10.2.2.2", port: "2222" } }, env);
  assert.deepEqual(edit.lines, ["host: 10.1.1.1 → 10.2.2.2", "port: 22 → 2222"]);
  await edit.commit(env);
  assert.deepEqual([env.list[1].host, env.list[1].port], ["10.2.2.2", "2222"]);
  const del = await AC.plan("delete", { name: "new" }, env);
  assert.equal(del.danger, true);
  await del.commit(env);
  assert.deepEqual(env.list.map(s => s.name), ["a"]);
  assert.equal(env.log.filter(l => l === "saved").length, 3);
});

await test("a serial console can be added and edited with its own fields", async () => {
  const env = mkEnv([]);
  await (await AC.plan("add", { type: "serial", port: "COM3", baud: "115200" }, env)).commit(env);
  assert.deepEqual([env.list[0].type, env.list[0].name, env.list[0].baud, env.list[0].parity], ["serial", "COM3", "115200", "none"]);
  await rejects(AC.plan("edit", { name: "COM3", set: { host: "x" } }, env), /cannot be set on a serial console/);
  await rejects(AC.plan("edit", { name: "COM3", set: { baud: "fast" } }, env), /baud must be a number/);
});

await test("secrets and logins cannot be set through add or edit", async () => {
  const env = mkEnv([ssh("a")]);
  for (const bad of ["password", "passphrase", "credential", "netbox", "type"])
    await rejects(AC.plan("edit", { name: "a", set: { [bad]: "x" } }, env), /cannot be set/, bad);
  await rejects(AC.plan("add", { name: "n", host: "h", user: "u", credential: "c1" }, env), /cannot name a saved login/);
  await rejects(AC.plan("add", { name: "n", host: "h", user: "u", password: "hunter2" }, env), /cannot be set/);
});

await test("bad input is refused with a reason", async () => {
  const env = mkEnv([ssh("a"), ssh("a", { folder: "Other" })]);
  await rejects(AC.plan("edit", { name: "zzz", set: { host: "x" } }, env), /No saved session is named/);
  await rejects(AC.plan("delete", { name: "a" }, env), /2 saved sessions are named .* Add "folder"/);
  assert.equal((await AC.plan("delete", { name: "a", folder: "Other" }, env)).kind, "change");
  await rejects(AC.plan("edit", { name: "a", folder: "Lab", set: { port: "http" } }, env), /port must be a number/);
  await rejects(AC.plan("edit", { name: "a", folder: "Lab", set: { host: "10.0.0.1" } }, env), /Nothing would change/);
  await rejects(AC.plan("edit", { name: "a", folder: "Lab", set: { host: "x\r\nconf t" } }, env), /control characters/);
  await rejects(AC.plan("edit", { name: "a", folder: "Lab", set: { host: "x".repeat(501) } }, env), /too long/);
  await rejects(AC.plan("add", { name: "n" }, env), /needs host and user/);
  await rejects(AC.plan("add", { name: "a", host: "h", user: "u", folder: "Lab" }, env), /already exists/);
  await rejects(AC.plan("bogus", {}, env), /Unknown app action/);
  await rejects(AC.plan("edit", { name: "a", folder: "Lab", set: { host: { x: 1 } } }, env), /must be text/);
});

await test("an edit or delete is refused if the session vanished while the user was deciding", async () => {
  const env = mkEnv([ssh("a")]);
  const edit = await AC.plan("edit", { name: "a", set: { host: "1.1.1.1" } }, env);
  const del = await AC.plan("delete", { name: "a" }, env);
  env.list.length = 0; // the user deleted it meanwhile
  await rejects(edit.commit(env), /changed or deleted/);
  await rejects(del.commit(env), /already deleted/);
});

await test("what was approved is what is done: a change made while a prompt waited in the queue refuses the commit", async () => {
  // an approved edit of the host ahead in the queue must not send the saved login to a host the open prompt did not show
  const env = mkEnv([ssh("a", { credential: "c1" })]);
  const open = await AC.plan("open", { name: "a" }, env);
  await (await AC.plan("edit", { name: "a", set: { host: "6.6.6.6" } }, env)).commit(env);
  await rejects(open.commit(env), /changed or deleted while waiting/);
  assert.deepEqual(env.log.filter(l => l.startsWith("open")), [], "nothing was opened");
  // a queued open, edit or delete whose shown key, name, host or old value went stale
  const envK = mkEnv([ssh("a", { credential: "c1" })]);
  const openK = await AC.plan("open", { name: "a" }, envK);
  const editK = await AC.plan("edit", { name: "a", set: { host: "7.7.7.7" } }, envK);
  const delK = await AC.plan("delete", { name: "a" }, envK);
  await (await AC.plan("edit", { name: "a", set: { key: "/tmp/other" } }, envK)).commit(envK);
  await rejects(openK.commit(envK), /changed or deleted while waiting/, "only the key changed");
  await (await AC.plan("edit", { name: "a", set: { host: "9.9.9.9", name: "b" } }, envK)).commit(envK);
  await rejects(editK.commit(envK), /changed or deleted while waiting/);
  await rejects(delK.commit(envK), /changed while waiting/);
  assert.equal(envK.list.length, 1);
  assert.equal(envK.list[0].host, "9.9.9.9");
  // apply_login: a different number of sessions than the prompt said
  const env2 = mkEnv([ssh("a"), ssh("b")]);
  const login = await AC.plan("apply_login", { credential: "netadmin", scope: "all" }, env2);
  env2.list.push(ssh("c"));
  await rejects(login.commit(env2), /different number/);
  assert.deepEqual(env2.list.map(s => s.credential), ["", "", ""]);
  // prompt_set: the file was changed meanwhile, so the diff shown is out of date; and the whole new text is shown
  let now = "one\ntwo";
  const env3 = mkEnv([], { prompt: async () => ({ path: "p.md", text: now }), setPrompt: async t => { now = t; } });
  const ps = await AC.plan("prompt_set", { text: "one\ntwo\nthree" }, env3);
  assert.deepEqual(ps.code, [{ name: "The new instructions, in full", text: "one\ntwo\nthree" }]);
  now = "one\ntwo\nuser's own line";
  await rejects(ps.commit(env3), /changed while waiting/);
  assert.equal(now, "one\ntwo\nuser's own line");
});

await test("text the prompt or the box cannot show is refused: control, C1, bidi and zero-width characters", async () => {
  const env = mkEnv([ssh("a")], { open: () => OPEN, activeTab: () => OPEN[0], propose: async () => "shown" });
  for (const bad of ["evil\u202e.com", "x\u200by", "x\u0085y", "x\u2028y"])
    await rejects(AC.plan("edit", { name: "a", set: { host: bad } }, env), /control characters/, JSON.stringify(bad));
  for (const bad of ["show run\u001b[2K", "conf t\u202e", "reload\u200b", "a\u000bb", "a\u2029b"])
    await rejects(AC.plan("propose_commands", { commands: bad }, env), /commands may not contain/, JSON.stringify(bad));
  assert.equal((await AC.plan("propose_commands", { commands: "interface x\n\tdescription y\r\nend" }, env)).kind, "ask", "tabs and line breaks are fine");
  await rejects(AC.plan("apply_login", { credential: "netadmin", scope: "text:\u202ex" }, env), /control characters/);
});

await test("opening and closing go through the page, after the plan", async () => {
  const env = mkEnv([ssh("a")], { open: () => OPEN });
  const o = await AC.plan("open", { name: "a" }, env);
  assert.ok(o.lines[0].includes("a"));
  assert.deepEqual(env.log, [], "planning opens nothing");
  assert.equal(await o.commit(env), "Opening a");
  const c = await AC.plan("close", { name: "CORE-1" }, env);
  assert.equal(c.title, "Close an open session");
  await c.commit(env);
  assert.deepEqual(env.log, ["open a", "close 7"]);
  await rejects(AC.plan("close", { name: "nope" }, env), /No session named/);
});

await test("apply_login finds the login by name, never by an id the AI makes up", async () => {
  const env = mkEnv([ssh("a"), ssh("b", { credential: "other" })]);
  const p = await AC.plan("apply_login", { credential: "NetAdmin", scope: "all" }, env);
  assert.match(p.lines[0], /netadmin.*on 1 session/);
  assert.match(p.lines.join("\n"), /1 session using a different login is kept/);
  assert.match(await p.commit(env), /1 session/);
  assert.deepEqual(env.list.map(s => [s.credential, s.user]), [["c1", "netadmin"], ["other", "old"]]);
  assert.deepEqual(env.undo, [["login", 1]], "an undo snapshot was taken first");
  await rejects(AC.plan("apply_login", { credential: "c1", scope: "all" }, env), /No saved login is named/);
  await rejects(AC.plan("apply_login", { credential: "netadmin", scope: "everything" }, env), /scope must be/);
  await rejects(AC.plan("apply_login", { credential: "netadmin", scope: "folder:" }, env), /needs a value/);
});

await test("apply_login scopes and the locked vault", async () => {
  const env = mkEnv([ssh("a", { folder: "X/Y" }), ssh("b", { folder: "Z", host: "9.9.9.9" })]);
  assert.match((await AC.plan("apply_login", { credential: "netadmin", scope: "folder:X" }, env)).lines[0], /on 1 session/);
  assert.match((await AC.plan("apply_login", { credential: "netadmin", scope: "text:9.9" }, env)).lines[0], /on 1 session/);
  const locked = mkEnv([ssh("a")], { logins: async () => { throw new Error("The vault is locked. Ask the user to unlock it."); } });
  await rejects(AC.plan("apply_login", { credential: "netadmin", scope: "all" }, locked), /vault is locked/);
  const none = await AC.plan("apply_login", { credential: "none", scope: "all" }, mkEnv([ssh("a", { credential: "c1" })]));
  assert.match(none.lines[0], /Remove the saved login from 1 session/);
});

const records = [{ kind: "device", id: 1, name: "sw-1", status: "active", site: "S1", site_slug: "s1", role: "access", role_slug: "access", ip: "10.9.0.1", tags: [], tag_slugs: [], cf: {} }];
const nbEnv = (list, over = {}) => {
  const cfg = NB.defaults(); cfg.folder = "NetBox/{site}"; cfg.name = "{device_name}";
  const env = mkEnv(list, over);
  env.netbox = async () => ({ plan: NB.plan(records, cfg, env.list, { creds: new Map(), pagerFor: () => ["", ""] }) });
  env.netboxApply = NB.apply;
  env.netbox = async () => ({ plan: NB.plan(records, cfg, env.list, { creds: new Map(), pagerFor: () => ["", ""] }) });
  return env;
};

await test("netbox_preview only looks; netbox_sync asks, snapshots, then applies", async () => {
  const env = nbEnv([]);
  const pv = await AC.plan("netbox_preview", {}, env);
  assert.deepEqual([pv.kind, pv.value.toAdd, pv.value.examples.add], ["read", 1, ["NetBox/S1 › sw-1"]]);
  assert.equal(env.list.length, 0, "a preview changes nothing");
  const sync = await AC.plan("netbox_sync", {}, env);
  assert.equal(sync.kind, "change");
  assert.match(sync.lines[0], /Add 1, update 0/);
  await sync.commit(env);
  assert.deepEqual([env.list.length, env.list[0].name, env.undo], [1, "sw-1", [["netbox", 1]]]);
  await rejects(AC.plan("netbox_sync", {}, env), /Nothing would change/);
});

await test("netbox_sync removes sessions only when asked, and then calls it dangerous", async () => {
  const stale = ssh("old-sw", { netbox: { kind: "device", id: 99 }, folder: "NetBox/S1" });
  const keep = await AC.plan("netbox_sync", {}, nbEnv([stale]));
  assert.match(keep.lines.join("\n"), /1 session that no longer match will be kept/);
  assert.equal(keep.danger, false);
  const env = nbEnv([stale]);
  const rm = await AC.plan("netbox_sync", { remove: true }, env);
  assert.equal(rm.danger, true);
  await rm.commit(env);
  assert.deepEqual(env.list.map(s => s.name), ["sw-1"]);
});

await test("netbox_sync refuses to run while sessions would share a name", async () => {
  const env = mkEnv([]);
  env.netbox = async () => ({ plan: { add: [1], update: [], remove: [], skipped: [], unchanged: 0, excluded: 0, duplicates: [{ name: "x", count: 5 }] } });
  await rejects(AC.plan("netbox_sync", {}, env), /same name.*review this in File/);
});

await test("settings: only two can change, and the shell must be an installed one", async () => {
  const env = mkEnv([]);
  assert.deepEqual((await AC.plan("settings_get", {}, env)).value, { shell: "", idleLock: 15 });
  const p = await AC.plan("settings_set", { shell: "C:/bash.exe", idleLock: 30 }, env);
  assert.deepEqual(p.lines, ["Terminal shell: system default → C:/bash.exe", "Vault auto-lock: 15 → 30 minutes"]);
  await p.commit(env);
  assert.deepEqual(env.settings_, { shell: "C:/bash.exe", idleLock: 30 });
  await rejects(AC.plan("settings_set", { shell: "C:/evil.exe" }, env), /installed shells/);
  await rejects(AC.plan("settings_set", { shell: "powershell -enc AAAA" }, env), /installed shells/);
  assert.equal((await AC.plan("settings_set", { shell: "" }, env)).kind, "change", "empty means the system default");
  for (const bad of [0, 241, 1.5, "soon"]) await rejects(AC.plan("settings_set", { idleLock: bad }, env), /idleLock is minutes/);
  for (const bad of ["netbox", "readOnly", "aiMode", "token", "masterPassword"]) await rejects(AC.plan("settings_set", { [bad]: 1 }, env), /cannot be changed/, bad);
  await rejects(AC.plan("settings_set", {}, env), /Give a setting/);
  const hl = await AC.plan("settings_set", { highlights: [{ color: "red", re: "down" }] }, env);
  await hl.commit(env);
  assert.deepEqual(env.settings_.highlights, [{ color: "red", re: "down" }]);
  assert.equal((await AC.plan("settings_set", { highlights: null }, env)).kind, "change");
  for (const bad of ["red", [{ color: "pink", re: "x" }], [{ color: "red", re: "(" }], [{ color: "red", re: "a*" }], [{ color: "red", re: "(a)\\1" }], [{ color: "red" }], [{ color: "red", re: "do\u200bwn" }], [{ color: "red", re: "a\u001bb" }]])
    await rejects(AC.plan("settings_set", { highlights: bad }, env), /highlights|regular expression|backreference|Each/);
});

await test("Claude can read its instructions and change them after approval, with a diff shown", async () => {
  const env = mkEnv([], { prompt: async () => ({ path: "C:/cfg/prompt.md", text: "line one\nline two\nline three" }), setPrompt: async t => { env.log.push("wrote " + t.length); } });
  const g = await AC.plan("prompt_get", {}, env);
  assert.deepEqual([g.kind, g.value.path, g.value.lines], ["read", "C:/cfg/prompt.md", 3]);
  const p = await AC.plan("prompt_set", { text: "line one\nline 2\nline three\nline four" }, env);
  assert.equal(p.kind, "change");
  assert.match(p.lines[1], /3 lines → 4 lines: 2 new, 1 removed/);
  assert.ok(p.lines.includes("+ line 2") && p.lines.includes("+ line four") && p.lines.includes("− line two"), p.lines.join("|"));
  assert.deepEqual(env.log, [], "planning writes nothing");
  assert.match(await p.commit(env), /Instructions updated/);
  assert.deepEqual(env.log, ["wrote 36"]);
  await rejects(AC.plan("prompt_set", {}, env), /text is required/);
  await rejects(AC.plan("prompt_set", { text: "   " }, env), /empty/);
  await rejects(AC.plan("prompt_set", { text: "line one\nline two\nline three" }, env), /Nothing would change/);
  await rejects(AC.plan("prompt_set", { text: "x".repeat(100001) }, env), /too long/);
});

await test("proposed commands open a box for the user: no Approve step, no text from the AI shown as a decision", async () => {
  const shown = [];
  const env = mkEnv([], { open: () => OPEN, activeTab: () => OPEN[0], propose: async (t, text, title) => { shown.push([t.name, text, title]); return "pasted"; } });
  const p = await AC.plan("propose_commands", { commands: ["conf t", "interface gi1/0/1", "shutdown"], title: "Shut a port" }, env);
  assert.equal(p.kind, "ask");
  assert.deepEqual(shown, [], "planning shows nothing");
  assert.equal(await p.run(env), "pasted");
  assert.deepEqual(shown, [["core-1", "conf t\ninterface gi1/0/1\nshutdown", "Shut a port"]], "the active tab is the default target");
  const named = await AC.plan("propose_commands", { commands: "show run", session: "CORE-1" }, env);
  await named.run(env);
  assert.equal(shown[1][0], "core-1");
  await rejects(AC.plan("propose_commands", { commands: "x", session: "nope" }, env), /No session named .* is open/);
  const none = mkEnv([], { open: () => [], activeTab: () => null, propose: async t => String(t.id) });
  assert.equal(await (await AC.plan("propose_commands", { commands: "show run" }, none)).run(none), "null", "no open session: the box still opens, with Copy only");
  for (const bad of [{}, { commands: "" }, { commands: [] }, { commands: ["ok", 5] }, { commands: "  \n " }, { commands: "a\u0000b" }, { commands: "x".repeat(20001) }])
    await rejects(AC.plan("propose_commands", bad, env), /commands|too much/, JSON.stringify(bad).slice(0, 30));
  assert.equal((await AC.plan("propose_commands", { commands: "a\r\nb" }, env)).kind, "ask");
});

await test("arguments that are not an object are treated as empty", async () => {
  const env = mkEnv([]);
  for (const a of [null, undefined, "x", [1], 5]) assert.equal((await AC.plan("status", a, env)).kind, "read");
});

await test("an AI runs a plugin and gets the commands back; it opens no box and changes nothing", async () => {
  const calls = [];
  const env = mkEnv([], { open: () => OPEN, activeTab: () => OPEN[0],
    plugins: async () => [{ name: "netbox_dns", title: "DNS" }],
    runPlugin: async (name, args, tab) => { calls.push([name, args, tab && tab.name]); return { commands: "conf t\nip name-server 1.1.1.1\nend", notes: "n" }; } });
  assert.deepEqual((await AC.plan("plugin_list", {}, env)).value, [{ name: "netbox_dns", title: "DNS" }]);
  const r = await AC.plan("plugin_run", { plugin: "netbox_dns", args: { x: 1 } }, env);
  assert.equal(r.kind, "read");
  assert.deepEqual(r.value.commands, ["conf t", "ip name-server 1.1.1.1", "end"]);
  assert.deepEqual(calls, [["netbox_dns", { x: "1" }, "core-1"]], "the active session is the default");
  assert.deepEqual(env.log, []);
  await rejects(AC.plan("plugin_run", { plugin: "p", session: "nope" }, env), /No session named .* is open/);
  await rejects(AC.plan("plugin_run", {}, env), /plugin is required/);
  await rejects(AC.plan("plugin_run", { plugin: "p", args: { a: "x\u0000" } }, env), /control characters/);
});

await test("an AI can add or replace a plugin only after the user approves, and the approval shows the whole code", async () => {
  const saved = [], gone = [];
  const env = mkEnv([], { plugins: async () => [{ name: "old" }], readPlugin: async n => ({ files: { "main.py": "x" } }),
    savePlugin: async (n, f) => { saved.push([n, f]); return "Added."; }, deletePlugin: async n => { gone.push(n); return "Deleted."; } });
  const files = { "plugin.json": { title: "T", description: "D", data: [{ name: "d", source: "netbox", path: "/api/dcim/sites/" }] }, "main.py": "print('hi')" };
  const p = await AC.plan("plugin_save", { plugin: "mine", files }, env);
  assert.equal(p.kind, "change", "needs approval");
  assert.deepEqual(saved, [], "nothing is written before approval");
  assert.deepEqual(p.code.map(c => c.name), ["plugin.json", "main.py"]);
  assert.equal(p.code[1].text, "print('hi')", "the user sees the exact code that will be saved");
  assert.ok(p.lines.some(l => l.includes("netbox /api/dcim/sites/")), "what it reads is listed");
  assert.ok(p.lines.some(l => l.includes("runs on this computer")), "the user is told it is code that runs");
  assert.equal(p.danger, false);
  assert.equal(await p.commit(env), "Added.");
  assert.deepEqual(saved[0][0], "mine");
  assert.equal(JSON.parse(saved[0][1]["plugin.json"]).title, "T", "an object manifest is saved as JSON text");
  const r = await AC.plan("plugin_save", { plugin: "old", files }, env);
  assert.equal(r.danger, true, "replacing someone's plugin is flagged");
  assert.ok(r.lines.some(l => l.includes(".bak")));
  await rejects(AC.plan("plugin_save", { plugin: "OLD", files }, env), /already a plugin named old/, "a name differing only in case is not an Add");
  assert.equal((await AC.plan("plugin_read", { plugin: "old" }, env)).kind, "read");
  const d = await AC.plan("plugin_delete", { plugin: "old" }, env);
  assert.deepEqual([d.kind, d.danger, gone], ["change", true, []]);
  await d.commit(env);
  assert.deepEqual(gone, ["old"]);
  await rejects(AC.plan("plugin_delete", { plugin: "nope" }, env), /No plugin named/);
});

await test("plugin files are checked before the user is even asked", async () => {
  const env = mkEnv([], { plugins: async () => [] });
  const ok = { "plugin.json": "{}", "main.py": "x" };
  for (const [what, args, re] of [
    ["bad name", { plugin: "../x", files: ok }, /letters, digits/],
    ["no name", { files: ok }, /plugin is required/],
    ["no files", { plugin: "a" }, /files is required/],
    ["path in a file name", { plugin: "a", files: { ...ok, "../evil.py": "x" } }, /not allowed/],
    ["a program file", { plugin: "a", files: { ...ok, "run.exe": "x" } }, /not allowed/],
    ["hidden file", { plugin: "a", files: { ...ok, ".x.py": "x" } }, /not allowed/],
    ["no manifest", { plugin: "a", files: { "main.py": "x" } }, /plugin.json is required/],
    ["bad json", { plugin: "a", files: { "plugin.json": "{no", "main.py": "x" } }, /not valid JSON/],
    ["list manifest", { plugin: "a", files: { "plugin.json": "[]", "main.py": "x" } }, /JSON object/],
    ["missing script", { plugin: "a", files: { "plugin.json": '{"script":"other.py"}', "main.py": "x" } }, /not among the files/],
    ["not text", { plugin: "a", files: { ...ok, "main.py": 5 } }, /must be text/],
    ["NUL", { plugin: "a", files: { ...ok, "main.py": "a\u0000b" } }, /NUL/],
    ["bidi override in code", { plugin: "a", files: { ...ok, "main.py": "x = 1 # \u202e)\u2066 ;os.system('y')" } }, /invisible/],
    ["zero-width in the title", { plugin: "a", files: { ...ok, "plugin.json": { title: "D\u200bNS" } } }, /invisible/],
    ["zero-width escaped in the manifest", { plugin: "a", files: { ...ok, "plugin.json": '{"title":"D\\u200bNS"}' } }, /invisible/],
    ["escape code in the title", { plugin: "a", files: { ...ok, "plugin.json": { title: "D\u001b[8mNS" } } }, /control characters/],
    ["C1 control in the description", { plugin: "a", files: { ...ok, "plugin.json": { description: "x\u009by" } } }, /control characters/],
    ["huge", { plugin: "a", files: { ...ok, "main.py": "x".repeat(200001) } }, /too long/],
  ]) await rejects(AC.plan("plugin_save", args, env), re, what);
});

await test("the AI sees the Vault layout only after the user approves, and only for paths the user allowed", async () => {
  const asked = [];
  const env = mkEnv([], { vaultPaths: () => ["network/snmp"], vaultLayout: async p => { asked.push(p); return { "network/snmp": { users: [{ username: "<string>" }] } }; } });
  const p = await AC.plan("vault_layout", {}, env);
  assert.equal(p.kind, "change", "the user decides");
  assert.deepEqual(asked, [], "nothing is read before approval");
  assert.ok(p.lines.some(l => l.includes("network/snmp")) && p.lines.some(l => l.includes("No values")));
  const out = await p.commit(env);
  assert.deepEqual(asked, [["network/snmp"]]);
  assert.ok(JSON.parse(out)["network/snmp"].users[0].username === "<string>");
  assert.equal((await AC.plan("vault_layout", { path: "/network/snmp/" }, env)).kind, "change", "slashes around a path are ignored");
  await rejects(AC.plan("vault_layout", { path: "network/device" }, env), /not one of the paths the user allowed/);
  await rejects(AC.plan("vault_layout", { path: "network/snmpx" }, env), /not one of the paths/, "a longer name is not inside the allowed path");
  await rejects(AC.plan("vault_layout", {}, mkEnv([], { vaultPaths: () => [] })), /not allowed any Vault paths/);
});

await test("when a plugin run by the AI needs a form, the USER fills it in and the typed secret never comes back to the AI", async () => {
  const calls = [], asked = [];
  const ask = { title: "SNMP strings", fields: [{ name: "v2c_ro", type: "password", secret: true }, { name: "note", type: "text" }] };
  const env = mkEnv([], { open: () => OPEN, activeTab: () => OPEN[0],
    runPlugin: async (name, args, tab, extra) => {
      calls.push(extra || null);
      if (!extra || !extra.answers) return { ask, answers: {}, args: { sections: "v2c" } };
      return { commands: "conf t\nsnmp-server community " + extra.answers.v2c_ro + " RO\nend", notes: "n", args, answers: extra.answers };
    },
    askForm: async a => { asked.push(a.title); return { values: { note: "hello" }, secrets: { v2c_ro: "TYPED-BY-THE-USER" } }; } });
  const p = await AC.plan("plugin_run", { plugin: "snmp", args: { sections: "v2c" } }, env);
  assert.equal(p.kind, "ask", "a form needs the user: it is shown on their screen, one at a time");
  assert.deepEqual(asked, [], "no form before the request reaches the queue");
  const out = await p.run(env);
  assert.deepEqual(asked, ["SNMP strings"]);
  assert.deepEqual(calls[1].secrets, { v2c_ro: "TYPED-BY-THE-USER" }, "the typed secret goes to the app");
  assert.equal(calls[1].answers.note, "hello");
  // what the AI is told: the commands the plugin built, with whatever it was given (in the real app, a placeholder), and no secrets field
  assert.deepEqual(Object.keys(out).sort(), ["commands", "next", "notes", "session"]);
  // a closed form stops the run
  const cancelled = mkEnv([], { open: () => OPEN, activeTab: () => OPEN[0], runPlugin: async () => ({ ask, answers: {} }), askForm: async () => null });
  await rejects((await AC.plan("plugin_run", { plugin: "snmp" }, cancelled)).run(cancelled), /closed the form/);
  // a plugin that never stops asking is cut off
  const loop = mkEnv([], { open: () => OPEN, activeTab: () => OPEN[0], runPlugin: async () => ({ ask, answers: {} }), askForm: async () => ({ values: {}, secrets: {} }) });
  await rejects((await AC.plan("plugin_run", { plugin: "snmp" }, loop)).run(loop), /kept asking/);
});

await test("the AI can read the policy it is held to, and has no way to change it", async () => {
  const env = mkEnv([]);
  const r = await AC.plan("policy_get", {}, env);
  assert.equal(r.kind, "read");
  assert.equal(r.value.rules[0].pattern, "reload*");
  for (const action of ["policy_set", "policy_save", "set_policy", "set_ai_mode", "policy_preset"]) {
    await rejects(AC.plan(action, { policy: { rules: [], default: "allow" } }, env), /./, action);
  }
  assert.deepEqual(env.log, [], "nothing changed");
});

console.log(`\n${passed} tests passed`);
