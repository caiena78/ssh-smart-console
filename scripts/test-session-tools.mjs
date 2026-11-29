// Tests for ui/session-tools.js. Run: node scripts/test-session-tools.mjs
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const T = createRequire(import.meta.url)("../ui/session-tools.js");

const ssh = (name, over = {}) => ({ folder: "Lab", name, host: "10.0.0.1", port: "22", user: "old", key: "", credential: "", ...over });
const serial = name => ({ type: "serial", folder: "Lab", name, port: "COM3", baud: "9600" });
let passed = 0;
const test = (name, fn) => { fn(); passed++; console.log("ok -", name); };
const apply = (sessions, o, username = "netadmin") => T.applyLogin(sessions, T.planLogin(sessions, o), o, username);

test("applying a login points every session at it and shows its username", () => {
  const s = [ssh("a"), ssh("b"), ssh("c")];
  assert.equal(apply(s, { credId: "c1", scope: { kind: "all" } }), 3);
  assert.deepEqual(s.map(x => [x.credential, x.user]), [["c1", "netadmin"], ["c1", "netadmin"], ["c1", "netadmin"]]);
});

test("a second apply changes nothing", () => {
  const s = [ssh("a"), ssh("b")];
  apply(s, { credId: "c1", scope: { kind: "all" } });
  const p = T.planLogin(s, { credId: "c1", scope: { kind: "all" } });
  assert.equal(p.change.length, 0);
  assert.equal(p.already, 2);
});

test("a different login already set is kept unless replacing is asked for", () => {
  const s = [ssh("a", { credential: "other" }), ssh("b")];
  const keep = T.planLogin(s, { credId: "c1", scope: { kind: "all" }, replace: false });
  assert.deepEqual([keep.change.length, keep.kept], [1, 1]);
  const replace = T.planLogin(s, { credId: "c1", scope: { kind: "all" }, replace: true });
  assert.deepEqual([replace.change.length, replace.kept], [2, 0]);
});

test("serial consoles are never touched, since a console cable has no login", () => {
  const s = [ssh("a"), serial("console")];
  const p = T.planLogin(s, { credId: "c1", scope: { kind: "all" } });
  assert.deepEqual([p.change, p.serial], [[0], 1]);
  apply(s, { credId: "c1", scope: { kind: "all" } });
  assert.equal(s[1].credential, undefined);
});

test("scopes: NetBox sessions, a folder with its sub-folders, and a text match", () => {
  const s = [ssh("a", { netbox: { kind: "device", id: 1 }, folder: "NetBox/East/Core" }), ssh("b", { folder: "NetBox/East" }),
             ssh("c", { folder: "NetBox/Eastern" }), ssh("d", { folder: "Lab", host: "10.9.9.9" })];
  const who = scope => T.planLogin(s, { credId: "c1", scope }).change;
  assert.deepEqual(who({ kind: "netbox" }), [0]);
  assert.deepEqual(who({ kind: "folder", value: "NetBox/East" }), [0, 1], "the folder and its sub-folders, not a look-alike name");
  assert.deepEqual(who({ kind: "folder", value: "" }), [], "an empty folder choice matches nothing");
  assert.deepEqual(who({ kind: "text", value: "10.9.9" }), [3]);
  assert.deepEqual(who({ kind: "text", value: "EASTERN" }), [2], "text matching ignores case");
  assert.deepEqual(who({ kind: "text", value: "  " }), [], "empty text matches nothing, not everything");
});

test("signing in with the password can clear a key file path", () => {
  const s = [ssh("a", { key: "/keys/id" }), ssh("b")];
  const p = T.planLogin(s, { credId: "c1", scope: { kind: "all" }, clearKey: true });
  assert.equal(p.withKey, 1);
  apply(s, { credId: "c1", scope: { kind: "all" }, clearKey: true });
  assert.equal(s[0].key, "");
  const kept = [ssh("a", { key: "/keys/id" })];
  apply(kept, { credId: "c1", scope: { kind: "all" } });
  assert.equal(kept[0].key, "/keys/id", "a key path is kept unless asked");
});

test("a session already on the login but still holding a key is changed when the key is to be cleared", () => {
  const s = [ssh("a", { credential: "c1", key: "/keys/id" })];
  assert.equal(T.planLogin(s, { credId: "c1", scope: { kind: "all" }, clearKey: true }).change.length, 1);
  assert.equal(T.planLogin(s, { credId: "c1", scope: { kind: "all" }, clearKey: false }).change.length, 0);
});

test("removing a login leaves the username so the session simply asks for a password", () => {
  const s = [ssh("a", { credential: "c1", user: "netadmin" }), ssh("b")];
  const p = T.planLogin(s, { credId: "", scope: { kind: "all" } });
  assert.deepEqual([p.change, p.already], [[0], 1]);
  apply(s, { credId: "", scope: { kind: "all" } });
  assert.deepEqual([s[0].credential, s[0].user], ["", "netadmin"]);
});

test("the plan reports how many NetBox-managed sessions it would change, since a sync can overwrite them", () => {
  const s = [ssh("a", { netbox: { kind: "device", id: 1 } }), ssh("b")];
  assert.equal(T.planLogin(s, { credId: "c1", scope: { kind: "all" } }).netbox, 1);
});

test("folder paths include every level above, and usage counts sessions per login", () => {
  const s = [ssh("a", { folder: "A/B/C", credential: "x" }), ssh("b", { folder: "A/Z", credential: "x" }), ssh("c", { folder: "", credential: "y" }), serial("s")];
  assert.deepEqual(T.folderPaths(s), ["A", "A/B", "A/B/C", "A/Z", "Lab"]);
  assert.deepEqual([...T.usage(s)], [["x", 2], ["y", 1]]);
});

test("renaming a login's user updates the copy shown on its sessions; deleting a login detaches them", () => {
  const s = [ssh("a", { credential: "x", user: "old" }), ssh("b", { credential: "x", user: "old" }), ssh("c", { credential: "y", user: "keep" })];
  assert.equal(T.renameUser(s, "x", "fresh"), 2);
  assert.deepEqual(s.map(x => x.user), ["fresh", "fresh", "keep"]);
  assert.equal(T.renameUser(s, "x", "fresh"), 0, "nothing to do the second time");
  assert.equal(T.detach(s, "x"), 2);
  assert.deepEqual(s.map(x => x.credential), ["", "", "y"]);
});

console.log(`\n${passed} tests passed`);
