// Tests for ui/session-tools.js. Run: node scripts/test-session-tools.mjs
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const T = createRequire(import.meta.url)("../ui/session-tools.js");

const ssh = (name, over = {}) => ({ folder: "Lab", name, host: "10.0.0.1", port: "22", user: "old", key: "", credential: "", ...over });
const serial = name => ({ type: "serial", folder: "Lab", name, port: "COM3", baud: "9600" });
let passed = 0;
const test = (name, fn) => { fn(); passed++; console.log("ok -", name); };
const apply = (sessions, o, username = "netadmin") => T.applyLogin(sessions, T.planLogin(sessions, o), o, username);

test("applying a login to a console server port keeps the port: chad.aiena+port01", () => {
  const s = [{ host: "10.158.8.58", user: "old+port01" }, { host: "10.158.8.58", user: "x:port12" }, { host: "h", user: "a+b" }];
  T.applyLogin(s, T.planLogin(s, { credId: "c1" }), { credId: "c1" }, "chad.aiena");
  assert.deepEqual(s.map(x => x.user), ["chad.aiena+port01", "chad.aiena:port12", "chad.aiena"]);
});

test("a session connects as user+portNN when it has a console server port", () => {
  assert.equal(T.loginFor({ user: "chad.aiena", consolePort: "1" }), "chad.aiena+port01");
  assert.equal(T.loginFor({ user: "chad.aiena:port07", consolePort: "01" }), "chad.aiena+port01", "an old suffix is replaced, not doubled");
  assert.equal(T.loginFor({ user: "chad.aiena" }), "chad.aiena");
});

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

// ---- folders of your own
const inFolder = (folder, name, over = {}) => ({ ...ssh(name, over), folder });

test("folders: cleaning a path and asking whether something is inside a folder", () => {
  assert.equal(T.cleanPath(" A // B /C/ "), "A/B/C");
  assert.equal(T.cleanPath(""), "");
  assert.ok(T.inside("A/B/C", "A/B") && T.inside("A/B", "A/B") && T.inside("A/B", "A"));
  assert.ok(!T.inside("A/BC", "A/B") && !T.inside("A", "A/B") && !T.inside("", "A"), "a folder with a longer name is not inside");
});

test("folders: made on purpose they stay even when empty, and bring the levels above them", () => {
  const s = [inFolder("Lab", "a")];
  assert.deepEqual(T.folderPaths(s, ["Lab/Spare", "Home/Favourites"]), ["Home", "Home/Favourites", "Lab", "Lab/Spare"]);
  assert.deepEqual(T.folderPaths(s), ["Lab"], "the old call still works");
});

test("moving sessions into a folder, and the NetBox ones are marked as moved", () => {
  const a = inFolder("NetBox/East/Switch", "sw1", { netbox: { kind: "device", id: 1 } }), b = inFolder("Lab", "mine");
  assert.equal(T.moveSessions([a, b], "Favourites"), 2);
  assert.deepEqual([a.folder, b.folder], ["Favourites", "Favourites"]);
  assert.deepEqual(a.netbox, { kind: "device", id: 1, moved: true }, "the sync is told you moved it");
  assert.equal(b.netbox, undefined, "your own session gets no marker");
  assert.equal(T.moveSessions([a, b], " Favourites "), 0, "already there: nothing changes");
  assert.equal(T.moveSessions([a], ""), 1);
  assert.equal(a.folder, "", "the top level");
});

test("renaming or moving a folder takes everything in it along, and the folders made on purpose", () => {
  const a = inFolder("Lab/Core", "a"), b = inFolder("Lab", "b"), c = inFolder("LabX", "c"), n = inFolder("Lab/Edge", "n", { netbox: { kind: "device", id: 2 } });
  const r = T.renameFolder([a, b, c, n], ["Lab/Spare", "Other"], "Lab", "Office/Lab2");
  assert.equal(r.moved, 3);
  assert.deepEqual([a.folder, b.folder, c.folder, n.folder], ["Office/Lab2/Core", "Office/Lab2", "LabX", "Office/Lab2/Edge"], "LabX is a different folder");
  assert.deepEqual(r.folders.sort(), ["Office/Lab2/Spare", "Other"]);
  assert.equal(n.netbox.moved, true);
  assert.equal(T.renameFolder([a], [], "Office/Lab2", "Office/Lab2").moved, 0, "the same name changes nothing");
  assert.throws(() => T.renameFolder([a], [], "Office", "Office/Lab2/Deeper"), /into itself/);
  assert.throws(() => T.renameFolder([a], [], "Office", ""), /name/);
  assert.throws(() => T.renameFolder([a], [], "", "X"), /top level/);
});

test("deleting a folder: its contents move up one level, or are deleted with it", () => {
  const mk = () => [inFolder("A/B", "x"), inFolder("A/B/C", "y"), inFolder("A", "z"), inFolder("A/BB", "w"), inFolder("A/B", "n", { netbox: { kind: "device", id: 3 } })];
  const up = T.deleteFolder(mk(), ["A/B/Spare", "A/B", "Keep"], "A/B", "up");
  assert.deepEqual(up.sessions.map(x => x.folder), ["A", "A/C", "A", "A/BB", "A"], "A/B/C becomes A/C; A/BB is a different folder");
  assert.deepEqual(up.folders.sort(), ["A/Spare", "Keep"]);
  assert.equal(up.removed, 0);
  assert.equal(up.sessions[4].netbox.moved, true);
  const all = T.deleteFolder(mk(), ["A/B/Spare", "Keep"], "A/B", "all");
  assert.deepEqual(all.sessions.map(x => x.name), ["z", "w"]);
  assert.deepEqual(all.folders, ["Keep"]);
  assert.equal(all.removed, 3);
  const top = T.deleteFolder([inFolder("Solo", "a")], ["Solo"], "Solo", "up");
  assert.deepEqual(top.sessions.map(x => x.folder), [""], "a top-level folder's sessions go to the top level");
  assert.throws(() => T.deleteFolder([], [], "", "up"), /top level/);
});

test("counting what is in a folder, and how many came from NetBox and are still in the tree", () => {
  const s = [inFolder("A", "a"), inFolder("A/B", "b", { netbox: { kind: "device", id: 1 } }), inFolder("A", "c", { netbox: { kind: "device", id: 2, moved: true } }), inFolder("Z", "d")];
  assert.deepEqual(T.countIn(s, "A"), { all: 3, netbox: 1 }, "a moved one is not counted as the tree's");
});

test("a folder scope matches a folder typed with spaces around its levels, and not a look-alike", () => {
  const s = [ssh("a", { folder: "Lab / Core" }), ssh("b", { folder: "Lab/Core/x" }), ssh("c", { folder: "Lab/Core2" })];
  assert.deepEqual(T.planLogin(s, { credId: "c1", scope: { kind: "folder", value: "Lab/Core" } }).change, [0, 1]);
  assert.deepEqual(T.planLogin(s, { credId: "c1", scope: { kind: "folder", value: " / " } }).change, [], "an empty path is no folder");
});

test("an imported file keeps preset pager commands and local key files only", () => {
  const P = [["Cisco IOS", "terminal length 0", "terminal no length"], ["None", "", ""]];
  assert.deepEqual(T.importedExtras({ poff: "terminal length 0", pon: "terminal no length", key: "C:\\keys\\id" }, P), { poff: "terminal length 0", pon: "terminal no length", key: "C:\\keys\\id" });
  assert.deepEqual(T.importedExtras({ poff: "reload", pon: "" }, P), { poff: "", pon: "", key: "" }, "anything else typed around the AI's commands is dropped");
  assert.deepEqual(T.importedExtras({ poff: "terminal length 0", pon: "write erase" }, P), { poff: "", pon: "", key: "" }, "both halves must match one preset");
  for (const key of ["\\\\host\\share\\id", "//host/share/id", " \\\\?\\UNC\\host\\s\\id", "\\/host/id", "\\??\\UNC\\host\\s\\id"]) assert.equal(T.importedExtras({ key }, P).key, "", key);
  assert.equal(T.plain("a\u202eb\nc\u200bd\u0007"), "a b c d ");
});

console.log(`\n${passed} tests passed`);
