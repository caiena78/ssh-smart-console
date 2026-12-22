// Tests for ui/netbox-sync.js. Run: node scripts/test-netbox-sync.mjs
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const ST = createRequire(import.meta.url)("../ui/session-tools.js");
const N = createRequire(import.meta.url)("../ui/netbox-sync.js");

const rec = (over = {}) => ({
  kind: "device", id: 1, name: "EC-2H4-9300S-4", status: "active", role: "Access Switch", role_slug: "access-switch",
  device_type: "C9300-48P", manufacturer: "Cisco", platform: "", platform_slug: "", site: "East Campus", site_slug: "ec",
  site_group: "Hospitals", site_group_slug: "hospitals", region: "West", region_slug: "west", tenant: "ExampleCo", tenant_slug: "exampleco",
  location: "", rack: "", ip: "10.12.4.21", serial: "S1", description: "", tags: ["Managed"], tag_slugs: ["managed"],
  cf: { zone: "a" }, ...over,
});
const PRESETS = { "Cisco IOS": ["terminal length 0", "terminal no length"], "Aruba / HP": ["no page", "page"], None: ["", ""] };
const ctx = { creds: new Map([["c1", { username: "netops" }]]), pagerFor: n => PRESETS[n] || ["", ""] };
const cfg = (over = {}) => ({ ...N.defaults(), ...over });
let passed = 0;
const test = (name, fn) => { fn(); passed++; console.log("ok -", name); };

test("every operator, positive and negative", () => {
  const r = rec();
  const t = (field, op, value) => N.testRow(r, { field, op, value });
  assert.equal(t("site", "is", "east campus"), true, "case-insensitive");
  assert.equal(t("site", "is_not", "East Campus"), false);
  assert.equal(t("site_group", "in", "external, Hospitals"), true);
  assert.equal(t("site_group", "not_in", "external, admin"), true);
  assert.equal(t("device_name", "contains", "9300"), true);
  assert.equal(t("device_name", "not_contains", "9300"), false);
  assert.equal(t("device_name", "starts_with", "ec-"), true);
  assert.equal(t("device_name", "ends_with", "-4"), true);
  assert.equal(t("device_name", "matches", "^EC-\\d[A-Z]\\d"), true);
  assert.equal(t("device_name", "not_matches", "^LS-"), true);
  assert.equal(t("ip", "not_empty", ""), true);
  assert.equal(t("location", "empty", ""), true);
  assert.equal(t("location", "not_empty", ""), false);
});

test("tags: any tag can match, slug or name; negation means none", () => {
  const r = rec({ tags: ["Managed", "Core Ring"], tag_slugs: ["managed", "core-ring"] });
  assert.equal(N.testRow(r, { field: "tag", op: "is", value: "core-ring" }), true);
  assert.equal(N.testRow(r, { field: "tag", op: "is", value: "Core Ring" }), true);
  assert.equal(N.testRow(r, { field: "tag", op: "is_not", value: "managed" }), false);
  assert.equal(N.testRow(r, { field: "tag", op: "is_not", value: "nope" }), true);
  const none = rec({ tags: [], tag_slugs: [] });
  assert.equal(N.testRow(none, { field: "tag", op: "is_not", value: "managed" }), true);
  assert.equal(N.testRow(none, { field: "tag", op: "empty", value: "" }), true);
});

test("all conditions must match; blank rows are ignored; a bad regex matches nothing", () => {
  const r = rec();
  assert.equal(N.matchesAll(r, []), true);
  assert.equal(N.matchesAll(r, [{ field: "", op: "" }, { field: "status", op: "is", value: "active" }]), true);
  assert.equal(N.matchesAll(r, [{ field: "status", op: "is", value: "active" }, { field: "role", op: "is", value: "core" }]), false);
  assert.equal(N.testRow(r, { field: "site", op: "matches", value: "(" }), false);
  assert.match(N.rowProblem({ op: "matches", value: "(" }), /regular expression/);
  assert.equal(N.rowProblem({ op: "matches", value: "^ok" }), "");
});

test("templates: unknown placeholders vanish, folder levels collapse, a slash inside a value is not a level", () => {
  const v = N.vars(rec({ region: "" }));
  assert.equal(N.render("{device_name} ({ip}) {nope}", v), "EC-2H4-9300S-4 (10.12.4.21) ");
  assert.equal(N.renderPath("NetBox/{tenant}/{region}/{site}/{role}", v), "NetBox/ExampleCo/East Campus/Access Switch");
  assert.equal(N.renderPath("{site}", N.vars(rec({ site: "North/South" }))), "North-South");
  assert.equal(N.renderPath("//{site}//", v), "East Campus");
  assert.equal(N.render("{cf_zone}", v), "a", "custom fields are available as cf_<name>");
});

test("pager is detected from platform and maker, with a fallback", () => {
  assert.equal(N.detectPager(rec({ platform: "Cisco IOS-XE" }), "None"), "Cisco IOS");
  assert.equal(N.detectPager(rec({ platform: "", manufacturer: "Cisco" }), "None"), "Cisco IOS");
  assert.equal(N.detectPager(rec({ platform: "ArubaOS-CX", manufacturer: "Aruba" }), "None"), "Aruba / HP");
  assert.equal(N.detectPager(rec({ platform: "JunOS", manufacturer: "Juniper" }), "None"), "Juniper");
  assert.equal(N.detectPager(rec({ platform: "", manufacturer: "Dell" }), "Cisco IOS"), "Cisco IOS");
  assert.equal(N.detectPager(rec({ platform: "", manufacturer: "Dell" }), ""), "None");
});

test("a session is built from the templates, with login and pager", () => {
  const b = N.buildSession(rec(), cfg({ credential: "c1", port: "2222" }), ctx);
  assert.deepEqual(b.session, {
    folder: "NetBox/East Campus/Access Switch", name: "EC-2H4-9300S-4", host: "10.12.4.21", port: "2222", user: "netops",
    key: "", credential: "c1", poff: "terminal length 0", pon: "terminal no length", netbox: { kind: "device", id: 1 },
  });
});

test("a device with no address is skipped, with the reason", () => {
  assert.deepEqual(N.buildSession(rec({ ip: "" }), cfg(), ctx), { skip: "no primary IP address" });
});

test("with no IP, the device name can be used as the address when asked", () => {
  const noIp = rec({ ip: "" });
  assert.deepEqual(N.buildSession(noIp, cfg(), ctx), { skip: "no primary IP address" }, "off by default");
  assert.equal(N.buildSession(noIp, cfg({ nameAsHost: true }), ctx).session.host, "EC-2H4-9300S-4");
  assert.equal(N.buildSession(rec(), cfg({ nameAsHost: true }), ctx).session.host, "10.12.4.21", "an IP still wins");
});

test("overrides apply in order and only when their conditions match", () => {
  const c = cfg({ overrides: [
    { target: "folder", when: [{ field: "site_group", op: "is", value: "hospitals" }], value: "Hospitals/{site}" },
    { target: "name", when: [{ field: "device_name", op: "ends_with", value: "-4" }], value: "{device_name} (4th floor)" },
    { target: "host", when: [{ field: "tag", op: "is", value: "managed" }], value: "{device_name}.example.org" },
    { target: "name", when: [{ field: "site", op: "is", value: "Elsewhere" }], value: "never" },
  ] });
  const s = N.buildSession(rec(), c, ctx).session;
  assert.equal(s.folder, "Hospitals/East Campus");
  assert.equal(s.name, "EC-2H4-9300S-4 (4th floor)");
  assert.equal(s.host, "EC-2H4-9300S-4.example.org");
});

test("an override can remove text from the name, such as a stack member's (1) or (2)", () => {
  const strip = pattern => cfg({ overrides: [{ target: "name_strip", when: [], value: pattern }] });
  const SUFFIX = "\\s*\\(\\d+\\)$";
  for (const [from, to] of [["SW-STACK-A (1)", "SW-STACK-A"], ["SW-STACK-A(2)", "SW-STACK-A"], ["SW-STACK-A", "SW-STACK-A"],
                            ["SW (3) core", "SW (3) core"], ["SW-1 (12)", "SW-1"], ["sw-a (1)", "sw-a"]]) {
    assert.equal(N.buildSession(rec({ name: from }), strip(SUFFIX), ctx).session.name, to, from);
  }
  assert.equal(N.buildSession(rec(), strip(".*"), ctx).session.name, "EC-2H4-9300S-4", "a pattern that matches everything must not leave an empty name");
  assert.equal(N.buildSession(rec(), strip("("), ctx).session.name, "EC-2H4-9300S-4", "an invalid pattern changes nothing");
  assert.match(N.overrideProblem({ target: "name_strip", value: "(" }), /regular expression/);
  assert.equal(N.overrideProblem({ target: "name_strip", value: SUFFIX }), "");
  assert.equal(N.overrideProblem({ target: "folder", value: "(" }), "", "only pattern overrides are checked");
  const only = cfg({ overrides: [{ target: "name_strip", when: [{ field: "site", op: "is", value: "elsewhere" }], value: SUFFIX }] });
  assert.equal(N.buildSession(rec({ name: "X (1)" }), only, ctx).session.name, "X (1)", "only when its conditions match");
});

test("a Name override that gives every device the same text is caught, in the rule and in the preview", () => {
  const SUFFIX = "\\s*\\(\\d+\\)$";
  const records = [rec({ id: 1 }), rec({ id: 2, name: "B", ip: "10.0.0.2" }), rec({ id: 3, name: "C", ip: "10.0.0.3" })];
  const wrong = cfg({ overrides: [{ target: "name", when: [], value: SUFFIX }] }); // "Name" picked instead of "remove matching text"
  const p = N.plan(records, wrong, [], ctx);
  assert.equal(p.duplicates.length, 1);
  assert.equal(p.duplicates[0].count, 3);
  assert.equal(p.duplicates[0].name, SUFFIX, "the preview can name the culprit");
  assert.equal(N.plan(records, cfg(), [], ctx).duplicates.length, 0, "ordinary names are not flagged");
  const stripped = cfg({ overrides: [{ target: "name_strip", when: [], value: SUFFIX }] });
  assert.equal(N.plan(records, stripped, [], ctx).duplicates.length, 0);
  assert.match(N.overrideWarning({ target: "name", value: SUFFIX, when: [] }), /exactly this name/);
  assert.equal(N.overrideWarning({ target: "name", value: "{device_name} lab", when: [] }), "", "a template with a placeholder is fine");
  assert.equal(N.overrideWarning({ target: "name", value: "fixed", when: [{ field: "site", op: "is", value: "x" }] }), "", "a fixed name for a specific set of devices is fine");
  assert.equal(N.overrideWarning({ target: "name_strip", value: SUFFIX, when: [] }), "");
});

test("stripping the stack suffix turns a stack into one session, and an update renames the existing one", () => {
  const members = [rec({ id: 1, name: "STACK-A (1)", ip: "10.1.1.1" }), rec({ id: 2, name: "STACK-A (2)", ip: "" }), rec({ id: 3, name: "STACK-A (3)", ip: "" })];
  const c = cfg({ overrides: [{ target: "name_strip", when: [], value: "\\s*\\(\\d+\\)$" }] });
  const p = N.plan(members, c, [], ctx);
  assert.deepEqual(p.add.map(s => s.name), ["STACK-A"], "only the member with an address becomes a session");
  assert.equal(p.skipped.length, 2);
  const before = N.apply(N.plan(members, cfg(), [], ctx), [], false);
  assert.equal(before[0].name, "STACK-A (1)");
  const after = N.plan(members, c, before, ctx);
  assert.equal(after.update.length, 1);
  assert.equal(after.update[0].after.name, "STACK-A");
});

test("overrides can change username, saved login, port and pager", () => {
  const c = cfg({ credential: "c1", overrides: [
    { target: "username", when: [{ field: "role_slug", op: "is", value: "access-switch" }], value: "lab" },
    { target: "port", when: [], value: "2200" },
    { target: "pager", when: [], value: "Aruba / HP" },
  ] });
  const s = N.buildSession(rec(), c, ctx).session;
  assert.equal(s.user, "lab");
  assert.equal(s.credential, "", "an explicit username replaces the saved login");
  assert.equal(s.port, "2200");
  assert.deepEqual([s.poff, s.pon], ["no page", "page"]);
  const none = N.buildSession(rec(), cfg({ pager: "none" }), ctx).session;
  assert.deepEqual([none.poff, none.pon], ["", ""]);
});

test("plan: adds, updates, leaves hand-made sessions alone, and offers removals", () => {
  const records = [rec({ id: 1 }), rec({ id: 2, name: "EC-core-1", ip: "10.12.0.1" }), rec({ id: 3, name: "NO-IP", ip: "" })];
  const handMade = { folder: "Mine", name: "my switch", host: "10.9.9.9", port: "22", user: "me", key: "", credential: "" };
  const stale = { folder: "NetBox/Old", name: "gone", host: "10.0.0.9", port: "22", user: "", key: "", credential: "", poff: "", pon: "", netbox: { kind: "device", id: 99 } };
  const p = N.plan(records, cfg(), [handMade, stale], ctx);
  assert.equal(p.add.length, 2);
  assert.equal(p.skipped.length, 1);
  assert.equal(p.skipped[0].reason, "no primary IP address");
  assert.equal(p.remove.length, 1);
  assert.equal(p.remove[0].session, stale);
  assert.equal(p.unchanged, 0);
  assert.equal(p.noLogin, 2, "no login configured: the preview must be able to warn");

  const kept = N.apply(p, [handMade, stale], false);
  assert.equal(kept.length, 4, "removal is off by default");
  assert.ok(kept.includes(handMade) && kept.includes(stale));
  const pruned = N.apply(p, [handMade, stale], true);
  assert.equal(pruned.length, 3);
  assert.ok(pruned.includes(handMade) && !pruned.includes(stale));
});

test("syncing twice changes nothing the second time", () => {
  const records = [rec({ id: 1 }), rec({ id: 2, name: "EC-core-1", ip: "10.12.0.1" })];
  let sessions = N.apply(N.plan(records, cfg(), [], ctx), [], false);
  const again = N.plan(records, cfg(), sessions, ctx);
  assert.equal(again.add.length + again.update.length + again.remove.length, 0);
  assert.equal(again.unchanged, 2);
});

test("a changed address or a changed template updates the existing session in place", () => {
  const records = [rec({ id: 1 })];
  let sessions = N.apply(N.plan(records, cfg(), [], ctx), [], false);
  sessions[0].note = "keep me"; // a field the sync does not own
  const moved = [rec({ id: 1, ip: "10.99.0.5" })];
  const p = N.plan(moved, cfg(), sessions, ctx);
  assert.equal(p.update.length, 1);
  const same = sessions[0];
  sessions = N.apply(p, sessions, false);
  assert.equal(sessions.length, 1);
  assert.equal(sessions[0], same, "updated in place, not replaced");
  assert.equal(sessions[0].host, "10.99.0.5");
  assert.equal(sessions[0].note, "keep me");
  const renamed = N.plan(moved, cfg({ folder: "Sites/{site}" }), sessions, ctx);
  assert.equal(renamed.update.length, 1);
  assert.equal(renamed.update[0].after.folder, "Sites/East Campus");
});

test("filters decide what is included; devices filtered out later become removals", () => {
  const records = [rec({ id: 1, site_group: "Hospitals" }), rec({ id: 2, site_group: "External", name: "EXT-1" })];
  const c = cfg({ filters: [{ field: "site_group", op: "not_in", value: "external" }] });
  const p = N.plan(records, c, [], ctx);
  assert.equal(p.add.length, 1);
  assert.equal(p.excluded, 1);
  const sessions = N.apply(N.plan(records, cfg(), [], ctx), [], false);
  assert.equal(sessions.length, 2);
  const later = N.plan(records, c, sessions, ctx);
  assert.equal(later.remove.length, 1);
  assert.equal(later.remove[0].session.name, "EXT-1");
});

test("virtual machines and devices with the same id do not collide", () => {
  const records = [rec({ id: 7 }), rec({ id: 7, kind: "virtual_machine", name: "vm-7", ip: "10.1.1.7" })];
  const p = N.plan(records, cfg(), [], ctx);
  assert.equal(p.add.length, 2);
});

// ---- sessions you moved out of the NetBox tree (moving one marks it: netbox.moved = true)
const syncOnce = (records, c, sessions) => N.apply(N.plan(records, c, sessions, ctx), sessions, false);
const moveOut = (sessions, folder) => sessions.map(s => ({ ...s, folder, netbox: { ...s.netbox, moved: true } })); // what the window does when you move a session
const movedSetup = () => moveOut(syncOnce([rec()], cfg(), []), "Favourites"); // one device, synced, then moved by the user
const TREE = "NetBox/East Campus/Access Switch";

test("moved sessions: tree on, moved off and copy on are the defaults, also for a config saved before the options existed", () => {
  assert.deepEqual(N.options(N.defaults()), { tree: true, moved: false, copy: true });
  assert.deepEqual(N.options({}), { tree: true, moved: false, copy: true });
});

test("tree only (the default): a device you moved is missing from the tree, so it is added back; the moved session is left alone", () => {
  const moved = movedSetup(), changed = rec({ ip: "10.99.0.1" }); // NetBox now says another address
  const p = N.plan([changed], cfg(), moved, ctx);
  assert.equal(p.add.length, 1);
  assert.equal(p.add[0].folder, TREE);
  assert.equal(p.update.length, 0, "the moved session is not updated");
  assert.equal(p.movedLeft, 1, "and the preview can say so");
  const after = N.apply(p, moved, false);
  assert.deepEqual(after.map(x => [x.folder, x.host]), [["Favourites", "10.12.4.21"], [TREE, "10.99.0.1"]]);
  const again = N.plan([changed], cfg(), after, ctx);
  assert.deepEqual([again.add.length, again.update.length], [0, 0], "a second sync changes nothing");
});

test("moved sessions kept up to date, without a copy: updated where they are, folder untouched, still marked as moved", () => {
  const moved = movedSetup(), changed = rec({ ip: "10.99.0.1", name: "EC-NEW-NAME" }), c = cfg({ syncMoved: true, copyMoved: false });
  const p = N.plan([changed], c, moved, ctx);
  assert.deepEqual([p.add.length, p.update.length, p.movedLeft], [0, 1, 0]);
  assert.equal(p.update[0].moved, true);
  const after = N.apply(p, moved, false);
  assert.deepEqual([after.length, after[0].folder, after[0].host, after[0].name, after[0].netbox.moved], [1, "Favourites", "10.99.0.1", "EC-NEW-NAME", true]);
  const again = N.plan([changed], c, after, ctx);
  assert.deepEqual([again.add.length, again.update.length, again.unchanged], [0, 0, 1]);
});

test("both options with the copy (the default for both): the moved session is updated in place and the tree gets its own copy", () => {
  const moved = movedSetup(), changed = rec({ ip: "10.99.0.1" }), c = cfg({ syncMoved: true });
  const p = N.plan([changed], c, moved, ctx);
  assert.deepEqual([p.add.length, p.update.length], [1, 1]);
  const after = N.apply(p, moved, false);
  assert.deepEqual(after.map(x => [x.folder, x.host, !!x.netbox.moved]), [["Favourites", "10.99.0.1", true], [TREE, "10.99.0.1", false]], "the device shows twice, both up to date");
  const again = N.plan([changed], c, after, ctx);
  assert.deepEqual([again.add.length, again.update.length, again.unchanged], [0, 0, 2]);
});

test("moved only: moved sessions are updated, the tree is neither changed nor extended", () => {
  const moved = movedSetup(), c = cfg({ syncTree: false, syncMoved: true });
  const p = N.plan([rec({ ip: "10.99.0.1" }), rec({ id: 2, name: "NEW-DEVICE", ip: "10.5.5.5" })], c, moved, ctx);
  assert.deepEqual([p.add.length, p.update.length, p.remove.length], [0, 1, 0], "the new device is not added");
  assert.equal(p.update[0].after.folder, "Favourites");
});

test("neither option: a sync has nothing to do", () => {
  const p = N.plan([rec({ ip: "10.99.0.1" })], cfg({ syncTree: false, syncMoved: false }), movedSetup(), ctx);
  assert.deepEqual([p.add.length, p.update.length, p.remove.length], [0, 0, 0]);
});

test("a device that left NetBox: the tree session is offered for removal with the tree option, the moved one only with the moved option", () => {
  const both = [...syncOnce([rec()], cfg(), []), ...movedSetup()];
  const folders = p => p.remove.map(r => r.session.folder).sort();
  assert.deepEqual(folders(N.plan([], cfg(), both, ctx)), [TREE]);
  assert.deepEqual(folders(N.plan([], cfg({ syncMoved: true }), both, ctx)), ["Favourites", TREE]);
  assert.deepEqual(folders(N.plan([], cfg({ syncTree: false, syncMoved: true }), both, ctx)), ["Favourites"]);
  assert.deepEqual(folders(N.plan([], cfg({ syncTree: false }), both, ctx)), []);
});

test("a session you made yourself is never touched, whatever the options", () => {
  const mine = { folder: "Favourites", name: "mine", host: "10.0.0.9", port: "22", user: "u" };
  for (const o of [{}, { syncMoved: true }, { syncTree: false, syncMoved: true }, { syncMoved: true, copyMoved: false }]) {
    const p = N.plan([rec()], cfg(o), [mine], ctx);
    assert.deepEqual([p.update.length, p.remove.length], [0, 0], JSON.stringify(o));
  }
});

test("a console record connects through the console server, as user+portNN, in a folder named after the console server", () => {
  const b = N.buildSession(rec({ kind: "console", id: 10, ip: "10.0.0.5", console_port: 3 }), cfg({ credential: "c1" }), ctx);
  assert.equal(b.session.host, "10.0.0.5");
  assert.equal(b.session.user, ctx.creds.get("c1").username);
  assert.equal(b.session.consolePort, "03");
  assert.equal(ST.loginFor(b.session), `${ctx.creds.get("c1").username}+port03`);
  assert.equal(b.session.name, "EC-2H4-9300S-4 (console)");
  const t = N.buildSession(rec({ kind: "console", console_port: 3, console_server: "oob-01", console_server_role: "Console Server" }), cfg(), ctx);
  assert.equal(t.session.folder, "NetBox/East Campus/Console Server/oob-01", "the console server is the root of the tree");
  assert.equal(N.buildSession(rec({ kind: "console", console_port: 3 }), cfg(), ctx).session.consolePort, "03", "the port is kept even with no login");
});

test("a login applied by hand survives a sync that sets none, and the console port is added to it", () => {
  const r = rec({ kind: "console", id: 10, ip: "10.158.8.58", console_port: 1 });
  const first = N.buildSession(r, cfg(), ctx).session;
  const applied = { ...first, user: "chad.aiena", credential: "c9", consolePort: undefined }; // as left by an older version
  const p = N.plan([r], cfg(), [applied], ctx);
  assert.equal(p.update.length, 1);
  assert.deepEqual([p.update[0].after.user, p.update[0].after.credential, ST.loginFor(p.update[0].after)], ["chad.aiena", "c9", "chad.aiena+port01"]);
});

test("a regex keeps its case: \\D is not \\d, and matching still ignores case", () => {
  const t = value => N.testRow(rec(), { field: "device_name", op: "matches", value });
  assert.equal(t("^[A-Z]{2}-\\d\\D"), true, "EC-2H");
  assert.equal(t("^\\D+$"), false, "the name has digits");
  assert.equal(t("^ec-"), true);
  assert.equal(N.testRow(rec(), { field: "device_name", op: "not_matches", value: "^\\S+$" }), false);
});

test("a placeholder that names a built-in property comes out empty", () => {
  assert.equal(N.render("{constructor}{toString}{__proto__}x", N.vars(rec())), "x");
});

test("a device NetBox lists twice becomes one session", () => {
  const p = N.plan([rec(), rec()], cfg(), [], ctx);
  assert.deepEqual([p.add.length, p.duplicates.length], [1, 0]);
});

test("each copy keeps its own hand-applied login, and the no-login warning counts the kept one", () => {
  const tree = { ...syncOnce([rec()], cfg(), [])[0] };
  const mine = { ...tree, folder: "Favourites", user: "chad", credential: "c1", netbox: { ...tree.netbox, moved: true } };
  const p = N.plan([rec({ ip: "10.99.0.1" })], cfg({ syncMoved: true }), [tree, mine], ctx);
  const moved = p.update.find(u => u.moved).after, inTree = p.update.find(u => !u.moved).after;
  assert.deepEqual([moved.user, moved.credential, moved.host], ["chad", "c1", "10.99.0.1"], "the moved one keeps its login");
  assert.deepEqual([inTree.user, inTree.credential], ["", ""], "the tree one had none");
  assert.equal(N.plan([rec()], cfg(), [mine], ctx).noLogin, 0, "the tree copy gets the moved session's login, so no warning");
});

test("a saved login deleted from the vault is not set on sessions, and a hand-applied one stays", () => {
  const b = N.buildSession(rec(), cfg({ credential: "gone" }), ctx).session;
  assert.equal(b.credential, "");
  const applied = { ...syncOnce([rec()], cfg(), [])[0], user: "chad", credential: "c1" };
  assert.deepEqual(N.plan([rec()], cfg({ credential: "gone" }), [applied], ctx).unchanged, 1);
});

test("a console port set by hand on a device's session is removed by the sync, and the next sync changes nothing", () => {
  const sessions = syncOnce([rec()], cfg(), []);
  sessions[0].consolePort = "03";
  const p = N.plan([rec()], cfg(), sessions, ctx);
  assert.equal(p.update.length, 1);
  const after = N.apply(p, sessions, false);
  assert.equal("consolePort" in after[0], false);
  assert.equal(N.plan([rec()], cfg(), after, ctx).unchanged, 1);
});

test("comma lists and stray spaces work with is / is not / contains", () => {
  const ap = rec({ role_slug: "access-point" }), ph = rec({ role_slug: "ip-phone" }), sw = rec({ role_slug: "access-switch" });
  const keep = r => N.testRow(r, { field: "role_slug", op: "is_not", value: "access-point, ip-phone " });
  assert.deepEqual([ap, ph, sw].map(keep), [false, false, true]);
  assert.equal(N.testRow(ph, { field: "role_slug", op: "is_not", value: "ip-phone " }), false, "trailing space");
  assert.equal(N.testRow(sw, { field: "role_slug", op: "contains", value: "zzz,switch" }), true);
  assert.equal(N.testRow(rec({ site: "Smith, Inc" }), { field: "site", op: "is", value: "Smith, Inc" }), true, "a comma inside one value");
});

test("shared settings: no token, login or key in the file; junk in a file cannot break the window", () => {
  const mine = cfg({ credential: "c1", key: "C:/k", folder: "A/{site}", overrides: [{ target: "credential", value: "c1", when: [] }, { target: "port", value: "23", when: [] }], token: "SECRET" });
  const doc = N.exportSettings("https://u:pw@nb.example.com", mine);
  assert.doesNotMatch(JSON.stringify(doc), /SECRET|c1|C:\/k|pw@/);
  const got = N.importSettings(doc, cfg({ credential: "c9", key: "K" }), String);
  assert.deepEqual([got.url, got.cfg.folder, got.cfg.credential, got.cfg.key, got.cfg.overrides.length], ["https://nb.example.com", "A/{site}", "c9", "K", 1]);
  const bad = N.importSettings({ format: doc.format, url: {}, settings: { filters: "x", overrides: [null, { target: "credential", value: "c1" }], includeVMs: "yes", folder: {}, extra: 1 } }, cfg(), String);
  assert.deepEqual([bad.url, bad.cfg.filters, bad.cfg.overrides, bad.cfg.includeVMs, bad.cfg.folder, bad.cfg.extra], ["", [], [], false, "", undefined]);
  assert.equal(N.importSettings({ sessions: [] }, cfg(), String), null);
});

console.log(`\n${passed} tests passed`);
