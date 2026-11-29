// Tests for ui/netbox-sync.js. Run: node scripts/test-netbox-sync.mjs
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const N = createRequire(import.meta.url)("../ui/netbox-sync.js");

const rec = (over = {}) => ({
  kind: "device", id: 1, name: "EJ-2H4-9300S-4", status: "active", role: "Access Switch", role_slug: "access-switch",
  device_type: "C9300-48P", manufacturer: "Cisco", platform: "", platform_slug: "", site: "East Jefferson", site_slug: "ej",
  site_group: "Hospitals", site_group_slug: "hospitals", region: "West", region_slug: "west", tenant: "LCMC", tenant_slug: "lcmc",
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
  assert.equal(t("site", "is", "east jefferson"), true, "case-insensitive");
  assert.equal(t("site", "is_not", "East Jefferson"), false);
  assert.equal(t("site_group", "in", "external, Hospitals"), true);
  assert.equal(t("site_group", "not_in", "external, admin"), true);
  assert.equal(t("device_name", "contains", "9300"), true);
  assert.equal(t("device_name", "not_contains", "9300"), false);
  assert.equal(t("device_name", "starts_with", "ej-"), true);
  assert.equal(t("device_name", "ends_with", "-4"), true);
  assert.equal(t("device_name", "matches", "^EJ-\\d[A-Z]\\d"), true);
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
  assert.equal(N.render("{device_name} ({ip}) {nope}", v), "EJ-2H4-9300S-4 (10.12.4.21) ");
  assert.equal(N.renderPath("NetBox/{tenant}/{region}/{site}/{role}", v), "NetBox/LCMC/East Jefferson/Access Switch");
  assert.equal(N.renderPath("{site}", N.vars(rec({ site: "North/South" }))), "North-South");
  assert.equal(N.renderPath("//{site}//", v), "East Jefferson");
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
    folder: "NetBox/East Jefferson/Access Switch", name: "EJ-2H4-9300S-4", host: "10.12.4.21", port: "2222", user: "netops",
    key: "", credential: "c1", poff: "terminal length 0", pon: "terminal no length", netbox: { kind: "device", id: 1 },
  });
});

test("a device with no address is skipped, with the reason", () => {
  assert.deepEqual(N.buildSession(rec({ ip: "" }), cfg(), ctx), { skip: "no primary IP address" });
});

test("with no IP, the device name can be used as the address when asked", () => {
  const noIp = rec({ ip: "" });
  assert.deepEqual(N.buildSession(noIp, cfg(), ctx), { skip: "no primary IP address" }, "off by default");
  assert.equal(N.buildSession(noIp, cfg({ nameAsHost: true }), ctx).session.host, "EJ-2H4-9300S-4");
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
  assert.equal(s.folder, "Hospitals/East Jefferson");
  assert.equal(s.name, "EJ-2H4-9300S-4 (4th floor)");
  assert.equal(s.host, "EJ-2H4-9300S-4.example.org");
});

test("an override can remove text from the name, such as a stack member's (1) or (2)", () => {
  const strip = pattern => cfg({ overrides: [{ target: "name_strip", when: [], value: pattern }] });
  const SUFFIX = "\\s*\\(\\d+\\)$";
  for (const [from, to] of [["SW-STACK-A (1)", "SW-STACK-A"], ["SW-STACK-A(2)", "SW-STACK-A"], ["SW-STACK-A", "SW-STACK-A"],
                            ["SW (3) core", "SW (3) core"], ["SW-1 (12)", "SW-1"], ["sw-a (1)", "sw-a"]]) {
    assert.equal(N.buildSession(rec({ name: from }), strip(SUFFIX), ctx).session.name, to, from);
  }
  assert.equal(N.buildSession(rec(), strip(".*"), ctx).session.name, "EJ-2H4-9300S-4", "a pattern that matches everything must not leave an empty name");
  assert.equal(N.buildSession(rec(), strip("("), ctx).session.name, "EJ-2H4-9300S-4", "an invalid pattern changes nothing");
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
  const records = [rec({ id: 1 }), rec({ id: 2, name: "EJ-core-1", ip: "10.12.0.1" }), rec({ id: 3, name: "NO-IP", ip: "" })];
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
  const records = [rec({ id: 1 }), rec({ id: 2, name: "EJ-core-1", ip: "10.12.0.1" })];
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
  assert.equal(renamed.update[0].after.folder, "Sites/East Jefferson");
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

console.log(`\n${passed} tests passed`);
