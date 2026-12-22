// NetBox sync logic: filters, templates, overrides, and the diff against the saved sessions.
// Pure functions with no page dependencies, so the same file runs in the app and in the Node tests
// (scripts/test-netbox-sync.mjs).
//
// A "record" is one NetBox device or virtual machine, flattened by the backend (netbox.rs):
//   { kind, id, name, status, role, role_slug, device_type, manufacturer, platform, platform_slug, site, site_slug,
//     site_group, site_group_slug, region, region_slug, tenant, tenant_slug, location, rack, ip, serial,
//     description, tags: [names], tag_slugs: [slugs], cf: { key: value } }
(function (root) {
  // Fields a filter or override condition can look at: [name, label]. Names are also usable as {name} in templates.
  const FIELDS = [
    ["device_name", "Device name"], ["role", "Role"], ["role_slug", "Role (slug)"], ["device_type", "Device type"],
    ["manufacturer", "Manufacturer"], ["platform", "Platform"], ["platform_slug", "Platform (slug)"], ["status", "Status"],
    ["site", "Site"], ["site_slug", "Site (slug)"], ["site_group", "Site group"], ["site_group_slug", "Site group (slug)"],
    ["region", "Region"], ["region_slug", "Region (slug)"], ["tenant", "Tenant"], ["tenant_slug", "Tenant (slug)"],
    ["location", "Location"], ["rack", "Rack"], ["ip", "Primary IP address"], ["tag", "Tag"], ["kind", "Kind (device or virtual_machine)"],
  ];

  const OPS = [
    ["is", "is"], ["is_not", "is not"], ["in", "is one of"], ["not_in", "is not one of"],
    ["contains", "contains"], ["not_contains", "does not contain"], ["starts_with", "starts with"], ["ends_with", "ends with"],
    ["matches", "matches regex"], ["not_matches", "does not match regex"], ["not_empty", "is set"], ["empty", "is empty"],
  ];

  // Every negative operator is the negation of a positive one.
  const NEGATED = { is_not: "is", not_in: "in", not_contains: "contains", not_matches: "matches", empty: "not_empty" };
  const POSITIVE = {
    is: (a, b) => a === b,
    in: (a, list) => list.includes(a),
    contains: (a, b) => a.includes(b),
    starts_with: (a, b) => a.startsWith(b),
    ends_with: (a, b) => a.endsWith(b),
    matches: (a, b) => new RegExp(b, "i").test(a),
    not_empty: a => a !== "",
  };

  const splitList = v => String(v ?? "").split(/[,\n]/).map(x => x.trim().toLowerCase()).filter(Boolean);

  /** The {placeholders} a template or condition can use, all as strings. */
  function vars(r) {
    const v = {
      device_name: r.name, name: r.name, role: r.role, role_slug: r.role_slug, device_type: r.device_type,
      manufacturer: r.manufacturer, platform: r.platform, platform_slug: r.platform_slug, status: r.status,
      site: r.site, site_slug: r.site_slug, site_group: r.site_group, site_group_slug: r.site_group_slug,
      region: r.region, region_slug: r.region_slug, tenant: r.tenant, tenant_slug: r.tenant_slug,
      location: r.location, rack: r.rack, ip: r.ip, serial: r.serial, description: r.description, kind: r.kind,
      tags: (r.tags || []).join(", "),
      console_server: r.console_server, console_server_role: r.console_server_role, console_server_role_slug: r.console_server_role_slug,
    };
    for (const [k, val] of Object.entries(r.cf || {})) v["cf_" + k] = val;
    for (const k of Object.keys(v)) v[k] = v[k] == null ? "" : String(v[k]);
    return v;
  }

  /** The values a condition on `field` is checked against (a record can have several tags). */
  function valuesOf(r, field) {
    if (field === "tag") return [...(r.tags || []), ...(r.tag_slugs || [])];
    return [vars(r)[field] ?? ""];
  }

  function testRow(r, row) {
    const base = NEGATED[row.op] || row.op, fn = POSITIVE[base];
    if (!fn) return false;
    // a regex keeps its case (lowercasing turns \D \S \W \B into \d \s \w \b); its "i" flag ignores case instead
    // Every operator but the regex ones takes several values separated by commas (any of them hits); the whole text is
    // tried too, so a name that has a comma in it still works. Typed values are trimmed: a trailing space never matched.
    const whole = String(row.value ?? "").trim().toLowerCase();
    const target = base === "in" ? splitList(row.value) : base === "matches" ? String(row.value ?? "") : [whole, ...splitList(row.value)];
    let hit;
    try {
      const vals = valuesOf(r, row.field).map(x => String(x).toLowerCase());
      hit = base === "in" || base === "matches" ? vals.some(x => fn(x, target)) : vals.some(x => target.some(t => fn(x, t)));
    } catch { return false; } // a bad regex matches nothing
    return NEGATED[row.op] ? !hit : hit;
  }

  const usable = row => row && row.field && row.op;

  /** True when the record satisfies every condition (no conditions = everything matches). */
  const matchesAll = (r, rows) => (rows || []).filter(usable).every(row => testRow(r, row));

  /** Reports a regex that will not compile, so the UI can say so instead of silently matching nothing. */
  function rowProblem(row) {
    if (row && (row.op === "matches" || row.op === "not_matches")) {
      try { new RegExp(row.value || ""); } catch (e) { return "Not a valid regular expression."; }
    }
    return "";
  }

  /** A rule that is probably not what was meant. Not an error: it still applies. */
  function overrideWarning(o) {
    if (o && o.target === "name" && o.value && !/\{[A-Za-z0-9_]+\}/.test(o.value) && !(o.when || []).some(usable)) {
      return "Every device will get exactly this name. To remove text from names instead, choose “Name (remove matching text)”.";
    }
    return "";
  }

  /** Same idea for an override whose value is a pattern. */
  function overrideProblem(o) {
    if (o && o.target === "name_strip" && o.value) {
      try { new RegExp(o.value); } catch (e) { return "Not a valid regular expression."; }
    }
    return "";
  }

  /** Fill {placeholders}; unknown ones become empty. */
  const render = (tpl, v) => String(tpl ?? "").replace(/\{([a-zA-Z0-9_]+)\}/g, (_, k) => (Object.prototype.hasOwnProperty.call(v, k) ? v[k] : "")); // not {constructor}

  /** A folder path: "/" in the template separates levels, "/" inside a value does not, and empty levels disappear. */
  function renderPath(tpl, v) {
    const safe = {};
    for (const k of Object.keys(v)) safe[k] = v[k].replace(/[\\/]+/g, "-");
    return render(tpl, safe).split("/").map(s => s.trim()).filter(Boolean).join("/");
  }

  /** Which pager preset a device probably needs, from what NetBox says about its platform and maker. */
  function detectPager(r, fallback) {
    const t = `${r.platform} ${r.platform_slug} ${r.manufacturer}`.toLowerCase();
    if (/cisco|\bios\b|ios-xe|nx-?os/.test(t)) return "Cisco IOS";
    if (/aruba|procurve|\bhpe?\b|hewlett/.test(t)) return "Aruba / HP";
    if (/juniper|junos/.test(t)) return "Juniper";
    if (/huawei|vrp/.test(t)) return "Huawei";
    return fallback || "None";
  }

  /**
   * The session this record should become, or {skip: reason}.
   * ctx: { creds: Map(id -> {username}), pagerFor(presetName) -> [off, on] }
   */
  function buildSession(r, cfg, ctx) {
    const v = vars(r);
    const s = {
      folder: renderPath(cfg.folder, v), name: render(cfg.name || "{device_name}", v).trim() || r.name,
      host: r.ip || (cfg.nameAsHost ? r.name : ""), port: String(cfg.port || "22"), user: cfg.user || "", key: cfg.key || "", credential: cfg.credential || "",
    };
    let pager = cfg.pager || "auto";
    for (const o of cfg.overrides || []) {
      if (!o || !o.target || !matchesAll(r, o.when)) continue;
      const val = o.value ?? "";
      if (o.target === "folder") s.folder = renderPath(val, v);
      else if (o.target === "name") s.name = render(val, v).trim() || s.name;
      else if (o.target === "name_strip") {
        // Remove whatever the pattern matches, such as a stack member's "(1)". An invalid pattern changes nothing
        // (the editor reports it), and a pattern that would leave nothing keeps the name.
        try { const cut = s.name.replace(new RegExp(val, "gi"), "").trim(); if (cut) s.name = cut; } catch { /* reported by overrideProblem */ }
      }
      else if (o.target === "host") s.host = render(val, v).trim();
      else if (o.target === "port") s.port = render(val, v).trim() || s.port;
      else if (o.target === "username") { s.user = render(val, v).trim(); s.credential = ""; } // an explicit username replaces a saved login
      else if (o.target === "credential") s.credential = val;
      else if (o.target === "pager") pager = val;
    }
    if (!s.host) return { skip: "no primary IP address" };
    const login = s.credential && ctx.creds && ctx.creds.get(s.credential);
    if (login) s.user = login.username;
    else if (ctx.creds) s.credential = ""; // a login deleted from the vault: none, so a login applied by hand is kept
    if (r.kind === "console") { // the tree: the console server is the root, in the folder of its own role
      if (!(cfg.overrides || []).some(o => o && o.target === "folder" && matchesAll(r, o.when))) s.folder = renderPath(cfg.consoleFolder || CONSOLE_FOLDER, v);
    }
    if (r.kind === "console") { // reached through the console server, logging in as user+port03; the name stays apart from the device's own SSH session
      s.name += " (console)";
      s.consolePort = String(r.console_port).padStart(2, "0");
    }
    const [off, on] = pager === "none" ? ["", ""] : ctx.pagerFor(pager === "auto" ? detectPager(r, cfg.defaultPager) : pager);
    s.poff = off;
    s.pon = on;
    s.netbox = { kind: r.kind, id: r.id }; // how a later sync recognizes its own sessions
    return { session: s };
  }

  // The fields a sync owns. Anything else on a session (such as a note) is left alone.
  const MANAGED = ["folder", "name", "host", "port", "user", "key", "credential", "poff", "pon", "consolePort"];
  const MOVED_FIELDS = MANAGED.filter(f => f !== "folder"); // a session the user moved keeps the folder they chose
  const keyOf = x => `${x.kind}:${x.id}`;

  /** What a sync does about the sessions you moved out of the NetBox tree. Moving a NetBox session marks it (netbox.moved = true).
   *    tree   (default on)   keep the NetBox tree updated, and add the devices that are missing from it
   *    moved  (default off)  keep the sessions you moved updated where they are (their folder is never touched)
   *    copy   (default on)   with both on: a moved device also gets a copy in the NetBox tree, so it shows twice
   *  With only `tree`, a device you moved counts as missing from the tree and is added back (your moved session is left alone). */
  const options = cfg => ({ tree: cfg.syncTree !== false, moved: cfg.syncMoved === true, copy: cfg.copyMoved !== false });

  /** Compare what NetBox says with what is saved. Does not change anything. */
  function plan(records, cfg, sessions, ctx) {
    const included = (records || []).filter(r => matchesAll(r, cfg.filters));
    const { tree, moved, copy } = options(cfg);
    const existing = new Map(), pinned = new Map(); // sessions in the NetBox tree, and sessions the user moved out of it, by NetBox id
    sessions.forEach((s, i) => { if (s.netbox) (s.netbox.moved ? pinned : existing).set(keyOf(s.netbox), { s, i }); });
    const out = { add: [], update: [], unchanged: 0, remove: [], skipped: [], excluded: (records || []).length - included.length, noLogin: 0, duplicates: [],
      movedLeft: moved ? 0 : pinned.size }; // moved sessions this sync does not touch, because the option is off
    const seen = new Set(), built = [];
    // a login applied by hand stays when the sync sets none (each copy keeps its own)
    const keep = (s, had) => (had && !s.credential && !s.user ? { ...s, user: had.user || "", credential: had.credential || "", key: had.key || "" } : s);
    for (const r of included) {
      const k = keyOf(r);
      if (seen.has(k)) continue; // NetBox listed it twice (offset paging while NetBox changes): one session, not two
      const b = buildSession(r, cfg, ctx);
      if (b.skip) { out.skipped.push({ rec: r, reason: b.skip }); continue; }
      built.push(b.session);
      seen.add(k);
      const ex = existing.get(k), mv = pinned.get(k);
      const t = keep(b.session, (ex || mv)?.s);
      if (!t.credential && !t.user) out.noLogin++;
      if (tree) {
        if (!ex) { if (!mv || !moved || copy) out.add.push(t); } // new, or moved out of the tree and so missing from it
        else if (MANAGED.some(f => (ex.s[f] ?? "") !== (t[f] ?? ""))) out.update.push({ index: ex.i, before: ex.s, after: t });
        else out.unchanged++;
      }
      if (moved && mv) {
        const after = { ...keep(b.session, mv.s), folder: mv.s.folder, netbox: mv.s.netbox }; // where the user put it, and still marked as moved
        if (MOVED_FIELDS.some(f => (mv.s[f] ?? "") !== (after[f] ?? ""))) out.update.push({ index: mv.i, before: mv.s, after, moved: true });
        else out.unchanged++;
      }
    }
    if (tree) for (const [k, ex] of existing) if (!seen.has(k)) out.remove.push({ index: ex.i, session: ex.s });
    if (moved) for (const [k, mv] of pinned) if (!seen.has(k)) out.remove.push({ index: mv.i, session: mv.s, moved: true });
    // Several sessions with the same name in the same folder is almost always a mistake in a name rule.
    const names = new Map();
    for (const s of built) {
      const key = `${s.folder}\n${s.name}`.toLowerCase(), e = names.get(key);
      if (e) e.count++; else names.set(key, { folder: s.folder, name: s.name, count: 1 });
    }
    out.duplicates = [...names.values()].filter(e => e.count > 1).sort((a, b) => b.count - a.count);
    return out;
  }

  /** The session list after applying a plan. Sessions that are not from NetBox are never touched. */
  function apply(p, sessions, removeStale) {
    for (const u of p.update) {
      Object.assign(sessions[u.index], u.after);
      for (const f of MANAGED) if (u.after[f] === undefined) delete sessions[u.index][f]; // a console port set by hand on a device's session
    }
    const drop = new Set(removeStale ? p.remove.map(r => r.session) : []);
    return [...sessions.filter(s => !drop.has(s)), ...p.add];
  }

  const CONSOLE_FOLDER = "NetBox/{site}/{console_server_role}/{console_server}";
  const defaults = () => ({
    query: "status=active", includeVMs: false, vmQuery: "status=active", filters: [],
    folder: "NetBox/{site}/{role}", consoleFolder: CONSOLE_FOLDER, name: "{device_name}", nameAsHost: false, port: "22", credential: "", user: "", key: "",
    pager: "auto", defaultPager: "None", overrides: [],
    syncTree: true, syncMoved: false, copyMoved: true, // see options()
  });

  // ---- the settings as a file to hand to someone else
  // Left out on the way out and ignored on the way in: the token (it is never in cfg), saved logins and key files,
  // which mean nothing on another computer.
  const SHARE_FORMAT = "ssh-claude-netbox";
  const LOCAL = ["credential", "key"];
  const OVERRIDE_TARGETS = ["folder", "name", "name_strip", "host", "port", "username", "pager"];

  function exportSettings(url, cfg) {
    const settings = {};
    for (const k of Object.keys(defaults())) if (!LOCAL.includes(k)) settings[k] = cfg[k];
    settings.overrides = (cfg.overrides || []).filter(o => o.target !== "credential");
    return { format: SHARE_FORMAT, version: 1, url: String(url || "").replace(/\/\/[^/]*@/, "//"), settings }; // no user:password@ in the address
  }

  /** {url, cfg} from a file anyone may have written, or null if it is not one. `mine` supplies the saved logins and key file. */
  function importSettings(doc, mine, clean) {
    if (!doc || doc.format !== SHARE_FORMAT || !doc.settings || typeof doc.settings !== "object") return null;
    const str = v => clean(["string", "number"].includes(typeof v) ? v : "");
    const list = v => (Array.isArray(v) ? v.filter(x => x && typeof x === "object") : []);
    const conds = v => list(v).map(c => ({ field: str(c.field), op: str(c.op), value: str(c.value) }));
    const cfg = defaults();
    for (const [k, d] of Object.entries(cfg)) {
      const v = doc.settings[k];
      if (LOCAL.includes(k)) cfg[k] = mine[k] ?? d;
      else if (k === "filters") cfg[k] = conds(v);
      else if (k === "overrides") cfg[k] = [
        ...list(v).filter(o => OVERRIDE_TARGETS.includes(o.target)).map(o => ({ target: o.target, value: str(o.value), when: conds(o.when) })),
        ...(mine.overrides || []).filter(o => o.target === "credential"),
      ];
      else if (typeof d === "boolean") cfg[k] = typeof v === "boolean" ? v : d;
      else if (v !== undefined) cfg[k] = str(v);
    }
    return { url: str(doc.url).trim(), cfg };
  }

  const api = { exportSettings, importSettings, FIELDS, OPS, vars, valuesOf, testRow, matchesAll, rowProblem, overrideProblem, overrideWarning, render, renderPath, detectPager, buildSession, plan, apply, defaults, options, MANAGED };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.NetBoxSync = api;
})(typeof window !== "undefined" ? window : globalThis);
