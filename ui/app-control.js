// What an AI may ask the app to do, and the text the user is asked to approve.
// Pure logic with no page dependencies (the page passes in `env`), so the same file runs in the app and in the Node
// tests (scripts/test-app-control.mjs).
//
// plan(action, args, env) validates the request and returns either
//   { kind: "read",   value }                      an answer, nothing changed
//   { kind: "change", title, lines, danger, commit } what the user must approve; commit(env) then does it
//   { kind: "ask",    run }                         the action is itself a box the user answers (no Approve step before it)
// The approval text is built here from the validated request, never copied from what the AI wrote, and the
// AI never sees a secret: sessions hold only a pointer to a saved login, and nothing here can read the vault's secrets.
(function (root) {
  const SSH_FIELDS = ["name", "folder", "host", "port", "user", "key", "poff", "pon"];
  const SERIAL_FIELDS = ["name", "folder", "port", "baud", "data", "parity", "stop", "flow", "poff", "pon"];
  const HL_COLORS = ["red", "green", "yellow", "blue", "magenta", "cyan", "white", "bold"]; // keep in step with COLORS in macros.js
  const SETTING_KEYS = ["shell", "idleLock", "highlights"]; // the only settings an AI may change
  const MAX_PLUGIN_FILE = 200000, MAX_PLUGIN_FILES = 20, PLUGIN_FILE = /^[A-Za-z0-9_.-]+\.(py|json|md|txt|csv)$/;
  const MAX_TEXT = 500, MAX_LIST = 200, MAX_PROMPT = 100000, MAX_PROPOSAL = 20000;
  const fail = msg => { throw new Error(msg); };
  const isSerial = s => s.type === "serial";
  const where = s => (isSerial(s) ? `${s.port} ${s.baud || 9600} baud` : `${s.user}@${s.host}:${s.port || 22}`);
  const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;

  /** A text value from the AI: a string (or number) of sane length with no control characters. */
  function text(v, what, { required = false } = {}) {
    if (v == null || v === "") { if (required) fail(`${what} is required.`); return ""; }
    if (typeof v !== "string" && typeof v !== "number") fail(`${what} must be text.`);
    const s = String(v).trim();
    if (s.length > MAX_TEXT) fail(`${what} is too long.`);
    if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029\p{Cf}]/u.test(s)) fail(`${what} may not contain control characters.`); // nor invisible or bidi ones: the prompt could not show them
    return s;
  }

  const text_ = (v, what) => text(v, what); // `text` is shadowed by a local in plan()
  const plugName = v => { const n = text(v, "plugin", { required: true }); if (!/^[A-Za-z0-9_-]{1,64}$/.test(n)) fail("A plugin name uses only letters, digits, _ and -."); return n; };

  /** The one saved session called `name` (optionally narrowed by `folder`). */
  function find(sessions, args) {
    const name = text(args.name, "name", { required: true }).toLowerCase();
    const folder = args.folder == null ? null : text(args.folder, "folder").toLowerCase();
    const hits = sessions.filter(s => String(s.name || "").toLowerCase() === name && (folder === null || String(s.folder || "").toLowerCase() === folder));
    if (!hits.length) fail(`No saved session is named ${JSON.stringify(args.name)}. Use the sessions action to see them.`);
    if (hits.length > 1) fail(`${hits.length} saved sessions are named ${JSON.stringify(args.name)}. Add "folder" to say which one.`);
    return hits[0];
  }

  /** Check the fields of a session. Only known fields are kept, as text. */
  function clean(fields, serial) {
    const allowed = serial ? SERIAL_FIELDS : SSH_FIELDS, out = {};
    for (const [k, v] of Object.entries(fields || {})) {
      if (!allowed.includes(k)) fail(`${JSON.stringify(k)} cannot be set on ${serial ? "a serial console" : "an SSH session"}. It can be: ${allowed.join(", ")}.`);
      out[k] = text(v, k);
    }
    if (out.port !== undefined && !serial && !/^\d{1,5}$/.test(out.port)) fail("port must be a number such as 22.");
    if (out.baud !== undefined && !/^\d+$/.test(out.baud)) fail("baud must be a number such as 9600.");
    if (out.data !== undefined && !["5", "6", "7", "8"].includes(out.data)) fail("data must be 5, 6, 7 or 8.");
    if (out.parity !== undefined && !["none", "even", "odd"].includes(out.parity)) fail("parity must be none, even or odd.");
    if (out.stop !== undefined && !["1", "2"].includes(out.stop)) fail("stop must be 1 or 2.");
    if (out.flow !== undefined && !["none", "hardware", "software"].includes(out.flow)) fail("flow must be none, hardware or software.");
    return out;
  }

  const brief = s => ({ name: s.name, folder: s.folder || "", type: isSerial(s) ? "serial" : "ssh", where: where(s), savedLogin: !!s.credential, fromNetBox: !!s.netbox });

  async function plan(action, args, env) {
    args = args && typeof args === "object" && !Array.isArray(args) ? args : {};
    const sessions = env.sessions();
    switch (action) {
      case "status": return { kind: "read", value: {
        openSessions: env.open().map(o => ({ name: o.name, where: o.where, connected: !o.closed })),
        savedSessions: sessions.length, policy: env.policy(), vaultUnlocked: env.vaultUnlocked(), settings: env.settings(),
      } };

      case "sessions": {
        const folder = args.folder == null ? "" : text(args.folder, "folder").toLowerCase();
        const q = args.text == null ? "" : text(args.text, "text").toLowerCase();
        const hits = sessions.filter(s => (!folder || String(s.folder || "").toLowerCase() === folder || String(s.folder || "").toLowerCase().startsWith(folder + "/"))
          && (!q || `${s.folder} ${s.name} ${s.host} ${s.port}`.toLowerCase().includes(q)));
        return { kind: "read", value: { total: hits.length, shown: Math.min(hits.length, MAX_LIST), sessions: hits.slice(0, MAX_LIST).map(brief) } };
      }

      case "open": {
        const s = find(sessions, args), shown = where(s), cred = s.credential, key = s.key;
        return { kind: "change", title: "Open a session", lines: [`Connect to ${s.name}`, shown + (s.credential ? " using its saved login" : "")],
          commit: async e => { // an edit approved while this waited in the queue must not send the saved login to a host the prompt did not show
            if (!e.sessions().includes(s) || where(s) !== shown || s.credential !== cred || s.key !== key) fail("That session was changed or deleted while waiting. Ask again.");
            return e.openSession(s);
          } };
      }

      case "close": {
        const name = text(args.name, "name", { required: true }).toLowerCase();
        const hits = env.open().filter(o => String(o.name).toLowerCase() === name);
        if (!hits.length) fail(`No session named ${JSON.stringify(args.name)} is open.`);
        if (hits.length > 1) fail(`More than one open session is named ${JSON.stringify(args.name)}.`);
        return { kind: "change", title: "Close an open session", lines: [`Disconnect ${hits[0].name}`, hits[0].where], commit: async e => { e.closeTab(hits[0].id); return `Closed ${hits[0].name}.`; } };
      }

      case "add": {
        const serial = args.type === "serial";
        if (args.type != null && !["ssh", "serial"].includes(args.type)) fail('type must be "ssh" or "serial".');
        const { type, credential, ...rest } = args;
        if (credential) fail("A new session cannot name a saved login. Add it, then use apply_login.");
        const f = clean(rest, serial);
        if (serial ? !f.port : !f.host || !f.user) fail(serial ? "A serial console needs a port." : "A new SSH session needs host and user.");
        const s = serial
          ? { type: "serial", folder: "", name: f.port, baud: "9600", data: "8", parity: "none", stop: "1", flow: "none", poff: "", pon: "", ...f }
          : { folder: "", name: f.host, port: "22", key: "", credential: "", poff: "", pon: "", ...f };
        if (sessions.some(o => String(o.name).toLowerCase() === s.name.toLowerCase() && (o.folder || "") === s.folder)) fail(`A session named ${JSON.stringify(s.name)} already exists in that folder.`);
        return { kind: "change", title: "Add a saved session", lines: [`${s.folder ? s.folder + " › " : ""}${s.name}`, where(s)], commit: async e => { e.sessions().push(s); e.changed(); return `Added ${s.name}.`; } };
      }

      case "edit": {
        const s = find(sessions, args);
        const set = clean(args.set, isSerial(s));
        const keys = Object.keys(set).filter(k => String(s[k] ?? "") !== set[k]);
        if (!keys.length) fail("Nothing would change.");
        const lines = keys.map(k => `${k}: ${s[k] || "(empty)"} → ${set[k] || "(empty)"}`);
        if (s.netbox) lines.push("This session is managed by the NetBox sync, which can overwrite these fields at its next sync.");
        const name = s.name, old = keys.map(k => String(s[k] ?? ""));
        return { kind: "change", title: `Edit ${s.name}`, lines, commit: async e => { // the name and old values shown must still be true
          if (!e.sessions().includes(s) || s.name !== name || keys.some((k, i) => String(s[k] ?? "") !== old[i])) fail("That session was changed or deleted while waiting.");
          Object.assign(s, Object.fromEntries(keys.map(k => [k, set[k]]))); e.changed(); return `Updated ${s.name}.`;
        } };
      }

      case "delete": {
        const s = find(sessions, args), shown = `${s.folder ? s.folder + " › " : ""}${s.name}`, at = where(s);
        return { kind: "change", title: "Delete a saved session", danger: true, lines: [shown, at], commit: async e => {
          const i = e.sessions().indexOf(s);
          if (i < 0) fail("That session was already deleted.");
          if (`${s.folder ? s.folder + " › " : ""}${s.name}` !== shown || where(s) !== at) fail("That session was changed while waiting. Ask again.");
          e.sessions().splice(i, 1); e.changed(); return `Deleted ${s.name}.`;
        } };
      }

      case "apply_login": {
        const creds = await env.logins(); // fails with a clear message when the vault is locked
        const nm = text(args.credential, "credential", { required: true }).toLowerCase();
        const cred = nm === "none" ? { id: "", name: "none", username: "" } : creds.find(c => String(c.name).toLowerCase() === nm);
        if (!cred) fail(`No saved login is named ${JSON.stringify(args.credential)}. Saved logins: ${creds.map(c => c.name).join(", ") || "(none)"}.`);
        const sc = text(args.scope, "scope"), i = sc.indexOf(":");
        const kind = i < 0 ? sc : sc.slice(0, i), value = i < 0 ? "" : sc.slice(i + 1);
        if (!["all", "netbox", "folder", "text"].includes(kind)) fail('scope must be "all", "netbox", "folder:<path>" or "text:<match>".');
        if ((kind === "folder" || kind === "text") && !value.trim()) fail(`scope "${kind}" needs a value after the colon.`);
        const o = { credId: cred.id, scope: { kind, value }, replace: !!args.replace, clearKey: !!args.clear_key };
        const p = env.tools.planLogin(sessions, o);
        if (!p.change.length) fail("Nothing would change with these choices.");
        const lines = [cred.id ? `Use the saved login “${cred.name}” (${cred.username}) on ${plural(p.change.length, "session")}` : `Remove the saved login from ${plural(p.change.length, "session")}`,
          `Scope: ${sc}`];
        if (p.kept) lines.push(`${plural(p.kept, "session")} using a different login ${p.kept === 1 ? "is" : "are"} kept.`);
        if (p.netbox) lines.push(`${p.netbox} are managed by the NetBox sync, which can set their login back.`);
        return { kind: "change", title: "Apply a saved login to many sessions", lines, commit: async e => {
          const p2 = env.tools.planLogin(e.sessions(), o); // recheck: sessions may have changed while the user decided
          if (p2.change.length !== p.change.length) fail("The sessions changed while waiting, so this would now change a different number of them. Nothing was changed; ask again.");
          e.snapshot("login", p2.change.length);
          env.tools.applyLogin(e.sessions(), p2, o, cred.username);
          e.changed();
          return `Applied to ${plural(p2.change.length, "session")}. The user can undo this from Vault → Apply a login to sessions.`;
        } };
      }

      case "netbox_preview": case "netbox_sync": {
        const r = await env.netbox(); // fetch, plan; fails with a clear message when the vault is locked or NetBox is not set up
        const p = r.plan, remove = !!args.remove;
        const names = (arr, f) => arr.slice(0, 10).map(f);
        if (action === "netbox_preview") return { kind: "read", value: {
          toAdd: p.add.length, toUpdate: p.update.length, unchanged: p.unchanged, noLongerMatch: p.remove.length, skipped: p.skipped.length, filteredOut: p.excluded,
          sharedNames: p.duplicates.length, examples: { add: names(p.add, s => `${s.folder} › ${s.name}`), update: names(p.update, u => u.after.name), noLongerMatch: names(p.remove, x => x.session.name) } } };
        if (p.duplicates.length) fail("Several sessions would end up with the same name, which usually means a name rule is wrong. The user needs to review this in File → Sync with NetBox.");
        const n = p.add.length + p.update.length + (remove ? p.remove.length : 0);
        if (!n) fail("Nothing would change.");
        const lines = [`Add ${p.add.length}, update ${p.update.length}${remove ? `, remove ${p.remove.length}` : ""}`];
        if (!remove && p.remove.length) lines.push(`${plural(p.remove.length, "session")} that no longer match will be kept.`);
        lines.push("Only sessions that came from NetBox are changed. The user can undo this from File → Sync with NetBox.");
        return { kind: "change", title: "Sync sessions from NetBox", danger: remove && p.remove.length > 0, lines, commit: async e => {
          const p2 = (await e.netbox(false)).plan; // re-plan on the sessions as they are now, from the records already fetched
          if (p2.duplicates.length) fail("Several sessions would now share a name, so nothing was changed.");
          if (p2.add.length !== p.add.length || p2.update.length !== p.update.length || (remove && p2.remove.length !== p.remove.length))
            fail("The sessions changed while waiting, so the sync would now differ from what was approved. Nothing was changed; ask again.");
          e.snapshot("netbox", p2.add.length + p2.update.length + (remove ? p2.remove.length : 0));
          e.setSessions(env.netboxApply(p2, e.sessions(), remove)); e.changed();
          return `NetBox sync: added ${p2.add.length}, updated ${p2.update.length}${remove ? `, removed ${p2.remove.length}` : ""}.`;
        } };
      }

      case "propose_commands": {
        const list = Array.isArray(args.commands) ? args.commands : [args.commands];
        if (!list.length || list.some(c => typeof c !== "string")) fail("commands must be text, or a list of lines of text.");
        const text = list.join("\n").replace(/\r\n?/g, "\n");
        if (!text.trim()) fail("commands is empty.");
        if (text.length > MAX_PROPOSAL) fail("That is too much text for one box (limit " + MAX_PROPOSAL + " characters).");
        // the box cannot show these, and Copy hands them on with no policy check
        if (/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u2028\u2029\p{Cf}]/u.test(text)) fail("commands may not contain control or invisible characters (a tab and line breaks are fine).");
        const tabs = env.open();
        let target = { id: null, name: "" };
        if (args.session != null && args.session !== "") {
          const want = text_(args.session, "session").toLowerCase(), t = tabs.find(o => String(o.name).toLowerCase() === want);
          if (!t) fail(`No session named ${JSON.stringify(args.session)} is open. Open sessions: ${tabs.map(o => o.name).join(", ") || "(none)"}.`);
          target = t;
        } else if (env.activeTab()) target = env.activeTab();
        const title = args.title == null ? "" : text_(args.title, "title");
        // "ask": the box itself is the approval, so there is no Approve/Deny step before it
        return { kind: "ask", run: async e => e.propose(target, text, title) };
      }

      case "plugin_list": return { kind: "read", value: await env.plugins() };

      case "plugin_run": {
        const name = text(args.plugin, "plugin", { required: true });
        const pargs = {};
        for (const [k, v] of Object.entries(args.args && typeof args.args === "object" ? args.args : {})) pargs[k] = text(v, "args." + k);
        let tab = null;
        if (args.session != null && args.session !== "") {
          const want = text_(args.session, "session").toLowerCase();
          tab = env.open().find(o => String(o.name).toLowerCase() === want);
          if (!tab) fail(`No session named ${JSON.stringify(args.session)} is open.`);
        } else tab = env.activeTab();
        const r = await env.runPlugin(name, pargs, tab);
        const done = x => ({ session: tab ? tab.name : "", commands: x.commands.split("\n"), notes: x.notes,
          next: "These went to you, not to the user. Review them, then call propose_commands with the commands (and this session) so the user can edit and send them." });
        if (!r.ask) return { kind: "read", value: done(r) };
        // the plugin needs the user to fill in a form: it appears on the user's screen, and what they type in password fields never comes back to you
        return { kind: "ask", run: async e => {
          let res = r, answers = r.answers || {}, args = r.args || pargs;
          for (let i = 0; i < 8 && res.ask; i++) {
            const got = await e.askForm(res.ask);
            if (!got) throw new Error("The user closed the form, so the plugin did not run.");
            answers = { ...answers, ...got.values };
            res = await e.runPlugin(name, args, tab, { answers, secrets: got.secrets });
            args = res.args || args; answers = res.answers || answers;
          }
          if (res.ask) throw new Error("The plugin kept asking for information.");
          return done(res);
        } };
      }

      case "plugin_read": {
        const name = plugName(args.plugin);
        return { kind: "read", value: await env.readPlugin(name) };
      }

      case "plugin_save": {
        const name = plugName(args.plugin);
        const given = args.files && typeof args.files === "object" && !Array.isArray(args.files) ? args.files : fail('files is required: {"plugin.json": {...}, "main.py": "..."}.');
        const entries = Object.entries(given);
        if (!entries.length || entries.length > MAX_PLUGIN_FILES) fail(`A plugin has 1 to ${MAX_PLUGIN_FILES} files.`);
        const files = {};
        for (const [f, body] of entries) {
          if (!PLUGIN_FILE.test(f) || f.length > 64 || f.startsWith(".")) fail(`${JSON.stringify(f)} is not allowed: a plain file name ending in .py, .json, .md, .txt or .csv.`);
          const t = f === "plugin.json" && body && typeof body === "object" ? JSON.stringify(body, null, 2) : body;
          if (typeof t !== "string") fail(`${f} must be text.`);
          if (t.length > MAX_PLUGIN_FILE) fail(`${f} is too long (limit ${MAX_PLUGIN_FILE} characters).`);
          if (/\u0000/.test(t)) fail(`${f} may not contain NUL characters.`);
          // bidi and invisible characters make the code the user reads differ from the code that runs
          if (/[\u2028\u2029\p{Cf}]/u.test(t)) fail(`${f} may not contain invisible or text-direction characters.`);
          files[f] = t;
        }
        if (!("plugin.json" in files)) fail("plugin.json is required.");
        let manifest;
        try { manifest = JSON.parse(files["plugin.json"]); } catch (e) { fail("plugin.json is not valid JSON."); }
        if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) fail("plugin.json must be a JSON object.");
        if (/[\u2028\u2029\p{Cf}]/u.test(JSON.stringify(manifest))) fail("plugin.json may not contain invisible or text-direction characters, written out or as \\u escapes."); // its title and description are shown above
        if ([manifest.title, manifest.description].some(v => /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(String(v ?? "")))) fail("plugin.json's title and description may not contain control characters."); // JSON.stringify escapes these, so the check above misses them
        const have = await env.plugins();
        const twin = have.find(p => p.name !== name && p.name.toLowerCase() === name.toLowerCase());
        if (twin) fail(`There is already a plugin named ${twin.name}; on Windows and macOS that is the same folder. Use that exact name to replace it.`);
        const exists = have.some(p => p.name === name);
        const script = manifest.script || "main.py";
        if (!(script in files) && !exists) fail(`plugin.json names the script ${script}, but it is not among the files.`);
        const reads = Array.isArray(manifest.data) ? manifest.data.map(d => `${(d && d.source) || "?"} ${(d && (d.path || (d.lookup && d.lookup + " lookup"))) || ""}`.trim()) : [];
        const lines = [
          `${exists ? "Replace" : "Add"} the plugin “${name}”${manifest.title ? `: ${manifest.title}` : ""}`,
          manifest.description ? String(manifest.description).slice(0, 300) : "(no description)",
          reads.length ? `Reads data: ${reads.join("; ")}` : "Reads no outside data.",
          "It is a Python program that runs on this computer with your permissions whenever the plugin is run. Read the code below before you approve.",
          ...(exists ? ["This replaces the existing plugin; the old files are kept as .bak copies."] : []),
        ];
        const code = Object.entries(files).map(([n, text]) => ({ name: n, text }));
        return { kind: "change", title: exists ? "Replace a plugin" : "Add a plugin", lines, code, danger: exists, commit: async e => e.savePlugin(name, files) };
      }

      case "vault_layout": {
        const allowed = env.vaultPaths();
        if (!allowed.length) fail("The user has not allowed any Vault paths for plugins yet (Vault → HashiCorp Vault → Allowed paths).");
        const inside = (p, a) => p === a || p.startsWith(a + "/");
        const want = args.path == null || args.path === "" ? allowed : [text_(args.path, "path").replace(/^\/+|\/+$/g, "")];
        for (const p of want) if (!allowed.some(a => inside(p, a))) fail(`${JSON.stringify(p)} is not one of the paths the user allowed for plugins: ${allowed.join(", ")}.`);
        // the user decides whether the AI may see the layout: it is a change-style prompt, nothing is read before they approve
        return { kind: "change", title: "Show the AI the layout of your Vault secrets", lines: [`Paths: ${want.join(", ")}`,
          "Only field names and types are shown, for example users[0].username: <string>. No values and no passwords."],
          commit: async e => JSON.stringify(await e.vaultLayout(want), null, 2) };
      }

      case "plugin_delete": {
        const name = plugName(args.plugin);
        if (!(await env.plugins()).some(p => p.name === name)) fail(`No plugin named ${JSON.stringify(name)}.`);
        return { kind: "change", title: "Delete a plugin", danger: true, lines: [`Delete the plugin “${name}” and all of its files`], commit: async e => e.deletePlugin(name) };
      }

      // The AI may read the policy it is held to (to avoid asking for what would be refused). There is no action to change it: only the user can.
      case "policy_get": return { kind: "read", value: await env.policyGet() };

      case "settings_get": return { kind: "read", value: env.settings() };

      case "prompt_get": { const p = await env.prompt(); return { kind: "read", value: { path: p.path, lines: p.text.split("\n").length, text: p.text } }; }

      case "prompt_set": {
        if (typeof args.text !== "string") fail("text is required: the complete new instructions.");
        if (args.text.length > MAX_PROMPT) fail("The instructions are too long (limit " + MAX_PROMPT + " characters).");
        if (!args.text.trim()) fail("The new instructions are empty. Send the complete text.");
        const old = await env.prompt();
        if (old.text === args.text) fail("Nothing would change.");
        const was = old.text.split("\n"), now = args.text.split("\n");
        const gone = was.filter(l => l.trim() && !now.includes(l)), added = now.filter(l => l.trim() && !was.includes(l));
        const clip = l => (l.length > 140 ? l.slice(0, 140) + "…" : l);
        const lines = [`Replace the text of ${old.path}`, `${was.length} lines → ${now.length} lines: ${added.length} new, ${gone.length} removed`];
        for (const l of added.slice(0, 8)) lines.push("+ " + clip(l));
        if (added.length > 8) lines.push(`+ …and ${added.length - 8} more new lines`);
        for (const l of gone.slice(0, 8)) lines.push("− " + clip(l));
        if (gone.length > 8) lines.push(`− …and ${gone.length - 8} more removed lines`);
        lines.push("The old text is kept as a .bak file. It takes effect the next time Claude is started.");
        // the whole new text is shown as well: the summary above skips reordered and repeated lines
        return { kind: "change", title: "Change Claude's instructions", lines, code: [{ name: "The new instructions, in full", text: args.text }], commit: async e => {
          if ((await e.prompt()).text !== old.text) fail("The instructions were changed while waiting, so the change shown is out of date. Nothing was changed; ask again.");
          await e.setPrompt(args.text); return "Instructions updated. The old text was kept as a .bak file.";
        } };
      }

      case "settings_set": {
        const keys = Object.keys(args);
        if (!keys.length) fail(`Give a setting to change: ${SETTING_KEYS.join(", ")}.`);
        const bad = keys.filter(k => !SETTING_KEYS.includes(k));
        if (bad.length) fail(`${bad.map(k => JSON.stringify(k)).join(", ")} cannot be changed. The settings that can be: ${SETTING_KEYS.join(", ")}.`);
        const next = {}, now = env.settings(), lines = [];
        if ("shell" in args) {
          const v = text(args.shell, "shell");
          if (v && !env.shells().includes(v)) fail(`shell must be empty (the system default) or one of the installed shells: ${env.shells().join(", ") || "(none found)"}.`); // never an arbitrary program
          next.shell = v; lines.push(`Terminal shell: ${now.shell || "system default"} → ${v || "system default"}`);
        }
        if ("idleLock" in args) {
          const v = Number(args.idleLock);
          if (!Number.isInteger(v) || v < 1 || v > 240) fail("idleLock is minutes, a whole number from 1 to 240.");
          next.idleLock = v; lines.push(`Vault auto-lock: ${now.idleLock} → ${v} minutes`);
        }
        if ("highlights" in args) {
          const v = args.highlights;
          if (v === null) { next.highlights = null; lines.push("Keyword colors: back to the defaults"); }
          else {
            if (!Array.isArray(v) || v.length > 50) fail("highlights is a list of up to 50 {color, re} rules, or null for the defaults.");
            for (const r of v) {
              if (!r || !HL_COLORS.includes(r.color)) fail(`Each highlights rule needs a color: ${HL_COLORS.join(", ")}.`);
              if (typeof r.re !== "string" || !r.re || r.re.length > 500) fail("Each highlights rule needs re: a regular expression of 1 to 500 characters.");
              if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029\p{Cf}]/u.test(r.re)) fail("A highlights re may not contain control or invisible characters (write them as escapes such as \\x1b)."); // the prompt could not show them
              let empty; try { empty = new RegExp(r.re, "i").test(""); } catch { fail(`${JSON.stringify(r.re)} is not a valid regular expression.`); }
              if (empty || /\\[1-9k]/.test(r.re)) fail(`${JSON.stringify(r.re)} can match nothing or uses a backreference, which keyword colors do not support.`);
            }
            next.highlights = v.map(r => ({ color: r.color, re: r.re }));
            lines.push(`Keyword colors: ${(now.highlights || []).length} → ${v.length} rules`, ...v.map(r => `  ${r.color}: ${r.re}`));
          }
        }
        return { kind: "change", title: "Change app settings", lines, commit: async e => { e.setSettings(next); return "Settings updated."; } };
      }
    }
    fail(`Unknown app action ${JSON.stringify(action)}.`);
  }

  const api = { plan, SETTING_KEYS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.AppControl = api;
})(typeof window !== "undefined" ? window : globalThis);
