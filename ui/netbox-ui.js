// NetBox sync window, and sessions in and out of files.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= NetBox =================
  // The connection (address and token) lives in the vault. The sync rules are not secret and live in config.json.
  // Fetching happens in the backend; filtering, templating and comparing with saved sessions happen here
  // (ui/netbox-sync.js), so editing a rule updates the preview at once without asking NetBox again.
  const NB = window.NetBoxSync;
  const nbCfg = () => (settings.netbox = Object.assign(NB.defaults(), settings.netbox || {}));
  let nbRecords = null; // the last fetch, kept so reopening the window still shows the preview
  let nbUndo = load("nbUndo", null); // your sessions as they were before the last sync { at, changes, before }
  const nbSave = (() => { let t; return () => { clearTimeout(t); t = setTimeout(saveConfig, 400); }; })();

  /** Editor for a list of conditions [{field, op, value}]. Every condition must hold. */
  function conditionRows(rows, changed) {
    const box = h("div", {});
    const draw = () => {
      box.textContent = "";
      rows.forEach((row, i) => {
        const field = h("select", {}, ...NB.FIELDS.map(([v, l]) => h("option", { value: v }, l)));
        const op = h("select", {}, ...NB.OPS.map(([v, l]) => h("option", { value: v }, l)));
        const value = h("input", { type: "text", placeholder: "value (separate several with commas)" });
        const problem = h("span", { class: "hint err" });
        field.value = row.field || "site"; op.value = row.op || "is"; value.value = row.value || "";
        const sync = () => {
          Object.assign(row, { field: field.value, op: op.value, value: value.value });
          value.hidden = op.value === "empty" || op.value === "not_empty";
          problem.textContent = NB.rowProblem(row);
          changed();
        };
        field.onchange = op.onchange = sync;
        value.oninput = sync;
        Object.assign(row, { field: field.value, op: op.value });
        value.hidden = op.value === "empty" || op.value === "not_empty";
        problem.textContent = NB.rowProblem(row);
        box.append(h("div", { class: "cond" }, field, op, value, btn("x", "Remove this condition", () => { rows.splice(i, 1); draw(); changed(); })), problem);
      });
    };
    draw();
    return h("div", {}, box,
      h("button", { class: "btn", type: "button", onclick: () => { rows.push({ field: "site", op: "is", value: "" }); draw(); changed(); } }, "Add condition"));
  }

  async function netboxWindow(startTab = "connection", note = "") {
    if (!(await unlockVault())) return;
    const cfg = nbCfg();
    let conn, creds;
    try { [conn, creds] = await Promise.all([invoke("vault_netbox_get"), invoke("vault_list")]); } catch (e) { toast(String(e), "error"); return; }
    const ctx = { creds: new Map(creds.map(c => [c.id, c])), pagerFor: n => { const p = PRESETS.find(x => x[0] === n); return p ? [p[1], p[2]] : ["", ""]; } };
    const panels = {};
    // a rule change or a new fetch changes what "remove" and "apply anyway" refer to, so they must be ticked again
    const untick = () => { removeBox.checked = ackBox.checked = false; };
    const changed = () => { nbSave(); untick(); preview(); };
    const bind = (el, key) => { el.value = cfg[key] ?? ""; el.addEventListener("input", () => { cfg[key] = el.value; changed(); }); return el; };
    const text = (key, placeholder = "") => bind(h("input", { type: "text", placeholder }), key);
    const choose = (key, options) => { const s = h("select", {}, ...options.map(([v, l]) => h("option", { value: v }, l))); return bind(s, key); };
    const presetOptions = PRESETS.filter(p => p[0] !== "None").map(p => [p[0], p[0]]);

    // ---- Connection
    const url = h("input", { type: "text", value: conn.url, placeholder: "https://netbox.example.com" });
    const token = h("input", { type: "password", autocomplete: "off", placeholder: conn.hasToken ? "Saved. Type to replace it." : "Paste an API token" });
    const connMsg = h("span", { class: "hint" });
    const say = (msg, bad) => { connMsg.className = "hint" + (bad ? " err" : ""); connMsg.textContent = msg; };
    const connDirty = () => url.value.trim().replace(/\/+$/, "") !== conn.url || token.value !== "";
    async function saveConn() {
      try {
        await invoke("vault_netbox_set", { url: url.value, token: token.value || null });
        conn = await invoke("vault_netbox_get");
        url.value = conn.url; token.value = ""; token.placeholder = conn.hasToken ? "Saved. Type to replace it." : "Paste an API token";
        return true;
      } catch (e) { say(String(e), true); return false; }
    }
    const saveBtn = h("button", { class: "btn", type: "button", onclick: async () => { if (await saveConn()) say("Saved."); } }, "Save");
    const testBtn = h("button", { class: "btn primary", type: "button" }, "Test connection");
    testBtn.onclick = async () => {
      if (connDirty() && !(await saveConn())) return;
      say("Contacting NetBox...");
      try { say(`Connected. NetBox ${await invoke("netbox_test")}.`); } catch (e) { say(String(e), true); }
    };
    // ---- settings in and out of a file, to share them
    let closeWindow;
    const exportBtn = h("button", { class: "btn", type: "button", onclick: async () => {
      try { if (await invoke("export_netbox", { doc: NB.exportSettings(conn.url, cfg) })) say("Exported. The API token, saved logins and private key path are not in the file."); }
      catch (e) { say(String(e), true); }
    } }, "Export settings...");
    const importBtn = h("button", { class: "btn", type: "button" }, "Import settings...");
    importBtn.onclick = async () => {
      if (!importBtn.dataset.arm) { // two clicks: it replaces your rules
        importBtn.dataset.arm = "1"; importBtn.textContent = "Click again to replace your sync rules";
        setTimeout(() => { delete importBtn.dataset.arm; importBtn.textContent = "Import settings..."; }, 6000);
        return;
      }
      delete importBtn.dataset.arm; importBtn.textContent = "Import settings...";
      let got;
      try {
        const doc = await invoke("import_sessions"); // a plain JSON file picker
        if (doc == null) return; // cancelled
        got = NB.importSettings(doc, cfg, ST.plain);
      } catch (e) { say(String(e), true); return; }
      if (!got) { say("That file is not an exported NetBox setup.", true); return; }
      settings.netbox = got.cfg; saveConfig(); nbRecords = null;
      // The file's address is only filled in when you have no token saved: otherwise your token could be sent to it.
      const fill = got.url && !conn.hasToken;
      const msg = fill ? "Imported. Paste your own API token, check the address, then press Save. Check the Sync preview before applying."
        : got.url && got.url !== conn.url ? `Imported. Your NetBox address was kept; the file's is ${got.url}. Check the Sync preview before applying.` : "Imported. Check the Sync preview before applying.";
      closeWindow(); // reopen, so every field shows the new rules
      netboxWindow("connection", { msg, url: fill ? got.url : "" });
    };
    if (note) { say(note.msg); if (note.url) url.value = note.url; }

    panels.connection = h("div", { class: "form" },
      h("p", {}, "Stored encrypted in the vault, so it travels with your other logins and works on an isolated network. The sync only reads from NetBox."),
      field("NetBox address", url, "The base address, such as https://netbox.example.com. An http:// address sends the token unencrypted. Leave empty to remove the connection.", true),
      field("API token", token, "A read-only token is enough. It is never shown again after saving.", true),
      h("div", { class: "wide pwrow" }, saveBtn, testBtn), h("div", { class: "wide" }, connMsg),
      ...(WEB ? [] : [h("div", { class: "sep" }), h("div", { class: "wide pwrow" }, exportBtn, importBtn)])); // the file dialogs open on the host computer

    // ---- What to sync
    const vmBox = h("input", { type: "checkbox" });
    vmBox.checked = !!cfg.includeVMs;
    const vmQuery = text("vmQuery", "status=active");
    const vmField = field("Virtual machine query", vmQuery, "The same idea for virtual machines. Device filters do not apply to them, because NetBox rejects filters a type does not have.", true);
    vmBox.onchange = () => { cfg.includeVMs = vmBox.checked; vmField.hidden = !vmBox.checked; changed(); };
    vmField.hidden = !vmBox.checked;
    panels.filters = h("div", { class: "form" },
      field("NetBox query", text("query", "status=active&site_group=hospitals"),
        "Filters NetBox applies before sending anything, written as API parameters. This is the fastest way to narrow a large inventory. Leave empty for every device.", true),
      h("label", { class: "check wide" }, vmBox, h("span", {}, "Also include virtual machines")), vmField,
      h("div", { class: "sep" }),
      h("p", {}, h("b", {}, "Then keep only items where all of these are true")),
      h("div", { class: "wide" }, conditionRows(cfg.filters, changed)));

    // ---- How it appears
    const loginSel = choose("credential", [["", "None"], ...creds.map(c => [c.id, `${c.name} (${c.username})`])]);
    const nameHost = h("input", { type: "checkbox" });
    nameHost.checked = !!cfg.nameAsHost;
    nameHost.onchange = () => { cfg.nameAsHost = nameHost.checked; changed(); };
    panels.sessions = h("div", { class: "form" },
      field("Folder", text("folder", "NetBox/{site}/{role}"),
        "Where the session appears in the sidebar. A / starts a new level; a level that comes out empty is dropped. Available: {site} {role} {tenant} {region} {site_group} {device_name} {device_type} {manufacturer} {platform} {location} {rack} {status} {ip}, and {cf_name} for a custom field.", true),
      field("Session name", text("name", "{device_name}"), "", true),
      h("label", { class: "check wide" }, nameHost, h("span", {}, "If a device has no primary IP address, connect using its name instead of skipping it")),
      field("SSH port", text("port", "22")), field("Username", text("user"), "Used when no saved login is chosen."),
      field("Saved login", loginSel, "The username and password come from the vault. Every synced session uses it unless an override says otherwise.", true),
      field("Private key file", text("key"), "Optional. Leave empty to use the saved login's password.", true),
      h("div", { class: "sep" }),
      field("Pager", choose("pager", [["auto", "Detect from the device's platform"], ["none", "Do not manage"], ...presetOptions]), "Which commands turn the pager off around AI and command-line commands.", true),
      field("When the platform is unknown", choose("defaultPager", [["None", "Do not manage"], ...presetOptions]), "", true));
    if (!creds.length) panels.sessions.prepend(h("p", {}, "You have no saved logins yet. Add one under Vault → Saved logins, then choose it here, so synced sessions know how to sign in."));

    // ---- Overrides
    const ovBox = h("div", {});
    const TARGETS = [["folder", "Folder"], ["name", "Name (set to text)"], ["name_strip", "Name (remove matching text)"], ["host", "Address"], ["port", "Port"],
                     ["username", "Username"], ["credential", "Saved login"], ["pager", "Pager"]];
    const drawOverrides = () => {
      ovBox.textContent = "";
      cfg.overrides.forEach((o, i) => {
        const target = h("select", {}, ...TARGETS.map(([v, l]) => h("option", { value: v }, l)));
        target.value = o.target || "folder";
        let value;
        if (target.value === "credential") value = h("select", {}, h("option", { value: "" }, "None"), ...creds.map(c => h("option", { value: c.id }, `${c.name} (${c.username})`)));
        else if (target.value === "pager") value = h("select", {}, h("option", { value: "none" }, "Do not manage"), ...presetOptions.map(([v, l]) => h("option", { value: v }, l)));
        else if (target.value === "name_strip") value = h("input", { type: "text", placeholder: "\\s*\\(\\d+\\)$" });
        else value = h("input", { type: "text", placeholder: "text, with {placeholders}" });
        value.value = o.value ?? "";
        o.target = target.value; o.value = value.value; o.when ??= [];
        const strip = target.value === "name_strip";
        const problem = h("span", { class: "hint err" }), warning = h("span", { class: "hint warnc" });
        const recheck = () => { problem.textContent = NB.overrideProblem(o); warning.textContent = NB.overrideWarning(o); };
        recheck();
        // Switching between two text-valued kinds (say Name and Name remove-matching) keeps what was typed; a different kind of value cannot.
        const family = t => (t === "credential" || t === "pager" ? t : "text"), was = o.target;
        target.onchange = () => { if (family(target.value) !== family(was)) o.value = ""; o.target = target.value; drawOverrides(); changed(); };
        value.addEventListener("input", () => { o.value = value.value; recheck(); changed(); });
        ovBox.append(h("div", { class: "override" },
          h("div", { class: "cond head" }, h("span", {}, "Set the"), target, h("span", {}, strip ? "using" : "to"), value, btn("x", "Remove this override", () => { cfg.overrides.splice(i, 1); drawOverrides(); changed(); })),
          strip ? h("p", { class: "hint" }, "A regular expression. Whatever it matches is removed from the name. To drop a stack member's trailing (1) or (2), use: \\s*\\(\\d+\\)$") : null,
          problem, warning,
          h("div", { class: "when" }, "when all of these are true (leave empty to apply to every device):", conditionRows(o.when, changed))));
      });
      if (!cfg.overrides.length) ovBox.append(h("p", { class: "hint" }, "No overrides. Add one to change a session's folder, name, address, login or pager for the devices that match."));
    };
    drawOverrides();
    panels.overrides = h("div", {}, h("p", { class: "hint" }, "Overrides run in order, after the settings on the previous tab, and the last matching one wins. Example: set the Folder to Stores/{site} when the Site group is one of stores."),
      ovBox, h("button", { class: "btn", type: "button", onclick: () => { cfg.overrides.push({ target: "folder", value: "", when: [] }); drawOverrides(); changed(); } }, "Add override"));

    // ---- Sync
    const summary = h("div", {}), details = h("div", {}), fetchMsg = h("span", { class: "hint" });
    const removeBox = h("input", { type: "checkbox" }), removeText = h("span", {});
    const removeLabel = h("label", { class: "check" }, removeBox, removeText);
    const ackBox = h("input", { type: "checkbox" });
    const ackLabel = h("label", { class: "check" }, ackBox, h("span", {}, "These names are right. Apply anyway"));
    const applyBtn = h("button", { class: "btn primary", type: "button" }, "Apply changes");
    const undoBtn = h("button", { class: "btn", type: "button" }, "");
    const fetchBtn = h("button", { class: "btn", type: "button" }, "Fetch from NetBox");
    const warn = t => h("p", { class: "warn" }, t);
    const diff = u => NB.MANAGED.filter(f => (u.before[f] ?? "") !== (u.after[f] ?? "")).map(f => `${f}: ${u.before[f] || "(none)"} → ${u.after[f] || "(none)"}`).join(", ");
    const list = (title, items, fmt, open) => !items.length ? null : h("details", { open: open ? "" : null }, h("summary", {}, `${title} (${items.length})`),
      h("div", { class: "pv" }, ...items.slice(0, 25).map(x => h("div", {}, fmt(x))), items.length > 25 ? h("div", {}, `...and ${items.length - 25} more`) : null));
    let lastPlan = null;
    function preview() {
      summary.textContent = ""; details.textContent = "";
      applyBtn.disabled = true; removeLabel.hidden = true; ackLabel.hidden = true;
      if (!nbRecords) { summary.append(h("p", { class: "hint" }, "Fetch from NetBox to see what would change. Nothing is added or removed until you press Apply changes.")); return; }
      try { lastPlan = NB.plan(nbRecords, cfg, sessions, ctx); } catch (e) { summary.append(warn("Could not work out the changes: " + e)); return; }
      const p = lastPlan, stat = (n, label) => h("div", { class: "stat" }, h("b", {}, String(n)), h("span", {}, label));
      summary.append(h("div", { class: "stats" }, stat(p.add.length, "to add"), stat(p.update.length, "to update"), stat(p.unchanged, "unchanged"),
        stat(p.remove.length, "no longer match"), stat(p.skipped.length, "skipped"), stat(p.excluded, "filtered out")));
      const o = NB.options(cfg);
      if (!o.tree && !o.moved) summary.append(warn("Both options above are off, so a sync does nothing. Tick at least one."));
      if (p.movedLeft) summary.append(h("p", { class: "hint" }, `${p.movedLeft} session${p.movedLeft === 1 ? "" : "s"} you moved out of the tree ${p.movedLeft === 1 ? "is" : "are"} left as ${p.movedLeft === 1 ? "it is" : "they are"}, because "Also keep the devices I moved out of the tree updated" is off.`));
      if (p.noLogin) summary.append(warn(`${p.noLogin} session${p.noLogin === 1 ? " has" : "s have"} no login. Choose a saved login or a username on the How it appears tab, or each connection will need one.`));
      if (p.add.length > 1500) summary.append(warn("That is a lot of sessions for the sidebar. Narrow the query or add conditions on the What to sync tab."));
      if (p.duplicates.length) { // the classic symptom of a wrong name rule: many sessions with one name
        const top = p.duplicates[0], total = p.duplicates.reduce((a, d) => a + d.count, 0);
        summary.append(warn(`${total} sessions share a name with another session in the same folder. For example, ${top.count} are all named “${top.name}”. That usually means a name template or a Name override is wrong. Check the Overrides tab before applying.`));
      }
      details.append(...[
        list("To add", p.add, s => `${s.folder}  ›  ${s.name}   ${s.host}`, true),
        list("To update", p.update, u => `${u.after.name}${u.moved ? " (moved)" : ""}: ${diff(u)}`),
        list("No longer match the filters, or gone from NetBox", p.remove, r => `${r.session.folder}  ›  ${r.session.name}${r.moved ? " (moved)" : ""}`),
        list("Skipped", p.skipped, k => `${k.rec.name}: ${k.reason}`),
      ].filter(Boolean));
      removeLabel.hidden = !p.remove.length;
      removeText.textContent = `Also remove the ${p.remove.length} session${p.remove.length === 1 ? "" : "s"} that no longer match`;
      ackLabel.hidden = !p.duplicates.length;
      const changes = p.add.length || p.update.length || (removeBox.checked && p.remove.length);
      applyBtn.disabled = !changes || (p.duplicates.length > 0 && !ackBox.checked); // duplicate names need an explicit "yes"
    }
    removeBox.onchange = ackBox.onchange = preview;
    const drawUndo = () => {
      undoBtn.hidden = !nbUndo;
      if (nbUndo) undoBtn.textContent = `Undo the last sync (${nbUndo.changes} change${nbUndo.changes === 1 ? "" : "s"}, ${new Date(nbUndo.at).toLocaleTimeString()})`;
    };
    undoBtn.onclick = () => {
      if (!undoBtn.dataset.arm) { // two clicks: it replaces your whole session list with the saved copy
        undoBtn.dataset.arm = "1";
        undoBtn.textContent = "Click again to put your sessions back as they were before that sync";
        setTimeout(() => { delete undoBtn.dataset.arm; drawUndo(); }, 6000);
        return;
      }
      delete undoBtn.dataset.arm;
      sessions = nbUndo.before; nbUndo = null; save("nbUndo", null);
      saveConfig(); renderList(); drawUndo(); untick(); preview();
      toast("Your sessions are back as they were before the last sync.", "ok");
    };
    fetchBtn.onclick = async () => {
      fetchMsg.className = "hint"; fetchMsg.textContent = "Fetching from NetBox. A large inventory can take a minute..."; fetchBtn.disabled = true;
      try {
        if (connDirty() && !(await saveConn())) throw new Error("Fix the connection on the Connection tab first.");
        const r = await invoke("netbox_fetch", { query: cfg.query || "", includeVms: !!cfg.includeVMs, vmQuery: cfg.vmQuery || "" });
        nbRecords = r.records; untick();
        fetchMsg.textContent = `Fetched ${r.devices} device${r.devices === 1 ? "" : "s"}${cfg.includeVMs ? ` and ${r.vms} virtual machine${r.vms === 1 ? "" : "s"}` : ""} at ${new Date().toLocaleTimeString()}.`;
      } catch (e) { fetchMsg.className = "hint err"; fetchMsg.textContent = String(e.message || e); }
      fetchBtn.disabled = false;
      preview();
    };
    applyBtn.onclick = () => {
      const p = NB.plan(nbRecords, cfg, sessions, ctx), remove = removeBox.checked;
      // Keep a copy of the sessions as they were, so a sync that turns out wrong can be undone.
      nbUndo = { at: Date.now(), changes: p.add.length + p.update.length + (remove ? p.remove.length : 0), before: JSON.parse(JSON.stringify(sessions)) };
      save("nbUndo", nbUndo);
      sessions = NB.apply(p, sessions, remove);
      saveConfig(); renderList();
      toast(`NetBox sync: added ${p.add.length}, updated ${p.update.length}${remove ? `, removed ${p.remove.length}` : ""}. You can undo it from this tab.`, "ok");
      removeBox.checked = ackBox.checked = false;
      drawUndo(); preview();
    };
    const optTree = h("input", { type: "checkbox" }), optMoved = h("input", { type: "checkbox" }), optCopy = h("input", { type: "checkbox" });
    optTree.checked = cfg.syncTree !== false; optMoved.checked = cfg.syncMoved === true; optCopy.checked = cfg.copyMoved !== false;
    const syncOpts = () => {
      cfg.syncTree = optTree.checked; cfg.syncMoved = optMoved.checked; cfg.copyMoved = optCopy.checked;
      optCopy.disabled = !(optTree.checked && optMoved.checked); // the copy only matters when both are on
      changed();
    };
    optCopy.disabled = !(optTree.checked && optMoved.checked);
    optTree.onchange = optMoved.onchange = optCopy.onchange = syncOpts;
    const movedBox = h("div", { class: "form" },
      h("p", { class: "wide" }, h("b", {}, "Sessions you moved out of the NetBox tree")),
      h("label", { class: "check wide" }, optTree, h("span", {}, "Keep the NetBox tree updated and add missing devices")),
      h("label", { class: "check wide" }, optMoved, h("span", {}, "Also keep the devices I moved out of the tree updated, where I put them (their folder is never changed)")),
      h("label", { class: "check wide", style: "margin-left:22px" }, optCopy, h("span", {}, "When both are on, also keep a copy of a moved device in the NetBox tree (it then shows twice)")),
      h("p", { class: "hint wide" }, "Moving a session that came from NetBox, by dragging it or with Move to..., marks it as moved. With only the first option, a moved device counts as missing from the tree, so the sync adds it back there and leaves your moved session as it is."));
    panels.sync = h("div", {},
      h("p", { class: "hint" }, "Reads your devices from NetBox and compares them with your saved sessions. Only sessions that came from NetBox are ever changed. The ones you made yourself are left alone."),
      movedBox,
      h("div", { class: "pwrow" }, fetchBtn, fetchMsg), summary, details, removeLabel, ackLabel,
      h("div", { class: "pwrow", style: "margin-top:12px" }, applyBtn, undoBtn));

    // ---- tabs
    const TABS = [["connection", "Connection"], ["filters", "What to sync"], ["sessions", "How it appears"], ["overrides", "Overrides"], ["sync", "Sync"]];
    const buttons = {};
    const show = name => { for (const [k] of TABS) { panels[k].hidden = k !== name; buttons[k].classList.toggle("on", k === name); } if (name === "sync") { drawUndo(); preview(); } };
    const strip = h("div", { class: "seg tabs" }, ...TABS.map(([k, l]) => (buttons[k] = h("button", { type: "button", onclick: () => show(k) }, l))));
    const body = h("div", {}, strip, h("div", { class: "tabbody" }, ...TABS.map(([k]) => panels[k])));
    show(startTab);
    await modal({ title: "NetBox", wide: true, body: close => { closeWindow = close; return body; }, actions: [{ label: "Close", kind: "primary" }] });
    saveConfig(); // flush a pending change
  }
  const netboxSettings = () => netboxWindow("connection");

  async function autoLockSettings() {
    const sel = h("select", {}, ...[5, 15, 30, 60, 120].map(m => h("option", { value: m }, m < 60 ? `${m} minutes` : `${m / 60} hour${m > 60 ? "s" : ""}`)), h("option", { value: 0 }, "Never"));
    sel.value = String(settings.idleLock ?? 15); // 0 = never, so not `||`
    await modal({
      title: "Auto-lock",
      body: h("div", { class: "form" }, field("Lock the vault after being idle for", sel, "Locking wipes the secrets from memory. Open connections keep working. With Never the vault stays unlocked until you lock it or quit the app, so you unlock it once.", true)),
      actions: [{ label: "Cancel" }, { label: "Save", kind: "primary", onClick: () => {
        settings.idleLock = +sel.value; saveConfig(); quiet(invoke("vault_set_idle", { minutes: settings.idleLock }));
      } }],
    });
  }

  async function backupVault() {
    try { if (await invoke("vault_backup")) toast("Vault backed up. The copy is still encrypted with your master password.", "ok"); }
    catch (e) { toast(String(e), "error"); }
  }

  // ---- sessions in and out of files
  async function importSessions(cmd = "import_sessions") { // cmd: "import_securecrt" reads SecureCRT's Sessions folder instead of a file
    let doc;
    try { doc = await invoke(cmd); } catch (e) { toast(String(e), "error"); return; }
    if (doc == null) return; // cancelled
    const incoming = Array.isArray(doc) ? doc : doc.sessions;
    if (!Array.isArray(incoming)) { toast("That file does not contain a list of sessions.", "error"); return; }
    let added = 0, skipped = 0;
    for (const raw of incoming) {
      if (!raw || typeof raw !== "object") { skipped++; continue; }
      const s = { ...raw }; // the file can come from anyone: no hidden characters in what the sidebar, tabs and the AI show
      for (const k of ["folder", "name", "port"]) if (s[k] != null) s[k] = ST.plain(s[k]); // these are made text below whatever they are
      for (const k of ["host", "user", "jump"]) if (typeof s[k] === "string") s[k] = ST.plain(s[k]); // these must already be text
      const serial = s.type === "serial", net = s.type === "telnet" || s.type === "tcp";
      const valid = serial ? typeof s.port === "string" && s.port : net ? typeof s.host === "string" && s.host : typeof s.host === "string" && s.host && typeof s.user === "string" && s.user;
      if (!valid) { skipped++; continue; }
      const dup = sessions.some(o => (o.folder || "") === (s.folder || "") && (serial
        ? isSerial(o) && o.port === s.port
        : net ? o.type === s.type && o.host === s.host && String(o.port) === String(s.port)
        : !isSerial(o) && !isNet(o) && o.host === s.host && o.user === s.user && String(o.port || 22) === String(s.port || 22)));
      if (dup) { skipped++; continue; }
      // Only known fields are copied, as text. Nothing from the file can add a login reference or anything else.
      const extra = ST.importedExtras(s, PRESETS); // pager commands only from the presets, no key file on a network share
      const common = { folder: String(s.folder || ""), poff: extra.poff, pon: extra.pon };
      sessions.push(serial
        ? { ...common, type: "serial", name: String(s.name || s.port), port: s.port, baud: String(+s.baud > 0 ? +s.baud : 9600),
            data: ["5", "6", "7", "8"].includes(String(s.data)) ? String(s.data) : "8",
            parity: ["odd", "even"].includes(s.parity) ? s.parity : "none", stop: String(s.stop) === "2" ? "2" : "1",
            flow: ["hardware", "software"].includes(s.flow) ? s.flow : "none" }
        : net ? { ...common, type: s.type, name: String(s.name || s.host), host: s.host, port: String(+s.port > 0 ? +s.port : s.type === "telnet" ? 23 : "") }
        : { ...common, name: String(s.name || s.host), host: s.host, port: String(s.port || "22"), user: s.user, key: extra.key,
            ...(typeof s.jump === "string" && s.jump ? { jump: s.jump } : {}) });
      added++;
    }
    // a jump host only makes sense if a saved SSH session of that name exists
    for (const s of sessions) if (s.jump && !sessions.some(o => !o.type && o.name === s.jump)) delete s.jump;
    saveConfig(); renderList();
    toast(`Imported ${added} session${added === 1 ? "" : "s"}${skipped ? `. Skipped ${skipped} (duplicates, or missing a host or username)` : ""}.`, added ? "ok" : "info");
    if (doc.notSessions) toast(`${doc.notSessions} file${doc.notSessions === 1 ? " was" : "s were"} not a session this app can open (RLogin, TAPI and the like). Passwords are not imported: choose a vault login on the sessions you open.`, "info");
  }
  async function exportSessions() {
    const clean = sessions.map(({ credential, netbox, ...rest }) => rest); // vault references and sync markers mean nothing on another machine
    try { if (await invoke("export_sessions", { sessions: clean })) toast("Sessions exported. Vault logins are not in the file; auto-login rules, proxies and key paths are, as typed.", "ok"); }
    catch (e) { toast(String(e), "error"); }
  }

