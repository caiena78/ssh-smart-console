// HashiCorp Vault and secrets for plugins, and plugins.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ---- HashiCorp Vault and secrets for plugins (see src-tauri/src/secrets.rs). Plugins and the AI only ever hold {{secret:path#field}}
  // placeholders; the app fills in the real values, from HashiCorp Vault (OIDC sign-in) or the local copy, before you review the commands.
  const hcCfg = () => Object.assign({ addr: "", ns: "", kv: "secret", mount: "oidc", role: "", browser: "edge", allowed: "" }, settings.hc || {});
  const hcAllowed = () => String(hcCfg().allowed || "").split(/[\s,]+/).map(x => x.replace(/^\/+|\/+$/g, "")).filter(Boolean);
  async function fillSecrets(text) {
    if (!text.includes("{{secret:")) return { text };
    try {
      const r = await invoke("secret_resolve", { text, allowed: hcAllowed(), kv: hcCfg().kv });
      return { text: r.text, sources: r.sources };
    } catch (e) { return { error: String(e) }; }
  }
  const sourceNote = sources => "Secrets filled in from " + sources.map(s => s.from === "typed" ? "what you typed in the form" : `${s.path} (${s.from === "local" ? "the local copy, " + (s.synced === "manual" ? "typed in" : "copied " + s.synced) : s.from === "hashicorp" ? "HashiCorp Vault" : "the " + s.from + " provider"})`).join("; ") + ".";

  async function hcWindow() {
    const def = await invoke("hc_defaults").catch(() => ({})), c = hcCfg();
    const addr = h("input", { type: "text", value: c.addr || def.addr || "", placeholder: "https://vault.example.com:8200" });
    const ns = h("input", { type: "text", value: c.ns || def.namespace || "", placeholder: "(none)" });
    const kv = h("input", { type: "text", value: c.kv || def.kv || "secret" });
    const mount = h("input", { type: "text", value: c.mount || "oidc" });
    const role = h("input", { type: "text", value: c.role || "", placeholder: "(the mount's default role)" });
    const browser = h("select", {}, ...[["edge", "Microsoft Edge (private window)"], ["chrome", "Google Chrome (incognito)"], ["firefox", "Firefox (private window)"], ["default", "Default browser (not private)"]].map(([v, l]) => h("option", { value: v }, l)));
    browser.value = c.browser || "edge";
    const allowed = h("textarea", { class: "revbox", rows: "3", spellcheck: "false", style: "min-height:64px", placeholder: "network/snmp" });
    allowed.value = c.allowed || "";
    const status = h("p", { class: "hint" });
    const refresh = async () => {
      const st = await invoke("hc_status").catch(() => ({}));
      status.textContent = st.signedIn ? `Signed in as ${st.who || "?"} to ${st.addr}. About ${st.minutesLeft} minutes left; the sign-in is kept in memory only.`
        : "Not signed in. Until you sign in, secrets come from the offline copies (Vault → Offline copies of secrets).";
    };
    const save = () => { settings.hc = { addr: addr.value.trim(), ns: ns.value.trim(), kv: kv.value.trim() || "secret", mount: mount.value.trim() || "oidc", role: role.value.trim(), browser: browser.value, allowed: allowed.value }; saveConfig(); };
    refresh();
    await modal({
      title: "HashiCorp Vault", wide: true,
      body: h("div", {},
        h("p", {}, "Sign in opens a private browser window for OIDC; or, if you already ran vault login in a terminal, press Use my vault CLI login. Either way the app keeps the token in memory only, for at most 8 hours."), status,
        field("Address", addr), field("Namespace", ns), field("KV mount", kv, "The secrets engine, usually secret (KV version 2)."),
        field("OIDC mount", mount, "The auth method's path, usually oidc."), field("OIDC role", role), field("Browser", browser),
        field("Allowed paths", allowed, "Plugins may only fill in secrets under these paths (one per line), for example network/snmp. Only you can change this list; the AI cannot.", true)),
      actions: [
        { label: "Close" },
        { label: "Sign out", onClick: async () => { await invoke("hc_logout").catch(() => {}); await refresh(); return false; } },
        { label: "Save", onClick: () => { save(); toast("Saved.", "ok"); return false; } },
        { label: "Use my vault CLI login", onClick: async () => {
          save();
          try { await invoke("hc_use_cli", { addr: addr.value.trim(), namespace: ns.value.trim() }); toast("Using your vault CLI login.", "ok"); }
          catch (e) { toast(String(e), "error"); }
          await refresh();
          return false;
        } },
        { label: "Sign in", kind: "primary", onClick: async () => {
          save();
          toast("A browser window opens for you to sign in. Finish there; this can take a minute.", "info");
          try { await invoke("hc_login", { addr: addr.value.trim(), namespace: ns.value.trim(), mount: mount.value.trim() || "oidc", role: role.value.trim(), browser: browser.value }); toast("Signed in to HashiCorp Vault.", "ok"); }
          catch (e) { toast(String(e), "error"); }
          await refresh();
          return false;
        } },
      ],
    });
  }

  async function variablesWindow() {
    const box = h("div", {});
    const path = h("input", { type: "text", placeholder: "network/snmp" });
    const secretPats = h("input", { type: "text", placeholder: "password, *.users.*.auth_pass" });
    const json = h("textarea", { class: "revbox", rows: "6", spellcheck: "false", wrap: "off", placeholder: '{"ios_snmp": {"users": [...]}}' });
    const render = async () => {
      box.textContent = "";
      let list;
      try { list = await invoke("secret_list"); } catch (e) { box.append(h("p", { class: "error" }, String(e) + " Unlock the vault first (Vault menu).")); return; }
      box.append(h("p", {}, "Copies of secrets, encrypted in this vault, that plugins use when HashiCorp Vault cannot be reached. Their values are never shown here."));
      if (!list.length) box.append(h("p", { class: "hint" }, "None yet."));
      for (const x of list) {
        const del = h("button", { class: "btn" }, "Delete");
        del.onclick = async () => {
          if (del.textContent === "Delete") { del.textContent = "Really delete?"; return; }
          try { await invoke("secret_delete", { path: x.path }); } catch (e) { toast(String(e), "error"); }
          render();
        };
        box.append(h("div", { style: "display:flex;gap:8px;align-items:center;margin:4px 0" }, h("b", {}, x.path),
          h("span", { class: "hint", style: "flex:1" }, `${x.keys.join(", ")}${x.secret?.length ? " · secret: " + x.secret.join(", ") : ""} · ${x.synced === "manual" ? "typed in" : "copied " + x.synced}`), del));
      }
      const sync = h("button", { class: "btn" }, "Copy the allowed paths from HashiCorp Vault");
      sync.onclick = async () => {
        try { toast(await invoke("secret_sync", { kv: hcCfg().kv, paths: hcAllowed() }), "ok"); } catch (e) { toast(String(e), "error"); }
        render();
      };
      const save = h("button", { class: "btn primary" }, "Save this copy");
      save.onclick = async () => {
        try { await invoke("secret_set", { path: path.value, json: json.value, secret: secretPats.value.split(",") }); path.value = ""; json.value = ""; secretPats.value = ""; toast("Saved.", "ok"); } catch (e) { toast(String(e), "error"); }
        render();
      };
      box.append(h("div", { style: "margin:10px 0" }, sync), h("p", {}, "Or type one in (a JSON object; it replaces a copy with the same path):"), field("Path", path), json, field("Secret fields (comma separated; always shown to plugins as placeholders)", secretPats), h("div", { style: "margin-top:6px" }, save));
    };
    render();
    await modal({ title: "Offline copies of secrets", wide: true, body: box, actions: [{ label: "Close" }] });
  }

  // ---- plugins: Python scripts that build a set of commands (see src-tauri/src/plugins.rs). The result always lands in a box
  // where you edit it; nothing reaches a device until you press the button. An AI that runs a plugin gets the result instead.
  async function pluginReview(title, results) {
    let anyFilled = false;
    for (const r of results) { // the app fills in secrets, so the box shows the complete commands to review
      if (r.error || !r.text) continue;
      const f = await fillSecrets(r.text);
      if (f.error) { r.error = f.error; r.text = ""; continue; }
      if (f.sources) { anyFilled = true; r.notes = (r.notes ? r.notes + " " : "") + sourceNote(f.sources); }
      r.text = f.text;
    }
    const delay = h("input", { type: "checkbox" }), ms = h("input", { type: "number", min: "0", max: "5000", value: String(settings.pasteDelay ?? 5), style: "width:90px" });
    delay.checked = !!settings.pasteUseDelay;
    const rows = results.map(r => {
      const cb = h("input", { type: "checkbox" }); cb.checked = !r.error;
      const ta = r.error ? null : h("textarea", { class: "revbox", rows: String(Math.min(12, lineCount(r.text) + 1)), spellcheck: "false", wrap: "off", "aria-label": "Commands for " + r.s.name });
      if (ta) ta.value = r.text;
      return { ...r, cb, ta, el: h("div", { style: "margin-bottom:12px" },
        h("label", { class: "check" }, r.error ? null : cb, h("b", {}, r.s.name)),
        r.error ? h("p", { class: "error" }, r.error) : null, r.notes ? h("p", {}, r.notes) : null, ta) };
    });
    const ok = rows.filter(r => !r.error).length;
    const go = await modal({
      title, wide: true,
      body: h("div", {},
        h("p", {}, ok ? "Edit anything you need. Only the checked sessions get their commands, and nothing is sent until you press the button." + (anyFilled ? " Secrets are already filled in and shown in clear text so you can check them; they are not shown to the AI." : "") : "The plugin gave no commands."),
        ...rows.map(r => r.el),
        ok ? h("div", { class: "pasteopts" }, h("label", { class: "check" }, delay, h("span", {}, "Send one line at a time, waiting"), ms, h("span", {}, "milliseconds between lines"))) : null),
      actions: ok ? [{ label: "Close" }, { label: "Paste into the checked sessions", kind: "primary", value: true }] : [{ label: "Close" }],
    });
    if (go !== true) return;
    settings.pasteUseDelay = delay.checked; settings.pasteDelay = Math.max(0, Math.min(5000, +ms.value || 0)); saveConfig();
    let sent = 0;
    for (const r of rows.filter(r => r.ta && r.cb.checked && r.ta.value.trim())) {
      const s = ssh.get(r.s.id);
      if (!s || s.closed) { toast(r.s.name + " closed, so nothing was sent to it.", "error"); continue; }
      if (await sendPaste(s.id, s.term, r.ta.value, delay.checked ? settings.pasteDelay : 0, "plugin")) sent++;
    }
    toast(`Pasted into ${sent} session${sent === 1 ? "" : "s"}.`, sent ? "ok" : "error");
  }
  const runPlugin = (name, args, tab, extra = {}) => invoke("plugin_run", { name, args, session: tab ? tab.name : "", host: tab ? (ssh.get(tab.id)?.cfg.host || "") : "", kv: hcCfg().kv,
    answers: extra.answers, secrets: extra.secrets, intoArgs: extra.intoArgs });

  // A form a plugin asks for: its "inputs" before it runs, or an "ask" in the middle of a run. What goes in a masked field is returned
  // under `secrets`; the app keeps it and the plugin only gets a placeholder. Returns { values, secrets }, or null if cancelled.
  async function formDialog({ title, intro, fields, okLabel }) {
    const inputs = {};
    const rows = fields.map(f => {
      let el;
      if (f.type === "select") { el = h("select", {}, ...(f.options || []).map(o => h("option", { value: o }, o))); el.value = f.default ?? (f.options || [""])[0]; }
      else if (f.type === "checkbox") { el = h("input", { type: "checkbox" }); el.checked = !!f.default; }
      else if (f.type === "textarea") { el = h("textarea", { class: "revbox", rows: String(f.rows || 4), spellcheck: "false", wrap: "off", style: "min-height:60px", placeholder: f.placeholder || "" }); el.value = f.default ?? ""; }
      else { el = h("input", { type: f.secret ? "password" : f.type === "number" ? "number" : "text", autocomplete: "off", placeholder: f.placeholder || "" }); el.value = f.default ?? ""; }
      inputs[f.name] = el;
      const label = f.label || f.name;
      return f.type === "checkbox" ? h("label", { class: "check wide" }, el, h("span", {}, label)) : field(label + (f.required ? " *" : ""), el, f.help || "", true);
    });
    const err = h("p", { class: "error" });
    let out = null;
    const collect = () => {
      const values = {}, secrets = {};
      for (const f of fields) {
        const el = inputs[f.name];
        if (f.type === "checkbox") { values[f.name] = el.checked; continue; }
        const v = f.type === "textarea" ? el.value.replace(/\r\n?/g, "\n") : el.value.trim();
        if (f.required && !v.trim()) return `${f.label || f.name} is required.`;
        if (f.type === "number") { if (v === "") { values[f.name] = ""; continue; } if (!isFinite(+v)) return `${f.label || f.name} must be a number.`; values[f.name] = +v; continue; }
        if (f.secret && v) secrets[f.name] = v; else values[f.name] = v; // an empty secret is still an answer: the plugin sees ""
      }
      return { values, secrets };
    };
    await modal({
      title, wide: true,
      body: h("div", {}, intro ? h("p", { class: "hint", style: "white-space:pre-line" }, intro) : null, ...rows, err),
      actions: [{ label: "Cancel" }, { label: okLabel || "OK", kind: "primary", onClick: () => { const r = collect(); if (typeof r === "string") { err.textContent = r; return false; } out = r; } }],
    });
    return out;
  }

  // Run a plugin for one session, showing the forms it asks for. `state` carries what was typed from one session to the next.
  async function runWithForms(name, tab, state) {
    let extra = { answers: state.answers, secrets: state.secrets, intoArgs: true };
    for (let round = 0; round < 8; round++) {
      const r = await runPlugin(name, state.args, tab, extra);
      state.secrets = undefined; // typed once: from here the plugin holds placeholders
      state.args = r.args || state.args; state.answers = r.answers || state.answers;
      if (!r.ask) return r;
      const got = await formDialog({ title: r.ask.title || name, intro: r.ask.intro, fields: r.ask.fields });
      if (!got) throw "Cancelled: the plugin did not run.";
      state.answers = { ...state.answers, ...got.values };
      extra = { answers: state.answers, secrets: got.secrets, intoArgs: false };
    }
    throw "The plugin kept asking for information.";
  }

  async function syncPlugins() {
    try {
      const r = await invoke("plugin_sync"), n = (a, w) => a.length ? `${w}: ${a.join(", ")}. ` : "";
      toast(n(r.added, "Added") + n(r.updated, "Updated") + n(r.skipped, "Skipped") + (r.added.length + r.updated.length ? "" : "Already up to date."), r.skipped.length ? "info" : "ok");
    } catch (e) { toast(String(e), "error"); }
  }

  async function pluginsWindow() {
    let list;
    try { list = (await invoke("plugin_list")); } catch (e) { return toast(String(e), "error"); }
    const good = list.filter(p => !p.error);
    list.filter(p => p.error).forEach(p => toast(p.error, "error"));
    if (!good.length) return toast("No plugins found. Each is a folder with plugin.json and a Python script, in the app's plugins folder.", "error");
    const sel = h("select", {}, ...good.map(p => h("option", { value: p.name }, p.title)));
    const desc = h("p", { class: "hint" });
    const target = h("select", {}, h("option", { value: "active" }, "The active session"), h("option", { value: "all" }, "All open sessions (each gets its own result)"));
    const show = () => {
      const p = good.find(x => x.name === sel.value);
      desc.textContent = p.description + (p.reads.length ? "\nReads: " + p.reads.join("; ") + "." : "") + (p.inputs.length ? "\nAsks you for: " + p.inputs.map(i => i.label).join(", ") + "." : "");
      desc.style.whiteSpace = "pre-line";
    };
    sel.onchange = show; show();
    const go = await modal({
      title: "Plugins",
      body: h("div", {}, h("p", {}, "A plugin builds commands. You review and edit them before anything is sent."), field("Plugin", sel), desc, field("Run it for", target)),
      actions: [{ label: "Cancel" }, { label: "Run", kind: "primary", value: true }],
    });
    if (go !== true) return;
    const p = good.find(x => x.name === sel.value);
    const tabs = target.value === "all" ? [...ssh.values()].filter(s => !s.closed) : [ssh.get(activeSsh)].filter(s => s && !s.closed);
    if (!tabs.length) return toast("Open a session first.", "error");
    const state = { args: {}, answers: {}, secrets: undefined };
    if (p.inputs.length) {
      const got = await formDialog({ title: p.title, intro: p.description, fields: p.inputs, okLabel: "Run" });
      if (!got) return;
      state.args = got.values;
      state.secrets = Object.keys(got.secrets).length ? got.secrets : undefined;
    }
    const results = [];
    for (const s of tabs) {
      try { const r = await runWithForms(p.name, s, state); const flagged = ((r.policy || {}).lines || []).filter(l => l.action === "confirm");
        const pn = flagged.length ? `Policy: ${flagged.length} line${flagged.length === 1 ? "" : "s"} ask for your confirmation (this box is the confirmation; rule ${[...new Set(flagged.map(l => (l.rule ? l.rule.index : "default")))].join(", ")}).` : "";
        results.push({ s, text: r.commands, notes: [r.notes, pn].filter(Boolean).join(" ") }); }
      catch (e) { if (String(e).startsWith("Cancelled")) return toast(String(e), "info"); results.push({ s, error: String(e) }); }
    }
    await pluginReview(p.title, results);
  }

