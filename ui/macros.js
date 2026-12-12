// Things that watch or drive a session's text: keyword colours, auto-login rules, scripts that wait for output, the command library with its
// button bar, and "send to several sessions".
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= output tap =================
  // Every chunk a session sends passes through tapOutput() (before it is written to the terminal) and, once the tab exists, through tapReady().
  const decoders = new Map(), tapPending = {};
  // an OSC ends at the first BEL or ESC: [^\x07]* ran on to the last terminator (eating the text between two OSCs) and was quadratic on unterminated ones
  const ANSI = /\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]/g;
  const pause = ms => new Promise(r => setTimeout(r, ms));

  // ---- keyword colours. settings.highlights = [{ color, re }]. One pass over the text, so a match is never matched again inside the colour codes.
  // shortcut: a word split between two reads is missed, and a match ends with "normal intensity, default colour", which also ends a colour the device had set.
  const COLORS = { red: "1;31", green: "1;32", yellow: "1;33", blue: "1;34", magenta: "1;35", cyan: "1;36", white: "1;37", bold: "1" };
  // What you get until you save your own rules in Tools > Keyword colors (saving an empty list means no colors, not these).
  const DEFAULT_HIGHLIGHTS = [
    { color: "red", re: "\\bdown\\b(?! drop)|err-disabled|half|\\b[1-9]\\d* input errors?|\\b[1-9]\\d* output errors?|\\b[1-9]\\d* CRC" },
    { color: "yellow", re: "notconnected" },
    { color: "green", re: "\\sup\\b" },
  ];
  const highlightRules = () => (Array.isArray(settings.highlights) ? settings.highlights : DEFAULT_HIGHLIGHTS);
  let hlCache = { key: "", re: null, sgr: [] };
  function hlCompiled() {
    const rules = highlightRules(), key = JSON.stringify(rules);
    if (hlCache.key !== key) {
      const ok = rules.filter(r => COLORS[r.color] && r.re && (() => { try { return !new RegExp(r.re, "i").test("") && !/\\[1-9k]/.test(r.re); } catch { return false; } })()); // a rule that can match nothing would color between every character; backreferences break once rules are joined
      hlCache = { key, sgr: ok.map(r => COLORS[r.color]), re: ok.length ? new RegExp(ok.map((r, i) => `(?<hl${i}>${r.re})`).join("|"), "gi") : null };
    }
    return hlCache;
  }
  function highlight(id, bytes) {
    const c = hlCompiled();
    if (!c.re) return bytes;
    let d = decoders.get(id);
    if (!d) decoders.set(id, d = new TextDecoder());
    const parts = d.decode(bytes, { stream: true }).split(/(\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\))/); // odd parts are escape sequences, left alone
    const out = parts.map((p, i) => i % 2 ? p : p.replace(c.re, (...a) => {
      const g = a[a.length - 1], k = Object.keys(g).find(n => n.startsWith("hl") && g[n] !== undefined);
      return `\x1b[${c.sgr[+k.slice(2)]}m${a[0]}\x1b[22;39m`;
    })).join("");
    return new TextEncoder().encode(out);
  }

  // ---- auto-login rules, one per line in the session: `text to wait for => text to send` (the send part is a one-line script, see below)
  const parseRules = text => String(text || "").split("\n").map(l => l.split("=>")).filter(p => p.length === 2 && p[0].trim()).map(p => ({ wait: p[0].trim().toLowerCase(), send: p[1].trim(), buf: "", done: false }));

  function tapOutput(id, bytes) {
    const s = ssh.get(id);
    if (!s) { const p = (tapPending[id] ??= []); if (p.push(bytes) > 2000) p.shift(); return; } // the tab is not registered yet: kept for tapReady (bounded, as route() in core.js)
    feedTap(s, bytes);
  }
  function tapReady(id, rules = true) { // called once the tab exists, so the first lines of output (a login prompt) are not missed
    const s = ssh.get(id);
    if (!s) return;
    s.rules = s.attached || !rules ? [] : parseRules(s.cfg.expect); s.rulesUntil = Date.now() + 60000; s.out = ""; s.outTotal = 0; s.waiters = [];
    for (const b of tapPending[id] || []) feedTap(s, b);
    delete tapPending[id];
  }
  function feedTap(s, bytes) {
    if (s.attached || !s.waiters) return; // a window that only joined the session never types into it
    const text = new TextDecoder().decode(bytes).replace(ANSI, "");
    s.out = (s.out + text).slice(-16384); s.outTotal += text.length;
    for (const w of [...s.waiters]) if (since(s, w.mark).toLowerCase().includes(w.needle)) { s.waiters.splice(s.waiters.indexOf(w), 1); w.done(true); }
    for (const r of s.rules) {
      if (r.done) continue;
      r.buf = (r.buf + text).slice(-2000);
      // only the unfinished last line counts (a prompt waits there; a banner that merely mentions "password" scrolls past), and only for a minute after connecting
      if (Date.now() > s.rulesUntil) { r.done = true; continue; }
      if (r.buf.slice(r.buf.lastIndexOf("\n") + 1).toLowerCase().includes(r.wait)) { r.done = true; runScript(s, r.send); } // each rule fires once per connection
    }
  }
  const since = (s, mark) => s.out.slice(Math.max(0, s.out.length - (s.outTotal - mark)));

  // ================= scripts =================
  // One command per line:  text = type it and press Enter  ·  @send text = type it without Enter  ·  @ctrl c = a control key
  //   @wait text [30s] = wait for it to appear in the output (default 30 s; stops the script on timeout)  ·  @sleep 500 = pause (ms)  ·  # comment
  // {{username}} and {{password}} type the session's saved vault login; the secret goes from the app to the device and never into this window.
  function waitFor(s, needle, ms, run) { // `run.mark` is this script's own "waited until here"; scripts on one session must not share it
    needle = needle.toLowerCase();
    if (since(s, run.mark).toLowerCase().includes(needle)) { run.mark = s.outTotal; return Promise.resolve(true); }
    return new Promise(res => {
      const w = { needle, mark: run.mark, done: ok => { clearTimeout(t); if (ok) run.mark = s.outTotal; res(ok); } };
      const t = setTimeout(() => { s.waiters.splice(s.waiters.indexOf(w), 1); res(false); }, ms);
      s.waiters.push(w);
    });
  }
  async function typeText(s, text) {
    for (const part of text.split(/(\{\{(?:username|password)\}\})/)) {
      const m = /^\{\{(username|password)\}\}$/.exec(part);
      if (m) {
        if (!s.cfg.credential) throw new Error(`${s.name} has no saved login, so there is no ${m[1]} to type.`);
        await invoke("ssh_send_login", { id: s.id, credential: s.cfg.credential, field: m[1] });
      } else if (part) await invoke("ssh_write", { id: s.id, data: part });
    }
  }
  async function runScript(s, script) {
    if (!s.waiters || s.attached) { toast(`${s.name} cannot run scripts from this window.`, "error"); return false; }
    const run = { mark: s.outTotal }; // output from before the script started is not waited for
    try {
      for (const raw of String(script).split("\n")) {
        const t = raw.trim();
        if (!t || t.startsWith("#")) continue;
        if (s.closed || ssh.get(s.id) !== s) throw new Error(`${s.name} disconnected.`); // or its tab was closed or moved to another window
        let m;
        if ((m = /^@wait\s+(.+?)(?:\s+(\d+)s)?$/i.exec(t))) {
          if (!(await waitFor(s, m[1], (+m[2] || 30) * 1000, run))) throw new Error(`Gave up waiting for "${m[1]}" in ${s.name}.`);
        } else if ((m = /^@sleep\s+(\d+)$/i.exec(t))) await pause(Math.min(+m[1], 60000));
        else if ((m = /^@ctrl\s+([a-z])$/i.exec(t))) await invoke("ssh_write", { id: s.id, data: String.fromCharCode(m[1].toUpperCase().charCodeAt(0) - 64) });
        else if (/^@send\s/i.test(t)) await typeText(s, t.slice(6));
        else await typeText(s, t + "\r");
      }
      return true;
    } catch (e) { toast(String(e.message || e), "error"); return false; }
  }

  // ================= send to several sessions =================
  async function sendToSessions(only) { // only: tabs to tick at the start (the tab menu passes the one you clicked)
    const open = [...ssh.values()].filter(s => !s.closed && !s.attached);
    if (!open.length) { toast("No open sessions to send to.", "info"); return; }
    const text = h("textarea", { rows: 6, placeholder: "show clock\nshow version | include uptime" });
    const checks = open.map(s => { const c = h("input", { type: "checkbox" }); c.checked = !only || only.includes(s); return [s, c]; });
    let go = false;
    await modal({
      title: "Send to sessions",
      body: h("div", { class: "form" },
        field("Commands", text, "One command per line, each followed by Enter. The same line codes as the command library work here (@wait, @sleep, @send, @ctrl).", true),
        h("div", { class: "wide" }, ...checks.map(([s, c]) => h("label", { class: "check wide" }, c, h("span", {}, s.name))))),
      actions: [{ label: "Cancel" }, { label: "Send", kind: "primary", onClick: () => { if (!text.value.trim()) { toast("Type a command first.", "error"); return false; } go = true; } }],
    });
    if (!go) return;
    const targets = checks.filter(([, c]) => c.checked).map(([s]) => s);
    await Promise.all(targets.map(s => runScript(s, text.value)));
  }

  // ================= command library and button bar =================
  // settings.library = [{ name, script, button }]. Entries with `button` also show as buttons under the tabs, and all of them are in the Tools menu.
  const library = () => (Array.isArray(settings.library) ? settings.library : []);
  async function runLibrary(entry) {
    const s = ssh.get(activeSsh);
    if (!s || s.closed) { toast("Open a session first.", "info"); return; }
    await runScript(s, entry.script);
  }
  function renderCmdBar() {
    const bar = $("cmdbar");
    bar.textContent = "";
    const items = library().filter(e => e.button && e.name);
    bar.hidden = !items.length || (WEB && !can("operator"));
    for (const e of items) bar.append(h("button", { class: "btn small", title: e.script, onclick: () => runLibrary(e), oncontextmenu: ev => { ev.preventDefault(); libraryButtonMenu(e, ev); } }, e.name));
  }
  // Right-click a button under the tabs: change that entry or remove it, without opening the whole library.
  function libraryButtonMenu(entry, ev) {
    openMenu(null, [
      ["pencil", "Edit...", "", () => editLibraryEntry(entry)],
      ["trash", "Delete", "", () => deleteLibraryEntry(entry)],
    ], true, { x: ev.clientX, y: ev.clientY });
  }
  async function editLibraryEntry(entry) {
    const name = h("input", { type: "text", value: entry.name || "" }), script = h("textarea", { rows: 6 });
    script.value = entry.script || "";
    const btnBox = h("input", { type: "checkbox" });
    btnBox.checked = !!entry.button;
    await modal({
      title: "Edit command library entry",
      body: h("div", { class: "form" }, field("Name", name, "", true),
        field("Commands", script, "One per line. @wait text, @sleep ms, @send text (no Enter), @ctrl c, {{username}}, {{password}}, # comment.", true),
        h("label", { class: "check wide" }, btnBox, h("span", {}, "Show as a button under the tabs"))),
      actions: [{ label: "Cancel" }, { label: "Save", kind: "primary", onClick: () => {
        if (!name.value.trim() || !script.value.trim()) { toast("An entry needs a name and commands.", "error"); return false; }
        Object.assign(entry, { name: name.value.trim(), script: script.value, button: btnBox.checked });
        saveConfig(); renderCmdBar();
      } }],
    });
  }
  async function deleteLibraryEntry(entry) {
    if (!(await modal({ title: "Delete this library entry?", body: h("p", {}, `"${entry.name}" will be removed from the command library and from the buttons under the tabs.`),
      actions: [{ label: "Keep it" }, { label: "Delete", kind: "danger", value: true }] }))) return;
    settings.library = library().filter(e => e !== entry);
    saveConfig(); renderCmdBar();
  }
  async function libraryWindow() {
    const list = library().map(e => ({ ...e })); // edited as a copy, saved with Save
    const box = h("div", { class: "form" });
    const draw = () => {
      box.textContent = "";
      list.forEach((e, i) => {
        const name = h("input", { type: "text", value: e.name || "", placeholder: "Name", oninput: () => { e.name = name.value; } });
        const script = h("textarea", { rows: 4, oninput: () => { e.script = script.value; } });
        script.value = e.script || "";
        const btnBox = h("input", { type: "checkbox", onchange: () => { e.button = btnBox.checked; } });
        btnBox.checked = !!e.button;
        box.append(h("div", { class: "grp" }, field("Name", name, "", true), field("Commands", script, "One per line. @wait text, @sleep ms, @send text (no Enter), @ctrl c, {{username}}, {{password}}, # comment.", true),
          h("label", { class: "check wide" }, btnBox, h("span", {}, "Show as a button under the tabs")), btn("trash", "Delete this entry", () => { list.splice(i, 1); draw(); })));
      });
      if (!list.length) box.append(h("p", {}, "Nothing here yet. Add a set of commands you run often, such as your show commands for a health check."));
      box.append(h("button", { class: "btn", type: "button", onclick: () => { list.push({ name: "", script: "", button: true }); draw(); } }, "Add an entry"));
    };
    draw();
    await modal({
      title: "Command library", body: box,
      actions: [{ label: "Cancel" }, { label: "Save", kind: "primary", onClick: () => {
        settings.library = list.filter(e => e.name.trim() && e.script.trim()).map(e => ({ name: e.name.trim(), script: e.script, button: !!e.button }));
        saveConfig(); renderCmdBar();
      } }],
    });
  }

  // ================= keyword colours =================
  async function highlightWindow() {
    const text = h("textarea", { rows: 8, placeholder: "red: down|err-disabled|notconnect\nyellow: warning\ngreen: up\nbold: " + "\\b\\d+\\.\\d+\\.\\d+\\.\\d+\\b" });
    text.value = highlightRules().map(r => `${r.color}: ${r.re}`).join("\n");
    await modal({
      title: "Keyword colors",
      body: h("div", { class: "form" }, field("Rules", text, `One per line: a color (${Object.keys(COLORS).join(", ")}), a colon, then a regular expression. Matching is not case sensitive. Applies to new output in every tab; it does not change what is logged or what the AI reads.`, true)),
      actions: [{ label: "Cancel" }, { label: "Use the defaults", onClick: () => { delete settings.highlights; saveConfig(); } }, { label: "Save", kind: "primary", onClick: () => {
        const rules = [];
        for (const line of text.value.split("\n")) {
          if (!line.trim()) continue;
          const m = /^\s*(\w+)\s*:\s*(.+?)\s*$/.exec(line);
          if (!m || !COLORS[m[1].toLowerCase()]) { toast(`"${line.trim()}": start with a color name and a colon.`, "error"); return false; }
          try { new RegExp(m[2]); } catch (e) { toast(`"${m[2]}" is not a valid regular expression.`, "error"); return false; }
          rules.push({ color: m[1].toLowerCase(), re: m[2] });
        }
        settings.highlights = rules; saveConfig();
      } }],
    });
  }
