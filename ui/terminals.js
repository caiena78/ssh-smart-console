// the terminals panel and the terminals shared between windows.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= terminals panel =================
  const terms = new Map(), termPending = {};
  let activeTerm = null;
  let ptyStarting = 0;
  let rememberTerms = false; // set once the start-up terminals are open, so the list kept for next time is not overwritten half-restored
  listen("pty-data", e => route(terms, termPending, e.payload.id, e.payload.data)); // a terminal another window started is joined by reconcileTerms; its output waits until then
  listen("pty-exit", e => {
    const t = terms.get(e.payload.id);
    if (!t) delete termPending[e.payload.id];
    if (t) { t.dead = true; t.term.write("\r\n\x1b[2m[process exited, close this terminal with the x]\x1b[0m\r\n"); renderTerms(); }
  });

  function renderTerms() {
    $("tlist").textContent = "";
    for (const t of terms.values()) {
      const name = h("span", { class: "tname", title: "Double-click to rename" }, t.title);
      name.ondblclick = e => { // rename in place
        e.stopPropagation();
        name.contentEditable = "true"; name.focus(); getSelection().selectAllChildren(name);
        const done = ok => { name.contentEditable = "false"; if (ok && name.textContent.trim()) t.title = name.textContent.trim(); renderTerms(); };
        name.onblur = () => done(true);
        name.onkeydown = k => { if (k.key === "Enter") { k.preventDefault(); done(true); } if (k.key === "Escape") done(false); };
      };
      $("tlist").append(h("div", { class: "titem" + (t.id === activeTerm ? " on" : "") + (t.dead ? " dead" : ""), onclick: () => activateTerm(t.id) },
        ic(t.kind === "claude" ? "spark" : "terminal"), name, btn("x", "Kill this terminal", () => killTerm(t.id))));
    }
    $("termEmpty").hidden = terms.size > 0;
    // what is open now, for "Same terminals as last time". Dead ones stay in the list: quitting kills every terminal, and that must not empty it.
    if (rememberTerms) save("lastTerms", [...terms.values()].filter(t => !t.attached).map(t => ({ command: t.command, title: t.title, kind: t.kind, shell: t.shell, active: t.id === activeTerm })));
  }
  function activateTerm(id) {
    const t = terms.get(id);
    if (!t) return;
    activeTerm = id;
    for (const o of terms.values()) o.el.style.display = o.id === id ? "block" : "none";
    if (!t.attached) t.fit.fit(); // a joined terminal keeps the size it has, so the other window's view is not disturbed
    t.term.focus();
    renderTerms();
  }
  function killTerm(id) {
    const t = terms.get(id);
    if (!t) return;
    remember(closedTerms, { command: t.command, title: t.title, kind: t.kind, shell: t.shell });
    quiet(invoke("pty_kill", { id }));
    t.term.dispose(); t.el.remove(); terms.delete(id);
    if (activeTerm === id) { activeTerm = null; const next = [...terms.keys()].pop(); if (next !== undefined) activateTerm(next); }
    renderTerms();
  }
  async function newTerm(command, title, kind = "shell", shell = settings.shell) {
    if (!layout.panel) togglePanel();
    const el = h("div", { class: "termdiv" });
    el.style.display = "block";
    $("terms").append(el);
    for (const o of terms.values()) o.el.style.display = "none";
    $("termEmpty").hidden = true;
    const t = mkTerm(el); styleArea(t.term, "panel");
    t.fit.fit();
    ptyStarting++;
    try {
      const id = await invoke("pty_start", { rows: t.term.rows, cols: t.term.cols, command, shell, dir: (kind === "claude" ? settings.claudeDir || CLAUDE_DIR : settings.startDir) || null });
      terms.set(id, { id, title, kind, command, shell, el, ...t, dead: false });
      t.term.onData(d => quiet(invoke("pty_write", { id, data: d })));
      t.term.onResize(({ rows, cols }) => quiet(invoke("pty_resize", { id, rows, cols })));
      flush(termPending, id, t.term);
      activateTerm(id);
      return id;
    } catch (err) {
      toast(`Could not start "${title}": ${err}`, "error");
      t.term.dispose(); el.remove();
      if (activeTerm !== null) activateTerm(activeTerm); else renderTerms();
    } finally { ptyStarting--; }
  }
  // ---- terminals shared between windows: the desktop window and every web page (admins) can join the terminals the others started,
  // unless the web interface is set so that each person sees only their own (see scope.rs)
  const ptyTitle = i => {
    const c = (i.command || "").trim();
    const base = /^claude\b/.test(c) ? "Claude" : c ? c.split(/\s+/)[0] : labelFor(i.shell || shellInfo.default);
    const owner = i.owner || (WEB ? "desktop" : "");
    return owner ? `${base} (${owner})` : base;
  };
  // Join a terminal another window started: start from its screen as it is now, then follow the live output and type into it.
  async function attachTerm(info) {
    const el = h("div", { class: "termdiv fixed" });
    el.style.display = "none";
    $("terms").append(el);
    const t = mkTerm(el, true); styleArea(t.term, "panel");
    let snap;
    delete termPending[info.id]; // already on the screen the snapshot sends (the app updates it before it sends the output)
    try { snap = await invoke("pty_snapshot", { id: info.id }); } catch { t.term.dispose(); el.remove(); delete termPending[info.id]; return; }
    if (terms.has(info.id)) { t.term.dispose(); el.remove(); return; }
    t.term.resize(snap.cols, snap.rows);
    t.term.write(snap.data);
    const kind = /^claude\b/.test((info.command || "").trim()) ? "claude" : "shell";
    terms.set(info.id, { id: info.id, title: ptyTitle(info), kind, command: info.command, shell: info.shell, el, ...t, dead: !!info.dead, attached: true });
    if (info.dead) t.term.write("\r\n\x1b[2m[process exited, close this terminal with the x]\x1b[0m\r\n");
    else t.term.onData(d => quiet(invoke("pty_write", { id: info.id, data: d })));
    flush(termPending, info.id, t.term);
    renderTerms();
    if (activeTerm === null) activateTerm(info.id);
  }
  function dropTerm(id) {
    const t = terms.get(id);
    if (!t) return;
    t.term.dispose(); t.el.remove(); terms.delete(id); delete termPending[id];
    if (activeTerm === id) { activeTerm = null; const next = [...terms.keys()].pop(); if (next !== undefined) activateTerm(next); }
  }
  let termReconcileTimer = null;
  const wantReconcileTerms = () => { clearTimeout(termReconcileTimer); termReconcileTimer = setTimeout(reconcileTerms, 150); };
  async function reconcileTerms() { // join the terminals this window may see and does not have; drop joined ones that are gone or no longer visible
    if (WEB && !can("admin")) return; // terminals are for admins
    if (ptyStarting) { wantReconcileTerms(); return; }
    let list;
    try { list = await invoke("pty_list"); } catch { return; }
    const ids = new Set(list.map(i => i.id));
    for (const i of list) if (!terms.has(i.id)) await attachTerm(i);
    for (const t of [...terms.values()]) if (t.attached && !ids.has(t.id)) dropTerm(t.id);
    renderTerms();
  }
  listen("pty-opened", wantReconcileTerms);
  listen("web-resync", wantReconcileTerms);
  listen("scope-changed", wantReconcileTerms);

  // --mcp-config connects Claude to the app's ssh MCP server; the prompt file tells it what that server is for.
  // Claude will not remember "trust this folder" for a home folder, so its terminals start in their own folder.
  const CLAUDE_DIR = "~/ssh-claude";
  const CLAUDE = "claude --mcp-config {mcp} --append-system-prompt-file {prompt}";
  async function restoreTerms(list) {
    let active;
    for (const t of list.slice(0, 12)) {
      const id = await newTerm(t.command || "", t.title || "Terminal", t.kind === "claude" ? "claude" : "shell", t.shell ?? settings.shell);
      if (id !== undefined && t.active) active = id;
    }
    if (active !== undefined) activateTerm(active);
  }
  const newShell = (path = settings.shell) => newTerm("", labelFor(path || shellInfo.default), "shell", path); // empty command = a plain shell
  const newClaude = () => newTerm(CLAUDE, "Claude", "claude");
  async function newCustom() {
    const cmd = h("input", { type: "text", placeholder: "for example: codex" });
    let command = "";
    await modal({
      title: "Run a command in a new terminal",
      body: h("div", { class: "form" }, field("Command", cmd,
        "Runs in your shell, so normal shell syntax works. {mcp} becomes the MCP config file path and {prompt} the instructions file path.", true)),
      actions: [{ label: "Cancel" }, { label: "Open terminal", kind: "primary", onClick: () => { command = cmd.value.trim(); if (!command) return false; } }],
    });
    if (command) newTerm(command, command.split(/\s+/)[0]);
  }
  $("newTermBtn").onclick = () => newShell();

  async function shellSettings() {
    const known = shellInfo.list.includes(settings.shell);
    const sel = h("select", {},
      h("option", { value: "" }, `System default (${labelFor(shellInfo.default)})`),
      ...shellInfo.list.map(p => h("option", { value: p }, `${labelFor(p)}   ${p}`)),
      settings.shell && !known ? h("option", { value: settings.shell }, `Custom: ${settings.shell}`) : null);
    const input = h("input", { type: "text", value: settings.shell, placeholder: shellInfo.default });
    sel.value = settings.shell;
    sel.onchange = () => { input.value = sel.value; };
    const dir = h("input", { type: "text", value: settings.startDir || "", placeholder: "Your home folder" });
    const ldir = h("input", { type: "text", value: settings.logDir || "", placeholder: "~/ssh-claude-logs" });
    const logAll = h("input", { type: "checkbox" }), logRot = h("input", { type: "number", min: "0", value: String(settings.logRotate || 0) });
    logAll.checked = !!settings.logAll;
    const pasteSel = h("select", {}, h("option", { value: "multi" }, "Pastes of more than one line"), h("option", { value: "always" }, "Every paste"), h("option", { value: "never" }, "Never: paste straight in"));
    pasteSel.value = settings.pasteConfirm || "multi";
    const hostKeySel = h("select", {}, h("option", { value: "on" }, "Yes (recommended)"), h("option", { value: "off" }, "No: accept any key"));
    hostKeySel.value = settings.verifyHostKeys === false ? "off" : "on";
    const startupSel = h("select", {},
      h("option", { value: "last" }, "The same terminals as last time"),
      h("option", { value: "none" }, "No terminal"),
      h("option", { value: "default" }, `Your shell (${labelFor(settings.shell || shellInfo.default)})`),
      ...shellInfo.list.map(p => h("option", { value: p }, labelFor(p))),
      h("option", { value: "claude" }, "Claude"));
    startupSel.value = [...startupSel.options].some(o => o.value === settings.startup) ? settings.startup : "default";
    const keep = h("input", { type: "number", min: "0", max: "3600", value: String(settings.keepalive ?? 30), placeholder: "30" });
    const cdir = h("input", { type: "text", value: settings.claudeDir || "", placeholder: CLAUDE_DIR });
    await modal({
      title: "Terminal shell",
      body: h("div", { class: "form" },
        field("Shell for new terminals", sel, "Used by the plus button, Claude and other commands.", true),
        field("Or the path to any other shell", input,
          "Leave empty for your system default: PowerShell on Windows, your login shell on macOS and Linux.", true),
        field("Open when the app starts", startupSel, "The terminal that opens when you launch the app, or none. \"The same terminals as last time\" reopens each terminal that was open when you quit, with its command (Claude included), but not what was on its screen.", true),
        field("Claude folder", cdir, "Where Claude terminals start. Claude only remembers that you trust a folder when it is not your home folder, so this defaults to ~/ssh-claude (created for you).", true),
        field("Show the paste box for", pasteSel, "A box showing what is about to be pasted into an SSH tab, where you can edit it first.", true),
        field("Check SSH host keys", hostKeySel, "Remembers each device's key the first time you connect and refuses the connection if the key changes later, so a fake device cannot get your password. Turn it off only for lab gear whose keys keep changing.", true),
        field("Log folder", ldir, "Where session logs go when a session's log file name is left empty.", true),
        h("label", { class: "check wide" }, logAll, h("span", {}, "Save every session to a log file automatically")),
        field("Start a new log file at (MB)", logRot, "0 = never. A long session continues in name.2.log, name.3.log and so on.", true),
        field("SSH keepalive (seconds)", keep, "How often an SSH session asks the device whether it is still there, so firewalls do not drop an idle connection. 0 = never. Applies to sessions opened after saving.", true),
        field("Start folder", dir, "Where new terminals open. Leave empty for your home folder. If the folder does not exist, the home folder is used.", true)),
      actions: [{ label: "Cancel" }, { label: "Save", kind: "primary", onClick: () => { settings.startup = startupSel.value; settings.claudeDir = cdir.value.trim(); settings.pasteConfirm = pasteSel.value; settings.verifyHostKeys = hostKeySel.value !== "off"; settings.logDir = ldir.value.trim(); settings.logAll = logAll.checked; settings.logRotate = Math.max(0, +logRot.value || 0); settings.keepalive = Math.min(3600, Math.max(0, Math.round(keep.value === "" ? 30 : +keep.value || 0))); settings.startDir = dir.value.trim(); settings.shell = input.value.trim(); saveConfig(); updateStatus(); } }],
    });
  }

  // Help -> About
  async function about() {
    const info = await invoke("app_info");
    // in a remote window the URL comes from that server; the link has no href, so a middle-click cannot open it unchecked
    const open = () => WEB ? /^https:\/\//.test(info.repo) && window.open(info.repo, "_blank", "noopener") : quiet(invoke("open_repo"));
    await modal({
      title: "About " + info.name,
      body: h("div", { class: "form" },
        h("p", {}, h("b", {}, `Version ${info.version}`)),
        h("p", {}, "A desktop SSH and serial console client where you and an AI work in the same live sessions."),
        h("p", {}, "Source and releases: ", h("a", { onclick: e => { e.preventDefault(); open(); }, style: "user-select:text;cursor:pointer" }, info.repo))),
      actions: [{ label: "Close" }, { label: "Open on GitHub", kind: "primary", onClick: () => { open(); return false; } }],
    });
  }

  // View -> Neighbor discovery: what the switch this computer is plugged into says about itself (CDP / LLDP). Nothing is sent.
  async function discoveryWindow() {
    let ifaces = [], problem = "";
    try { ifaces = await invoke("discovery_interfaces"); } catch (e) { problem = String(e); }
    const sel = h("select", {}, ...ifaces.map(i => h("option", { value: i.name }, (i.description || i.name) + (i.ips.length ? `  (${i.ips.join(", ")})` : ""))));
    if (settings.discoveryIface && ifaces.some(i => i.name === settings.discoveryIface)) sel.value = settings.discoveryIface;
    const msg = h("p", {}), table = h("div", {});
    const go = h("button", { class: "btn primary", type: "button", disabled: !ifaces.length });
    let running = false, timer = null;
    const cell = (t, title) => h("td", { style: "padding:3px 10px 3px 0;vertical-align:top", title: title || "" }, t || "");
    async function show(st) {
      running = st.running;
      go.textContent = running ? "Stop listening" : "Start listening";
      sel.disabled = running;
      if (running) sel.value = st.iface;
      msg.textContent = st.problem || problem || (running
        ? (st.neighbors.length ? "Listening." : "Listening... a switch sends CDP or LLDP every 30 to 60 seconds, so the first answer can take about a minute.")
        : "Choose the adapter that is plugged into the switch, then start. Nothing is sent: this only listens.");
      table.textContent = "";
      if (st.neighbors.length) {
        table.append(h("table", { style: "font-size:12px;border-collapse:collapse;user-select:text" },
          h("tr", {}, ...["Switch", "IP", "Port", "Software version", "Seen"].map(t => h("th", { style: "text-align:left;padding:3px 10px 3px 0" }, t))),
          ...st.neighbors.map(n => h("tr", {}, cell(n.device, n.platform), cell(n.ip), cell(n.port), cell(n.version, n.versionFull), cell(`${n.protocol}, ${n.age}s ago`)))));
      }
    }
    go.onclick = async () => {
      try {
        if (running) await show(await invoke("discovery_stop"));
        else { settings.discoveryIface = sel.value; saveConfig(); await show(await invoke("discovery_start", { iface: sel.value })); }
      } catch (e) { toast(String(e), "error"); }
    };
    await show(await invoke("discovery_status"));
    timer = setInterval(async () => { try { await show(await invoke("discovery_status")); } catch {} }, 1000);
    try {
      await modal({
        title: "Neighbor discovery (CDP / LLDP)", wide: true,
        body: h("div", { class: "form" }, field("Adapter", sel, "On Windows this needs Npcap (npcap.com). On Linux and macOS it needs libpcap and the right to capture packets.", true), h("div", {}, go), msg, table),
        actions: [{ label: "Close" }],
      });
    } finally { clearInterval(timer); } // listening goes on if it was started; the window only shows it
  }

  // View -> TFTP server: off until the user turns it on. The AI can see whether it is on but cannot change it.
  async function tftpWindow() {
    let st = await invoke("tftp_status");
    const dir = h("input", { type: "text", value: settings.tftpDir || "", placeholder: "Default: the tftp folder in the settings folder" });
    const port = h("input", { type: "text", value: String(settings.tftpPort || 69) });
    const allow = h("input", { type: "text", value: settings.tftpAllow || "", placeholder: "for example 10.1.2.0/24, 10.5.0.9" });
    const logOn = h("input", { type: "checkbox" });
    logOn.checked = !!settings.tftpLog;
    logOn.onchange = async () => { // applies at once, whether or not the server is on
      try { settings.tftpLog = logOn.checked; saveConfig(); st = await invoke("tftp_set_log", { on: logOn.checked }); toast(logOn.checked ? "Connection log is on." : "Connection log is off.", "info"); }
      catch (e) { toast(String(e), "error"); logOn.checked = !logOn.checked; settings.tftpLog = logOn.checked; saveConfig(); }
    };
    await modal({
      title: "TFTP server",
      body: h("div", { class: "form" },
        h("p", {}, st.on ? `ON: listening on UDP port ${st.port}, folder ${st.dir}` : "OFF. It starts only when you turn it on, and never by itself."),
        field("Folder", dir, "Files are served from this one folder, by plain name. Used when you turn it on.", true),
        field("UDP port", port, "Devices expect 69. A port below 1024 may need extra rights on macOS and Linux.", true),
        field("Also allow these addresses", allow, "TFTP has no login, so only this computer, the devices of your open sessions (the address you connect to) and the addresses or ranges listed here, separated by commas, may use it. A device that sends TFTP from another address than you connect to (a loopback or source interface) must be listed. 0.0.0.0/0 allows every address.", true),
        h("label", { class: "check wide" }, logOn, h("span", {}, "Log connections")),
        h("p", { class: "hint" }, "Off by default. One line for each request: which address, read or write, which file, and whether it was done, failed or refused. It goes to tftp-connections.log in the settings folder (not the TFTP folder, so a device cannot read it). It changes at once."),
        h("p", {}, "While it is on, an allowed device can read and replace the files in the folder. Claude can see whether it is on, but only you can turn it on or off.")),
      actions: [{ label: "Close" }, { label: st.on ? "Turn off" : "Turn on", kind: "primary", onClick: async () => {
        try {
          settings.tftpDir = dir.value.trim(); settings.tftpPort = Number(port.value) || 69; settings.tftpAllow = allow.value.trim(); saveConfig();
          st = await invoke("tftp_set", { enabled: !st.on, dir: settings.tftpDir, port: settings.tftpPort, allow: settings.tftpAllow.split(/[\s,]+/).filter(Boolean), log: !!settings.tftpLog });
          toast(st.on ? `TFTP server is on (UDP port ${st.port}).` : "TFTP server is off.", "info");
        } catch (e) { toast(String(e), "error"); return false; }
      } }],
    });
  }

