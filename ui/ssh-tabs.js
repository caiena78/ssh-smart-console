// SSH and serial tabs, and the sessions shared between windows.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= SSH tabs =================
  const ssh = new Map(), sshPending = {};
  let activeSsh = null, mcpUp = false, mcpPort = 8765;
  let splitIds = null; // two tab ids shown side by side, or null
  // Moving a tab to a new window: each session has one owner window. The main window remembers which ids it handed off (id -> window label) and
  // ignores them; a moved-tab window only looks at its own ids. A window that does not show a session throws its output away.
  const handedOff = new Map(), ownIds = new Set(DETACHED ? DETACHED.ids : []);
  const foreign = id => (DETACHED ? !ownIds.has(id) : handedOff.has(id));
  const announce = id => window.__TAURI__.event.emit("tab-owned", { id, label: DETACHED.label });
  listen("tab-owned", e => { if (!DETACHED || e.payload.label !== DETACHED.label) { handedOff.delete(e.payload.id); if (!DETACHED) handedOff.set(e.payload.id, e.payload.label); else ownIds.delete(e.payload.id); dropTab(e.payload.id); renderTabs(); } });
  listen("tabs-returned", e => { for (const [id, l] of [...handedOff]) if (l === e.payload.label) handedOff.delete(id); wantReconcile(); }); // that window closed: its tabs come back as joined tabs
  listen("ssh-data", e => {
    if (foreign(e.payload.id)) return;
    const bytes = Uint8Array.from(atob(e.payload.data), c => c.charCodeAt(0)); // base64 from the app
    tapOutput(e.payload.id, bytes); // auto-login rules and scripts read the plain output; the terminal gets the colored one
    route(ssh, sshPending, e.payload.id, highlight(e.payload.id, bytes));
  });
  // ---- connection health: the app reads each session's TCP counters and says when the link light should be yellow (see netstat.rs)
  const ledState = s => (s.closed ? "down" : s.health?.warn ? "warn" : "ok");
  const ledTitle = s => (s.closed ? "Disconnected" : s.health?.text || "Connected");
  function paintLed(s) { if (s.ledEl) { s.ledEl.className = "led " + ledState(s); s.ledEl.title = ledTitle(s); } }
  listen("ssh-health", e => {
    const s = ssh.get(e.payload.id);
    if (s) { s.health = { warn: !!e.payload.warn, text: String(e.payload.text || "") }; paintLed(s); } // in place: an open tooltip stays put
  });
  listen("log-error", e => { const s = ssh.get(e.payload.id); if (s) { s.logging = false; renderTabs(); } toast(String(e.payload.error), "error"); });
  listen("ssh-closed", e => {
    const s = ssh.get(e.payload.id);
    if (s) {
      const was = s.closed; // already closed by the user's Disconnect: not a drop, so no reconnect
      s.logging = false; s.closed = true; s.term.write("\r\n\x1b[31m[disconnected]\x1b[0m\r\n"); renderTabs();
      if (!was && s.cfg?.reconnect && !s.attached && !s.retrying) { s.retrying = true; autoReconnect(s).finally(() => { s.retrying = false; }); }
    }
    wantReconcile(); // another window may have closed it for good
  });

  // ---- sessions shared between windows: the desktop window and every web page show the same open sessions
  let connecting = 0, reconcileTimer = null;
  const wantReconcile = () => { clearTimeout(reconcileTimer); reconcileTimer = setTimeout(reconcile, 150); };
  function cfgFromInfo(i) { // what a window that did not open the session knows about it: the address, from the app's list
    if (!i.host && !i.user) {
      const m = /^(\S+) (\d+) (\d)([NOE])(\d)/.exec(String(i.info)) || [];
      return { type: "serial", name: i.name, port: m[1] || String(i.info).split(" ")[0], baud: m[2] || "9600", data: m[3] || "8", parity: { O: "odd", E: "even" }[m[4]] || "none", stop: m[5] || "1" };
    }
    return { name: i.name, host: i.host, port: (String(i.info).match(/:(\d+)$/) || [])[1] || "22", user: i.user };
  }
  // Join a session another window opened: start from the screen as it is now, then follow the live output. A joined tab keeps the size
  // the session already has (it never resizes it), so the other window's view is not disturbed.
  async function attach(info) {
    const el = h("div", { class: "termdiv fixed" });
    el.style.display = "none";
    $("sshwrap").append(el);
    const t = mkTerm(el, true); styleArea(t.term, "ssh");
    let snap;
    delete sshPending[info.id]; // already on the screen the snapshot sends (the app updates it before it sends the output)
    try { snap = await invoke("ssh_snapshot", { id: info.id }); } catch { t.term.dispose(); el.remove(); return; }
    if (ssh.has(info.id)) { t.term.dispose(); el.remove(); return; }
    t.term.resize(snap.cols, snap.rows);
    t.term.write(new Uint8Array(snap.data));
    ssh.set(info.id, { id: info.id, name: info.name, orig: info.name, logging: false, logPath: "", el, ...t, cfg: cfgFromInfo(info), closed: !!info.closed, attached: true, health: info.health || null });
    tapReady(info.id);
    if (can("operator") && !info.closed) { t.term.onData(d => quiet(invoke("ssh_write", { id: info.id, data: d }))); watchPaste(el, info.id, t.term); }
    flush(sshPending, info.id, t.term);
    if (info.closed) t.term.write("\r\n\x1b[31m[disconnected]\x1b[0m\r\n");
    if (activeSsh === null) activate(info.id);
  }
  // Take over a session another window handed us: unlike attach(), this window owns it (rules, scripts, reconnect, resizing).
  async function adopt(info, cfg) {
    const el = h("div", { class: "termdiv" });
    el.style.display = "none";
    $("sshwrap").append(el);
    const t = mkTerm(el);
    styleTerm(t.term, cfg);
    let snap;
    delete sshPending[info.id]; // as in attach(): already in the snapshot
    try { snap = await invoke("ssh_snapshot", { id: info.id }); } catch { t.term.dispose(); el.remove(); return; }
    if (ssh.has(info.id)) { t.term.dispose(); el.remove(); return; }
    t.term.resize(snap.cols, snap.rows);
    t.term.write(new Uint8Array(snap.data));
    ssh.set(info.id, { id: info.id, name: info.name, orig: info.name, logging: false, logPath: "", el, ...t, cfg: { ...cfg }, closed: !!info.closed, health: info.health || null });
    tapReady(info.id, false); // the auto-login rules already ran in the window that opened it: re-armed here they would type the password into the next prompt (an ssh hop to another device)
    t.term.onData(d => quiet(invoke("ssh_write", { id: info.id, data: backspaceKey(cfg, d) })));
    antiIdle(info.id, cfg, t.term); // the window that owns the tab keeps it alive; the old window's timer stopped when the tab left it
    watchPaste(el, info.id, t.term);
    t.term.onResize(({ rows, cols }) => quiet(invoke("ssh_resize", { id: info.id, rows, cols })));
    flush(sshPending, info.id, t.term);
    if (info.closed) t.term.write("\r\n\x1b[31m[disconnected]\x1b[0m\r\n");
    if (activeSsh === null) activate(info.id);
    announce(info.id);
  }
  // Move a tab to a window of its own. The session keeps running; this window just stops showing it.
  async function detachTab(s) {
    if (s.attached) { toast("Move the tab from the window that opened it.", "info"); return; }
    let label;
    try { label = await invoke("window_open", { ids: [s.id], cfgs: { [s.id]: s.cfg } }); } catch (e) { toast(String(e), "error"); return; }
    if (DETACHED) ownIds.delete(s.id); else handedOff.set(s.id, label);
    dropTab(s.id); renderTabs();
  }
  function dropTab(id) {
    const s = ssh.get(id);
    if (!s) return;
    s.term.dispose(); s.el.remove(); ssh.delete(id); decoders.delete(id);
    if (splitIds?.includes(id)) splitIds = null;
    if (activeSsh === id) { activeSsh = null; const next = [...ssh.keys()].pop(); if (next !== undefined) activate(next); }
  }
  async function reconcile() { // make this window's tabs match the sessions the app really has open
    if (connecting) { wantReconcile(); return; }
    let list;
    try { list = (await invoke("ssh_list")).filter(i => !foreign(i.id)); } catch { return; }
    const ids = new Set(list.map(i => i.id));
    for (const i of list) {
      const s = ssh.get(i.id);
      if (!s) { await (DETACHED?.cfgs?.[i.id] ? adopt(i, DETACHED.cfgs[i.id]) : attach(i)); continue; }
      if (s.name !== i.name) s.name = i.name;
      if (i.health) s.health = i.health;
      if (i.closed && !s.closed) { s.closed = true; s.term.write("\r\n\x1b[31m[disconnected]\x1b[0m\r\n"); }
    }
    for (const s of [...ssh.values()]) if (!ids.has(s.id)) dropTab(s.id);
    renderTabs();
  }
  listen("ssh-opened", wantReconcile);
  listen("ssh-renamed", wantReconcile);
  listen("web-resync", wantReconcile);
  listen("scope-changed", wantReconcile); // who sees what was changed: look again at which sessions this window may have


  function renderTabs() {
    $("tabs").textContent = "";
    for (const s of ssh.values()) {
      const t = h("div", {
        class: "tab" + (s.id === activeSsh ? " on" : ""), title: where(s.cfg),
        onclick: () => activate(s.id), draggable: "true",
        ondragstart: e => { e.dataTransfer.setData("text/plain", String(s.id)); e.dataTransfer.effectAllowed = "move"; },
        ondragover: e => { e.preventDefault(); e.currentTarget.classList.add("dragover"); },
        ondragleave: e => e.currentTarget.classList.remove("dragover"),
        ondrop: e => { e.preventDefault(); moveTab(+e.dataTransfer.getData("text/plain"), s.id); },
        onauxclick: e => { if (e.button === 1) closeSsh(s.id); },
        oncontextmenu: e => { e.preventDefault(); tabMenu(s, e); },
      }, (s.ledEl = h("i", { class: "led " + ledState(s), title: ledTitle(s) })), s.logging ? h("i", { class: "rec", title: "Saving to " + s.logPath }) : null, h("span", { class: "nm" }, s.name), btn("x", "Close session", () => closeSsh(s.id)));
      $("tabs").append(t);
    }
    $("sshEmpty").hidden = ssh.size > 0;
    renderList();
    updateStatus();
  }

  // Drag a tab onto another to put it in that place.
  function moveTab(from, to) {
    if (from === to || !ssh.has(from) || !ssh.has(to)) { renderTabs(); return; }
    const order = [...ssh.entries()], i = order.findIndex(([k]) => k === from), [item] = order.splice(i, 1);
    order.splice(order.findIndex(([k]) => k === to), 0, item);
    ssh.clear(); for (const [k, v] of order) ssh.set(k, v);
    renderTabs();
  }
  // Show two tabs side by side: `id` next to the tab that is active now. Clicking a tab in a split replaces the pane you were typing in.
  function splitWith(id) {
    if (id === activeSsh || !ssh.has(id) || activeSsh === null) { toast("Click another tab first, then right-click the one to show beside it.", "info"); return; }
    splitIds = [activeSsh, id];
    activate(id);
  }
  function unsplit() { splitIds = null; if (activeSsh !== null) activate(activeSsh); }
  function activate(id) {
    const s = ssh.get(id);
    if (!s) return;
    if (splitIds && !splitIds.includes(id)) splitIds = splitIds.map(x => (x === activeSsh ? id : x));
    if (splitIds && !splitIds.every(x => ssh.has(x))) splitIds = null;
    activeSsh = id;
    const shown = splitIds || [id];
    for (const o of ssh.values()) {
      const i = shown.indexOf(o.id), two = shown.length > 1;
      o.el.style.display = i < 0 ? "none" : "block";
      o.el.style.left = two && i === 1 ? "50%" : ""; o.el.style.right = two && i === 0 ? "50%" : "";
      o.el.style.borderLeft = two && i === 1 ? "1px solid var(--line)" : "";
      if (i >= 0 && !o.attached) o.fit.fit();
      if (!o.focusHooked) { o.focusHooked = true; o.el.addEventListener("focusin", () => { if (splitIds && activeSsh !== o.id) activate(o.id); }); } // click into the other pane
    }
    s.term.focus();
    quiet(invoke("set_active", { id }));
    renderTabs();
  }
  const cycleSsh = d => {
    const ids = [...ssh.keys()];
    if (ids.length > 1) activate(ids[(ids.indexOf(activeSsh) + d + ids.length) % ids.length]);
  };

  function closeSsh(id, keep = true) {
    const s = ssh.get(id);
    if (!s) return;
    if (keep) remember(closedSessions, { cfg: s.cfg });
    quiet(invoke("ssh_close", { id }));
    s.term.dispose(); s.el.remove(); ssh.delete(id); decoders.delete(id);
    if (splitIds?.includes(id)) splitIds = null;
    if (activeSsh === id) { activeSsh = null; const next = [...ssh.keys()].pop(); if (next !== undefined) activate(next); }
    renderTabs();
  }

  // Saving a session to a file (like PuTTY's logging). The options live on the saved session as logOn, logFile, logFormat, logAppend, logStamp.
  const logOptsOf = cfg => (cfg.logOn || settings.logAll ? { file: cfg.logFile || "", dir: settings.logDir || "", format: cfg.logFormat || "text", append: cfg.logAppend !== false, stamp: !!cfg.logStamp, rotate_mb: +settings.logRotate || 0 } : null);
  const LOG_HELP = "Codes in the file name: &N session name, &H host, &Y &M &D date, &T time, && an ampersand. A folder that does not exist is created.";
  function logFields(init) { // the controls shared by the session editor and the tab menu's Start logging
    const file = h("input", { type: "text", value: init.logFile || "", placeholder: `Default: ${settings.logDir || "~/ssh-claude-logs"}/&N_&Y&M&D_&T.log` });
    const format = h("select", {}, h("option", { value: "text" }, "Readable text (colours and cursor codes removed)"), h("option", { value: "raw" }, "Everything the device sent, exactly"));
    format.value = init.logFormat === "raw" ? "raw" : "text";
    const append = h("select", {}, h("option", { value: "append" }, "Append: add to the end of the file"), h("option", { value: "replace" }, "Overwrite: replace the file each time"));
    append.value = init.logAppend === false ? "replace" : "append";
    const stamp = h("input", { type: "checkbox" });
    stamp.checked = !!init.logStamp;
    return { file, format, append, stamp,
      rows: [field("Log file", file, LOG_HELP, true), field("What to save", format, "", true), field("Append or overwrite", append, "What to do when the log file already exists. Overwrite starts the file again every time the session connects or logging starts.", true),
             h("label", { class: "check wide" }, stamp, h("span", {}, "Start each line with the time it arrived"))],
      value: () => ({ logFile: file.value.trim(), logFormat: format.value, logAppend: append.value === "append", logStamp: stamp.checked }) };
  }

  async function connect(cfg, pw = "", jumpPw = "", retry = false) {
    connecting++; // while this window is opening a session, it does not also "join" it
    try { return await connectInner(cfg, pw, jumpPw, retry); } finally { connecting--; wantReconcile(); }
  }
  // A dropped connection is retried by the window that opened it (never by one that joined it), with growing pauses, five times.
  // It stops at once when the login was refused: trying again with the same password would lock an account.
  // The password is kept in this window's memory for that, only for sessions set to reconnect, and never saved.
  async function autoReconnect(old) {
    for (let n = 1; n <= 5 && ssh.has(old.id); n++) {
      old.term.write(`\x1b[33m[reconnecting in ${5 * 2 ** (n - 1)} s, attempt ${n} of 5]\x1b[0m\r\n`);
      await new Promise(r => setTimeout(r, 5000 * 2 ** (n - 1)));
      if (!ssh.has(old.id)) return; // the user closed the tab
      const err = await connect(old.cfg, old.pw || "", old.jpw || "", true);
      if (err === true) {
        const fresh = [...ssh.values()].pop(); // the tab just opened: it took "name (2)" while the dead one still held the name
        closeSsh(old.id, false);
        if (fresh && fresh.name !== old.name) setTabName(fresh, old.name);
        return;
      }
      if (/authentication failed/i.test(err)) { old.term.write("\x1b[31m[the login was refused, not trying again]\x1b[0m\r\n"); return; }
    }
    if (ssh.has(old.id)) old.term.write("\x1b[31m[gave up reconnecting]\x1b[0m\r\n");
  }
  // Anti-idle: a string sent after N quiet seconds so the device does not log us out. The timer ends with the tab (or when the tab leaves this window).
  function antiIdle(id, cfg, term) {
    const idleMs = (+cfg.idleSecs || 0) * 1000, idleStr = String(cfg.idleSend || "").replace(/\\(x[0-9a-f]{2}|[rn\\])/gi, (m, c) => (c[0] === "x" || c[0] === "X" ? String.fromCharCode(parseInt(c.slice(1), 16)) : { r: "\r", n: "\n", "\\": "\\" }[c.toLowerCase()]));
    if (!idleMs || !idleStr) return;
    let lastKey = Date.now();
    term.onData(() => { lastKey = Date.now(); });
    const tm = setInterval(() => {
      const s = ssh.get(id);
      if (!s || s.closed || s.term !== term) return clearInterval(tm);
      if (Date.now() - lastKey >= idleMs) { lastKey = Date.now(); quiet(invoke("ssh_write", { id, data: idleStr })); }
    }, 1000);
  }
  async function connectInner(cfg, pw = "", jumpPw = "", retry = false) {
    const el = h("div", { class: "termdiv" });
    el.style.display = "block";
    $("sshwrap").append(el);
    for (const o of ssh.values()) o.el.style.display = "none";
    $("sshEmpty").hidden = true;
    const t = mkTerm(el);
    styleTerm(t.term, cfg); // this session's color scheme and font size, or the defaults
    t.fit.fit();
    const serial = isSerial(cfg);
    t.term.write(`\x1b[2m${serial ? `Opening ${cfg.port}` : `Connecting to ${cfg.host}`}...\x1b[0m\r\n`);
    try {
      const common = { poff: cfg.poff || "", pon: cfg.pon || "", rows: t.term.rows, cols: t.term.cols, log: logOptsOf(cfg) };
      const r = isNet(cfg)
        ? await invoke("tcp_connect", { ...common, name: cfg.name || cfg.host, host: cfg.host, port: +cfg.port || 23, telnet: cfg.type === "telnet", term: termOpt(cfg, "term", "") })
        : serial
        ? await invoke("serial_connect", {
            ...common, name: cfg.name || cfg.port, port: cfg.port, baud: +cfg.baud || 9600, dataBits: +cfg.data || 8,
            parity: cfg.parity || "none", stopBits: +cfg.stop || 1, flow: cfg.flow || "none",
          })
        : await invoke("ssh_connect", {
            ...common, name: cfg.name || cfg.host, host: cfg.host, port: +cfg.port || 22, user: SessionTools.loginFor(cfg), key: cfg.key || "", password: pw,
            credential: cfg.credential || "", // a vault login: the app looks up the secret itself
            opts: { agent: !!cfg.agent, jump: cfg.jump || "", jumpPassword: jumpPw, term: termOpt(cfg, "term", ""), forwards: cfg.forwards || "", proxy: cfg.proxy || "" },
          });
      t.term.write("\x1bc"); // clear "Connecting..." in write order (reset() could run before that text is parsed)
      if (DETACHED) { ownIds.add(r.id); announce(r.id); }
      ssh.set(r.id, { id: r.id, name: r.name, orig: r.name, logging: !!r.log, logPath: r.log || "", el, ...t, cfg: { ...cfg }, closed: false, ...(cfg.reconnect ? { pw, jpw: jumpPw } : {}) });
      tapReady(r.id);
      t.term.onData(d => quiet(invoke("ssh_write", { id: r.id, data: backspaceKey(cfg, d) })));
      antiIdle(r.id, cfg, t.term);
      watchPaste(el, r.id, t.term);
      t.term.onResize(({ rows, cols }) => quiet(invoke("ssh_resize", { id: r.id, rows, cols })));
      flush(sshPending, r.id, t.term);
      activate(r.id);
      return true;
    } catch (err) {
      t.term.dispose(); el.remove();
      if (!serial && !retry && String(err).includes("host key has changed") && await replaceHostKey(cfg, err)) return connectInner(cfg, pw, jumpPw);
      if (!retry) toast(serial ? String(err) : `Could not connect to ${cfg.host}: ${err}`, "error"); // the serial error already names the port
      if (activeSsh !== null) activate(activeSsh); else renderTabs();
      return String(err);
    }
  }

  // A device answered with a different key than the one saved. Nothing was sent to it. Ask before trusting the new key.
  async function replaceHostKey(cfg, err) {
    let ok = false;
    await modal({
      title: `The key of ${cfg.host} has changed`,
      body: h("div", { class: "form" }, h("pre", { style: "white-space:pre-wrap;user-select:text" }, String(err).replace(/^Error:\s*/, ""))),
      actions: [{ label: "Cancel" }, { label: "Forget the old key and connect", kind: "primary", onClick: () => { ok = true; } }],
    });
    if (ok) await invoke("ssh_forget_host_key", { host: cfg.host, port: +cfg.port || 22 });
    return ok;
  }

  async function askPassword(cfg) {
    const pw = h("input", { type: "password", autocomplete: "off" });
    let value = null;
    await modal({
      title: `Password for ${SessionTools.loginFor(cfg)}@${cfg.host}`,
      body: h("div", { class: "form" }, field("Password", pw, "Passwords are never saved.", true)),
      actions: [{ label: "Cancel" }, { label: "Connect", kind: "primary", onClick: () => { value = pw.value; } }],
    });
    return value;
  }
  async function openSession(cfg) {
    if (isSerial(cfg) || isNet(cfg)) return connect(cfg); // a console cable, telnet and raw TCP have no password to ask for first
    const j = cfg.jump && sessions.find(x => !x.type && x.name === cfg.jump);
    if ((cfg.credential || j?.credential) && !(await unlockVault())) return; // a vault login: the secret comes from the vault, which must be open
    const pw = cfg.credential || cfg.key || cfg.agent ? "" : await askPassword(cfg);
    if (pw === null) return;
    let jpw = ""; // the jump host needs its own password unless it has a vault login, a key or the agent
    if (j && !j.credential && !j.key && !j.agent) { jpw = await askPassword(j); if (jpw === null) return; }
    return connect(cfg, pw, jpw);
  }

