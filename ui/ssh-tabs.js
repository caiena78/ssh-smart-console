// SSH and serial tabs, and the sessions shared between windows.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= SSH tabs =================
  const ssh = new Map(), sshPending = {};
  let activeSsh = null, mcpUp = false;
  listen("ssh-data", e => route(ssh, sshPending, e.payload.id, new Uint8Array(e.payload.data)));
  listen("log-error", e => { const s = ssh.get(e.payload.id); if (s) { s.logging = false; renderTabs(); } toast(String(e.payload.error), "error"); });
  listen("ssh-closed", e => {
    const s = ssh.get(e.payload.id);
    if (s) { s.logging = false; s.closed = true; s.term.write("\r\n\x1b[31m[disconnected]\x1b[0m\r\n"); renderTabs(); }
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
    const t = mkTerm(el, true);
    let snap;
    try { snap = await invoke("ssh_snapshot", { id: info.id }); } catch { t.term.dispose(); el.remove(); return; }
    if (ssh.has(info.id)) { t.term.dispose(); el.remove(); return; }
    t.term.resize(snap.cols, snap.rows);
    t.term.write(new Uint8Array(snap.data));
    ssh.set(info.id, { id: info.id, name: info.name, orig: info.name, logging: false, logPath: "", el, ...t, cfg: cfgFromInfo(info), closed: !!info.closed, attached: true });
    if (can("operator") && !info.closed) { t.term.onData(d => quiet(invoke("ssh_write", { id: info.id, data: d }))); watchPaste(el, info.id, t.term); }
    flush(sshPending, info.id, t.term);
    if (info.closed) t.term.write("\r\n\x1b[31m[disconnected]\x1b[0m\r\n");
    if (activeSsh === null) activate(info.id);
  }
  function dropTab(id) {
    const s = ssh.get(id);
    if (!s) return;
    s.term.dispose(); s.el.remove(); ssh.delete(id);
    if (activeSsh === id) { activeSsh = null; const next = [...ssh.keys()].pop(); if (next !== undefined) activate(next); }
  }
  async function reconcile() { // make this window's tabs match the sessions the app really has open
    if (connecting) { wantReconcile(); return; }
    let list;
    try { list = await invoke("ssh_list"); } catch { return; }
    const ids = new Set(list.map(i => i.id));
    for (const i of list) {
      const s = ssh.get(i.id);
      if (!s) { await attach(i); continue; }
      if (s.name !== i.name) s.name = i.name;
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
        onclick: () => activate(s.id),
        onauxclick: e => { if (e.button === 1) closeSsh(s.id); },
        oncontextmenu: e => { e.preventDefault(); tabMenu(s, e); },
      }, led(s.closed ? "down" : "ok"), s.logging ? h("i", { class: "rec", title: "Saving to " + s.logPath }) : null, h("span", { class: "nm" }, s.name), btn("x", "Close session", () => closeSsh(s.id)));
      $("tabs").append(t);
    }
    $("sshEmpty").hidden = ssh.size > 0;
    renderList();
    updateStatus();
  }

  function activate(id) {
    const s = ssh.get(id);
    if (!s) return;
    activeSsh = id;
    for (const o of ssh.values()) o.el.style.display = o.id === id ? "block" : "none";
    if (!s.attached) s.fit.fit();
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
    s.term.dispose(); s.el.remove(); ssh.delete(id);
    if (activeSsh === id) { activeSsh = null; const next = [...ssh.keys()].pop(); if (next !== undefined) activate(next); }
    renderTabs();
  }

  // Saving a session to a file (like PuTTY's logging). The options live on the saved session as logOn, logFile, logFormat, logAppend, logStamp.
  const logOptsOf = cfg => (cfg.logOn ? { file: cfg.logFile || "", dir: settings.logDir || "", format: cfg.logFormat || "text", append: cfg.logAppend !== false, stamp: !!cfg.logStamp } : null);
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
      if (err === true) { closeSsh(old.id, false); return; }
      if (/authentication failed/i.test(err)) { old.term.write("\x1b[31m[the login was refused, not trying again]\x1b[0m\r\n"); return; }
    }
    if (ssh.has(old.id)) old.term.write("\x1b[31m[gave up reconnecting]\x1b[0m\r\n");
  }
  async function connectInner(cfg, pw = "", jumpPw = "", retry = false) {
    const el = h("div", { class: "termdiv" });
    el.style.display = "block";
    $("sshwrap").append(el);
    for (const o of ssh.values()) o.el.style.display = "none";
    $("sshEmpty").hidden = true;
    const t = mkTerm(el);
    t.fit.fit();
    const serial = isSerial(cfg);
    t.term.write(`\x1b[2m${serial ? `Opening ${cfg.port}` : `Connecting to ${cfg.host}`}...\x1b[0m\r\n`);
    try {
      const common = { poff: cfg.poff || "", pon: cfg.pon || "", rows: t.term.rows, cols: t.term.cols, log: logOptsOf(cfg) };
      const r = isNet(cfg)
        ? await invoke("tcp_connect", { ...common, name: cfg.name || cfg.host, host: cfg.host, port: +cfg.port || 23, telnet: cfg.type === "telnet" })
        : serial
        ? await invoke("serial_connect", {
            ...common, name: cfg.name || cfg.port, port: cfg.port, baud: +cfg.baud || 9600, dataBits: +cfg.data || 8,
            parity: cfg.parity || "none", stopBits: +cfg.stop || 1, flow: cfg.flow || "none",
          })
        : await invoke("ssh_connect", {
            ...common, name: cfg.name || cfg.host, host: cfg.host, port: +cfg.port || 22, user: cfg.user, key: cfg.key || "", password: pw,
            credential: cfg.credential || "", // a vault login: the app looks up the secret itself
            opts: { agent: !!cfg.agent, jump: cfg.jump || "", jumpPassword: jumpPw },
          });
      t.term.write("\x1bc"); // clear "Connecting..." in write order (reset() could run before that text is parsed)
      ssh.set(r.id, { id: r.id, name: r.name, orig: r.name, logging: !!r.log, logPath: r.log || "", el, ...t, cfg: { ...cfg }, closed: false, ...(cfg.reconnect ? { pw, jpw: jumpPw } : {}) });
      t.term.onData(d => quiet(invoke("ssh_write", { id: r.id, data: d })));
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
      title: `Password for ${cfg.user}@${cfg.host}`,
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

