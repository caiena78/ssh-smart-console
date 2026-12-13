// right-click menus on a saved session and on an SSH tab.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ---- right-click menu on a saved session in the sidebar
  let sessClip = null; // { mode: "cut" | "copy", items: [sessions] } for Cut / Copy / Paste of sessions
  const folderKey = f => String(f || "Sessions");
  function uniqueIn(folder, base) { // "name (copy)", "name (copy 2)" ... that is not taken in that folder
    const taken = new Set(sessions.filter(x => (x.folder || "") === (folder || "")).map(x => String(x.name || "").toLowerCase()));
    let n = 1, name;
    do { name = `${base} (copy${n > 1 ? " " + n : ""})`; n++; } while (taken.has(name.toLowerCase()));
    return name;
  }
  function copyOf(src, folder, name) { // a copy you own: the NetBox marker is dropped so the sync does not treat it as managed
    const { netbox, ...rest } = JSON.parse(JSON.stringify(src));
    return { ...rest, folder, name };
  }
  const setAllFolders = open => { for (const p of new Set([...allFolders(), "Sessions"])) folderOpen.set(p, open); renderList(); };

  async function deleteSessions(targets) {
    const label = targets[0].name || targets[0].host || targets[0].port, nb = targets.some(x => x.netbox && !x.netbox.moved);
    const ok = await modal({ title: targets.length > 1 ? `Delete ${targets.length} sessions?` : "Delete this session?",
      body: h("div", {}, h("p", {}, targets.length > 1 ? `${targets.length} sessions will be removed from your saved sessions.` : `"${label}" will be removed from your saved sessions.`),
        nb ? h("p", { class: "warn" }, "It came from NetBox, so the next NetBox sync adds it again unless it no longer matches your filters.") : null),
      actions: [{ label: "Keep it" }, { label: "Delete", kind: "danger", value: true }] });
    if (ok) { sessions = sessions.filter(x => !targets.includes(x)); picked.clear(); saveConfig(); renderList(); }
  }
  function sessionMenu(s, ev) {
    const idx = () => sessions.indexOf(s), folder = s.folder || "", label = s.name || s.host || s.port, targets = targetsOf(s);
    openMenu(null, [
      ["plug", "Connect", "", () => openSession(s)],
      "-",
      ["", "Move to...", targets.length > 1 ? `${targets.length} sessions` : "", () => moveToDialog(targets)],
      ["", "Cut", "", () => { sessClip = { mode: "cut", items: targets }; }],
      ["", "Copy", "", () => { sessClip = { mode: "copy", items: targets }; }],
      ["", "Copy as path", folder ? `${folder}/${label}` : label, () => quiet(navigator.clipboard.writeText(folder ? `${folder}/${label}` : label))],
      ["plus", "Duplicate", "", () => { const c = copyOf(s, folder, uniqueIn(folder, label)); sessions.splice(idx() + 1, 0, c); saveConfig(); renderList(); toast(`Duplicated as "${c.name}".`, "ok"); }],
      ["", "Paste", sessClip ? `Into ${folderKey(folder)}` : "", () => pasteInto(folder), "", !sessClip],
      "-",
      ["search", "Find...", "", () => { $("filter").focus(); $("filter").select(); }],
      "-",
      ["trash", targets.length > 1 ? `Delete ${targets.length} sessions` : "Delete", "", () => deleteSessions(targets)],
      ...(s.netbox && s.netbox.moved ? [["", "Return to the NetBox tree", "The next sync puts it back", () => returnToTree(s)]] : []),
      ["pencil", "Rename", "", async () => {
        const name = h("input", { type: "text", value: s.name || "" });
        const ok = await modal({ title: "Rename session", body: h("div", { class: "form" }, field("Name", name, s.netbox ? "This session is managed by the NetBox sync, which sets the name again at the next sync." : "", true)),
          actions: [{ label: "Cancel" }, { label: "Rename", kind: "primary", value: true, onClick: () => { if (!name.value.trim()) { toast("Enter a name.", "error"); return false; } } }] });
        if (ok) { s.name = name.value.trim(); saveConfig(); renderList(); }
      }],
      "-",
      ["", "Expand all folders", "", () => setAllFolders(true)],
      ["", "Collapse all folders", "", () => setAllFolders(false)],
      "-",
      ["", (settings.showDesc === false ? "    " : "✓  ") + "Show descriptions", "The address under each name", () => { settings.showDesc = settings.showDesc === false; saveConfig(); renderList(); }],
      "-",
      ["", "Export selected session...", "No vault logins", async () => {
        const { credential, netbox, ...clean } = s;
        try { if (await invoke("export_sessions", { sessions: [clean] })) toast("Session exported. Vault logins are not in the file; auto-login rules, proxy and key path are, as typed.", "ok"); } catch (e) { toast(String(e), "error"); }
      }],
      "-",
      ["sliders", "Properties...", "", () => { const k = idx(); if (k >= 0) editSession(k); }],
    ], true, { x: ev.clientX, y: ev.clientY });
  }

  // ---- right-click menu on an SSH tab
  const sameSession = (a, b) => where(a) === where(b) && (a.name || "") === (b.name || "");
  const savedIndex = cfg => sessions.findIndex(x => sameSession(x, cfg));

  function renameTab(s) {
    const name = h("input", { type: "text", value: s.name });
    return modal({
      title: "Rename tab",
      body: h("div", { class: "form" }, field("Name", name, "AI tools use this name to pick the session, so it also changes there.", true)),
      actions: [{ label: "Cancel" }, { label: "Rename", kind: "primary", onClick: async () => {
        try { s.name = await invoke("ssh_rename", { id: s.id, name: name.value }); renderTabs(); }
        catch (e) { toast(String(e), "error"); return false; }
      } }],
    });
  }
  async function setTabName(s, name) { try { s.name = await invoke("ssh_rename", { id: s.id, name }); renderTabs(); } catch (e) { toast(String(e), "error"); } }

  function disconnectTab(s) {
    if (s.closed) return;
    quiet(invoke("ssh_close", { id: s.id }));
    s.closed = true;
    s.term.write("\r\n\x1b[31m[disconnected]\x1b[0m\r\n");
    renderTabs();
  }
  function reconnectTab(s) {
    const cfg = { ...s.cfg };
    closeSsh(s.id, false); // not a "closed session" to reopen: it is coming straight back
    openSession(cfg);
  }
  function fontDialog(s) {
    const size = h("input", { type: "number", min: "8", max: "32", value: String(s.term.options.fontSize) });
    const all = h("input", { type: "checkbox" });
    return modal({
      title: "Terminal font size",
      body: h("div", { class: "form" }, field("Size (points)", size, "From 8 to 32.", true),
        h("label", { class: "check wide" }, all, h("span", {}, "Use this size for new tabs and terminals too"))),
      actions: [{ label: "Cancel" }, { label: "Apply", kind: "primary", onClick: () => {
        const n = Math.round(+size.value);
        if (!(n >= 8 && n <= 32)) { toast("Choose a size from 8 to 32.", "error"); return false; }
        s.term.options.fontSize = n; s.fit.fit();
        if (all.checked) { settings.fontSize = n; saveConfig(); }
      } }],
    });
  }
  async function closeMany(list, what) {
    if (!list.length) return;
    const live = list.filter(x => !x.closed).length;
    if (live > 1 && !(await modal({ title: "Close " + what + "?", body: h("p", {}, `${live} connected sessions will be disconnected.`),
        actions: [{ label: "Keep them" }, { label: "Close them", kind: "danger", value: true }] }))) return;
    for (const x of list) closeSsh(x.id);
  }
  async function startLogDialog(s) {
    const lg = logFields(s.cfg);
    const ok = await modal({ title: "Save this session to a file", body: h("div", { class: "form" }, ...lg.rows),
      actions: [{ label: "Cancel" }, { label: "Start logging", kind: "primary", value: true }] });
    if (!ok) return;
    const v = lg.value();
    try {
      s.logPath = await invoke("log_start", { id: s.id, name: s.name, host: s.cfg.host || s.cfg.port || "", opts: { file: v.logFile, dir: settings.logDir || "", format: v.logFormat, append: v.logAppend, stamp: v.logStamp, rotate_mb: +settings.logRotate || 0 } });
      s.logging = true; renderTabs(); toast("Saving this session to " + s.logPath, "ok");
    } catch (e) { toast(String(e), "error"); }
  }
  async function stopLog(s) {
    await quiet(invoke("log_stop", { id: s.id }));
    s.logging = false; renderTabs(); toast("Log saved to " + s.logPath, "ok");
  }
  function tabMenu(s, ev) {
    const all = [...ssh.values()], i = all.indexOf(s), saved = savedIndex(s.cfg) >= 0;
    openMenu(null, [
      ["pencil", "Rename", "", () => renameTab(s)],
      ["", "Reset name", s.orig, () => setTabName(s, s.orig), "", s.name === s.orig],
      ["plug", "Reconnect", "", () => reconnectTab(s)],
      ["", "Disconnect", "", () => disconnectTab(s), "", s.closed],
      "-",
      ["x", "Close", "", () => closeSsh(s.id), "Ctrl+F4"],
      ["", "Close disconnected tabs", "", () => closeMany(all.filter(x => x.closed), "disconnected tabs"), "", !all.some(x => x.closed)],
      ["", "Close other tabs", "", () => closeMany(all.filter(x => x !== s), "the other tabs"), "", all.length < 2],
      ["", "Close tabs to the right", "", () => closeMany(all.slice(i + 1), "the tabs to the right"), "", i === all.length - 1],
      ["", "Close all tabs", "", () => closeMany(all, "all tabs")],
      "-",
      splitIds?.includes(s.id) ? ["", "Close the split", "", unsplit] : ["", "Show beside the active tab", "Two sessions side by side", () => splitWith(s.id), "", all.length < 2 || s.id === activeSsh],
      ...(WEB || isSerial(s.cfg) || isNet(s.cfg) ? [] : [["", "Files (SFTP)...", "Browse, upload and download", () => sftpWindow(s), "", s.closed]]),
      ["", "Send commands...", "Type commands into this session, with waits", () => sendToSessions([s]), "", s.closed || s.attached],
      ...(WEB || s.attached ? [] : [["", "Move to a new window", "Its own window, for another monitor", () => detachTab(s), "", s.closed]]),
      ["plus", "Clone session", "Another connection to the same device", () => openSession({ ...s.cfg })],
      ["", "Session options...", saved ? "" : "Save the session first", () => { const k = savedIndex(s.cfg); if (k >= 0) editSession(k); else toast("This tab is not a saved session yet. Choose Save session first.", "info"); }, "", !saved],
      ["sliders", "Font...", "", () => fontDialog(s)],
      s.logging ? ["", "Stop logging", s.logPath, () => stopLog(s)] : ["", "Start logging...", "Save this session to a file", () => startLogDialog(s), "", s.closed],
      ["", "Save session...", saved ? "Already saved" : "", () => {
        const { netbox, ...copy } = s.cfg; // a copy you made yourself, not one the NetBox sync manages
        sessions.push({ folder: "", ...copy }); saveConfig(); renderList(); toast(`Saved "${copy.name || where(copy)}" to your sessions.`, "ok");
      }, "", saved],
    ], true, { x: ev.clientX, y: ev.clientY });
  }
  addEventListener("keydown", e => { if (e.ctrlKey && e.key === "F4" && activeSsh !== null) { e.preventDefault(); closeSsh(activeSsh); } });

