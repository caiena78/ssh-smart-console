// shortcuts and start-up (runs last).
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ---------- shortcuts ----------
  addEventListener("keydown", e => {
    if (!isShortcut(e) || !$("modal").hidden) return;
    e.preventDefault();
    // as the menus, a web role gets only what it may do (the server refuses the rest either way)
    if (e.code === "Backquote") { if (can("admin")) e.shiftKey ? newShell() : togglePanel(); }
    else if (e.code === "KeyN") { if (can("admin")) editSession(-1); }
    else if (e.code === "KeyK") { if (can("operator")) quickConnect(); }
    else if (e.code === "KeyT") { if (can("admin")) reopenTerm(); }
    else if (e.code === "KeyB") toggleSidebar();
    else cycleSsh(e.code === "PageDown" ? 1 : -1);
  });

  // ---------- start ----------
  renderMenubar();
  (async () => {
    await loadConfig(); // sessions and settings come from config.json
    renderList(); renderTabs(); renderTerms(); renderCmdBar();
    await refreshPolicy();
    if (!WEB) {
      quiet(invoke("vault_set_idle", { minutes: settings.idleLock ?? 15 }));
      quiet(invoke("set_review_timeout", { secs: settings.reviewSecs || 0 }));
      quiet(invoke("prompt_info", { path: settings.promptPath || "" })); // tell the backend which prompt file to use, and create it if needed
    }
    refreshVault(); pollMcp(); setInterval(pollMcp, 5000);
    if (!WEB || can("admin")) { try { const si = await invoke("shells"); if (si) shellInfo = si; } catch {} }
    updateStatus();
    await reconcile(); // join the sessions that are already open
    if (!DETACHED) await reconcileTerms(); // and the terminals
    if (!WEB && !DETACHED) { // started from a desktop shortcut made by the session toolbar
      const want = await invoke("startup_session").catch(() => null), s = want && sessions.find(x => (x.name || x.host || x.port) === want);
      if (s) openSession(s); else if (settings.quickOnStart) quickConnect();
    }
    // The desktop opens a terminal on launch. A browser opens nothing for you: open the terminal (admins) yourself when you want it.
    if (!WEB && !DETACHED) requestAnimationFrame(async () => {
      const s = settings.startup || "default";
      const last = s === "last" ? load("lastTerms", null) : null;
      if (Array.isArray(last)) await restoreTerms(last); // [] is a real answer: you closed them all
      else if (s === "claude") await newClaude();
      else if (s !== "none") await newShell(s === "default" || s === "last" ? settings.shell : s); // "last" with nothing saved yet: a plain shell
      rememberTerms = true;
      renderTerms();
    });
  })();
