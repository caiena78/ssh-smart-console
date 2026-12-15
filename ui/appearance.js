// the menu bar, colors and fonts.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ---- menu bar
  // ---------- colors and fonts (View menu): kept in this browser/window only, applied through the CSS variables ----------
  const LOOKS = {
    dark: { bg0: "#12161b", bg1: "#1a2027", bg2: "#232b34", text: "#d9e0e7", muted: "#8794a3", accent: "#4cc9f0" },
    light: { bg0: "#ffffff", bg1: "#f3f5f7", bg2: "#e4e8ec", text: "#1b232b", muted: "#55616d", accent: "#0b6fa4" },
    contrast: { bg0: "#000000", bg1: "#0b0b0b", bg2: "#1c1c1c", text: "#ffffff", muted: "#c8c8c8", accent: "#ffd400" },
  };
  const look = Object.assign({ ...LOOKS.dark, ui: "", mono: "", size: 13 }, load("look", {}));
  const DEF_UI = getComputedStyle(document.documentElement).getPropertyValue("--ui"), DEF_MONO = getComputedStyle(document.documentElement).getPropertyValue("--mono");
  function applyLook() {
    const r = document.documentElement.style, set = (k, v) => r.setProperty(k, v);
    for (const k of ["bg0", "bg1", "bg2", "text", "muted", "accent"]) set("--" + k, look[k]);
    set("--bg3", "color-mix(in srgb, var(--bg2) 82%, var(--text))"); set("--line", "color-mix(in srgb, var(--bg2) 80%, var(--text))");
    set("--ui", look.ui ? `"${look.ui}", ${DEF_UI}` : DEF_UI); set("--mono", look.mono ? `"${look.mono}", ${DEF_MONO}` : DEF_MONO);
    document.body.style.fontSize = look.size + "px";
    r.colorScheme = look.bg0 > "#888888" ? "light" : "dark"; // shortcut: a string compare of the hex, fine for the presets and most picks; a mid-tone pick may choose the wrong native control style
    Object.assign(THEME, { background: look.bg0, foreground: look.text, cursor: look.accent, cursorAccent: look.bg0, selectionBackground: look.accent + "55" });
    for (const [m, area] of [[terms, "panel"], [ssh, "ssh"]]) for (const x of m.values()) if (x && x.term) { styleArea(x.term, area, x.cfg); if (!x.attached) x.fit?.fit(); } // a joined one keeps the session's size
    applyAreas();
  }
  // ---- per-area overrides: the SSH tabs, the session manager and the PowerShell/Claude panel can each have their own font, size and colors.
  // settings.areas = { ssh|side|panel: { font, size, fg, bg } }; anything left out follows the app-wide look above. Saved in the config file.
  const AREAS = { ssh: "SSH sessions", side: "Session manager", panel: "PowerShell / Claude terminal" };
  const areaOf = a => settings.areas?.[a] || {};
  const areaTheme = (area, base) => { const a = areaOf(area); return { ...base, ...(a.fg ? { foreground: a.fg, cursor: a.fg } : {}), ...(a.bg ? { background: a.bg, cursorAccent: a.bg } : {}) }; };
  // A terminal's look: the session's own scheme and font size first, then its area's override, then the app-wide look.
  function styleArea(term, area, cfg) {
    const a = areaOf(area), mono = getComputedStyle(document.documentElement).getPropertyValue("--mono");
    term.options.theme = area === "ssh" ? themeFor(cfg) : areaTheme(area, THEME);
    term.options.fontFamily = a.font ? `"${a.font}", ${mono}` : mono;
    const fs = +cfg?.fontSize || +a.size || (area === "ssh" ? +settings.termDefaults?.fontSize : 0) || settings.fontSize || 14;
    if (fs >= 8 && fs <= 32) term.options.fontSize = fs;
  }
  function applyAreas() { // the session manager is plain page content: its own CSS variables, and zoom for the size (its rows use fixed pixel sizes)
    const a = areaOf("side"), st = $("side").style;
    for (const [k, v] of [["--text", a.fg], ["--bg1", a.bg]]) v ? st.setProperty(k, v) : st.removeProperty(k);
    st.fontFamily = a.font ? `"${a.font}", ${DEF_UI}` : "";
    st.zoom = +a.size >= 8 && +a.size <= 32 ? String(+a.size / look.size) : "";
  }
  function areasWindow() {
    const before = JSON.stringify(settings.areas || {});
    const draft = JSON.parse(before);
    const set = (area, k, v) => { const a = (draft[area] ||= {}); if (v) a[k] = v; else delete a[k]; settings.areas = JSON.parse(JSON.stringify(draft)); applyLook(); };
    const fonts = (id, list) => h("datalist", { id }, ...list.map(f => h("option", { value: f })));
    const section = area => {
      const a = draft[area] || {};
      const font = h("input", { type: "text", value: a.font || "", placeholder: "Same as the app", list: area === "side" ? "arUi" : "arMono" });
      font.oninput = () => set(area, "font", font.value.trim());
      const size = h("input", { type: "number", min: "8", max: "32", value: a.size || "", placeholder: "Same" });
      size.oninput = () => { const n = Math.round(+size.value); set(area, "size", n >= 8 && n <= 32 ? n : ""); };
      const color = (k, dflt) => {
        const on = h("input", { type: "checkbox" }), pick = h("input", { type: "color", value: a[k] || dflt });
        on.checked = !!a[k];
        const go = () => set(area, k, on.checked ? pick.value : "");
        on.onchange = go; pick.oninput = () => { on.checked = true; go(); };
        return h("span", { style: "display:flex;gap:8px;align-items:center" }, on, pick, h("span", { class: "hint" }, "tick to override"));
      };
      return [h("b", { class: "wide" }, AREAS[area]),
        field("Font", font, "", false), field("Font size", size, "8 to 32. Empty follows the app.", false),
        field("Text color", color("fg", look.text), "", false), field("Background", color("bg", look.bg0), "", false),
        h("div", { class: "sep" })];
    };
    return modal({ // anything but Save puts the old overrides back
      title: "Fonts and colors for each area",
      body: h("div", {}, h("p", { class: "hint" }, "Each area can have its own look. Anything you leave empty follows Colors and fonts. A session's own color scheme and font size still win for that session."),
        h("div", { class: "form" }, ...Object.keys(AREAS).flatMap(section)),
        fonts("arUi", ["Bahnschrift", "Segoe UI", "Arial", "Verdana", "Tahoma", "Calibri"]), fonts("arMono", ["Cascadia Mono", "Consolas", "Courier New", "Lucida Console", "JetBrains Mono"])),
      actions: [{ label: "Cancel" }, { label: "Clear all overrides", value: "clear", onClick: () => { settings.areas = {}; applyLook(); saveConfig(); } },
        { label: "Save", kind: "primary", value: "saved", onClick: () => { settings.areas = JSON.parse(JSON.stringify(draft)); saveConfig(); } }],
    }).then(v => { if (v !== "saved" && v !== "clear") { settings.areas = JSON.parse(before); applyLook(); } });
  }

  applyLook();
  function lookWindow() {
    const before = { ...look };
    const col = k => { const i = h("input", { type: "color", value: look[k] }); i.oninput = () => { look[k] = i.value; applyLook(); }; return i; };
    const cols = { bg0: col("bg0"), bg1: col("bg1"), bg2: col("bg2"), text: col("text"), muted: col("muted"), accent: col("accent") };
    const fonts = (id, list) => h("datalist", { id }, ...list.map(f => h("option", { value: f })));
    const txt = (k, id, ph) => { const i = h("input", { type: "text", value: look[k], placeholder: ph, list: id }); i.oninput = () => { look[k] = i.value.trim(); applyLook(); }; return i; };
    const size = h("input", { type: "number", min: "10", max: "20", value: String(look.size) });
    size.oninput = () => { const n = Math.round(+size.value); if (n >= 10 && n <= 20) { look.size = n; applyLook(); } };
    const preset = h("select", {}, h("option", { value: "" }, "Pick a starting point..."), h("option", { value: "dark" }, "Dark (default)"), h("option", { value: "light" }, "Light"), h("option", { value: "contrast" }, "High contrast"));
    preset.onchange = () => { if (!LOOKS[preset.value]) return; Object.assign(look, LOOKS[preset.value]); for (const k in cols) cols[k].value = look[k]; applyLook(); };
    return modal({ // anything but Save (Cancel, Escape, a click outside) puts the old look back
      title: "Colors and fonts",
      body: h("div", {}, h("div", { class: "form" },
        field("Starting point", preset, "", true),
        field("Terminal and base", cols.bg0), field("Panels", cols.bg1), field("Raised: inputs, hover", cols.bg2), field("Text", cols.text), field("Dim text", cols.muted), field("Accent", cols.accent),
        field("Interface font", txt("ui", "lookUi", "Default"), "Any font installed on this computer. Empty is the default."),
        field("Terminal font", txt("mono", "lookMono", "Default"), "Use a fixed-width font."),
        field("Interface size (px)", size, "10 to 20. The terminal size is set on each terminal's tab menu.")),
        fonts("lookUi", ["Bahnschrift", "Segoe UI", "Arial", "Verdana", "Tahoma", "Calibri"]), fonts("lookMono", ["Cascadia Mono", "Consolas", "Courier New", "Lucida Console", "JetBrains Mono"])),
      actions: [{ label: "Cancel" },
        { label: "Reset to default", value: "saved", onClick: () => { Object.assign(look, LOOKS.dark, { ui: "", mono: "", size: 13 }); applyLook(); save("look", look); } },
        { label: "Save", kind: "primary", value: "saved", onClick: () => { save("look", look); } }],
    }).then(v => { if (v !== "saved") { Object.assign(look, before); applyLook(); } });
  }

  const MENUS = {
    File: () => {
      const s = ssh.get(activeSsh), none = !s, closed = [...ssh.values()].filter(x => x.closed && !x.attached), live = [...ssh.values()].filter(x => !x.closed && !x.attached);
      const remote = s && !isSerial(s.cfg) && !isNet(s.cfg);
      return [
        ["link", "Connect...", "", () => { const l = chosen(); if (l.length) l.forEach(openSession); else { if (!layout.sidebar) toggleSidebar(); $("filter").focus(); toast("Pick a session in the list, then choose Connect.", "info"); } }],
        ["bolt", "Quick Connect...", "", quickConnect, "Ctrl+Shift+K"],
        ["terminal", "Connect Local Shell", "", () => newShell(), "Ctrl+Shift+`"],
        "-",
        ["refresh", "Reconnect", "", () => reconnectTab(s), "", none || !s.closed || s.attached],
        ["", "Reconnect All...", "", () => closed.forEach(reconnectTab), "", !closed.length],
        ["plug", "Disconnect", "", () => disconnectTab(s), "", none || s.closed || s.attached],
        ["", "Disconnect All", "", () => live.forEach(disconnectTab), "", !live.length],
        "-",
        ["plus", "Clone Session", "", () => openSession({ ...s.cfg }), "", none],
        ["", "Connect SFTP Session", "", () => sftpWindow(s), "", none || !remote || s.closed],
        "-",
        ["", s?.logging ? "Stop Logging" : "Log Session", s?.logging ? s.logPath : "", () => (s.logging ? stopLog(s) : startLogDialog(s)), "", none || s.closed],
        "-",
        ["plus", "New session...", "", () => editSession(-1), "Ctrl+Shift+N"],
        ["plug", "New serial console...", "", () => editSession(-1, "serial")],
        ["", "Reopen closed terminal", closedTerms.length ? closedTerms[closedTerms.length - 1].title : "", reopenTerm, "Ctrl+Shift+T", !closedTerms.length],
        ["", "Reopen closed session", closedSessions.length ? closedSessions[closedSessions.length - 1].cfg.name : "", reopenSession, "", !closedSessions.length],
        "-",
        ["server", "Sync with NetBox...", "", () => netboxWindow("sync")],
        ["", "Import sessions...", "", () => importSessions()],
        ["", "Import SecureCRT sessions...", "", () => importSessions("import_securecrt")],
        ["", "Export sessions...", "", exportSessions],
        ["server", WEB ? "Web users..." : "Web interface...", WEB ? "Add people and set what they may do" : "Let people use this app from a browser", WEB ? webUsersDialog : webSettings],
        ["server", "Remote servers...", "Use another computer's sessions from here", remoteServers],
        "-",
        ["", "Exit", "", () => invoke("quit")],
      ];
    },
    Edit: () => {
      const s = ssh.get(activeSsh), none = !s, sel = !!s?.term.hasSelection(), noWrite = none || s.closed || s.attached;
      const paste = fn => async () => { // through the paste box, as a Ctrl+V paste is; the box keeps the focus while it is open
        try { const t = fn(await navigator.clipboard.readText()); if (!confirmPaste(s.id, s.term, t)) { s.term.paste(t); s.term.focus(); } } catch (e) { toast(String(e), "error"); }
      };
      const wipe = (...codes) => () => { s.term.write(codes.map(c => String.fromCharCode(27) + "[" + c).join("")); s.term.focus(); }; // ESC [ 3 J drops the scrollback, ESC [ 2 J clears the screen, ESC [ H homes the cursor
      return [
        ["copy", "Copy", "", () => quiet(navigator.clipboard.writeText(s.term.getSelection())), "Ctrl+Shift+C", !sel],
        ["paste", "Paste", "", paste(t => t), "Ctrl+Shift+V", noWrite],
        ["", "Copy and Paste", "", async () => { try { await navigator.clipboard.writeText(s.term.getSelection()); } catch (e) { toast(String(e), "error"); return; } paste(t => t)(); }, "", !sel || noWrite],
        ["", "Paste as Quotation", "Each line starts with >", paste(t => t.replace(/^/gm, "> ")), "", noWrite],
        ["", "Select All", "", () => s.term.selectAll(), "", none],
        ["search", "Find...", "", () => findBar(s.el, s.term, s.search), "Ctrl+Shift+F", none],
        "-",
        ["terminal", "Go to Command Window", "The terminal panel", () => { if (!layout.panel) togglePanel(); terms.get(activeTerm)?.term.focus(); }],
        ["", "Go to Session Window", "", () => s.term.focus(), "", none],
        ["", "Go to Command Manager", "", libraryWindow],
        "-",
        ["", "Clear Scrollback", "", wipe("3J"), "", none],
        ["", "Clear Screen", "", wipe("2J", "H"), "", none],
        ["", "Clear Screen and Scrollback", "", wipe("3J", "2J", "H"), "", none],
        "-",
        ["", "Send Break", "Serial console", () => invoke("serial_break", { id: s.id }).then(() => toast("Break sent.", "ok")).catch(e => toast(String(e), "error")), "", noWrite || !isSerial(s.cfg)],
        ["", "Reset", "Clear the terminal's state", () => s.term.reset(), "", none],
      ];
    },
    Vault: () => [
      !vaultState.exists ? ["lock", "Create vault...", "", createVault]
        : vaultState.unlocked ? ["lock", "Lock vault", "", lockVault] : ["unlock", "Unlock vault...", "", unlockVault],
      "-",
      ["key", "Saved logins...", "", manageLogins],
      ["key", "HashiCorp Vault...", "Sign in, and choose which secrets plugins may use", hcWindow],
      ["key", "Offline copies of secrets...", "Kept in this vault for when HashiCorp Vault is down", variablesWindow],
      ["key", "Apply a login to sessions...", "Many devices at once", applyLoginMenu],
      ["server", "NetBox settings...", "Connection, filters and sync", netboxSettings],
      "-",
      ["", "Change master password...", "", changePassword, "", !vaultState.exists],
      ["", "Auto-lock time...", "", autoLockSettings],
      ...(!WEB && vaultState.exists && vaultState.bio?.available
        ? [vaultState.bio.enrolled ? ["", `Turn off ${vaultState.bio.kind} unlock`, "", disableBio] : ["", `Unlock with ${vaultState.bio.kind}...`, "Use your fingerprint, face or PIN instead of typing the password", enableBio]] : []),
      ["", "Back up vault...", "", backupVault, "", !vaultState.exists],
    ],
    View: () => [
      ["panel", layout.panel ? "Hide terminal panel" : "Show terminal panel", "", togglePanel, "Ctrl+`"],
      ["side", layout.sidebar ? "Hide sessions panel" : "Show sessions panel", "", toggleSidebar, "Ctrl+Shift+B"],
      "-",
      ["sliders", "Colors and fonts...", "Change the colors, fonts and text size", lookWindow],
      ["sliders", "Fonts and colors per area...", "Different font, size and colors for SSH, the session manager and the terminal panel", areasWindow],
      ["sliders", "Terminal shell...", "", shellSettings],
      ["sliders", "Terminal defaults and color schemes...", "Terminal type, font, Backspace and colors for sessions", termDefaultsWindow],
      ["pencil", "Claude's instructions...", "The prompt file, and where it is", promptSettings],
      ["sliders", "Plugins...", "Build command sets with a plugin", pluginsWindow],
      ["", "Sync shared plugins", "Download the shared plugins into your plugins folder. Plugins you wrote are not touched", syncPlugins],
      ["", "Neighbor discovery...", "Listen for the CDP/LLDP of the switch you are plugged into", discoveryWindow],
      ["", "TFTP server...", "Copy configs and code to and from devices. Off until you turn it on", tftpWindow],
      "-",
      ["", "AI command review timeout...", "Off by default: the box for commands an AI wants to run waits for you. Set seconds to re-enable the timeout", reviewTimeoutSetting],
      ["", appControlOn ? "Turn off AI app control" : "Turn on AI app control", "Lets the AI open sessions and change the app, with your approval", toggleAppControl],
    ],
    Tools: () => [
      ["", "Send to sessions...", "Type commands into several tabs at once", () => sendToSessions()],
      ["", "Command library...", "Saved command sets, with optional buttons under the tabs", libraryWindow],
      ...library().map(e => ["", "Run: " + e.name, "On the active tab", () => runLibrary(e)]),
      "-",
      ["", "Keyword colors...", "Color words such as down or err-disabled in the output", highlightWindow],
    ],
    Help: () => [["help", "How the AI uses your sessions", "", help], ["help", "About...", "Version and the GitHub page", about]],
  };
  // In a browser a role limits the menus; the server refuses what a role may not do either way.
  const WEB_NEVER = ["Exit", "Connect SFTP Session", "TFTP server...", "Neighbor discovery...", "Import sessions...", "Import SecureCRT sessions...", "Export sessions...", "Back up vault...", "Remote servers..."]; // these open dialogs on the host computer
  const WEB_ADMIN = ["Terminal defaults and color schemes...", "Command library...", "Keyword colors...", "New session...", "New serial console...", "New terminal", "Connect Local Shell", "Log Session", "Stop Logging", "Go to Command Window", "Go to Command Manager", "Reopen closed terminal", "Sync with NetBox...", "Web users...", "Hide terminal panel", "Show terminal panel",
    "Terminal shell...", "Claude's instructions...", "Turn off AI app control", "Turn on AI app control", "Fonts and colors per area...", "Sync shared plugins"]; // the last two save the config file and write plugins
  const WEB_OPERATOR = ["Connect...", "Quick Connect...", "Reconnect", "Reconnect All...", "Disconnect", "Disconnect All", "Clone Session", "Paste", "Copy and Paste", "Paste as Quotation", "Send Break", "Plugins...", "Reopen closed session", "Send to sessions..."];
  function menuItems(name) {
    let items = MENUS[name]();
    if (!WEB) return items.filter(i => i === "-" || i[1] !== "Web users...");
    items = items.filter(i => i === "-" || (!WEB_NEVER.includes(i[1]) && (can("admin") || !WEB_ADMIN.includes(i[1])) && (can("operator") || !(WEB_OPERATOR.includes(i[1]) || i[1].startsWith("Run: ")))));
    return items.filter((i, k, a) => !(i === "-" && (k === 0 || k === a.length - 1 || a[k - 1] === "-")));
  }
  function renderMenubar() {
    $("menubar").textContent = "";
    for (const name of Object.keys(MENUS)) {
      if (WEB && !can("admin") && name === "Vault") continue;
      $("menubar").append(h("button", { onclick: e => openMenu(e.currentTarget, menuItems(name), true) }, name));
    }
  }

