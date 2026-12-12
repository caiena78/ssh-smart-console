// shared helpers: Tauri bridge, roles, DOM helpers, modal, pager presets, terminal factory, layout.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  const { invoke } = window.__TAURI__.core;
  const { listen } = window.__TAURI__.event;
  const WEB = !!window.__WEB__; // true in a browser (the server adds the shim), false in the desktop window
  const DETACHED = window.__DETACHED || null; // set by the app in a window opened with "Move to a new window": { label, ids, cfgs }
  const ROLE = WEB ? window.__WEB__.role : "admin"; // the desktop window belongs to the person at the computer
  const RANK = { viewer: 0, operator: 1, admin: 2 };
  const can = r => RANK[ROLE] >= RANK[r];
  if (WEB) document.title = window.__WEB__.remote ? window.__WEB__.name + " (remote)" : document.title + " (web)";
  const KP = window.__WEB__ && window.__WEB__.remote ? "remote" + window.__WEB__.remote + "." : ""; // a remote window keeps its own local settings
  const $ = id => document.getElementById(id);
  const quiet = p => Promise.resolve(p).catch(() => {}); // a tab that has since disconnected should not throw
  const load = (k, d) => { try { return JSON.parse(localStorage.getItem(KP + k) || "null") ?? d; } catch { return d; } };
  const save = (k, v) => { try { localStorage.setItem(KP + k, JSON.stringify(v)); } catch {} };

  // ---------- shells: the OS default unless the user picked another ----------
  const settings = Object.assign({ shell: "", startDir: "", claudeDir: "", startup: "last", promptPath: "", fontSize: 14, showDesc: true, logDir: "", pasteConfirm: "multi", pasteDelay: 5, pasteUseDelay: false, idleLock: 15, verifyHostKeys: true, hc: {} }, load("settings", {})); // replaced by the config file once it loads
  let shellInfo = { default: "", list: [], os: "" };
  const LABELS = { powershell: "PowerShell", pwsh: "PowerShell 7", cmd: "Command Prompt" };
  const labelFor = p => LABELS[(p || "").split(/[\\/]/).pop().replace(/\.exe$/i, "").toLowerCase()] || (p || "").split(/[\\/]/).pop().replace(/\.exe$/i, "") || "shell";
  const shellPath = () => settings.shell || shellInfo.default;

  // A session is SSH (host, user) or a serial console (port, line settings). `type` is only set for serial.
  const isSerial = c => c.type === "serial";
  const framing = c => `${c.baud || 9600} ${c.data || 8}${{ odd: "O", even: "E" }[c.parity] || "N"}${c.stop || 1}`;
  const isNet = c => c.type === "telnet" || c.type === "tcp";
  const where = c => (isNet(c) ? `${c.host}:${c.port} ${c.type}` : isSerial(c) ? `${c.port} ${framing(c)}` : `${SessionTools.loginFor(c)}@${c.host}:${c.port || 22}`);

  // ---------- tiny DOM helpers ----------
  const h = (tag, props = {}, ...kids) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue; // an unset prop must not become the attribute "null"
      if (k === "class") e.className = v; else if (k === "html") e.innerHTML = v;
      else if (k.startsWith("on")) e[k] = v; else e.setAttribute(k, v);
    }
    e.append(...kids.flat().filter(x => x != null));
    return e;
  };
  const ic = n => h("span", { class: "ic", html: `<svg viewBox="0 0 16 16"><use href="#i-${n}"/></svg>` });
  const btn = (icon, title, fn) => h("button", { class: "icon", title, onclick: e => { e.stopPropagation(); fn(e); } }, ic(icon));
  const led = state => h("i", { class: "led " + (state || "") });

  $("addSession").append(ic("plus"));
  $("hideSide").append(ic("side"));
  $("showSide").append(ic("side"));
  $("newTab").append(ic("plus"));
  $("newTermBtn").append(ic("plus"));
  $("termMenuBtn").append(ic("down"));
  $("hidePanel").append(ic("panel"));

  function toast(text, kind = "info") {
    const t = h("div", { class: "toast " + kind }, text);
    t.onclick = () => t.remove();
    $("toasts").append(t);
    setTimeout(() => t.remove(), kind === "error" ? 9000 : 4500);
  }

  // ---------- modal ----------
  // Open dialogs, innermost last: a dialog opened from inside another (a confirm from a button) hides the outer one, which comes back when
  // it closes. Only the innermost answers keys, so a hidden dialog's Enter cannot press its button.
  const modals = [];
  function modal({ title, body, actions, wide }) {
    return new Promise(resolve => {
      const box = $("modal"), card = box.firstElementChild, me = {};
      const under = modals.at(-1);
      if (under) Object.assign(under, { kids: [...card.childNodes], cls: card.className, down: box.onmousedown, focus: document.activeElement });
      modals.push(me);
      card.textContent = "";
      card.className = "card" + (wide ? " wide" : "");
      const row = h("div", { class: "actions" });
      const close = v => {
        const i = modals.indexOf(me);
        if (i < 0) return; // already closed (Escape while a button's work was still running)
        modals.splice(i, 1);
        document.removeEventListener("keydown", onKey, true);
        if (i === modals.length) { // it was the one shown: show the one under it, or nothing
          const back = modals.at(-1);
          if (back) { card.replaceChildren(...back.kids); card.className = back.cls; box.onmousedown = back.down; back.focus?.focus(); } else box.hidden = true;
        }
        resolve(v);
      };
      let primary = null, busy = false;
      for (const a of actions) {
        const b = h("button", { class: "btn " + (a.kind || "") }, a.label);
        b.onclick = async () => { // one action's work at a time: a double-click must not save twice (Cancel still works meanwhile)
          if (!a.onClick) return close(a.value);
          if (busy) return;
          busy = true;
          try { if ((await a.onClick()) === false) return; close(a.value); } finally { busy = false; }
        };
        if (a.kind === "primary" || a.kind === "danger") primary = b;
        row.append(b);
      }
      const onKey = e => {
        if (modals.at(-1) !== me && e.isTrusted) return; // a key the user pressed is for the dialog on top; the approval timers' Escape reaches every one, as before
        if (e.key === "Escape") { e.stopPropagation(); close(undefined); }
        else if (e.key === "Enter" && e.target.tagName === "INPUT" && primary) { e.preventDefault(); primary.click(); }
      };
      document.addEventListener("keydown", onKey, true);
      // `body` may be a function that gets `close`, for dialogs whose own buttons end the dialog with a value.
      card.append(h("h3", {}, title), h("div", { class: "bodywrap" }, typeof body === "function" ? body(close) : body), row);
      $("modal").hidden = false;
      $("modal").onmousedown = e => { if (e.target === $("modal")) close(undefined); };
      // A destructive confirmation focuses its safe button, so a reflex Enter cannot approve it.
      const dangerous = actions.some(a => a.kind === "danger");
      (dangerous ? row.firstChild : card.querySelector("input, select") || primary || row.firstChild)?.focus();
    });
  }
  const field = (label, input, hint, wide) =>
    h("label", { class: "field" + (wide ? " wide" : "") }, h("span", { class: "lbl" }, label), input, hint ? h("span", { class: "hint" }, hint) : null);

  // ---------- pager presets (per session) ----------
  const PRESETS = [
    ["Cisco IOS", "terminal length 0", "terminal no length"],
    ["Aruba / HP", "no page", "page"],
    ["Juniper", "set cli screen-length 0", "set cli screen-length 24"],
    ["Huawei", "screen-length 0 temporary", ""],
    ["None", "", ""],
  ];
  function pagerFields(poff, pon) {
    const sel = h("select", {}, ...PRESETS.map(p => h("option", { value: p[0] }, p[0])), h("option", { value: "Custom" }, "Custom"));
    const off = h("input", { type: "text", value: poff }), on = h("input", { type: "text", value: pon });
    const sync = () => { const m = PRESETS.find(p => p[1] === off.value && p[2] === on.value); sel.value = m ? m[0] : "Custom"; };
    sel.onchange = () => { const p = PRESETS.find(x => x[0] === sel.value); if (p) { off.value = p[1]; on.value = p[2]; } };
    off.oninput = on.oninput = sync;
    sync();
    return { sel, off, on };
  }
  const pagerRows = pg => [
    field("Pager", pg.sel, "The app types these around each AI command so output is never paged.", true),
    field("Turn pager off", pg.off), field("Restore pager", pg.on),
  ];

  // ---------- terminals ----------
  const THEME = {
    background: "#12161b", foreground: "#d9e0e7", cursor: "#4cc9f0", cursorAccent: "#12161b", selectionBackground: "rgba(76,201,240,.28)",
    black: "#1a2027", red: "#ef5b5b", green: "#35d07f", yellow: "#f0b429", blue: "#5b9cf5", magenta: "#c58af9", cyan: "#4cc9f0", white: "#d9e0e7",
    brightBlack: "#5c6773", brightRed: "#ff7b7b", brightGreen: "#5ee89f", brightYellow: "#ffd166", brightBlue: "#82b4ff", brightMagenta: "#dba8ff", brightCyan: "#7fdcf7", brightWhite: "#ffffff",
  };
  const isShortcut = e => e.ctrlKey && !e.altKey && (e.code === "Backquote" || e.code === "PageUp" || e.code === "PageDown" || (e.shiftKey && (e.code === "KeyN" || e.code === "KeyK" || e.code === "KeyT" || e.code === "KeyB")));

  // VS Code style: Ctrl+C copies when text is selected (else it is sent); Ctrl+Shift+C always copies.
  // Search the terminal's scrollback. Enter = next match, Shift+Enter = previous, Esc closes.
  function findBar(el, term, search) {
    let bar = el.querySelector(".tsearch");
    if (bar) { bar.querySelector("input").select(); return; }
    const q = h("input", { type: "text", placeholder: "Find in this terminal" });
    const go = back => q.value && (back ? search.findPrevious(q.value) : search.findNext(q.value));
    const close = () => { term.clearSelection(); bar.remove(); term.focus(); };
    q.onkeydown = e => { if (e.key === "Enter") { e.preventDefault(); go(e.shiftKey); } else if (e.key === "Escape") close(); };
    q.oninput = () => { term.clearSelection(); go(false); };
    bar = h("div", { class: "tsearch" }, q, btn("up", "Previous match (Shift+Enter)", () => go(true)), btn("down", "Next match (Enter)", () => go(false)), btn("x", "Close (Esc)", close));
    el.append(bar);
    q.focus();
  }
  function mkTerm(el, fixed = false) { // fixed: a joined session keeps its own size, so the window does not refit it
    const term = new Terminal({ fontFamily: getComputedStyle(document.documentElement).getPropertyValue("--mono"), fontSize: settings.fontSize || 14, scrollback: 5000, cursorBlink: true, theme: THEME });
    const fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    const search = new SearchAddon.SearchAddon();
    term.loadAddon(search);
    term.open(el);
    if (!fixed) new ResizeObserver(() => { if (el.offsetParent) fit.fit(); }).observe(el); // refit on any layout change
    el.addEventListener("mouseup", () => { if (term.hasSelection()) quiet(navigator.clipboard.writeText(term.getSelection())); }); // copy on select, once the drag ends
    term.attachCustomKeyEventHandler(e => {
      if (e.type !== "keydown" || !e.ctrlKey) return true;
      if (e.shiftKey && e.code === "KeyF") { e.preventDefault(); findBar(el, term, search); return false; } // Ctrl+Shift+F: not Ctrl+F, which readline and IOS use
      if (isShortcut(e)) return false; // the window-level handler runs it
      if ((e.key === "c" || e.key === "C") && (e.shiftKey || term.hasSelection())) {
        if (term.hasSelection()) quiet(navigator.clipboard.writeText(term.getSelection()));
        return false;
      }
      return true;
    });
    return { term, fit, search };
  }
  // Output can arrive before the tab/terminal is registered (its id is only known once the start call returns): buffer it.
  function route(map, pending, id, chunk) {
    const x = map.get(id);
    if (x) return x.term.write(chunk);
    const p = (pending[id] ??= []);
    if (p.push(chunk) > 2000) p.shift(); // a session this window never registers (its join failed) must not keep its output forever
  }
  function flush(pending, id, term) { (pending[id] || []).forEach(c => term.write(c)); delete pending[id]; }

  // ---------- layout (saved between launches) ----------
  const layout = Object.assign({ side: 260, ssh: null, panel: true, sidebar: true }, load("layout", {}));
  function applyLayout() {
    // Hidden sidebar: its two grid cells are removed, so the main area must take the only column.
    const side = layout.sidebar && !DETACHED; // a window that only holds moved tabs has no sidebar or terminal panel, and does not save that choice
    $("body").style.gridTemplateColumns = side ? `${layout.side}px 5px 1fr` : "1fr";
    $("body").classList.toggle("nosidebar", !side);
    if (layout.ssh) $("sshwrap").style.flex = `0 0 ${layout.ssh}px`;
    if (WEB && !can("admin")) layout.panel = false; // no shell on the host for viewers and operators
    $("main").classList.toggle("nopanel", !layout.panel || !!DETACHED);
  }
  function toggleSidebar() { if (DETACHED) return; layout.sidebar = !layout.sidebar; save("layout", layout); applyLayout(); } // a moved-tab window has neither panel, and must not save over the main window's layout
  $("hideSide").onclick = $("showSide").onclick = toggleSidebar; // the panel's own button hides it, the tab bar's brings it back; the choice is remembered

  // What was closed this run, so File > Reopen can bring it back. Terminals reopen fresh (their output is gone);
  // sessions reconnect and ask for the password again if they need one.
  const closedTerms = [], closedSessions = [];
  const remember = (stack, item) => { stack.push(item); if (stack.length > 10) stack.shift(); };
  const reopenTerm = () => { const c = closedTerms.pop(); if (c) newTerm(c.command, c.title, c.kind, c.shell); };
  const reopenSession = () => { const c = closedSessions.pop(); if (c) openSession(c.cfg); };
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  function drag(handle, onMove) {
    handle.onpointerdown = e => {
      handle.setPointerCapture(e.pointerId);
      handle.classList.add("drag");
      handle.onpointermove = onMove;
      handle.onpointerup = () => { handle.onpointermove = handle.onpointerup = null; handle.classList.remove("drag"); save("layout", layout); };
    };
  }
  drag($("vsplit"), e => { layout.side = clamp(e.clientX, 160, innerWidth - 360); applyLayout(); });
  drag($("hsplit"), e => { layout.ssh = clamp(e.clientY - $("sshwrap").getBoundingClientRect().top, 100, innerHeight - 280); applyLayout(); });
  function togglePanel() { if (DETACHED) return; layout.panel = !layout.panel; save("layout", layout); applyLayout(); updateStatus(); }
  $("hidePanel").onclick = togglePanel;
  applyLayout();

  // window size, remembered (the main window's: a moved-tab window keeps the size it opens with)
  if (!DETACHED) (async () => {
    try {
      const sz = load("winsize", null);
      if (sz) await window.__TAURI__.window.getCurrentWindow().setSize(new window.__TAURI__.dpi.LogicalSize(sz.w, sz.h));
    } catch {}
    let t; addEventListener("resize", () => { clearTimeout(t); t = setTimeout(() => save("winsize", { w: innerWidth, h: innerHeight }), 400); });
  })();

