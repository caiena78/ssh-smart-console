// AI app control, and the review boxes for pasted text and suggested commands.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= AI app control =================
  // Claude (or any AI CLI) can ask for things through the local server. app-control.js validates each request and writes
  // the text you approve; a change only happens after you press Approve here. Looking is answered at once.
  const AppC = window.AppControl;
  let appControlOn = load("appControl", true);
  quiet(invoke("set_app_control", { on: appControlOn }));
  const APPROVE_MS = 120000, STALE_MS = 195000; // the server gives up after 200 s, so a prompt older than this would be moot
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const appReply = (id, ok, value) => quiet(invoke("app_reply", { id, ok, value }));
  const clone = x => JSON.parse(JSON.stringify(x));
  let nbFetched = null;

  const appEnv = () => ({
    tools: ST, netboxApply: NB.apply,
    sessions: () => sessions, setSessions: a => { sessions = a; }, changed: () => { saveConfig(); renderList(); },
    open: () => [...ssh.values()].map(s => ({ id: s.id, name: s.name, where: where(s.cfg), closed: s.closed })),
    openSession: async s => {
      await openSession(s);
      const tab = [...ssh.values()].find(t => !t.closed && t.cfg.name === s.name && where(t.cfg) === where(s));
      return tab ? `Opened ${tab.name}.` : "It did not open. The user may have cancelled a prompt, or the connection failed; the app shows why.";
    },
    closeTab: closeSsh,
    settings: () => ({ shell: settings.shell || "", idleLock: settings.idleLock ?? 15, highlights: highlightRules() }),
    setSettings: n => { Object.assign(settings, n); if (n.highlights === null) delete settings.highlights; saveConfig(); if ("idleLock" in n) quiet(invoke("vault_set_idle", { minutes: settings.idleLock })); updateStatus(); },
    shells: () => shellInfo.list,
    propose: proposeCommands, plugins: () => invoke("plugin_list"), runPlugin,
    readPlugin: name => invoke("plugin_read", { name }),
    askForm: ask => formDialog({ title: ask.title || "A plugin needs information", intro: ask.intro, fields: ask.fields }),
    vaultPaths: () => hcAllowed(), vaultLayout: paths => invoke("secret_layout", { kv: hcCfg().kv, paths }),
    savePlugin: (name, files) => invoke("plugin_write", { name, files }),
    deletePlugin: name => invoke("plugin_remove", { name }), activeTab: () => { const s = ssh.get(activeSsh); return s ? { id: s.id, name: s.name } : null; },
    prompt: () => invoke("prompt_read"), setPrompt: text => invoke("prompt_write", { text }),
    vaultUnlocked: () => vaultState.unlocked, policy: () => ({ default: policyState.default, rules: (policyState.rules || []).filter(r => r.enabled !== false).length }), policyGet: () => invoke("policy_summary"),
    logins: async () => {
      if (!vaultState.unlocked) throw new Error("The vault is locked. Ask the user to unlock it from the Vault menu. You cannot unlock it.");
      return invoke("vault_list"); // names and usernames only; the backend never sends a password to this window
    },
    snapshot: (kind, n) => {
      const snap = { at: Date.now(), changes: n, before: clone(sessions) };
      if (kind === "login") { loginUndo = snap; save("loginUndo", snap); } else { nbUndo = snap; save("nbUndo", snap); }
    },
    netbox: async (refetch = true) => {
      if (!vaultState.unlocked) throw new Error("The vault is locked. Ask the user to unlock it from the Vault menu. You cannot unlock it.");
      const cfg = nbCfg();
      if (refetch || !nbFetched) {
        const r = await invoke("netbox_fetch", { query: cfg.query || "", includeVms: !!cfg.includeVMs, vmQuery: cfg.vmQuery || "" });
        nbFetched = nbRecords = r.records;
      }
      const creds = await invoke("vault_list");
      const ctx = { creds: new Map(creds.map(c => [c.id, c])), pagerFor: n => { const p = PRESETS.find(x => x[0] === n); return p ? [p[1], p[2]] : ["", ""]; } };
      return { plan: NB.plan(nbFetched, cfg, sessions, ctx) };
    },
  });

  // ---- a box for text you review and may edit before it goes anywhere: pasted text, and commands an AI wants to run
  // Returns the (possibly edited) text when you press the main button, or null on Cancel / Esc / timeout.
  async function textBox({ title, intro, text, okLabel, extras, onOk }) {
    const ta = h("textarea", { class: "revbox", rows: "10", spellcheck: "false", wrap: "off", "aria-label": "Text" });
    ta.value = text;
    let out = null;
    const shown = modal({
      title, wide: true,
      body: h("div", {}, h("p", {}, intro), ta, extras || null),
      actions: [{ label: "Cancel" }, { label: okLabel, kind: "primary", onClick: () => { out = ta.value; if (onOk) onOk(); } }],
    });
    ta.focus(); // Enter here only adds a line, so a stray key cannot send anything
    await shown;
    return out;
  }
  const lineCount = t => t.replace(/(\r\n|\r|\n)+$/, "").split(/\r\n|\r|\n/).length;

  // ---- pasting into an SSH tab: show what is about to be sent, so a stray multi-line paste cannot run by accident
  async function pasteDialog(text) {
    const nodelay = h("input", { type: "checkbox" }), ms = h("input", { type: "number", min: "0", max: "5000", value: String(settings.pasteDelay ?? 5), style: "width:90px" });
    const never = h("input", { type: "checkbox" });
    nodelay.checked = !!settings.pasteUseDelay;
    let delay = 0;
    const out = await textBox({
      title: "Confirm paste",
      intro: `Clipboard contents (${lineCount(text)} line${lineCount(text) === 1 ? "" : "s"}). You can edit them before pasting:`,
      text, okLabel: "Paste",
      extras: h("div", { class: "pasteopts" },
        h("label", { class: "check" }, never, h("span", {}, "Do not show this again")),
        h("label", { class: "check" }, nodelay, h("span", {}, "Send one line at a time, waiting"), ms, h("span", {}, "milliseconds between lines"))),
      onOk: () => {
        settings.pasteUseDelay = nodelay.checked; settings.pasteDelay = Math.max(0, Math.min(5000, +ms.value || 0));
        delay = nodelay.checked ? settings.pasteDelay : 0;
        if (never.checked) settings.pasteConfirm = "never";
        saveConfig();
      },
    });
    return out === null ? null : { text: out, delay };
  }
  async function sendPaste(id, term, text, delay, source = "user") {
    if (source !== "user") { // what an AI or a plugin built is held to the policy, after the user's edits; the user's own typing is not
      let v;
      try { v = await invoke("policy_test", { text, source }); } catch (e) { toast("The policy could not be checked, so nothing was pasted: " + e, "error"); return false; }
      if (v.action === "block") {
        showBlocked({ source, session: (ssh.get(id) || {}).name || "", lines: v.lines.filter(l => l.action === "block").map(l => ({ line: l.line, rule: l.rule, why: l.why })) });
        return false;
      }
    }
    const filled = await fillSecrets(text); // a placeholder typed into a box is still filled in here, or nothing is pasted
    if (filled.error) { toast(filled.error, "error"); return false; }
    text = filled.text;
    if (!delay) { term.paste(text); return true; } // xterm applies the terminal's own paste rules (line ends, bracketed paste)
    const lines = text.split(/\r\n|\r|\n/);
    for (let i = 0; i < lines.length; i++) {
      const last = i === lines.length - 1;
      if (last && lines[i] === "") break; // the text ended with a line break: it was already sent
      await invoke("ssh_write", { id, data: lines[i] + (last ? "" : "\r") }).catch(() => {});
      if (!last) await sleep(delay);
    }
    return true;
  }
  // The paste box, when the setting wants it for this text: true if it took the paste (the caller must not paste it too).
  function confirmPaste(id, term, text) {
    const mode = settings.pasteConfirm || "multi";
    if (!text || mode === "never" || (mode === "multi" && !/[\r\n]/.test(text))) return false; // paste normally
    pasteDialog(text).then(r => { if (r && r.text) { sendPaste(id, term, r.text, r.delay); term.focus(); } });
    return true;
  }
  function watchPaste(el, id, term) {
    el.addEventListener("paste", e => {
      if (!confirmPaste(id, term, e.clipboardData ? e.clipboardData.getData("text") : "")) return;
      e.preventDefault(); e.stopPropagation(); // xterm never sees it; we send it ourselves once you confirm
    }, true);
  }

  // ---- commands an AI suggests (instead of running them): shown in a box to review, edit, copy, or paste into a session yourself
  async function proposeCommands(target, text, title) {
    const filled = await fillSecrets(text); // the app, not the AI, fills in secrets, before the user reviews
    if (filled.error) { toast(filled.error, "error"); return "The app could not fill in the secret placeholders (" + filled.error + "), so nothing was shown or sent."; }
    text = filled.text;
    const s = target.id != null ? ssh.get(target.id) : null, canSend = !!s && !s.closed;
    const ta = h("textarea", { class: "revbox", rows: "12", spellcheck: "false", wrap: "off", "aria-label": "Commands" });
    ta.value = text;
    const delay = h("input", { type: "checkbox" }), ms = h("input", { type: "number", min: "0", max: "5000", value: String(settings.pasteDelay ?? 5), style: "width:90px" });
    delay.checked = !!settings.pasteUseDelay;
    let copied = false;
    const actions = [{ label: "Close" },
      { label: "Copy", onClick: () => { quiet(navigator.clipboard.writeText(ta.value)); copied = true; toast("Copied.", "ok"); return false; } }];
    if (canSend) actions.push({ label: "Paste into " + s.name, kind: "primary", value: true });
    const shown = modal({
      title: title || "Commands from the AI", wide: true,
      body: h("div", {},
        h("p", {}, canSend ? `An AI tool suggests these commands for ${s.name}. Edit them if you like. Nothing is sent until you press Paste.${filled.sources ? " Secrets are already filled in and shown in clear text so you can check them; the AI does not see them." : ""}`
                           : "An AI tool suggests these commands. Edit them if you like, then copy them."),
        ta,
        canSend ? h("div", { class: "pasteopts" }, h("label", { class: "check" }, delay, h("span", {}, "Send one line at a time, waiting"), ms, h("span", {}, "milliseconds between lines"))) : null),
      actions,
    });
    ta.focus();
    const sent = await shown;
    if (sent !== true) return copied ? "The user copied the commands and did not paste them into a session." : "The user closed the box without sending anything.";
    settings.pasteUseDelay = delay.checked; settings.pasteDelay = Math.max(0, Math.min(5000, +ms.value || 0)); saveConfig();
    if (!ssh.get(s.id) || ssh.get(s.id).closed) return "The session closed before the commands could be pasted. Nothing was sent.";
    if (!(await sendPaste(s.id, s.term, ta.value, delay.checked ? settings.pasteDelay : 0, "ai"))) return "The app did not paste the commands (the policy blocked a line, or a secret placeholder could not be filled in). Nothing was sent.";
    s.term.focus();
    return `The user pasted ${ta.value === text ? "the commands" : "an edited version of the commands"} into ${s.name}. You do not see the result unless you read the session's screen.`;
  }

