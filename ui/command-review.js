// a command an AI wants to run that is not read-only: review, edit and send.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ---- a command an AI wants to run that is not read-only: shown here to review, edit and send (or cancel)
  async function reviewCommand({ id, args }, t0) {
    appQueue = appQueue.then(async () => {
      const limit = (settings.reviewSecs || 0) * 1000; // 0 = no timeout (the default)
      while (!$("modal").hidden && (!limit || Date.now() - t0 < limit)) await sleep(250);
      const left = limit ? t0 + limit - Date.now() : Infinity;
      if (left < 1000) return appReply(id, false, "The user did not respond in time, so nothing was sent.");
      let timedOut = false;
      const timer = limit ? setTimeout(() => { timedOut = true; document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" })); }, left) : 0;
      const many = Array.isArray(args.sessions) && args.sessions.length > 1; // the same commands for several sessions: one box, a tick for each
      const ticks = many ? args.sessions.map(n => { const c = h("input", { type: "checkbox" }); c.checked = true; return [n, c]; }) : [];
      const text = await textBox({
        title: many ? "Review before sending to several sessions" : "Review before sending",
        intro: many ? `An AI tool wants to send ${args.count > 1 ? "these " + args.count + " commands, in order," : "this command"} to ${args.sessions.length} open sessions. Untick any session that should not get them, and change anything you need to; lines the policy blocks are refused even if you type them here. Nothing is sent until you press Send.` : `An AI tool wants to run ${args.count > 1 ? "these " + args.count + " commands, in order," : "this"} on ${args.session}. Change anything you need to; lines the policy blocks are refused even if you type them here. Nothing is sent until you press Send.${args.skipped ? " Terminal length/width lines were left out, because the app handles paging." : ""}${limit ? ` It expires in ${Math.round(left / 1000)} seconds.` : ""}`,
        text: String(args.command ?? ""), okLabel: many ? "Send to ticked sessions" : "Send to device",
        extras: many ? h("div", {}, h("b", {}, "Send to:"), h("div", { class: "asklist" }, ...ticks.map(([n, c]) => h("label", { class: "check wide" }, c, h("span", {}, n)))),
          ...(args.reasons && args.reasons.length ? [h("div", { class: "hint", style: "margin-top:8px" }, h("b", {}, "Why you are asked:"), h("ul", { class: "asklist" }, ...args.reasons.map(r => h("li", {}, h("code", {}, r.line), " — " + r.why))))] : [])) : (args.reasons && args.reasons.length) ? h("div", { class: "hint", style: "margin-top:8px" }, h("b", {}, "Why you are asked:"),
          h("ul", { class: "asklist" }, ...args.reasons.map(r => h("li", {}, h("code", {}, r.line), " — " + r.why)))) : null,
      });
      clearTimeout(timer);
      if (text === null && timedOut) return appReply(id, false, "The user did not respond in time, so nothing was sent.");
      appReply(id, true, text === null ? { send: false } : { send: true, text, sessions: many ? ticks.filter(([, c]) => c.checked).map(([n]) => n) : undefined });
    }).catch(() => {});
  }

  let appQueue = Promise.resolve(); // one approval prompt at a time
  listen("app-request", e => { if (!DETACHED) handleApp(e.payload, Date.now()); }); // one window answers the AI, not every window
  async function handleApp({ id, action, args }, t0) {
    if (action === "review_command") return reviewCommand({ id, args }, t0); // internal, never offered to the AI
    if (action === "policy_blocked") return showBlocked(args); // a notice: nobody waits for an answer
    let p;
    try { p = await AppC.plan(action, args, appEnv()); }
    catch (err) { return appReply(id, false, String(err.message || err)); }
    if (p.kind === "read") return appReply(id, true, p.value);
    if (p.kind === "ask") { // a box the user answers; one at a time, after any dialog they already have open
      appQueue = appQueue.then(async () => {
        while (!$("modal").hidden && Date.now() - t0 < STALE_MS) await sleep(250);
        const left = Math.min(185000, t0 + STALE_MS - Date.now());
        if (left < 10000) return appReply(id, false, "The user did not respond in time, so nothing was sent.");
        const timer = setTimeout(() => document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" })), left);
        try { appReply(id, true, await p.run(appEnv())); } catch (err) { appReply(id, false, String(err.message || err)); }
        clearTimeout(timer);
      }).catch(() => {});
      return;
    }
    appQueue = appQueue.then(() => approve(id, p, t0)).catch(() => {});
  }

  async function approve(id, p, t0) {
    // the desktop and an admin's browser can both show this prompt: only the window that answers first may change anything or reply
    const claim = () => invoke("app_claim", { id }).catch(() => false);
    while (!$("modal").hidden && Date.now() - t0 < STALE_MS) await sleep(250); // wait for the user's own dialog to close first
    const left = Math.min(APPROVE_MS, t0 + STALE_MS - Date.now());
    if (left < 10000) return (await claim()) && appReply(id, false, "The user did not respond in time, so nothing was changed.");
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" })); }, left);
    const shown = modal({
      title: p.title,
      body: h("div", {},
        h("p", {}, "An AI tool running in this app is asking to:"),
        h("ul", { class: "asklist" }, ...p.lines.map(l => h("li", {}, l))),
        ...(p.code || []).map(c => { // code the user must read before approving: a read-only box per file
          const ta = h("textarea", { class: "revbox", readonly: "", rows: String(Math.min(18, lineCount(c.text) + 1)), spellcheck: "false", wrap: "off", "aria-label": c.name });
          ta.value = c.text;
          return h("div", {}, h("b", {}, c.name), ta);
        }),
        h("p", { class: "hint" }, `Nothing changes unless you approve. This request expires in ${Math.round(left / 1000)} seconds.`)),
      actions: [{ label: "Deny", value: false }, { label: p.danger ? "Approve (this removes things)" : "Approve", kind: p.danger ? "danger" : "primary", value: true }],
    });
    $("modal").querySelector(".actions button")?.focus(); // Deny, so a reflex Enter cannot approve
    const ok = await shown;
    clearTimeout(timer);
    if (!(await claim())) { if (ok === true) toast("This AI request was already answered in another window, or it expired. Nothing was changed here.", "info"); return; }
    if (ok !== true) return appReply(id, false, timedOut ? "The user did not respond in time, so nothing was changed." : "The user denied this change. Do not ask again unless the user says so.");
    try { const msg = await p.commit(appEnv()); toast("AI: " + msg, "ok"); appReply(id, true, msg); }
    catch (err) { toast("AI request failed: " + (err.message || err), "error"); appReply(id, false, String(err.message || err)); }
  }

  // View menu: how long the "Review before sending" box waits for you. 0 = it never expires.
  async function reviewTimeoutSetting() {
    const got = await formDialog({
      title: "AI command review timeout", okLabel: "Save",
      intro: "How long the box that shows commands an AI wants to run waits for you before it cancels them. 0 means it never times out.",
      fields: [{ name: "secs", label: "Timeout in seconds (0 = never)", type: "number", default: settings.reviewSecs || 0 }],
    });
    if (!got) return;
    const n = Math.max(0, Math.min(86400, Math.round(+got.values.secs || 0)));
    settings.reviewSecs = n; saveConfig(); quiet(invoke("set_review_timeout", { secs: n }));
    toast(n ? `Command review now times out after ${n} seconds.` : "Command review never times out.", "info");
  }

  function toggleAppControl() {
    appControlOn = !appControlOn; save("appControl", appControlOn);
    invoke("set_app_control", { on: appControlOn });
    toast(appControlOn ? "AI app control is on. Every change still needs your approval." : "AI app control is off. The AI can still use your sessions, but cannot open, close or change anything in the app.", "info");
  }

