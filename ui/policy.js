// the policy editor: what the AI and plugins may send.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= policy: what the AI and plugins may send =================
  // Rules checked from the top down for every line; the first match decides (allow, confirm or block); a line no rule matches gets the
  // default. The matching is done by the app (policy.rs): this window edits the list and tests lines against it.
  let policyState = { rules: [], default: "confirm" };
  function showPolicy() {
    const b = $("policyBtn"), n = (policyState.rules || []).filter(r => r.enabled !== false).length;
    b.querySelector("span").textContent = `Policy: ${n} rule${n === 1 ? "" : "s"} · else ${policyState.default}`;
    b.firstChild.className = "led " + ({ block: "ok", confirm: "warn", allow: "down" }[policyState.default] || "");
    b.title = `What the AI and plugins may send: ${n} rule${n === 1 ? "" : "s"}, checked from the top down; anything no rule matches is ${({ allow: "allowed", confirm: "put to you to confirm", block: "blocked" })[policyState.default] || policyState.default}. Click to see or change them.`;
  }
  async function refreshPolicy() { try { policyState = await invoke("policy_get"); } catch { /* keep what we had */ } showPolicy(); }
  listen("policy-changed", () => refreshPolicy());
  $("policyBtn").onclick = () => policyWindow();

  const ACT_LABEL = { allow: "ALLOW", confirm: "CONFIRM", block: "BLOCK" }, ACT_COLOR = { allow: "#6fcf97", confirm: "#f6d58a", block: "#ff8a8a" };

  async function policyWindow() {
    let pol;
    try { pol = await invoke("policy_get"); } catch (e) { return toast(String(e), "error"); }
    const editable = can("admin");
    let rules = (pol.rules || []).map(r => ({ ...r })), def = pol.default, defNote = pol.defaultNote || "";
    const draft = () => ({ rules, default: def, defaultNote: defNote, rev: pol.rev });
    const sel = (opts, v, on, off) => {
      const s = h("select", {}, ...opts.map(o => (Array.isArray(o) ? h("option", { value: o[0] }, o[1]) : h("option", { value: o }, o))));
      s.value = v; s.onchange = () => { on(s.value); testNow(); }; s.disabled = off; return s;
    };
    const err = h("p", { class: "error" }), rulesBox = h("div", {}), defBox = h("div", {});
    const GRID = "display:grid;grid-template-columns:22px 26px 92px 74px 1fr 118px 1fr 78px;gap:6px;align-items:center;margin:3px 0";
    const renderRules = () => {
      rulesBox.textContent = "";
      rulesBox.append(h("div", { class: "hint", style: GRID }, ...["", "", "Action", "Match", "Pattern", "Applies to", "Why (shown when it asks or blocks)", ""].map(t => h("span", {}, t))));
      rules.forEach((r, i) => {
        const on = h("input", { type: "checkbox" });
        on.checked = r.enabled !== false; on.disabled = !editable; on.onchange = () => { r.enabled = on.checked; testNow(); };
        const pat = h("input", { type: "text", value: r.pattern, spellcheck: "false", style: "font-family:var(--mono)", placeholder: r.match === "regex" ? "^(show|ping)\\b" : "show *" });
        pat.oninput = () => { r.pattern = pat.value; testNow(); }; pat.disabled = !editable;
        const note = h("input", { type: "text", value: r.note || "" });
        note.oninput = () => { r.note = note.value; }; note.disabled = !editable;
        const move = d => { const j = i + d; if (j < 0 || j >= rules.length) return; [rules[i], rules[j]] = [rules[j], rules[i]]; renderRules(); testNow(); };
        const b = (t, title, fn) => h("button", { class: "btn", type: "button", title, onclick: fn, style: "padding:2px 6px" }, t);
        rulesBox.append(h("div", { style: GRID }, h("span", { class: "hint" }, String(i + 1)), on,
          sel(["allow", "confirm", "block"], r.action, v => { r.action = v; }, !editable),
          sel([["glob", "pattern"], ["regex", "regex"]], r.match, v => { r.match = v; pat.placeholder = v === "regex" ? "^(show|ping)\\b" : "show *"; }, !editable), pat,
          sel([["any", "AI and plugins"], ["ai", "AI only"], ["plugin", "plugins only"]], r.source || "any", v => { r.source = v; }, !editable), note,
          editable ? h("div", { style: "display:flex;gap:2px" }, b("↑", "Move up", () => move(-1)), b("↓", "Move down", () => move(1)), b("✕", "Delete this rule", () => { rules.splice(i, 1); renderRules(); testNow(); })) : h("span")));
      });
      if (!rules.length) rulesBox.append(h("p", { class: "hint" }, "No rules: every line gets the default below."));
      defBox.textContent = "";
      const dn = h("input", { type: "text", value: defNote, disabled: !editable, placeholder: "Why" });
      dn.oninput = () => { defNote = dn.value; };
      defBox.append(h("div", { style: GRID }, h("span"), h("span"), sel(["allow", "confirm", "block"], def, v => { def = v; }, !editable), h("span", { class: "hint" }, ""),
        h("b", {}, "Anything no rule matches"), h("span"), dn, h("span")));
    };
    // trying lines against the list as it is being edited (not yet saved)
    const tin = h("textarea", { class: "revbox", rows: "3", spellcheck: "false", style: "min-height:56px", placeholder: "Type commands here to see what the rules would do (one per line)" });
    const tsrc = h("select", {}, h("option", { value: "ai" }, "sent by the AI"), h("option", { value: "plugin" }, "built by a plugin"));
    const tout = h("div", {});
    let tt;
    const testNow = () => {
      clearTimeout(tt);
      tt = setTimeout(async () => {
        if (!tin.value.trim()) { tout.textContent = ""; return; }
        try {
          const v = await invoke("policy_test", { text: tin.value, source: tsrc.value, policy: draft() });
          tout.textContent = "";
          for (const l of v.lines) tout.append(h("div", { style: "margin:4px 0" }, h("b", { style: `color:${ACT_COLOR[l.action]};display:inline-block;min-width:72px` }, ACT_LABEL[l.action]), h("code", {}, l.line), h("div", { class: "hint", style: "margin-left:72px" }, l.why)));
        } catch (e) { tout.textContent = String(e); }
      }, 250);
    };
    tin.oninput = testNow; tsrc.onchange = testNow;
    const preset = sel([["review", "Review: show/display/ping run, everything else asks"], ["readonly", "Read-only: only show/display/ping, the rest is blocked"], ["readwrite", "Read/write: everything runs"]], "review", () => {}, !editable);
    const load = h("button", { class: "btn", type: "button", disabled: !editable, onclick: async () => {
      try { const p = await invoke("policy_preset", { name: preset.value }); rules = p.rules; def = p.default; defNote = p.defaultNote || ""; renderRules(); testNow(); toast("Loaded into the editor. Nothing changes until you press Save.", "info"); }
      catch (e) { err.textContent = String(e); }
    } }, "Load this starting point");
    const add = h("button", { class: "btn", type: "button", disabled: !editable, onclick: () => { rules.push({ id: "", enabled: true, action: "confirm", match: "glob", pattern: "", source: "any", note: "" }); renderRules(); } }, "Add a rule");
    renderRules();
    const r = await modal({
      title: "Policy: what the AI and plugins may send", wide: true,
      body: h("div", {},
        h("p", {}, "Every line the AI or a plugin sends to a device is checked against these rules from the top down. The first rule that matches decides; if none does, the last row applies. ALLOW sends it. CONFIRM shows it in a box where you edit it and send it. BLOCK refuses it, and shows you which rule did."),
        pol.problem ? h("p", { class: "error" }, pol.problem) : null, rulesBox, defBox,
        h("div", { style: "display:flex;gap:8px;align-items:center;margin:8px 0;flex-wrap:wrap" }, add, preset, load),
        h("p", { class: "hint" }, "A pattern is the whole line: * is any text, ? is one character. A regex is searched anywhere in the line (use ^ and $ to pin it) and has no look-around. Case and runs of spaces are ignored. A device's own abbreviations (conf t, sh run) are different text: prefer allowing what you want and letting the default confirm or block the rest. A line is checked again after you edit it in a box, so a block cannot be typed around. Paging commands are dropped and a set stops at a device error (%) whatever the rules say."),
        h("div", { style: "margin-top:10px" }, h("b", {}, "Try a command "), tsrc), tin, tout, err,
        editable ? null : h("p", { class: "hint" }, "Only an admin can change the policy.")),
      actions: editable ? [{ label: "Close" }, { label: "Save", kind: "primary", onClick: async () => {
        err.textContent = "";
        try { pol = await invoke("policy_set", { policy: draft() }); policyState = pol; showPolicy(); toast("The policy is saved.", "ok"); }
        catch (e) {
          err.textContent = String(e);
          if (String(e).includes("another window")) { // take the other window's version
            try { pol = await invoke("policy_get"); rules = pol.rules.map(x => ({ ...x })); def = pol.default; defNote = pol.defaultNote || ""; renderRules(); } catch { /* shown above */ }
          }
          return false;
        }
      } }] : [{ label: "Close", kind: "primary" }],
    });
    return r;
  }

  // The user was told the policy blocked something: show which rule did it. One popup at a time, after any dialog that is open.
  let lastBlocked = { key: "", at: 0 };
  function showBlocked(p) {
    const key = p.session + JSON.stringify((p.lines || []).map(l => l.line));
    if (key === lastBlocked.key && Date.now() - lastBlocked.at < 3000) return; // the same thing tried again and again: one popup
    lastBlocked = { key, at: Date.now() };
    appQueue = appQueue.then(async () => {
      for (let i = 0; i < 240 && !$("modal").hidden; i++) await sleep(250);
      const who = p.source === "plugin" ? `A plugin${p.plugin ? " (" + p.plugin + ")" : ""}` : "An AI tool";
      const r = await modal({
        title: "Blocked by policy", wide: true,
        body: h("div", {}, h("p", {}, `${who} tried to send ${p.lines.length > 1 ? "these commands" : "this command"}${p.session ? " to " + p.session : ""}. Nothing was sent.`),
          ...p.lines.map(l => h("div", { style: "margin:8px 0" }, h("code", {}, l.line), h("div", { class: "hint" }, "Blocked by " + l.why))),
          h("p", { class: "hint" }, "The first rule that matches decides. The rules are in the policy window.")),
        actions: can("admin") ? [{ label: "OK" }, { label: "Open the policy...", kind: "primary", value: "policy" }] : [{ label: "OK", kind: "primary" }],
      });
      if (r === "policy") await policyWindow();
    }).catch(() => {});
  }

