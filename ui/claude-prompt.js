// the instructions Claude gets: an ordinary file you can edit.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ---- the instructions Claude gets: an ordinary file you can edit
  async function promptSettings() {
    let info;
    try { info = await invoke("prompt_info", {}); } catch (e) { toast(String(e), "error"); return; }
    const pathEl = h("code", { class: "pathbox" }), kind = h("div", { class: "hint" });
    const show = i => { info = i; pathEl.textContent = i.path; kind.textContent = i.isDefault ? "This is the default location, in the config folder." : "This is a location you chose."; };
    show(info);
    const run = fn => async () => { try { await fn(); } catch (e) { toast(String(e.message || e), "error"); } };
    const reset = h("button", { class: "btn", type: "button" }, "Reset to the built-in text");
    reset.onclick = run(async () => {
      if (!reset.dataset.arm) { // two clicks: it replaces the file's text
        reset.dataset.arm = "1"; reset.textContent = "Click again to replace the file's text (a .bak copy is kept)";
        setTimeout(() => { delete reset.dataset.arm; reset.textContent = "Reset to the built-in text"; }, 6000);
        return;
      }
      delete reset.dataset.arm; reset.textContent = "Reset to the built-in text";
      show(await invoke("prompt_reset")); toast("The instructions are back to the built-in text. Your old copy was kept as a .bak file.", "ok");
    });
    const choose = h("button", { class: "btn", type: "button" }, "Choose location...");
    choose.onclick = run(async () => {
      const i = await invoke("prompt_choose"); if (!i) return;
      settings.promptPath = i.path; saveConfig(); show(i);
    });
    const useDefault = h("button", { class: "btn", type: "button" }, "Use the default location");
    useDefault.onclick = run(async () => { const i = await invoke("prompt_use_default"); settings.promptPath = ""; saveConfig(); show(i); });
    const open = h("button", { class: "btn primary", type: "button" }, "Open in editor");
    open.onclick = run(() => invoke("prompt_open"));
    await modal({
      title: "Claude's instructions", wide: true,
      body: h("div", { class: "form" },
        h("p", { class: "wide" }, "When you start Claude from the app, it is given the text in this file: how to use your sessions, what it may and may not do, and how to find a device. Edit it like any text file."),
        h("div", { class: "wide" }, pathEl, kind),
        h("div", { class: "wide pwrow" }, open, choose, useDefault, reset),
        h("p", { class: "wide hint" }, "Changes apply the next time you start Claude. A Claude that is already running keeps the text it started with. If you choose a file that does not exist, it is created with the built-in text; an existing file is never overwritten except by Reset.")),
      actions: [{ label: "Close", kind: "primary" }],
    });
  }
  listen("prompt-problem", e => toast(String(e.payload), "error"));

  // dropdown menu
  // items: [icon, label, subtitle, action, shortcut, disabled] or "-" for a divider. `left` aligns to the anchor's left edge.
  function openMenu(anchor, items, left = false, at = null) {
    const m = $("menu");
    m.textContent = "";
    for (const item of items) {
      if (item === "-") { m.append(h("div", { class: "sepline" })); continue; }
      const [icon, label, sub, fn, kbd, disabled] = item;
      m.append(h("button", { disabled: disabled ? "" : null, onclick: () => { m.hidden = true; fn(); } },
        icon ? ic(icon) : h("span", { class: "ic blank" }), h("span", { class: "grow" }, label, sub ? h("small", {}, sub) : null),
        kbd ? h("span", { class: "kbd" }, kbd) : null));
    }
    const r = anchor ? anchor.getBoundingClientRect() : null;
    m.hidden = false;
    if (at) { // a context menu opens at the pointer, kept inside the window
      m.style.right = "auto"; m.style.bottom = "auto";
      m.style.left = Math.max(8, Math.min(at.x, innerWidth - m.offsetWidth - 8)) + "px";
      m.style.top = Math.max(8, Math.min(at.y, innerHeight - m.offsetHeight - 8)) + "px";
    } else {
    m.style.top = r.bottom + 4 + "px";
    if (left) { m.style.right = "auto"; m.style.left = Math.max(8, r.left) + "px"; }
    else { m.style.left = "auto"; m.style.right = Math.max(8, innerWidth - r.right) + "px"; } // right-aligned to the button
    }
    setTimeout(() => addEventListener("pointerdown", function once(e) { if (!m.contains(e.target)) m.hidden = true; removeEventListener("pointerdown", once); }), 0);
  }
  $("termMenuBtn").onclick = e => {
    const cur = shellPath();
    openMenu(e.currentTarget, [
      ["terminal", labelFor(cur), settings.shell ? cur : "Your system default shell", () => newShell()],
      ["spark", "Claude", "Starts with access to your SSH sessions", newClaude],
      ["plus", "Other command...", "Another AI CLI or any program", newCustom],
      ...shellInfo.list.filter(p => p.toLowerCase() !== cur.toLowerCase()).map(p => ["terminal", labelFor(p), p, () => newShell(p)]),
      ["sliders", "Terminal shell settings...", "Choose which shell new terminals use", shellSettings],
    ]);
  };

