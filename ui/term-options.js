// Terminal options a session can set for itself (terminal type, font size, what Backspace sends, a color scheme), the defaults for sessions
// that do not, and the saved color schemes.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // settings.termDefaults = { term, fontSize, backspace, scheme }; settings.schemes = [{ name, colors: { background, foreground, cursor } }]
  const BUILTIN_SCHEMES = {
    "Black on white": { background: "#ffffff", foreground: "#1b232b", cursor: "#0b6fa4", cursorAccent: "#ffffff", selectionBackground: "#0b6fa455" },
    "Green on black": { background: "#000000", foreground: "#33ff66", cursor: "#33ff66", cursorAccent: "#000000", selectionBackground: "#33ff6655" },
    "Amber on black": { background: "#000000", foreground: "#ffb000", cursor: "#ffb000", cursorAccent: "#000000", selectionBackground: "#ffb00055" },
  };
  const schemes = () => ({ ...BUILTIN_SCHEMES, ...Object.fromEntries((Array.isArray(settings.schemes) ? settings.schemes : []).map(s => [s.name, s.colors])) });
  const termOpt = (cfg, key, fallback) => cfg?.[key] || settings.termDefaults?.[key] || fallback;

  // The theme for a tab: the app's colors, or the scheme the session (or the defaults) name. applyLook() and a new tab both come through here,
  // so changing the app's colors does not wipe a tab's own scheme.
  function themeFor(cfg) {
    const sc = schemes()[termOpt(cfg, "scheme", "")];
    return sc ? { ...THEME, ...sc } : { ...THEME };
  }
  function styleTerm(term, cfg) {
    term.options.theme = themeFor(cfg);
    const fs = +termOpt(cfg, "fontSize", 0);
    if (fs >= 8 && fs <= 32) term.options.fontSize = fs;
  }
  // Backspace sends DEL (0x7f) from xterm. Some old gear wants Ctrl+H (0x08).
  const backspaceKey = (cfg, data) => (data === "\x7f" && termOpt(cfg, "backspace", "del") === "bs" ? "\x08" : data);

  // The four controls, for the session dialog and the defaults dialog. `init` is a session or the defaults; `blank` is what "use the default" says.
  function termFields(init, blank) {
    const term = h("input", { type: "text", value: init.term || "", placeholder: "xterm-256color" });
    const size = h("input", { type: "number", min: "8", max: "32", value: init.fontSize || "", placeholder: blank });
    const bs = h("select", {}, h("option", { value: "" }, blank), h("option", { value: "del" }, "Delete (^?)"), h("option", { value: "bs" }, "Control+H (^H)"));
    bs.value = init.backspace || "";
    const sch = h("select", {}, h("option", { value: "" }, blank), ...Object.keys(schemes()).map(n => h("option", { value: n }, n)));
    sch.value = schemes()[init.scheme] ? init.scheme : "";
    return {
      rows: [field("Terminal type", term, "What the device is told your terminal is (SSH and telnet). Old gear sometimes wants vt100.", true),
        field("Font size", size, "8 to 32."), field("Backspace sends", bs, "", false), field("Color scheme", sch, "", true)],
      value: () => Object.fromEntries(Object.entries({ term: term.value.trim(), fontSize: size.value.trim(), backspace: bs.value, scheme: sch.value }).filter(([, v]) => v)),
    };
  }

  async function termDefaultsWindow() {
    const f = termFields(settings.termDefaults || {}, "Built-in default");
    const list = (Array.isArray(settings.schemes) ? settings.schemes : []).map(s => ({ name: s.name, colors: { ...s.colors } }));
    const box = h("div", { class: "form" });
    const draw = () => {
      box.textContent = "";
      list.forEach((s, i) => {
        const pick = k => { const c = h("input", { type: "color", value: s.colors[k] || "#000000" }); c.oninput = () => { s.colors[k] = c.value; }; return c; };
        const name = h("input", { type: "text", value: s.name, oninput: () => { s.name = name.value; } });
        box.append(h("div", { class: "grp" }, field("Name", name, "", true), field("Background", pick("background")), field("Text", pick("foreground")), field("Cursor", pick("cursor")),
          btn("trash", "Delete this scheme", () => { list.splice(i, 1); draw(); })));
      });
      box.append(h("button", { class: "btn", type: "button", onclick: () => { list.push({ name: "My scheme", colors: { background: "#000000", foreground: "#d9e0e7", cursor: "#4cc9f0" } }); draw(); } }, "Add a color scheme"));
    };
    draw();
    await modal({
      title: "Terminal defaults and color schemes",
      body: h("div", { class: "form" }, h("p", { class: "wide" }, "What a session uses when it does not set its own. Each session can override these in its dialog."), ...f.rows,
        h("div", { class: "sep" }), h("b", { class: "wide" }, "Saved color schemes"), box),
      actions: [{ label: "Cancel" }, { label: "Save", kind: "primary", onClick: () => {
        const names = list.map(s => s.name.trim());
        if (names.some(n => !n || BUILTIN_SCHEMES[n]) || new Set(names).size !== names.length) { toast("Each scheme needs its own name, different from the built-in ones.", "error"); return false; }
        settings.schemes = list.map(s => ({ name: s.name.trim(), colors: { ...s.colors, cursorAccent: s.colors.background, selectionBackground: s.colors.cursor + "55" } }));
        settings.termDefaults = f.value(); saveConfig();
        for (const x of ssh.values()) styleTerm(x.term, x.cfg);
      } }],
    });
  }
