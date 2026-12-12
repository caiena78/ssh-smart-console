// the status bar.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= status bar =================
  function updateStatus() {
    const s = ssh.get(activeSsh), bar = $("status");
    bar.textContent = "";
    if (!WEB || can("admin")) {
      bar.append(h("button", { class: "it", title: "Show or hide the terminal panel (Ctrl+`)", onclick: togglePanel }, ic("panel"), layout.panel ? "Hide terminal" : "Show terminal"));
      bar.append(h("button", { class: "it", title: "The shell new terminals use. Click to change.", onclick: shellSettings }, ic("terminal"), labelFor(shellPath())));
    }
    bar.append(h("span", { class: "div" }));
    if (WEB) bar.append(window.__WEB__.remote
      ? h("button", { class: "it", title: "Close this window. The server's sessions keep running.", onclick: () => window.__TAURI__.window.getCurrentWindow().close() }, `${window.__WEB__.name}: ${window.__WEB__.user} (${ROLE}) · Disconnect`)
      : h("button", { class: "it", title: "Sign out of the web interface", onclick: signOut }, `${window.__WEB__.user} (${ROLE}) · Sign out`));
    if (s) {
      bar.append(h("span", { class: "it" }, led(s.closed ? "down" : "ok"), h("b", {}, s.name), h("span", { class: "mono" }, where(s.cfg)), s.closed ? "disconnected" : null));
      bar.append(h("button", { class: "it", title: "Change the pager commands for this session", onclick: editPager }, ic("sliders"), s.cfg.poff ? `Pager: ${s.cfg.poff}` : "Pager: not managed"));
      if (isSerial(s.cfg)) {
        bar.append(h("button", {
          class: "it", title: "Hold a serial break for half a second, for example to interrupt a Cisco boot into ROMMON",
          onclick: () => invoke("serial_break", { id: s.id }).then(() => toast("Break sent.", "ok")).catch(e => toast(String(e), "error")),
        }, ic("bolt"), "Send break"));
      }
    } else {
      bar.append(h("span", { class: "it" }, led(""), "No session open"));
    }
    bar.append(h("span", { class: "spacer" }));
    bar.append(h("button", {
      class: "it", onclick: WEB && !can("admin") ? null : () => (vaultState.unlocked ? lockVault() : unlockVault()), // as the Vault menu: only an admin may lock or unlock it
      title: WEB && !can("admin") ? "The vault on the computer running the app" : vaultState.unlocked ? "Click to lock the vault" : vaultState.exists ? "Click to unlock the vault" : "Create a vault for your logins",
    }, ic(vaultState.unlocked ? "unlock" : "lock"), vaultState.unlocked ? "Vault unlocked" : vaultState.exists ? "Vault locked" : "No vault"));
    bar.append(h("span", { class: "div" }));
    bar.append(h("span", { class: "it", title: "The local server AI tools connect to" }, led(mcpUp ? "ok" : "down"), mcpUp ? "AI server ready on :" + mcpPort : "AI server not running"));
    bar.append(h("span", { class: "div" }));
    bar.append(h("button", { class: "it", title: "How the AI uses your sessions, and shortcuts", onclick: help }, ic("help"), "Help"));
  }
  const pollMcp = async () => { // redraw only on a change: a redraw under the pointer eats a click on the status bar
    const was = mcpUp + ":" + mcpPort;
    try { mcpPort = await invoke("mcp_status"); mcpUp = mcpPort > 0; } catch { mcpUp = false; }
    if (was !== mcpUp + ":" + mcpPort) updateStatus();
  };

  function help() {
    modal({
      title: "How the AI uses your sessions",
      body: h("div", {},
        h("p", {}, h("b", {}, "Claude. "), "Choose Claude from the terminal menu. It starts connected to this app and is told which sessions exist and how to use them."),
        h("p", {}, h("b", {}, "Another AI CLI. "), "If it supports MCP, point it at ", h("code", {}, `http://127.0.0.1:${mcpPort || 8765}/mcp`), ". If it can only run shell commands, it can call:"),
        h("ul", {}, h("li", {}, h("code", {}, "sshctl sessions")),
                    h("li", {}, h("code", {}, 'sshctl send --session NAME "show version"')),
                    h("li", {}, h("code", {}, "sshctl screen --session NAME"))),
        h("p", {}, h("b", {}, "AI access. "), "Read-only lets the AI run single show, display and ping commands. Switch to Read/write only when you want it to change something."),
        h("p", {}, h("b", {}, "Shortcuts")),
        h("ul", {}, h("li", {}, h("kbd", {}, "Ctrl+Shift+N"), "  new session"), h("li", {}, h("kbd", {}, "Ctrl+Shift+K"), "  quick connect"), h("li", {}, h("kbd", {}, "Ctrl+`"), "  show or hide the terminal panel"),
                    h("li", {}, h("kbd", {}, "Ctrl+Shift+`"), "  new terminal"), h("li", {}, h("kbd", {}, "Ctrl+Shift+T"), "  reopen the terminal you closed"), h("li", {}, h("kbd", {}, "Ctrl+PageUp / PageDown"), "  previous or next session"),
                    h("li", {}, h("kbd", {}, "Ctrl+C"), "  copy when text is selected"))),
      actions: [{ label: "Close", kind: "primary" }],
    });
  }

