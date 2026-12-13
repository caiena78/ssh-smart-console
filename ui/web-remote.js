// the web interface settings and users, and remote servers.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ---- the web interface: settings (desktop only) and users (desktop, and admins in the browser)
  async function signOut() {
    await fetch("/api/logout", { method: "POST", credentials: "same-origin", headers: { "x-requested-with": "sshclaude" } }).catch(() => {});
    location.href = "/login";
  }

  async function webUsersDialog() {
    const box = h("div", {});
    const roleSel = def => { const s = h("select", {}, ...["admin", "operator", "viewer"].map(r => h("option", { value: r }, r))); s.value = def; return s; };
    const render = async () => {
      box.textContent = "";
      let users;
      try { users = await invoke("web_users_list"); } catch (e) { box.append(h("p", { class: "error" }, String(e))); return; }
      box.append(h("p", {}, "Roles: an admin can do everything; an operator opens the saved sessions, types in them and runs plugins; a viewer only watches."));
      for (const u of users) {
        const role = roleSel(u.role);
        role.onchange = async () => { try { await invoke("web_users_set", { name: u.name, role: role.value }); toast("Saved.", "ok"); } catch (e) { toast(String(e), "error"); } render(); };
        const off = h("input", { type: "checkbox" });
        off.checked = !!u.disabled;
        off.onchange = async () => { try { await invoke("web_users_set", { name: u.name, disabled: off.checked }); } catch (e) { toast(String(e), "error"); } render(); };
        const pw = h("input", { type: "password", placeholder: "new password", autocomplete: "new-password", style: "width:150px" });
        const setpw = h("button", { class: "btn" }, "Set password");
        setpw.onclick = async () => {
          if (!pw.value) return;
          try { await invoke("web_users_set", { name: u.name, password: pw.value }); toast("Password changed. That user is signed out.", "ok"); pw.value = ""; } catch (e) { toast(String(e), "error"); }
        };
        const del = h("button", { class: "btn" }, "Delete");
        del.onclick = async () => {
          if (del.textContent === "Delete") { del.textContent = "Really delete?"; return; }
          try { await invoke("web_users_delete", { name: u.name }); } catch (e) { toast(String(e), "error"); }
          render();
        };
        box.append(h("div", { style: "display:flex;gap:8px;align-items:center;margin:6px 0;flex-wrap:wrap" }, h("b", { style: "min-width:110px" }, u.name), role,
          h("label", { class: "check" }, off, h("span", {}, "Disabled")), pw, setpw, del, h("span", { class: "hint" }, u.lastLogin ? "last sign-in " + u.lastLogin : "never signed in")));
      }
      const n = h("input", { type: "text", placeholder: "user name", autocomplete: "off" }), p = h("input", { type: "password", placeholder: "password (10+ characters)", autocomplete: "new-password" }), r = roleSel("operator");
      const add = h("button", { class: "btn primary" }, "Add user");
      add.onclick = async () => {
        try { await invoke("web_users_add", { name: n.value, password: p.value, role: r.value }); toast("User added.", "ok"); } catch (e) { toast(String(e), "error"); }
        render();
      };
      const aud = h("button", { class: "btn" }, "Show the sign-in and action log");
      aud.onclick = async () => {
        try {
          const lines = await invoke("web_audit");
          const ta = h("textarea", { class: "revbox", rows: "10", readonly: "", wrap: "off", spellcheck: "false" });
          ta.value = lines.join("\n");
          aud.replaceWith(ta);
          ta.scrollTop = ta.scrollHeight;
        } catch (e) { toast(String(e), "error"); }
      };
      box.append(h("hr"), h("p", {}, "Add a user:"), h("div", { style: "display:flex;gap:8px;flex-wrap:wrap" }, n, p, r, add), h("div", { style: "margin-top:12px" }, aud));
      if (WEB) box.append(h("p", { class: "hint" }, "Turning the web interface off, or changing who may connect, is only possible in the desktop app."));
    };
    render();
    await modal({ title: "Web users", wide: true, body: box, actions: [{ label: "Close" }] });
  }

  async function webSettings() {
    let st;
    try { st = await invoke("web_status"); } catch (e) { return toast(String(e), "error"); }
    const on = h("input", { type: "checkbox" });
    on.checked = !!st.enabled;
    const bind = h("input", { type: "text", value: st.bind });
    const port = h("input", { type: "number", value: String(st.port), min: "1", max: "65535" });
    const open = h("select", {}, h("option", { value: "list" }, "Only the addresses listed below (and this computer)"), h("option", { value: "open" }, "Every address that can reach it"));
    open.value = st.open ? "open" : "list";
    const allow = h("textarea", { class: "revbox", rows: "4", spellcheck: "false", style: "min-height:70px", placeholder: "10.1.2.3\n10.20.0.0/16" });
    allow.value = (st.allow || []).join("\n");
    const vis = h("select", {},
      h("option", { value: "shared" }, "Everyone sees the same sessions and terminals"),
      h("option", { value: "own-desktop" }, "Each web user sees only their own; this window sees all"),
      h("option", { value: "own-admins" }, "Each web user sees only their own; admins and this window see all"),
      h("option", { value: "own-strict" }, "Everyone, this window included, sees only their own"));
    vis.value = st.visibility || "shared";
    vis.onchange = async () => { // applies at once: no restart, nobody is signed out
      try { st = await invoke("web_set_visibility", { mode: vis.value }); toast("Saved. It takes effect now.", "ok"); }
      catch (e) { toast(String(e), "error"); vis.value = st.visibility || "shared"; }
    };
    const logOn = h("input", { type: "checkbox" });
    logOn.checked = !!st.logConnections;
    logOn.onchange = async () => { // applies at once, whether or not the server is running
      try { st = await invoke("web_set_log", { on: logOn.checked }); toast(st.logConnections ? "Connection log is on." : "Connection log is off.", "ok"); }
      catch (e) { toast(String(e), "error"); logOn.checked = !!st.logConnections; }
    };
    const sync = () => { allow.disabled = open.value === "open"; };
    open.onchange = sync; sync();
    const an = h("input", { type: "text", placeholder: "admin user name", autocomplete: "off" });
    const ap = h("input", { type: "password", placeholder: "password (10+ characters)", autocomplete: "new-password" });
    const ap2 = h("input", { type: "password", placeholder: "repeat the password", autocomplete: "new-password" });
    const status = h("p", { class: "hint", style: "white-space:pre-line" });
    const showStatus = s => {
      status.textContent = s.running
        ? `On, listening on ${s.addr}. Open https://<this computer>:${s.port}/ in a browser.\nCertificate fingerprint (SHA-256), to check the browser's warning against:\n${s.fingerprint || "?"}\nSigned in now: ${s.signedIn}. Users: ${s.users}.`
        : "Off." + (s.fingerprint ? `\nCertificate fingerprint (SHA-256): ${s.fingerprint}` : "");
    };
    showStatus(st);
    const first = st.hasAdmin ? [] : [h("p", {}, "There is no admin yet. Choose one; this person can add everyone else."), field("Admin user name", an), field("Password", ap), field("Repeat the password", ap2)];
    const r = await modal({
      title: "Web interface", wide: true,
      body: h("div", {},
        h("p", {}, "Lets people use this app from a browser, with the same sessions you have open here. It is off until you turn it on, and uses HTTPS with a certificate this app makes."), status,
        h("label", { class: "check wide" }, on, h("span", {}, "Turn the web interface on")),
        field("Listen on", bind, "127.0.0.1 = only this computer. 0.0.0.0 = every network interface of this computer.", true), field("Port", port),
        field("Who sees which sessions and terminals", vis, "A session or terminal belongs to whoever opened it (this window counts as one person). It changes at once, without restarting the web interface, and Claude in a terminal follows it: it reaches only the sessions that person may see.", true),
        field("Who may connect", open, "", true), field("Allowed addresses", allow, "One per line: an address (10.1.2.3) or a range (10.20.0.0/16). Ignored when every address may connect.", true),
        h("label", { class: "check wide" }, logOn, h("span", {}, "Log connections")),
        h("p", { class: "hint" }, "Off by default. One line per page load, sign-in, sign-out and refused address, in web-connections.log in the settings folder (the path only, never passwords or the rest of the address). It changes at once."),
        ...first,
        h("p", { class: "hint" }, "By default everyone who signs in shares your open sessions and terminals; the setting above changes that. Operators can only open sessions you have saved. Passwords you type for a connection stay on this computer.")),
      actions: [{ label: "Close" }, { label: "Users and log...", value: "users" },
        { label: "Apply", kind: "primary", onClick: async () => {
          if (!st.hasAdmin && on.checked && ap.value !== ap2.value) { toast("The two passwords are different.", "error"); return false; }
          try {
            st = await invoke("web_configure", { enabled: on.checked, bind: bind.value.trim(), port: +port.value, open: open.value === "open", allow: allow.value.split(/[\s,]+/).filter(Boolean),
              adminName: an.value.trim() || null, adminPassword: ap.value || null });
            toast(st.running ? "The web interface is on." : "The web interface is off.", "ok");
          } catch (e) { toast(String(e), "error"); }
          showStatus(st);
          return false;
        } }],
    });
    if (r === "users") webUsersDialog();
  }
  listen("web-problem", e => toast(String(e.payload), "error"));
  listen("config-changed", e => { // another window saved the sessions or settings
    if (ownSave || (e.payload && e.payload.rev <= cfgRev)) return;
    loadConfig().then(() => { renderList(); renderTabs(); });
  });

  // ---- remote servers: another computer's sessions, in a window of their own (the desktop window only)
  const newId = () => Math.random().toString(36).slice(2, 10);
  const shortFp = fp => (fp === "ignore" ? "certificate NOT checked" : fp ? fp.slice(0, 23) + "..." : "no certificate confirmed");
  const IGNORE_WARNING = "The server's certificate cannot be verified. Without the check, anyone between you and that computer could read your password and everything you type. Connect only on a network you trust.";

  async function editRemote(s0) {
    if (!(await unlockVault())) return; // the password is kept in the vault
    const s = s0 ? { ...s0 } : { id: newId(), name: "", host: "", port: 8443, user: "", credential: "", fingerprint: "" }; // a copy: Cancel must not keep "Ignore certificate"
    const name = h("input", { type: "text", value: s.name, placeholder: "Lab server" });
    const host = h("input", { type: "text", value: s.host, placeholder: "10.1.2.3 or server.example.com" });
    const port = h("input", { type: "number", value: String(s.port || 8443), min: "1", max: "65535" });
    const user = h("input", { type: "text", value: s.user, autocomplete: "off" });
    const pass = h("input", { type: "password", autocomplete: "new-password", placeholder: s.credential ? "(unchanged)" : "" });
    const certBox = h("p", { class: "hint", style: "white-space:pre-line" });
    const trust = h("input", { type: "checkbox" });
    const trustRow = h("label", { class: "check wide" }, trust, h("span", {}, "I compared this fingerprint with the one in that server's File → Web interface window, and it is the same"));
    trustRow.hidden = true;
    certBox.textContent = s.fingerprint ? `Trusted certificate (SHA-256):\n${s.fingerprint}` : "No certificate confirmed yet.";
    const err = h("p", { class: "error" });
    let seen = "";
    await modal({
      title: s0 ? "Edit server" : "Add a server", wide: true,
      body: h("div", {}, field("Name", name), field("Address", host, "The computer's name or IP address.", true), field("Port", port), field("User name", user),
        field("Password", pass, s.credential ? "Leave empty to keep the saved password." : "Kept in this app's vault, never in the settings file.", true), certBox, trustRow, err),
      actions: [{ label: "Cancel" },
        { label: "Check certificate", onClick: async () => {
          err.textContent = "";
          try {
            seen = await invoke("remote_probe", { host: host.value.trim(), port: +port.value });
            certBox.textContent = `The server presents this certificate (SHA-256):\n${seen}\nCompare it with the fingerprint in that server's File → Web interface window. Continue only if they are the same.`;
            trust.checked = false; trustRow.hidden = false;
          } catch (e) { err.textContent = String(e); }
          return false;
        } },
        { label: "Ignore certificate...", onClick: async () => {
          if (await modal({ title: "Ignore the certificate?", body: h("p", {}, IGNORE_WARNING), actions: [{ label: "Cancel" }, { label: "Ignore certificate", kind: "primary", value: true }] })) {
            s.fingerprint = "ignore"; seen = ""; certBox.textContent = "Certificate will NOT be checked for this server."; trustRow.hidden = true;
          }
          return false;
        } },
        { label: "Save", kind: "primary", onClick: async () => {
          err.textContent = "";
          const hostV = host.value.trim(), portV = +port.value || 8443, nameV = name.value.trim(), userV = user.value.trim();
          if (!nameV || !hostV || !userV) { err.textContent = "Name, address and user name are required."; return false; }
          if (!s.credential && !pass.value) { err.textContent = "Enter the password."; return false; }
          let fp = s.fingerprint;
          if (seen) { if (!trust.checked) { err.textContent = "Tick the box to say the fingerprint is the same, or press Cancel."; return false; } fp = seen; }
          else if (!fp || (fp !== "ignore" && (hostV !== s.host || portV !== +s.port))) { err.textContent = "Press Check certificate and compare the fingerprint first."; return false; }
          try {
            const cred = await invoke("vault_save_credential", { cred: { id: s.credential || null, name: "Remote: " + nameV, username: userV, notes: "A remote server for Remote servers", password: pass.value || null, passphrase: null } });
            const entry = { id: s.id, name: nameV, host: hostV, port: portV, user: userV, credential: cred, fingerprint: fp };
            const list = settings.remotes || (settings.remotes = []);
            const i = list.findIndex(x => x.id === s.id);
            if (i >= 0) list[i] = entry; else list.push(entry);
            saveConfig();
          } catch (e) { err.textContent = String(e); return false; }
        } },
      ],
    });
  }

  async function remoteServers() {
    for (;;) {
      const r = await modal({
        title: "Remote servers", wide: true,
        body: close => {
          const box = h("div", {});
          const render = () => {
            box.textContent = "";
            box.append(h("p", {}, "Computers running this app with the Web interface turned on. Each opens in its own window with that computer's sessions, as your role there allows. The password is kept in this app's vault and the server's certificate is pinned."));
            const list = settings.remotes || [];
            if (!list.length) box.append(h("p", { class: "hint" }, "No servers yet."));
            for (const s of list) {
              const del = h("button", { class: "btn" }, "Delete");
              del.onclick = () => {
                if (del.textContent === "Delete") { del.textContent = "Really delete?"; return; }
                settings.remotes = list.filter(x => x.id !== s.id);
                saveConfig(); quiet(invoke("vault_delete_credential", { id: s.credential }));
                render();
              };
              box.append(h("div", { style: "display:flex;gap:8px;align-items:center;margin:6px 0" }, h("b", { style: "min-width:140px" }, s.name),
                h("span", { class: "hint", style: "flex:1" }, `${s.user}@${s.host}:${s.port} · ${shortFp(s.fingerprint)}`),
                h("button", { class: "btn primary", onclick: () => close({ open: s }) }, "Open"), h("button", { class: "btn", onclick: () => close({ edit: s }) }, "Edit"), del));
            }
          };
          render();
          return box;
        },
        actions: [{ label: "Close" }, { label: "Add a server...", kind: "primary", value: { add: true } }],
      });
      if (!r) return;
      if (r.add) await editRemote(null);
      else if (r.edit) await editRemote(r.edit);
      else if (r.open) {
        const s = r.open;
        if (!(await unlockVault())) continue;
        toast(`Connecting to ${s.name}...`, "info");
        const open = fingerprint => invoke("remote_open", { name: s.name, host: s.host, port: +s.port || 8443, user: s.user, credential: s.credential, fingerprint });
        try { await open(s.fingerprint); return; }
        catch (e) {
          if (!/certificate/.test(String(e))) { toast(String(e), "error"); continue; }
          const go = await modal({ title: "Certificate problem", body: h("div", {}, h("p", { class: "error" }, String(e)), h("p", {}, IGNORE_WARNING)),
            actions: [{ label: "Cancel" }, { label: "Connect anyway (this time)", kind: "primary", value: true }] });
          if (go) { try { await open("ignore"); return; } catch (e2) { toast(String(e2), "error"); } }
        }
      }
    }
  }
  listen("web-status", e => toast(e.payload.connected ? "Reconnected to the server." : e.payload.error || "Lost the connection to the server. Trying again...", e.payload.connected ? "ok" : "error"));

