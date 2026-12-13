// the vault: saved logins, applying a login to many sessions.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= vault =================
  let vaultState = { exists: false, unlocked: false };
  async function refreshVault() {
    try { vaultState = await invoke("vault_status"); } catch {}
    if (!WEB) try { vaultState.bio = await invoke("vault_bio_status"); } catch {} // Windows Hello / Touch ID: { kind, available, enrolled }
    updateStatus();
  }
  async function enableBio() {
    if (!(await unlockVault())) return;
    const kind = vaultState.bio.kind;
    toast(`${kind} will ask twice: once to set it up, once to check it works.`, "info");
    try { await invoke("vault_bio_enable"); toast(`The vault now unlocks with ${kind}. The master password still works.`, "ok"); }
    catch (e) { toast(String(e), "error"); }
    await refreshVault();
  }
  async function disableBio() {
    if (!(await unlockVault())) return;
    try { await invoke("vault_bio_disable"); toast(`${vaultState.bio.kind} unlock turned off.`, "ok"); } catch (e) { toast(String(e), "error"); }
    await refreshVault();
  }
  listen("vault-locked", e => { vaultState.unlocked = false; updateStatus(); if (e.payload !== "manual") toast("The vault locked itself after sitting idle.", "info"); }); // "manual": Lock was pressed in some window
  // Tell the backend you are still here (throttled), so an open vault you are using does not auto-lock.
  let lastActive = 0;
  for (const ev of ["pointerdown", "keydown"]) {
    addEventListener(ev, () => {
      if (vaultState.unlocked && Date.now() - lastActive > 30000) { lastActive = Date.now(); quiet(invoke("vault_touch")); }
    }, true);
  }

  async function createVault() {
    const pw = h("input", { type: "password", autocomplete: "new-password" }), pw2 = h("input", { type: "password", autocomplete: "new-password" });
    const err = h("span", { class: "hint err" });
    let ok = false;
    await modal({
      title: "Create your vault",
      body: h("div", { class: "form" },
        h("p", {}, "The vault keeps your logins and NetBox access in one encrypted file on this computer. A master password unlocks it."),
        field("Master password", pw, "At least 10 characters. Four or five random words work well.", true),
        field("Repeat the password", pw2, "", true),
        h("p", {}, h("b", {}, "A forgotten master password cannot be recovered. "), "Keep it somewhere safe, and back up the vault from the Vault menu."), err),
      actions: [{ label: "Cancel" }, { label: "Create vault", kind: "primary", onClick: async () => {
        if (pw.value !== pw2.value) { err.textContent = "The two passwords do not match."; return false; }
        try { await invoke("vault_create", { password: pw.value }); ok = true; }
        catch (e) { err.textContent = String(e); return false; }
      } }],
    });
    await refreshVault();
    return ok;
  }

  // Resolves true once the vault is open; offers to create one if none exists.
  async function unlockVault() {
    await refreshVault();
    if (vaultState.unlocked) return true;
    if (!vaultState.exists) return createVault();
    const pw = h("input", { type: "password", autocomplete: "current-password" }), err = h("span", { class: "hint err" });
    let ok = false;
    await modal({
      title: "Unlock vault",
      body: h("div", { class: "form" }, field("Master password", pw, "", true), err),
      actions: [{ label: "Cancel" },
        ...(!WEB && vaultState.bio?.enrolled ? [{ label: `Use ${vaultState.bio.kind}`, onClick: async () => {
          try { await invoke("vault_unlock_bio"); ok = true; }
          catch (e) { err.textContent = String(e); return false; }
        } }] : []),
        { label: "Unlock", kind: "primary", onClick: async () => {
          try { await invoke("vault_unlock", { password: pw.value }); ok = true; }
          catch (e) { err.textContent = String(e); pw.select(); return false; }
        } }],
    });
    await refreshVault();
    return ok;
  }
  async function lockVault() { await invoke("vault_lock"); await refreshVault(); toast("Vault locked.", "ok"); }

  async function changePassword() {
    if (!(await unlockVault())) return;
    const [oldp, n1, n2] = [h("input", { type: "password" }), h("input", { type: "password" }), h("input", { type: "password" })];
    const err = h("span", { class: "hint err" });
    await modal({
      title: "Change master password",
      body: h("div", { class: "form" }, field("Current password", oldp, "", true),
        field("New password", n1, "At least 10 characters.", true), field("Repeat the new password", n2, "", true), err),
      actions: [{ label: "Cancel" }, { label: "Change password", kind: "primary", onClick: async () => {
        if (n1.value !== n2.value) { err.textContent = "The two new passwords do not match."; return false; }
        try {
          await invoke("vault_change_password", { old: oldp.value, new: n1.value });
          // the vault gets a new key, so a biometric unlock (sealing the old one) is turned off
          toast(vaultState.bio?.enrolled ? `Master password changed. ${vaultState.bio.kind} unlock was turned off; turn it on again from the Vault menu.` : "Master password changed.", "ok");
        } catch (e) { err.textContent = String(e); return false; }
      } }],
    });
    await refreshVault();
  }

  // ---- saved logins
  async function manageLogins() {
    if (!(await unlockVault())) return;
    for (;;) {
      const act = await loginsDialog();
      if (!act || act.type === "close") return;
      if (act.type === "edit") await editLogin(act.id);
      if (act.type === "apply") await applyLoginDialog(act.id);
      if (!vaultState.unlocked) return; // it may have auto-locked meanwhile
    }
  }

  async function loginsDialog() {
    let list;
    try { list = await invoke("vault_list"); } catch (e) { toast(String(e), "error"); return undefined; }
    return modal({
      title: "Saved logins",
      body: close => {
        const box = h("div", { class: "creds" }), used = ST.usage(sessions);
        if (!list.length) box.append(h("div", { class: "empty-inline" }, "No logins yet. Add one, then apply it to your sessions."));
        for (const c of list) {
          const n = used.get(c.id) || 0;
          const del = btn("trash", "Delete", async () => { // two clicks: the first arms it
            if (!del.dataset.arm) {
              del.dataset.arm = "1"; del.classList.add("arm");
              del.title = n ? `Click again to delete. ${n} session${n === 1 ? "" : "s"} use it and will ask for a password instead.` : "Click again to delete";
              setTimeout(() => { delete del.dataset.arm; del.classList.remove("arm"); del.title = "Delete"; }, 4000);
              return;
            }
            try {
              await invoke("vault_delete_credential", { id: c.id });
              const detached = ST.detach(sessions, c.id); // sessions must not keep pointing at a login that no longer exists
              if (detached) { persist(); renderList(); toast(`${detached} session${detached === 1 ? "" : "s"} used that login and will now ask for a password.`, "info"); }
              close({ type: "refresh" });
            } catch (e) { toast(String(e), "error"); }
          });
          const copy = btn("copy", c.hasPassword ? "Copy the password" : "No password saved", async () => {
            if (!c.hasPassword) return;
            try {
              await navigator.clipboard.writeText(await invoke("vault_reveal", { id: c.id, field: "password" }));
              toast("Password copied. The clipboard is cleared in 30 seconds.", "ok");
              setTimeout(() => quiet(navigator.clipboard.writeText("")), 30000);
            } catch (e) { toast(String(e), "error"); }
          });
          box.append(h("div", { class: "cred" }, ic("key"),
            h("div", { class: "meta" }, h("div", { class: "nm" }, c.name),
              h("div", { class: "sub" }, `${c.username}  ·  ${n ? `used by ${n} session${n === 1 ? "" : "s"}` : "not used yet"}`)),
            h("div", { class: "acts" }, copy, btn("plug", "Apply this login to sessions...", () => close({ type: "apply", id: c.id })),
              btn("pencil", "Edit", () => close({ type: "edit", id: c.id })), del)));
        }
        return box;
      },
      actions: [{ label: "Close" }, { label: "Apply to sessions...", value: { type: "apply", id: null } },
                { label: "Add login", kind: "primary", value: { type: "edit", id: null } }],
    });
  }

  async function editLogin(id) {
    let cur = {};
    if (id) { try { cur = (await invoke("vault_list")).find(c => c.id === id) || {}; } catch {} }
    const name = h("input", { type: "text", value: cur.name || "" }), user = h("input", { type: "text", value: cur.username || "" });
    const notes = h("input", { type: "text", value: cur.notes || "" });
    const pw = h("input", { type: "password", autocomplete: "new-password", placeholder: cur.hasPassword ? "Saved. Type to replace it." : "" });
    const pp = h("input", { type: "password", autocomplete: "new-password", placeholder: cur.hasPassphrase ? "Saved. Type to replace it." : "" });
    const show = h("button", { class: "btn", type: "button" }, "Show");
    show.onclick = () => { pw.type = pp.type = pw.type === "password" ? "text" : "password"; show.textContent = pw.type === "password" ? "Show" : "Hide"; };
    const err = h("span", { class: "hint err" });
    await modal({
      title: id ? "Edit login" : "New login",
      body: h("div", { class: "form" },
        field("Name", name, "Something you will recognize, such as Core switches.", true),
        field("Username", user, "", true),
        field("Password", h("div", { class: "pwrow" }, pw, show), "", true),
        field("SSH key passphrase", pp, "Only if your private key file is protected by a passphrase.", true),
        field("Notes", notes, "", true), err),
      actions: [{ label: "Cancel" }, { label: "Save", kind: "primary", onClick: async () => {
        try {
          await invoke("vault_save_credential", { cred: {
            id: id || null, name: name.value, username: user.value, notes: notes.value,
            password: pw.value || null, passphrase: pp.value || null, // empty = keep what is saved
          } });
          // The password and passphrase are looked up at connect time, so they follow automatically. The username
          // is also shown on each session, so keep that copy in step.
          if (id && user.value.trim() !== cur.username) {
            const n = ST.renameUser(sessions, id, user.value.trim());
            if (n) { persist(); renderList(); toast(`Updated the username shown on ${n} session${n === 1 ? "" : "s"}.`, "ok"); }
          }
          const uses = id ? (ST.usage(sessions).get(id) || 0) : 0;
          if (uses) toast(`${uses} session${uses === 1 ? " uses" : "s use"} this login and will sign in with the new details the next time they connect.`, "ok");
        } catch (e) { err.textContent = String(e); return false; }
      } }],
    });
  }

  // ---- apply one saved login to many sessions
  // A session keeps only the login's id. Apply a login here, then edit it under Saved logins, and every session
  // using it signs in with the new details the next time it connects.
  const ST = window.SessionTools;
  let loginUndo = load("loginUndo", null); // your sessions as they were before the last bulk change { at, changes, before }

  async function applyLoginMenu() {
    if (await unlockVault()) await applyLoginDialog();
  }

  async function applyLoginDialog(presetId = null) {
    let creds;
    try { creds = await invoke("vault_list"); } catch (e) { toast(String(e), "error"); return; }
    if (!creds.length) { toast("Add a saved login first, under Vault → Saved logins.", "info"); return; }
    const pick = h("select", {}, h("option", { value: "" }, "None (remove the saved login)"), ...creds.map(c => h("option", { value: c.id }, `${c.name} (${c.username})`)));
    pick.value = presetId && creds.some(c => c.id === presetId) ? presetId : creds[0].id;
    const scope = h("select", {}, h("option", { value: "all" }, "All sessions"), h("option", { value: "netbox" }, "Sessions that came from NetBox"),
      h("option", { value: "folder" }, "Sessions in a folder"), h("option", { value: "text" }, "Sessions whose name, address or folder contains..."));
    const folder = h("select", {}, ...ST.folderPaths(sessions).map(f => h("option", { value: f }, f)));
    const text = h("input", { type: "text", placeholder: "for example: core" });
    const replace = h("input", { type: "checkbox" }), clearKey = h("input", { type: "checkbox" });
    const summary = h("div", {}), notes = h("div", {});
    const options = () => ({ credId: pick.value, replace: replace.checked, clearKey: clearKey.checked,
      scope: { kind: scope.value, value: scope.value === "folder" ? folder.value : text.value } });
    const refresh = () => {
      folder.hidden = scope.value !== "folder"; text.hidden = scope.value !== "text";
      const o = options(), p = ST.planLogin(sessions, o), s = n => (n === 1 ? "" : "s");
      const bits = [`${p.change.length} session${s(p.change.length)} will change`];
      if (p.already) bits.push(`${p.already} already ${o.credId === "" ? "have none" : "use it"}`);
      if (p.kept) bits.push(`${p.kept} use a different login and are kept (tick Replace to change them)`);
      if (p.serial) bits.push(`${p.serial} serial console${s(p.serial)} skipped`);
      summary.textContent = bits.join(". ") + ".";
      notes.textContent = "";
      if (p.withKey && o.credId !== "" && !o.clearKey) notes.append(h("p", { class: "warn" }, `${p.withKey} of them sign in with a key file, so the saved password will not be used. Tick “Sign in with the password” to switch them.`));
      if (p.netbox) notes.append(h("p", { class: "warn" }, `${p.netbox} are managed by the NetBox sync. The next sync sets their login from NetBox settings → How it appears → Saved login and replaces what you choose here. To keep this login for them, choose it there too.`));
    };
    const undoBtn = h("button", { class: "btn", type: "button" }, "");
    const drawUndo = () => {
      undoBtn.hidden = !loginUndo;
      if (loginUndo) undoBtn.textContent = `Undo the last bulk change (${loginUndo.changes} session${loginUndo.changes === 1 ? "" : "s"}, ${new Date(loginUndo.at).toLocaleTimeString()})`;
    };
    undoBtn.onclick = () => {
      if (!undoBtn.dataset.arm) { // two clicks: it replaces the whole session list with the saved copy
        undoBtn.dataset.arm = "1";
        undoBtn.textContent = "Click again to put your sessions back as they were before that change";
        setTimeout(() => { delete undoBtn.dataset.arm; drawUndo(); }, 6000);
        return;
      }
      delete undoBtn.dataset.arm;
      sessions = loginUndo.before; loginUndo = null; save("loginUndo", null);
      saveConfig(); renderList(); drawUndo(); refresh();
      toast("Your sessions are back as they were before that change.", "ok");
    };
    for (const el of [pick, scope, folder, replace, clearKey]) el.addEventListener("change", refresh);
    text.addEventListener("input", refresh);
    refresh(); drawUndo();
    await modal({
      title: "Apply a saved login to sessions",
      body: h("div", { class: "form" },
        h("p", {}, "Sessions keep only a pointer to the saved login, never the password. Apply a login here, then edit it under Vault → Saved logins, and every session using it signs in with the new details the next time it connects. A session that is already open keeps the old details until you reconnect it."),
        field("Saved login", pick, "", true), field("Apply to", scope, "", true),
        h("div", { class: "wide" }, folder, text),
        h("label", { class: "check wide" }, replace, h("span", {}, "Replace a different saved login if a session already has one")),
        h("label", { class: "check wide" }, clearKey, h("span", {}, "Sign in with the password instead of a key file (clears the key file path)")),
        h("div", { class: "wide" }, summary, notes), h("div", { class: "wide" }, undoBtn)),
      actions: [{ label: "Cancel" }, { label: "Apply", kind: "primary", onClick: () => {
        const o = options(), p = ST.planLogin(sessions, o), c = creds.find(x => x.id === o.credId);
        if (!p.change.length) { toast("Nothing would change with these choices.", "info"); return false; }
        // Keep a copy of the sessions as they were, so a change that turns out wrong can be undone.
        loginUndo = { at: Date.now(), changes: p.change.length, before: JSON.parse(JSON.stringify(sessions)) };
        save("loginUndo", loginUndo);
        ST.applyLogin(sessions, p, o, c ? c.username : "");
        saveConfig(); renderList();
        const n = p.change.length;
        toast(c ? `“${c.name}” now applies to ${n} session${n === 1 ? "" : "s"}. Edit it under Saved logins and they all follow.` : `Removed the saved login from ${n} session${n === 1 ? "" : "s"}.`, "ok");
      } }],
    });
  }

