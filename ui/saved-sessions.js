// the saved sessions in the sidebar: folders, selecting, dragging.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  // ================= saved sessions =================
  // Sessions and settings live in config.json in the OS config folder (never secrets: those are in the vault).
  let sessions = [], folders = [], configBroken = false, cfgRev = 0, ownSave = 0; // folders: the ones made on purpose, which stay even when empty
  let saving = Promise.resolve(); // one save at a time: two in flight would both send the same revision, and the second would be refused
  function saveConfig() {
    if (WEB && !can("admin")) { save("settings", settings); return; } // only an admin changes the shared saved sessions and settings
    if (configBroken) { toast("config.json could not be read, so changes are not being saved. Fix or remove that file and restart.", "error"); return; }
    ownSave++;
    saving = saving.then(() => invoke("config_save", { config: { version: 1, rev: cfgRev + 1, sessions, folders, settings } })).then(rev => { cfgRev = rev; })
      .catch(async e => {
        toast(String(e).includes("another window") ? String(e) : "Could not save settings: " + e, "error");
        if (String(e).includes("another window")) { await loadConfig(); renderList(); } // take the other window's version
      }).catch(() => {}).finally(() => setTimeout(() => ownSave--, 1000));
  }
  const persist = saveConfig;
  async function loadConfig() {
    let cfg = null;
    try { cfg = await invoke("config_load"); }
    catch (e) { configBroken = true; toast(String(e), "error"); } // never overwrite a file we could not read
    const first = !cfg && !configBroken;
    if (first) cfg = { version: 1, sessions: load("sessions", []), settings: load("settings", {}) }; // first run with a config file: carry over what the old browser storage held
    sessions = Array.isArray(cfg?.sessions) ? cfg.sessions : [];
    folders = Array.isArray(cfg?.folders) ? cfg.folders.filter(f => typeof f === "string") : [];
    Object.assign(settings, cfg?.settings || {});
    applyLook(); // the per-area fonts and colors live in the config file
    cfgRev = cfg?.rev || 0;
    if (first) saveConfig(); // through the queue, so the next save sends the revision this one got
    // Once: "Your shell" was the old default and is what every existing config.json holds, so it would never pick up the new default.
    if (!WEB && !configBroken && !settings.startupMigrated) {
      settings.startupMigrated = true;
      if (settings.startup === "default") settings.startup = "last"; // pick "Your shell" again in View > Terminal shell to undo
      saveConfig();
    }
  }

  const folderOpen = new Map(); // folder path -> open? Remembered while the app runs; top-level folders start open.
  const MAX_PER_FOLDER = 300;   // a folder holding thousands of synced devices would freeze the sidebar; searching narrows it

  // ---- folders of your own: selecting several sessions, dragging, and the folder menu
  const picked = new Set();                  // the sessions selected in the list (Ctrl or Shift + click)
  let pickAnchor = null, dragging = null;    // dragging: { sessions: [...] } or { folder: "A/B" }
  let selFolder = "";                        // the folder path last clicked (or holding the last clicked session): where the + button adds
  const rowEls = new Map(), rowOrder = [];   // rebuilt with the list
  const folderOfPath = p => (p === "Sessions" ? "" : p); // the top-level bucket shows the sessions that have no folder
  const allFolders = () => ST.folderPaths(sessions, folders);
  const paintSel = () => { for (const [s, el] of rowEls) el.classList.toggle("sel", picked.has(s)); };
  function pick(s, e) {
    if (e.ctrlKey || e.metaKey) { if (picked.has(s)) picked.delete(s); else picked.add(s); pickAnchor = s; }
    else if (e.shiftKey && pickAnchor && rowOrder.includes(pickAnchor) && rowOrder.includes(s)) {
      const a = rowOrder.indexOf(pickAnchor), b = rowOrder.indexOf(s);
      picked.clear();
      for (const x of rowOrder.slice(Math.min(a, b), Math.max(a, b) + 1)) picked.add(x);
    } else { picked.clear(); picked.add(s); pickAnchor = s; }
    selFolder = ST.cleanPath(s.folder || "");
    document.querySelectorAll("#list summary.sel").forEach(el => el.classList.remove("sel"));
    paintSel();
  }
  const targetsOf = s => (picked.has(s) && picked.size > 1 ? [...picked].filter(x => sessions.includes(x)) : [s]); // a menu on a selected session acts on the selection

  /** Put these sessions in a folder ("" = the top level) and say what happened. */
  function moveInto(list, folder) {
    list = list.filter(s => sessions.includes(s)); // a dialog left open while another window's save reloaded the list holds old copies
    const fresh = list.filter(s => s.netbox && !s.netbox.moved).length;
    const n = ST.moveSessions(list, folder);
    if (!n) return;
    saveConfig(); renderList();
    toast(`Moved ${n} session${n === 1 ? "" : "s"}.` + (fresh ? ` ${fresh} came from the NetBox sync and ${fresh === 1 ? "is" : "are"} now marked as moved out of the NetBox tree: NetBox, then Sync, says what the sync does with ${fresh === 1 ? "it" : "them"}.` : ""), "ok");
  }
  /** A folder (and all that is in it) gets a new path: a rename, or a move into another folder. */
  function moveFolderTo(path, to) {
    try {
      const r = ST.renameFolder(sessions, folders, path, to);
      folders = r.folders;
      folderOpen.set(ST.cleanPath(to), true);
      saveConfig(); renderList();
      if (r.moved) toast(`Moved ${r.moved} session${r.moved === 1 ? "" : "s"} with it.`, "ok");
    } catch (e) { toast(String(e.message || e), "error"); }
  }
  /** Paste what was cut or copied into a folder. */
  function pasteInto(folder) {
    if (!sessClip) return;
    const { mode, items } = sessClip;
    if (mode === "cut") {
      const live = items.filter(x => sessions.includes(x));
      if (!live.length) { toast("Those sessions were deleted.", "error"); sessClip = null; return; }
      sessClip = null; moveInto(live, folder);
    } else {
      for (const it of items) sessions.push(copyOf(it, folder, folder === (it.folder || "") ? uniqueIn(folder, it.name || it.host) : it.name));
      toast(`Pasted ${items.length} cop${items.length === 1 ? "y" : "ies"}.`, "ok");
      saveConfig(); renderList();
    }
  }
  /** A session you moved out of the NetBox tree goes back to it at the next sync (or, if the tree already has the device, this extra copy goes). */
  function returnToTree(s) {
    const twin = sessions.find(x => x !== s && x.netbox && !x.netbox.moved && x.netbox.kind === s.netbox.kind && x.netbox.id === s.netbox.id);
    if (twin) { sessions = sessions.filter(x => x !== s); picked.delete(s); toast("The NetBox tree already has this device, so this extra copy was removed.", "ok"); }
    else { s.netbox = { kind: s.netbox.kind, id: s.netbox.id }; toast("It goes back to its NetBox folder at the next sync.", "ok"); }
    saveConfig(); renderList();
  }

  async function newFolder(parent) { // parent: a folder path, or "" for the top level
    const name = h("input", { type: "text", placeholder: "Lab or Lab/Spares" });
    const ok = await modal({ title: parent ? `New folder in ${parent}` : "New folder",
      body: h("div", { class: "form" }, field("Folder name", name, "A / makes a folder inside a folder, so Lab/Spares makes both. The folder stays even with nothing in it.", true)),
      actions: [{ label: "Cancel" }, { label: "Create", kind: "primary", value: true, onClick: () => { if (!ST.cleanPath(name.value)) { toast("Enter a name.", "error"); return false; } } }] });
    if (!ok) return;
    const path = ST.cleanPath((parent ? parent + "/" : "") + name.value);
    if (!allFolders().includes(path)) folders = [...folders, path];
    for (const p of ST.folderPaths([{ folder: path }])) folderOpen.set(p, true); // open the new folder and the ones above it
    saveConfig(); renderList();
  }
  /** A console server by hand: a folder named after it (the root of the tree) with one session per port, each logging in as user+portNN. */
  const portOf = s => s.consolePort || /[:+]port(\d+)$/i.exec(s.user || "")?.[1]; // older sessions kept the port in the username
  const consoleEntries = path => sessions.filter(s => ST.cleanPath(s.folder || "") === ST.cleanPath(folderOfPath(path)) && portOf(s));
  async function newConsoleServer(parent, edit) { // edit: the folder path of a console server to change
    const old = edit ? consoleEntries(edit) : [];
    let creds = [];
    if (vaultState.unlocked) { try { creds = await invoke("vault_list"); } catch {} }
    const first = old[0] || {};
    const name = h("input", { type: "text", placeholder: "lvr-oob-mgmt-01", value: edit ? edit.split("/").pop() : "" }), host = h("input", { type: "text", placeholder: "10.0.0.5", value: first.host || "" });
    const port = h("input", { type: "text", value: first.port || "22" }), user = h("input", { type: "text", placeholder: "username (when there is no saved login)", value: first.credential ? "" : (first.user || "").replace(/[:+]port\d+$/i, "") });
    const credSel = h("select", {}, h("option", { value: "" }, "None"), ...creds.map(c => h("option", { value: c.id }, `${c.name} (${c.username})`)));
    const ports = h("textarea", { rows: 8, placeholder: "1 lv-mdf-core-9500(1)\n2 lv-mdf-core-9500(2)\n3 lvr-wan-rtr-01" });
    credSel.value = creds.some(c => c.id === first.credential) ? first.credential : "";
    ports.value = old.map(s => `${+portOf(s)} ${s.name}`).join("\n");
    const ok = await modal({ title: edit ? `Edit the console server ${edit}` : parent ? `New console server in ${parent}` : "New console server",
      body: h("div", { class: "form" }, field("Console server name", name, "The folder that holds its ports.", true), field("Address", host), field("SSH port", port),
        field("Saved login", credSel, vaultState.unlocked ? "" : "Unlock the vault to pick one."), field("Or username", user),
        field("Ports", ports, "One per line: the port number, then the name of what is connected. Each becomes a session that logs in as user+portNN.", true)),
      actions: [{ label: "Cancel" }, { label: edit ? "Save" : "Create", kind: "primary", value: true, onClick: () => {
        if (!name.value.trim() || !host.value.trim() || !/^\d+$/.test(port.value.trim())) { toast("Enter a name, an address and the SSH port.", "error"); return false; }
        if (!credSel.value && !user.value.trim()) { toast("Pick a saved login or enter a username.", "error"); return false; }
      } }] });
    if (!ok) return;
    const base = (creds.find(c => c.id === credSel.value)?.username || user.value).trim();
    const folder = ST.cleanPath((edit ? edit.split("/").slice(0, -1).join("/") + "/" : parent ? parent + "/" : "") + name.value);
    const now = edit ? consoleEntries(edit) : []; // looked up again: another window's save may have reloaded the list while the box was open
    sessions = sessions.filter(s => !now.includes(s)); // an edit replaces the ports it listed
    if (edit && !sessions.some(s => ST.cleanPath(s.folder || "") === ST.cleanPath(edit))) folders = folders.filter(f => f !== ST.cleanPath(edit));
    let n = 0;
    for (const line of ports.value.split("\n")) {
      const m = line.trim().match(/^(?:port\s*)?(\d+)\s*[:=\s-]\s*(.+)$/i);
      if (!m) continue;
      sessions.push({ folder, name: m[2].trim(), host: host.value.trim(), port: port.value.trim(), user: base, consolePort: m[1].padStart(2, "0"), key: "", credential: credSel.value, poff: "", pon: "" });
      n++;
    }
    if (!allFolders().includes(folder)) folders = [...folders, folder];
    for (const p of ST.folderPaths([{ folder }])) folderOpen.set(p, true);
    saveConfig(); renderList();
    toast(`Added ${n} port${n === 1 ? "" : "s"} under ${folder}.`, "ok");
  }
  async function renameFolderDialog(path) {
    const name = h("input", { type: "text", value: path });
    const c = ST.countIn(sessions, path);
    const ok = await modal({ title: "Rename or move the folder",
      body: h("div", { class: "form" },
        field("Folder path", name, "Change the last part to rename the folder. Change the parts before it to move it into another folder. Everything in it comes along.", true),
        c.netbox ? h("p", { class: "warn wide" }, `${c.netbox} session${c.netbox === 1 ? "" : "s"} in it came from the NetBox sync. Moving ${c.netbox === 1 ? "it marks it" : "them marks them"} as moved out of the NetBox tree: NetBox, then Sync, says what the sync does with ${c.netbox === 1 ? "it" : "them"}.`) : null),
      actions: [{ label: "Cancel" }, { label: "Rename", kind: "primary", value: true }] });
    if (ok) moveFolderTo(path, name.value);
  }
  async function deleteFolderDialog(path) {
    const c = ST.countIn(sessions, path), n = c.all;
    const choice = await modal({ title: `Delete the folder ${path}?`,
      body: h("div", {}, h("p", {}, n ? `It holds ${n} session${n === 1 ? "" : "s"}, counting the folders under it.` : "It is empty."),
        c.netbox ? h("p", { class: "warn" }, `${c.netbox} came from the NetBox sync, which adds ${c.netbox === 1 ? "it" : "them"} again unless ${c.netbox === 1 ? "it no longer matches" : "they no longer match"} your filters.`) : null),
      actions: n ? [{ label: "Keep it" }, { label: "Delete the folder, keep the sessions (they move up a level)", value: "up" }, { label: `Delete the folder and its ${n} session${n === 1 ? "" : "s"}`, kind: "danger", value: "all" }]
                 : [{ label: "Keep it" }, { label: "Delete", kind: "danger", value: "up" }] });
    if (!choice) return;
    const r = ST.deleteFolder(sessions, folders, path, choice);
    sessions = r.sessions; folders = r.folders; picked.clear();
    saveConfig(); renderList();
    toast(choice === "all" ? `Deleted the folder and ${r.removed} session${r.removed === 1 ? "" : "s"}.` : "Deleted the folder.", "ok");
  }
  async function moveToDialog(list) {
    const sel = h("select", {}, h("option", { value: "" }, "Top level (Sessions)"), ...allFolders().map(f => h("option", { value: f }, f)));
    const fresh = h("input", { type: "text", placeholder: "or type a new folder, such as Lab/Spares" });
    const ok = await modal({ title: list.length === 1 ? `Move "${list[0].name || list[0].host || list[0].port}"` : `Move ${list.length} sessions`,
      body: h("div", { class: "form" }, field("Into the folder", sel, "", true), field("Or a new folder", fresh, "What you type here is used instead of the list.", true)),
      actions: [{ label: "Cancel" }, { label: "Move", kind: "primary", value: true }] });
    if (!ok) return;
    const target = ST.cleanPath(fresh.value) || sel.value;
    if (ST.cleanPath(fresh.value) && !allFolders().includes(target)) folders = [...folders, target];
    moveInto(list, target);
    for (const p of ST.folderPaths([{ folder: target }])) folderOpen.set(p, true);
    saveConfig(); renderList();
  }
  function folderMenu(path, ev, self) { // self: the console server session shown as this folder
    const bucket = path === "Sessions"; // the top level: it cannot be renamed, moved or deleted
    openMenu(null, [
      ...(self ? [["plug", "Connect to the console server", "", () => openSession(self)], ["pencil", "Edit the console server session...", "", () => editSession(sessions.indexOf(self))], "-"] : []),
      ["plus", "New folder inside...", "", () => newFolder(path)],
      ["plus", "New console server inside...", "", () => newConsoleServer(folderOfPath(path))],
      ...(!bucket && consoleEntries(path).length && !consoleEntries(path).some(s => s.netbox) ? [["pencil", "Edit console server...", "", () => newConsoleServer("", path)]] : []),
      ...(bucket ? [] : [["pencil", "Rename or move...", "", () => renameFolderDialog(path)], ["trash", "Delete...", "", () => deleteFolderDialog(path)]]),
      "-",
      ["", "Paste into this folder", "", () => pasteInto(folderOfPath(path)), "", !sessClip],
      "-",
      ["", "Expand all folders", "", () => setAllFolders(true)],
      ["", "Collapse all folders", "", () => setAllFolders(false)],
    ], true, { x: ev.clientX, y: ev.clientY });
  }

  // dragging: onto a folder, or onto a session (beside it), or onto the empty part of the list (the top level)
  const clearDrop = () => document.querySelectorAll(".drop").forEach(el => el.classList.remove("drop"));
  function dropOn(folder, e) {
    e.preventDefault(); e.stopPropagation(); clearDrop();
    const d = dragging; dragging = null;
    if (!d) return;
    if (d.sessions) moveInto(d.sessions.filter(x => sessions.includes(x)), folder);
    else moveFolderTo(d.folder, folder ? `${folder}/${d.folder.split("/").pop()}` : d.folder.split("/").pop());
  }
  function dropTarget(el, folder) { // `el` accepts what is being dragged, into `folder` ("" = the top level)
    el.ondragover = e => { if (!dragging) return; e.preventDefault(); e.stopPropagation(); e.dataTransfer.dropEffect = "move"; clearDrop(); el.classList.add("drop"); };
    el.ondragleave = () => el.classList.remove("drop");
    el.ondrop = e => dropOn(folder, e);
  }
  dropTarget($("list"), ""); // dragging only starts for an admin (the rows are draggable only for one), so this needs no check
  $("list").oncontextmenu = e => { // the empty part of the list
    if (!can("admin") || e.target.closest(".item, summary")) return;
    e.preventDefault();
    openMenu(null, [["plus", "New folder...", "", () => newFolder("")], ["plus", "New console server...", "", () => newConsoleServer("")], ["", "Paste", "", () => pasteInto(""), "", !sessClip], "-",
      ["", "Expand all folders", "", () => setAllFolders(true)], ["", "Collapse all folders", "", () => setAllFolders(false)]], true, { x: e.clientX, y: e.clientY });
  };

  function sessionRow(s, i, openKeys) {
    const del = btn("trash", "Delete", () => { // two clicks: first arms, second deletes
      if (del.dataset.arm) { sessions.splice(i, 1); persist(); renderList(); return; }
      del.dataset.arm = "1"; del.classList.add("arm"); del.title = "Click again to delete";
      setTimeout(() => { delete del.dataset.arm; del.classList.remove("arm"); del.title = "Delete"; }, 3000);
    });
    const row = h("div", { class: "item" + (picked.has(s) ? " sel" : ""), title: (isSerial(s) ? "Serial console: " : "") + where(s), onclick: e => pick(s, e),
      ondblclick: can("operator") ? () => openSession(s) : null, oncontextmenu: can("admin") ? (e => { e.preventDefault(); sessionMenu(s, e); }) : null,
      draggable: can("admin") ? "true" : null,
      ondragstart: e => { dragging = { sessions: targetsOf(s) }; e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", s.name || s.host || ""); },
      ondragend: () => { dragging = null; clearDrop(); } },
      led(openKeys.has(where(s)) ? "ok" : ""),
      h("div", { class: "meta" },
        h("div", { class: "nm" }, s.name || s.host || s.port, s.netbox ? h("span", { class: "tag", title: s.netbox.moved ? "Came from NetBox; you moved it out of the NetBox tree" : "Managed by the NetBox sync" }, s.netbox.moved ? "NetBox · moved" : "NetBox") : null),
        settings.showDesc === false ? null : h("div", { class: "sub" }, isSerial(s) ? `${s.port} · ${framing(s)}` : s.host)),
      h("div", { class: "acts" }, can("operator") ? btn("plug", "Connect", () => openSession(s)) : null, can("admin") ? btn("pencil", "Edit", () => editSession(i)) : null, can("admin") ? del : null));
    rowEls.set(s, row); rowOrder.push(s);
    if (can("admin")) dropTarget(row, s.folder || "");
    return row;
  }

  // The folder "A/B/C" is nested three levels deep, so a NetBox layout such as tenant/region/site/role reads as a tree.
  function renderList() {
    const q = $("filter").value.toLowerCase();
    const openKeys = new Set([...ssh.values()].filter(s => !s.closed).map(s => where(s.cfg)));
    const root = { kids: new Map(), items: [] };
    rowEls.clear(); rowOrder.length = 0;
    for (const x of [...picked]) if (!sessions.includes(x)) picked.delete(x);
    if (!q) for (const f of folders) { // folders made on purpose, so an empty one still shows
      let node = root;
      for (const part of ST.cleanPath(f).split("/").filter(Boolean)) {
        if (!node.kids.has(part)) node.kids.set(part, { kids: new Map(), items: [] });
        node = node.kids.get(part);
      }
    }
    sessions.forEach((s, i) => {
      const by = findBy();
      if (!`${by.name ? s.name : ""} ${by.host ? `${s.host} ${s.port}` : ""} ${by.folder ? s.folder : ""}`.toLowerCase().includes(q)) return;
      let node = root;
      for (const part of String(s.folder || "Sessions").split("/").map(x => x.trim()).filter(Boolean)) {
        if (!node.kids.has(part)) node.kids.set(part, { kids: new Map(), items: [] });
        node = node.kids.get(part);
      }
      node.items.push([s, i]);
    });
    // A console server's folder (its ports) and its own session share a name: show them as one row, the folder, which connects to it.
    const adopt = node => {
      for (const [name, kid] of node.kids) {
        const isPort = s => portOf(s) || s.netbox?.kind === "console";
        const at = kid.items.some(([s]) => isPort(s)) ? node.items.findIndex(([s]) => !isPort(s) && (s.name || "").toLowerCase() === name.toLowerCase()) : -1;
        if (at >= 0) kid.self = node.items.splice(at, 1)[0];
        adopt(kid);
      }
    };
    adopt(root);
    $("list").textContent = "";
    if (!root.kids.size && !root.items.length) {
      $("list").append(h("div", { class: "nolist" }, sessions.length ? "No sessions match." : "No saved sessions yet."));
      return;
    }
    const total = n => n.items.length + [...n.kids.values()].reduce((a, k) => a + total(k), 0);
    const fill = (parent, node, path, depth) => {
      for (const [name, kid] of [...node.kids].sort(([a], [b]) => a.localeCompare(b))) parent.append(build(name, kid, `${path}/${name}`, depth + 1));
      node.items.slice(0, MAX_PER_FOLDER).forEach(([s, i]) => parent.append(sessionRow(s, i, openKeys)));
      if (node.items.length > MAX_PER_FOLDER) parent.append(h("div", { class: "nolist" }, `${node.items.length - MAX_PER_FOLDER} more. Search to narrow the list.`));
    };
    const build = (name, node, path, depth) => {
      // Open by default: the first two levels, and any folder that is just a doorway to a single sub-folder.
      const open = q ? true : folderOpen.has(path) ? folderOpen.get(path) : depth < 2 || (node.kids.size === 1 && !node.items.length);
      const self = node.self?.[0]; // the console server itself, when this folder holds its ports
      const d = h("details", { class: depth ? "sub" : "", open: open ? "" : null },
        h("summary", self ? { title: where(self) } : {}, ic("right"), self ? led(openKeys.has(where(self)) ? "ok" : "") : null, h("span", {}, name),
          self && self.netbox ? h("span", { class: "tag" }, "NetBox") : null,
          self && can("operator") ? btn("plug", "Connect to the console server", () => openSession(self)) : null,
          h("span", { class: "count" }, String(total(node)))));
      d.firstChild.firstChild.classList.add("chev");
      const sum = d.firstChild;
      if (self && can("operator")) sum.ondblclick = () => openSession(self);
      sum.classList.toggle("sel", !picked.size && selFolder === folderOfPath(path));
      sum.addEventListener("click", () => {
        selFolder = folderOfPath(path); picked.clear(); paintSel();
        document.querySelectorAll("#list summary.sel").forEach(el => el.classList.remove("sel"));
        sum.classList.add("sel");
      });
      if (can("admin")) {
        sum.oncontextmenu = e => { e.preventDefault(); e.stopPropagation(); folderMenu(path, e, self); };
        dropTarget(sum, folderOfPath(path));
        if (path !== "Sessions") { // the top level cannot be moved
          sum.draggable = true;
          sum.ondragstart = e => { dragging = { folder: path }; e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", path); };
          sum.ondragend = () => { dragging = null; clearDrop(); };
        }
      }
      d.addEventListener("toggle", () => { // a closed branch is only built when it is first opened, so thousands of devices cost nothing
        folderOpen.set(path, d.open);
        if (d.open && !d.dataset.filled) { d.dataset.filled = "1"; fill(d, node, path, depth); }
      });
      if (open) { d.dataset.filled = "1"; fill(d, node, path, depth); }
      return d;
    };
    for (const [name, kid] of [...root.kids].sort(([a], [b]) => a.localeCompare(b))) $("list").append(build(name, kid, name, 0));
    root.items.forEach(([s, i]) => $("list").append(sessionRow(s, i, openKeys)));
  }
  $("filter").oninput = renderList;

  async function editSession(idx, kind = "ssh") {
    const cur = idx >= 0 ? sessions[idx] : { folder: selFolder }; // a new session starts in the selected folder
    let type = cur.type || kind; // "ssh" or "serial"
    const src = isSerial(cur) ? { name: cur.name, folder: cur.folder } : cur; // the SSH fields start empty for a serial console
    const f = {};
    for (const k of ["name", "folder", "host", "port", "user", "key"]) f[k] = h("input", { type: "text", value: src[k] ?? (k === "port" ? "22" : "") });
    f.folder.setAttribute("list", "folders");
    const folderList = h("datalist", { id: "folders" }, ...allFolders().map(v => h("option", { value: v })));
    const pg = pagerFields(cur.poff ?? PRESETS[0][1], cur.pon ?? PRESETS[0][2]);

    // A saved login from the vault supplies the username and password; the secret never reaches this window.
    let creds = [];
    if (vaultState.unlocked) { try { creds = await invoke("vault_list"); } catch {} }
    const credSel = h("select", {}, h("option", { value: "" }, "None"), ...creds.map(c => h("option", { value: c.id }, `${c.name} (${c.username})`)));
    credSel.value = creds.some(c => c.id === cur.credential) ? cur.credential : "";
    credSel.disabled = !vaultState.unlocked;
    const syncCred = () => {
      const c = creds.find(x => x.id === credSel.value);
      if (c) f.user.value = ST.loginUser(c.username, f.user.value); // keeps a console server's +portNN
      f.user.readOnly = !!c;
    };
    credSel.onchange = syncCred;
    syncCred();
    const credNote = vaultState.unlocked ? "The username and password come from the vault."
      : vaultState.exists ? "Unlock the vault from the Vault menu to choose a saved login."
      : "Create a vault from the Vault menu to save logins.";

    // ---- serial console line settings
    const ser = isSerial(cur) ? cur : {};
    const portIn = h("input", { type: "text", list: "serialports", placeholder: "COM3 or /dev/ttyUSB0", value: ser.port || "" });
    const portList = h("datalist", { id: "serialports" });
    const portHint = h("span", { class: "hint" }, "");
    const refresh = h("button", { class: "btn", type: "button" }, "Refresh");
    const loadPorts = async () => {
      let ports = [];
      try { ports = await invoke("serial_ports"); } catch {}
      portList.textContent = "";
      ports.forEach(p => portList.append(h("option", { value: p.name }, p.label)));
      portHint.textContent = ports.length ? `${ports.length} found. Pick one, or type a path.`
        : "No serial ports found. Plug in the console cable and press Refresh, or type the port name.";
      if (!portIn.value && ports.length === 1) portIn.value = ports[0].name;
    };
    refresh.onclick = loadPorts;
    const baud = h("input", { type: "text", list: "bauds", value: ser.baud || "9600" });
    const bauds = h("datalist", { id: "bauds" }, ...[1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600].map(b => h("option", { value: b })));
    const pick = (options, value) => { const s = h("select", {}, ...options.map(([v, l]) => h("option", { value: v }, l))); s.value = value; return s; };
    const dataSel = pick([["8", "8"], ["7", "7"], ["6", "6"], ["5", "5"]], String(ser.data || "8"));
    const paritySel = pick([["none", "None"], ["even", "Even"], ["odd", "Odd"]], ser.parity || "none");
    const stopSel = pick([["1", "1"], ["2", "2"]], String(ser.stop || "1"));
    const flowSel = pick([["none", "None"], ["hardware", "Hardware (RTS/CTS)"], ["software", "Software (XON/XOFF)"]], ser.flow || "none");

    // the rows that only SSH has: telnet and raw TCP sign in at the device's own prompt
    // A console server port: the login becomes user+port01, so the console server connects you to what is on port 1.
    const cport = h("input", { type: "text", value: portOf(cur) || "", placeholder: "e.g. 1 (empty: not a console server port)" });
    const cportHint = h("span", { class: "hint" });
    const showLogin = () => { cportHint.textContent = cport.value.trim() ? `Connects as ${ST.loginFor({ user: f.user.value.trim() || "user", consolePort: cport.value.trim() })}` : ""; };
    cport.oninput = f.user.oninput = showLogin; credSel.addEventListener("change", showLogin); showLogin();
    const loginRows = [field("Saved login", credSel, credNote, true),
      field("Username", f.user, "", true),
      field("Console server port", cport, "", true), cportHint,
      field("Private key file", f.key, "Leave empty to use a password. You are asked for it each time you connect.", true)];
    const grpSsh = h("div", { class: "grp" },
      field("Host or IP address", f.host), field("Port", f.port),
      ...loginRows);
    // Agent login, a jump host, and reconnecting on their own
    const agentOn = h("input", { type: "checkbox" }), reOn = h("input", { type: "checkbox" });
    agentOn.checked = !!cur.agent; reOn.checked = !!cur.reconnect;
    const jumpSel = h("select", {}, h("option", { value: "" }, "None (connect directly)"),
      ...sessions.filter((x, i) => i !== idx && !x.type && x.name).map(x => h("option", { value: x.name }, x.name)));
    jumpSel.value = sessions.some(x => !x.type && x.name === cur.jump) ? cur.jump : "";
    const fwd = h("textarea", { rows: 2, placeholder: "8080:10.1.1.20:80", value: cur.forwards || "" });
    fwd.value = cur.forwards || "";
    const proxyIn = h("input", { type: "text", placeholder: "socks5://10.1.1.5:1080", value: cur.proxy || "" });
    const sshOnly = [field("Proxy", proxyIn, "Reach the device (or the jump host) through a SOCKS5 or HTTP CONNECT proxy: socks5://host:port or http://host:port. No proxy login yet.", true), field("Port forwards", fwd, "One per line: a port on this computer, the address to reach from the device's side, and its port. 8080:10.1.1.20:80 makes http://127.0.0.1:8080 reach 10.1.1.20 port 80 through this session. Only this computer can use them, and they close with the tab.", true),
      field("Jump host", jumpSel, "Connect through another saved SSH session first (like ssh -J). That session's own login is used for the hop.", true),
      h("label", { class: "check wide" }, agentOn, h("span", {}, "Log in with the keys in my SSH agent (Pageant or the Windows OpenSSH agent)"))];
    grpSsh.append(...sshOnly, h("label", { class: "check wide" }, reOn, h("span", {}, "Reconnect automatically if the connection drops")));
    const grpSerial = h("div", { class: "grp" },
      field("Serial port", h("div", { class: "pwrow" }, portIn, refresh), "", true),
      h("div", { class: "wide" }, portHint),
      field("Baud rate", baud), field("Data bits", dataSel),
      field("Parity", paritySel), field("Stop bits", stopSel),
      field("Flow control", flowSel, "Most network gear uses 9600, 8 data bits, no parity, 1 stop bit, no flow control.", true));
    const segSsh = h("button", { type: "button" }, "SSH"), segSer = h("button", { type: "button" }, "Serial console"),
      segTel = h("button", { type: "button" }, "Telnet"), segTcp = h("button", { type: "button" }, "Raw TCP");
    const setType = t => {
      type = t;
      const net = t === "telnet" || t === "tcp"; // telnet and raw TCP share the SSH address fields but not its login
      grpSsh.hidden = t !== "ssh" && !net; grpSerial.hidden = t !== "serial";
      for (const r of [...loginRows, ...sshOnly]) r.hidden = net;
      if (net && f.port.value === "22") f.port.value = t === "telnet" ? "23" : "";
      if (t === "ssh" && /^(23|)$/.test(f.port.value)) f.port.value = "22";
      segSsh.classList.toggle("on", t === "ssh"); segSer.classList.toggle("on", t === "serial");
      segTel.classList.toggle("on", t === "telnet"); segTcp.classList.toggle("on", t === "tcp");
      if (t === "serial" && !portList.children.length) loadPorts();
    };
    segSsh.onclick = () => setType("ssh");
    segSer.onclick = () => setType("serial");
    segTel.onclick = () => setType("telnet");
    segTcp.onclick = () => setType("tcp");

    const expect = h("textarea", { rows: 3, placeholder: "login: => {{username}}\nPassword: => {{password}}", value: cur.expect || "" });
    expect.value = cur.expect || "";
    const idleSend = h("input", { type: "text", placeholder: "\\r", value: cur.idleSend || "" }), idleSecs = h("input", { type: "number", min: "0", placeholder: "0 = off", value: cur.idleSecs || "" });
    const tf = termFields(cur, "Use the default");
    const lg = logFields(cur), lgOn = h("input", { type: "checkbox" });
    lgOn.checked = !!cur.logOn;
    const lgBox = h("div", { class: "grp" }, ...lg.rows);
    lgOn.onchange = () => { lgBox.hidden = !lgOn.checked; };
    lgBox.hidden = !lgOn.checked;
    const body = h("div", { class: "form" }, folderList, portList, bauds,
      h("div", { class: "seg wide" }, segSsh, segTel, segTcp, segSer),
      cur.netbox ? h("p", {}, "This session is managed by the NetBox sync. Its name, folder, address and login are replaced the next time you sync, so change the rules in NetBox settings instead.") : null,
      field("Name", f.name), field("Folder", f.folder),
      grpSsh, grpSerial,
      h("div", { class: "sep" }),
      field("Auto-login rules", expect, "One per line: text to wait for, then =>, then what to type (and press Enter). {{username}} and {{password}} type the saved vault login without the window ever seeing it. Each rule runs once per connection. For scripts with waits, use the command library.", true),
      field("Anti-idle string", idleSend, "Sent when you have typed nothing for the time below, to keep a device from logging you out. \\r is Enter, \\x00 a null.", true),
      field("Anti-idle after (seconds)", idleSecs, "0 or empty = off."),
      h("div", { class: "sep" }), ...tf.rows,
      h("div", { class: "sep" }), ...pagerRows(pg),
      h("div", { class: "sep" }),
      h("label", { class: "check wide" }, lgOn, h("span", {}, "Save this session to a file (logging)")), lgBox);
    setType(type);
    let saved = null, andConnect = false;
    const commit = () => {
      const v = k => f[k].value.trim();
      let s;
      if (type === "serial") {
        const port = portIn.value.trim(), b = baud.value.trim();
        if (!port) { toast("Choose or type a serial port.", "error"); return false; }
        if (!/^\d+$/.test(b) || +b === 0) { toast("The baud rate must be a number such as 9600.", "error"); return false; }
        s = { type: "serial", folder: v("folder"), name: v("name") || port, port, baud: b, data: dataSel.value, parity: paritySel.value, stop: stopSel.value, flow: flowSel.value };
      } else if (type === "telnet" || type === "tcp") {
        s = { type, folder: v("folder"), name: v("name") || v("host"), host: v("host"), port: v("port") || (type === "telnet" ? "23" : "") };
        if (!s.host) { toast("Enter a host.", "error"); return false; }
        if (!/^\d+$/.test(s.port)) { toast("Enter the port number.", "error"); return false; }
        if (reOn.checked) s.reconnect = true;
      } else {
        s = Object.fromEntries(["name", "folder", "host", "port", "user", "key"].map(k => [k, v(k)]));
        if (!s.host || !s.user) { toast("Enter a host and a username.", "error"); return false; }
        s.name = s.name || s.host;
        s.credential = vaultState.unlocked ? credSel.value : (cur.credential || ""); // locked: keep whatever it had
        const cp = cport.value.trim();
        if (cp && !/^\d{1,3}$/.test(cp)) { toast("The console server port is a number, such as 1.", "error"); return false; }
        if (cp) { s.consolePort = cp.padStart(2, "0"); s.user = s.user.replace(/[:+]port\d+$/i, ""); }
        if (agentOn.checked) s.agent = true;
        if (jumpSel.value) s.jump = jumpSel.value;
        if (fwd.value.trim()) s.forwards = fwd.value.trim();
        if (proxyIn.value.trim()) s.proxy = proxyIn.value.trim();
        if (reOn.checked) s.reconnect = true;
      }
      s.poff = pg.off.value.trim(); s.pon = pg.on.value.trim();
      if (expect.value.trim()) s.expect = expect.value.trim();
      if (idleSend.value && +idleSecs.value > 0) { s.idleSend = idleSend.value; s.idleSecs = String(Math.max(5, +idleSecs.value)); }
      Object.assign(s, tf.value()); // terminal type, font size, Backspace, color scheme: only the ones this session sets
      if (lgOn.checked) Object.assign(s, { logOn: true }, lg.value()); // nothing is stored for a session that is not logged
      if (cur.netbox) s.netbox = ST.cleanPath(s.folder) === ST.cleanPath(cur.folder) ? cur.netbox : { ...cur.netbox, moved: true }; // keep the marker, or the next sync would add this device again; a new folder marks it as moved
      // not idx alone: another window's save reloads the list (new objects) while this box is open, and may have moved this session
      const at = sessions.includes(cur) ? sessions.indexOf(cur) : idx >= 0 && sessions[idx] && sameSession(sessions[idx], cur) ? idx : -1;
      if (idx >= 0 && at < 0) { toast("The saved sessions were changed in another window. Cancel, then open this session again.", "error"); return false; }
      if (idx >= 0) sessions[at] = s; else sessions.push(s);
      persist(); renderList(); saved = s;
    };
    await modal({
      title: idx >= 0 ? "Edit session" : "New session", body,
      actions: [
        { label: "Cancel" },
        { label: "Save", onClick: commit },
        { label: "Save and connect", kind: "primary", onClick: () => { if (commit() === false) return false; andConnect = true; } },
      ],
    });
    if (saved && andConnect) openSession(saved);
  }
  // Quick connect, laid out like SecureCRT's: protocol, host, port, username or saved login, how to authenticate, and whether to keep the session.
  async function quickConnect() {
    if (!can("operator")) return;
    let creds = [];
    if (vaultState.unlocked) { try { creds = await invoke("vault_list"); } catch {} }
    const proto = h("select", {}, h("option", { value: "ssh" }, "SSH"), h("option", { value: "telnet" }, "Telnet"), h("option", { value: "tcp" }, "Raw TCP"));
    const host = h("input", { type: "text", autocomplete: "off", spellcheck: false }), port = h("input", { type: "text", value: "22" });
    const user = h("input", { type: "text", autocomplete: "off" }), key = h("input", { type: "text", placeholder: "Leave empty to use a password" });
    const credSel = h("select", {}, ...creds.map(c => h("option", { value: c.id }, `${c.name} (${c.username})`)));
    const radio = (v, on) => { const r = h("input", { type: "radio", name: "qcwho", value: v }); r.checked = on; return r; };
    const rUser = radio("user", true), rCred = radio("cred", false);
    rCred.disabled = credSel.disabled = !creds.length;
    const agent = h("input", { type: "checkbox" }), startup = h("input", { type: "checkbox" }), keep = h("input", { type: "checkbox" });
    startup.checked = !!settings.quickOnStart; keep.checked = settings.quickSave !== false;
    const row = (r, label, input) => h("label", { class: "field wide" }, h("span", { class: "lbl" }, h("span", { style: "display:flex;gap:6px;align-items:center" }, r, label)), input);
    const sshOnly = [row(rUser, "Username:", user), row(rCred, "Saved login:", credSel),
      field("Private key file", key, "", true), h("label", { class: "check wide" }, agent, h("span", {}, "Log in with the keys in my SSH agent"))];
    const showWho = () => { const ssh = proto.value === "ssh"; for (const e of sshOnly) e.hidden = !ssh; };
    proto.onchange = () => { port.value = { ssh: "22", telnet: "23", tcp: "" }[proto.value]; showWho(); };
    showWho();
    let cfg = null, save = false;
    await modal({
      title: "Quick connect",
      body: h("div", { class: "form" }, field("Protocol", proto), field("Port", port), field("Hostname", host, "", true), ...sshOnly,
        h("div", { class: "sep" }),
        h("label", { class: "check wide" }, startup, h("span", {}, "Show quick connect on startup")),
        h("label", { class: "check wide" }, keep, h("span", {}, "Save session (in the selected folder)"))),
      actions: [{ label: "Cancel" }, { label: "Connect", kind: "primary", onClick: () => {
        const hostV = host.value.trim(), t = proto.value;
        if (!hostV || /\s/.test(hostV)) { toast("Enter a hostname.", "error"); return false; }
        if (!/^\d+$/.test(port.value.trim())) { toast("Enter the port number.", "error"); return false; }
        cfg = { name: hostV, host: hostV, port: port.value.trim(), folder: selFolder };
        if (t !== "ssh") cfg.type = t;
        else if (rCred.checked && !rCred.disabled) { cfg.credential = credSel.value; cfg.user = creds.find(c => c.id === credSel.value)?.username || ""; }
        else if (!user.value.trim()) { toast("Enter a username.", "error"); return false; }
        else cfg.user = user.value.trim();
        if (t === "ssh") { if (key.value.trim()) cfg.key = key.value.trim(); if (agent.checked) cfg.agent = true; }
        save = keep.checked;
        settings.quickOnStart = startup.checked; settings.quickSave = keep.checked; saveConfig();
      } }],
    });
    if (!cfg) return;
    if (save && can("admin") && !sessions.some(x => x.host === cfg.host && x.port === cfg.port && (x.user || "") === (cfg.user || "") && (x.folder || "") === (cfg.folder || ""))) { sessions.push(cfg); saveConfig(); renderList(); }
    openSession(cfg);
  }
  $("newTab").onclick = quickConnect;

  // ---- the toolbar above the list: quick connect, connect, new, cut, copy, paste, delete, properties, find, new folder, refresh, desktop shortcut
  const findBy = () => ({ name: true, host: true, folder: true, ...settings.findBy }); // which parts of a session the filter box looks at
  const chosen = () => [...picked].filter(x => sessions.includes(x)); // the selected sessions
  function toolbar() {
    const op = can("operator"), ad = can("admin"), one = () => (chosen().length === 1 ? chosen()[0] : null);
    const need = (list, what) => { if (!list.length) toast(`Select ${what} first.`, "info"); return list.length > 0; };
    const items = [
      op && ["link", "Quick connect (Ctrl+Shift+K)", quickConnect],
      op && ["tab", "Connect the selected sessions in tabs", () => { const l = chosen(); if (need(l, "a session")) l.forEach(openSession); }],
      ad && ["plus", "New session", () => editSession(-1)], "|",
      ad && ["cut", "Cut", () => { const l = chosen(); if (need(l, "a session")) sessClip = { mode: "cut", items: l }; }],
      ad && ["copy", "Copy", () => { const l = chosen(); if (need(l, "a session")) sessClip = { mode: "copy", items: l }; }],
      ad && ["paste", "Paste into the selected folder", () => { if (sessClip) pasteInto(selFolder); else toast("Cut or copy a session first.", "info"); }], "|",
      ad && ["x", "Delete the selected sessions, or the selected folder", () => { const l = chosen(); if (l.length) deleteSessions(l); else if (selFolder) deleteFolderDialog(selFolder); else toast("Select a session or a folder first.", "info"); }],
      ad && ["sliders", "Properties of the selected session", () => { const s = one(); if (s) editSession(sessions.indexOf(s)); else toast("Select one session first.", "info"); }], "|",
      ["search", "Find: choose what the search box looks at", e => {
        const by = findBy(), flip = k => () => { settings.findBy = { ...by, [k]: !by[k] }; if (!Object.values(settings.findBy).some(Boolean)) settings.findBy = { name: true, host: true, folder: true }; saveConfig(); renderList(); };
        const row = (k, label) => ["", (by[k] ? "✓  " : "    ") + label, "", flip(k)];
        $("filter").focus();
        openMenu(e.currentTarget, [row("name", "Session name"), row("host", "Hostname / description"), row("folder", "Folder name")]);
      }],
      ad && ["folderplus", "New folder", () => newFolder(selFolder)], "|",
      ["refresh", "Refresh", async () => { await loadConfig(); renderList(); reconcile(); }],
      !WEB && op && ["shortcut", "Create a desktop shortcut for the selected session", async () => {
        const s = one();
        if (!s) { toast("Select one session first.", "info"); return; }
        try { toast("Shortcut made: " + await invoke("session_shortcut", { name: s.name || s.host || s.port }), "ok"); } catch (e) { toast(String(e), "error"); }
      }],
    ].filter(Boolean);
    $("sbar").append(...items.map(it => it === "|" ? h("span", { class: "sepv" }) : btn(it[0], it[1], it[2])));
    $("sbar").querySelectorAll(".sepv").forEach(s => { if (!s.nextElementSibling || s.nextElementSibling.classList.contains("sepv")) s.remove(); }); // a role with fewer buttons leaves no dangling divider
  }
  toolbar();
  $("addSession").onclick = () => openMenu($("addSession"), [["plus", "Add SSH session", "", () => editSession(-1)], ["folder", "Add folder", "", () => newFolder(selFolder)]]);

  // live pager for the active tab
  async function editPager() {
    const s = ssh.get(activeSsh);
    if (!s) return;
    const pg = pagerFields(s.cfg.poff || "", s.cfg.pon || "");
    await modal({
      title: `Pager for ${s.name}`, body: h("div", { class: "form" }, ...pagerRows(pg)),
      actions: [{ label: "Cancel" }, { label: "Apply", kind: "primary", onClick: () => {
        s.cfg.poff = pg.off.value.trim(); s.cfg.pon = pg.on.value.trim();
        quiet(invoke("set_pager", { id: s.id, off: s.cfg.poff, on: s.cfg.pon }));
        updateStatus(); toast(`Pager updated for ${s.name}.`, "ok");
      } }],
    });
  }

