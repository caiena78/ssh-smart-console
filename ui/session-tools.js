// Bulk changes to the saved session list: apply a saved (vault) login to many sessions at once.
// Pure functions with no page dependencies, so the same file runs in the app and in the Node tests
// (scripts/test-session-tools.mjs).
//
// A session stores only the id of its login (`credential`), never the secret, so editing the login in the vault
// changes what every session using it signs in with. This file only decides which sessions point at which login.
(function (root) {
  /** Is the session inside the chosen scope? scope: {kind: "all" | "netbox" | "folder" | "text", value} */
  function inScope(s, scope) {
    const kind = (scope && scope.kind) || "all", value = String((scope && scope.value) || "").trim();
    if (kind === "netbox") return !!s.netbox;
    if (kind === "folder") {
      return cleanPath(value) !== "" && inside(s.folder, value); // a folder includes its sub-folders, not look-alikes; "Lab / Core" is Lab/Core
    }
    if (kind === "text") return value !== "" && `${s.name || ""} ${s.host || ""} ${s.folder || ""}`.toLowerCase().includes(value.toLowerCase());
    return true;
  }

  /**
   * What applying a login would do. Changes nothing.
   *   o: { credId: "" removes the login, otherwise the login's id; scope; replace: also change sessions that use a
   *        different login; clearKey: sign in with the password, not a key file }
   */
  function planLogin(sessions, o) {
    const out = { change: [], already: 0, kept: 0, serial: 0, outOfScope: 0, withKey: 0, netbox: 0 };
    sessions.forEach((s, i) => {
      if (!inScope(s, o.scope)) { out.outOfScope++; return; }
      if (s.type === "serial") { out.serial++; return; } // a console cable has no login
      const cur = s.credential || "";
      let changes;
      if (o.credId === "") changes = cur !== "";
      else if (cur === o.credId) changes = !!(o.clearKey && s.key);
      else if (cur && !o.replace) { out.kept++; return; }
      else changes = true;
      if (!changes) { out.already++; return; }
      out.change.push(i);
      if (s.key) out.withKey++;
      if (s.netbox) out.netbox++;
    });
    return out;
  }

  /** A saved login's username for a session: a console server port suffix (":port03" or "+port03") stays on the session. */
  const PORT_SUFFIX = /[:+]port\d+$/i;
  const loginUser = (username, current) => username + (PORT_SUFFIX.exec(current || "")?.[0] || "");

  /** The login a session connects as. A console server port (session.consolePort) is added to it: chad.aiena + port 1 = chad.aiena+port01. */
  const loginFor = s => s.consolePort ? `${String(s.user || "").replace(PORT_SUFFIX, "")}+port${String(s.consolePort).padStart(2, "0")}` : (s.user || "");

  /** Make the planned change in place. `username` is the login's current username, shown on the session. */
  function applyLogin(sessions, plan, o, username) {
    for (const i of plan.change) {
      const s = sessions[i];
      if (o.credId === "") { s.credential = ""; continue; } // the username stays, so the session just asks for a password
      s.credential = o.credId;
      s.user = loginUser(username, s.user);
      if (o.clearKey) s.key = "";
    }
    return plan.change.length;
  }

  /** A folder path cleaned up: the levels trimmed and empty levels dropped. "" is the top level. */
  function cleanPath(p) {
    return String(p || "").split("/").map(x => x.trim()).filter(Boolean).join("/");
  }

  /** Is `folder` the folder `path`, or inside it? */
  function inside(folder, path) {
    const f = cleanPath(folder), p = cleanPath(path);
    return f === p || f.startsWith(p + "/");
  }

  /** Every folder path in use, with the levels above it ("A/B/C" also gives "A" and "A/B"), sorted. `extra` are folders made on
   *  purpose, which stay even with nothing in them. */
  function folderPaths(sessions, extra) {
    const all = new Set();
    const add = f => {
      const parts = cleanPath(f).split("/").filter(Boolean);
      for (let n = 1; n <= parts.length; n++) all.add(parts.slice(0, n).join("/"));
    };
    for (const s of sessions) add(s.folder);
    for (const f of extra || []) add(f);
    return [...all].sort((a, b) => a.localeCompare(b));
  }

  /** The new place for something at `p` when the folder `from` becomes `to` ("A/B/x" with A/B -> C/D is "C/D/x"). */
  const relocate = (p, from, to) => cleanPath(to + cleanPath(p).slice(cleanPath(from).length));

  // Moving a session that came from the NetBox sync marks it (netbox.moved), so the sync knows you put it there on purpose.
  const mark = s => { if (s.netbox) s.netbox = { ...s.netbox, moved: true }; };

  /** Put these sessions in `folder` ("" = the top level). Returns how many actually moved. */
  function moveSessions(list, folder) {
    const to = cleanPath(folder);
    let n = 0;
    for (const s of list) {
      if (cleanPath(s.folder) === to) continue;
      s.folder = to; mark(s); n++;
    }
    return n;
  }

  /** The folder `from` (and everything in it) becomes `to`: a rename, or a move into another folder. `folders` are the ones made on
   *  purpose; the changed list is returned. Throws a message the window can show. */
  function renameFolder(sessions, folders, from, to) {
    from = cleanPath(from); to = cleanPath(to);
    if (!from) throw new Error("The top level cannot be renamed or moved.");
    if (!to) throw new Error("Give the folder a name.");
    if (to === from) return { moved: 0, folders: folders.slice() };
    if (to.startsWith(from + "/")) throw new Error("A folder cannot be moved into itself.");
    let moved = 0;
    for (const s of sessions) if (inside(s.folder, from)) { s.folder = relocate(s.folder, from, to); mark(s); moved++; }
    return { moved, folders: [...new Set(folders.map(f => (inside(f, from) ? relocate(f, from, to) : cleanPath(f))))].filter(Boolean) };
  }

  /** Delete the folder `path`. mode "up": what is in it moves up one level (A/B/x becomes A/x); mode "all": its sessions are deleted too.
   *  Returns the new session list and folder list (the caller keeps them). */
  function deleteFolder(sessions, folders, path, mode) {
    path = cleanPath(path);
    if (!path) throw new Error("The top level cannot be deleted.");
    const parent = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
    const up = f => cleanPath(parent + cleanPath(f).slice(path.length)); // the same rule for a session's folder and a folder made on purpose
    let removed = 0;
    const keep = [];
    for (const s of sessions) {
      if (!inside(s.folder, path)) { keep.push(s); continue; }
      if (mode === "all") { removed++; continue; }
      s.folder = up(s.folder); mark(s); keep.push(s);
    }
    const left = [];
    for (const f of folders.map(cleanPath).filter(Boolean)) {
      if (!inside(f, path)) left.push(f);
      else if (mode !== "all" && f !== path) left.push(up(f));
    }
    return { sessions: keep, folders: [...new Set(left)], removed };
  }

  /** How many sessions are in a folder (and in the folders under it), and how many of them came from the NetBox sync. */
  function countIn(sessions, path) {
    let all = 0, netbox = 0;
    for (const s of sessions) if (inside(s.folder, path)) { all++; if (s.netbox && !s.netbox.moved) netbox++; }
    return { all, netbox };
  }

  /** How many sessions use each login id. */
  function usage(sessions) {
    const counts = new Map();
    for (const s of sessions) if (s.credential) counts.set(s.credential, (counts.get(s.credential) || 0) + 1);
    return counts;
  }

  /** A login's username changed: update the copy shown on the sessions that use it. Returns how many. */
  function renameUser(sessions, credId, username) {
    let n = 0;
    for (const s of sessions) if (s.credential === credId) { const u = loginUser(username, s.user); if (s.user !== u) { s.user = u; n++; } }
    return n;
  }

  /** A login was deleted: sessions that used it fall back to asking for a password. Returns how many. */
  function detach(sessions, credId) {
    let n = 0;
    for (const s of sessions) if (s.credential === credId) { s.credential = ""; n++; }
    return n;
  }

  /** Text from a file: control, zero-width and text-direction characters (the list in connlog.rs) become spaces. */
  const plain = t => String(t ?? "").replace(/[\p{Cc}\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/gu, " ");

  /** What an imported (untrusted) session may set that the app acts on by itself: pager commands only when they are one of the
   *  built-in `presets` ([name, off, on]), since they are typed around the AI's commands; a key file only when it is not on a
   *  network share (\\host, //host, \\?\UNC, \??\UNC), since reading it would make this computer contact the server the file names. */
  function importedExtras(s, presets) {
    const p = presets.find(x => x[1] === String(s.poff || "") && x[2] === String(s.pon || "")), key = String(s.key || "");
    return { poff: p ? p[1] : "", pon: p ? p[2] : "", key: /^\s*[\\/][\\/?]/.test(key) ? "" : key };
  }

  const api = { plain, importedExtras, loginUser, loginFor, inScope, planLogin, applyLogin, folderPaths, usage, renameUser, detach, cleanPath, inside, moveSessions, renameFolder, deleteFolder, countIn };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.SessionTools = api;
})(typeof window !== "undefined" ? window : globalThis);
