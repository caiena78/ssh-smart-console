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
      const f = String(s.folder || "");
      return value !== "" && (f === value || f.startsWith(value + "/")); // a folder includes its sub-folders, not look-alikes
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

  /** Make the planned change in place. `username` is the login's current username, shown on the session. */
  function applyLogin(sessions, plan, o, username) {
    for (const i of plan.change) {
      const s = sessions[i];
      if (o.credId === "") { s.credential = ""; continue; } // the username stays, so the session just asks for a password
      s.credential = o.credId;
      s.user = username;
      if (o.clearKey) s.key = "";
    }
    return plan.change.length;
  }

  /** Every folder path in use, with the levels above it ("A/B/C" also gives "A" and "A/B"), sorted. */
  function folderPaths(sessions) {
    const all = new Set();
    for (const s of sessions) {
      const parts = String(s.folder || "").split("/").map(x => x.trim()).filter(Boolean);
      for (let n = 1; n <= parts.length; n++) all.add(parts.slice(0, n).join("/"));
    }
    return [...all].sort((a, b) => a.localeCompare(b));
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
    for (const s of sessions) if (s.credential === credId && s.user !== username) { s.user = username; n++; }
    return n;
  }

  /** A login was deleted: sessions that used it fall back to asking for a password. Returns how many. */
  function detach(sessions, credId) {
    let n = 0;
    for (const s of sessions) if (s.credential === credId) { s.credential = ""; n++; }
    return n;
  }

  const api = { inScope, planLogin, applyLogin, folderPaths, usage, renameUser, detach };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.SessionTools = api;
})(typeof window !== "undefined" ? window : globalThis);
