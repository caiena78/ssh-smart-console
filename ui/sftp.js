// The file browser for an SSH tab (SFTP). Local files are chosen in dialogs the app itself opens, so this window never names a path on the computer.
// One window only (a dialog cannot open another), so renaming, making a folder and the delete confirmation are done in place.
// One of the scripts index.html loads in order; they share one global scope, so the order there matters.
  const fmtSize = n => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(2)} GB`);
  const fmtTime = s => (s ? new Date(s * 1000).toLocaleString() : "");
  const parentOf = p => (p.replace(/\/+$/, "").replace(/\/[^/]*$/, "") || "/");
  const joinPath = (d, n) => (d.endsWith("/") ? d : d + "/") + n;
  const badName = n => !n.trim() || n.includes("/");

  async function sftpWindow(s) {
    const pathIn = h("input", { type: "text", placeholder: "Login folder" });
    const list = h("div", { class: "sftplist" });
    const note = h("span", { class: "hint" });
    const newName = h("input", { type: "text", placeholder: "New folder name" });
    let cwd = "", first = true, closeWin = () => {};
    const run = async (what, fn) => { try { return { v: await fn() }; } catch (e) { toast(`${what}: ${String(e).replace(/^Error:\s*/, "")}`, "error"); return null; } };

    async function load(path) {
      const r = await run("Could not open the folder", () => invoke("sftp_list", { id: s.id, path }));
      if (!r) { if (first) closeWin(); return; } // the very first listing failed (no SFTP on this device): the message says why
      first = false;
      cwd = r.v.path; pathIn.value = cwd; list.textContent = "";
      note.textContent = `${r.v.entries.length} item${r.v.entries.length === 1 ? "" : "s"}`;
      if (cwd !== "/") list.append(h("div", { class: "frow" }, h("a", { href: "#", onclick: ev => { ev.preventDefault(); load(parentOf(cwd)); } }, ".. (up)")));
      for (const e of r.v.entries) list.append(row(e));
    }

    function row(e) {
      const full = joinPath(cwd, e.name);
      const el = h("div", { class: "frow" });
      const show = () => {
        el.textContent = "";
        el.append(e.dir ? h("a", { href: "#", class: "nm", onclick: ev => { ev.preventDefault(); load(full); } }, e.name + "/") : h("span", { class: "nm" }, e.name + (e.link ? " ->" : "")),
          h("span", { class: "sz" }, e.dir ? "" : fmtSize(e.size)), h("span", { class: "tm" }, fmtTime(e.modified)),
          e.dir ? h("span", {}) : btn("down", "Download...", async () => {
            const r = await run("Download failed", () => invoke("sftp_download", { id: s.id, remote: full }));
            if (r && r.v !== null) toast(`Saved ${e.name} (${fmtSize(r.v)}).`, "ok");
          }),
          btn("pencil", "Rename", rename), btn("trash", e.dir ? "Delete this empty folder" : "Delete", confirmDelete));
      };
      const rename = () => {
        const name = h("input", { type: "text", value: e.name });
        const ok = async () => {
          if (badName(name.value)) { toast("Enter a name with no slashes.", "error"); return; }
          if (await run("Rename failed", () => invoke("sftp_rename", { id: s.id, from: full, to: joinPath(cwd, name.value.trim()) }))) load(cwd);
        };
        name.onkeydown = ev => { if (ev.key === "Enter") { ev.stopPropagation(); ev.preventDefault(); ok(); } else if (ev.key === "Escape") { ev.stopPropagation(); show(); } };
        el.textContent = "";
        el.append(name, h("button", { class: "btn small", type: "button", onclick: ok }, "Rename"), h("button", { class: "btn small", type: "button", onclick: show }, "Cancel"));
        name.focus(); name.select();
      };
      const confirmDelete = () => {
        el.textContent = "";
        el.append(h("span", { class: "nm warn" }, `Delete ${e.name}${e.dir ? " (it must be empty)" : ""}?`),
          h("button", { class: "btn small danger", type: "button", onclick: async () => { if (await run("Delete failed", () => invoke("sftp_remove", { id: s.id, path: full, dir: e.dir }))) load(cwd); } }, "Delete"),
          h("button", { class: "btn small", type: "button", onclick: show }, "Keep it"));
      };
      show();
      return el;
    }

    pathIn.onkeydown = ev => { if (ev.key === "Enter") { ev.stopPropagation(); ev.preventDefault(); load(pathIn.value.trim()); } };
    const makeDir = async () => {
      if (badName(newName.value)) { toast("Enter a folder name with no slashes.", "error"); return; }
      if (await run("Could not create the folder", () => invoke("sftp_mkdir", { id: s.id, path: joinPath(cwd, newName.value.trim()) }))) { newName.value = ""; load(cwd); }
    };
    newName.onkeydown = ev => { if (ev.key === "Enter") { ev.stopPropagation(); ev.preventDefault(); makeDir(); } };
    const upload = async () => {
      const r = await run("Upload failed", () => invoke("sftp_upload", { id: s.id, dir: cwd }));
      if (r && r.v !== null) { toast(`Sent ${r.v} file${r.v === 1 ? "" : "s"}.`, "ok"); load(cwd); }
    };
    load("");
    await modal({
      title: `Files on ${s.name}`, wide: true,
      body: close => { closeWin = close; return h("div", { class: "form" },
        h("div", { class: "wide pwrow" }, pathIn, h("button", { class: "btn", type: "button", onclick: () => load(cwd) }, "Refresh")),
        h("div", { class: "wide pwrow" }, h("button", { class: "btn", type: "button", onclick: upload }, "Upload files..."), newName, h("button", { class: "btn", type: "button", onclick: makeDir }, "New folder"), note),
        h("div", { class: "wide" }, list)); },
      actions: [{ label: "Close" }],
    });
  }
