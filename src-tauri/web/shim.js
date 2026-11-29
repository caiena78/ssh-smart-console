// Loaded before the app's own script when the UI is opened in a browser (the server adds it to index.html).
// It gives the page the same window.__TAURI__ calls the desktop window has, carried over this server:
//   invoke(cmd, args)  ->  POST /api/invoke     listen(event, cb)  ->  events from the WebSocket /ws
(function () {
  "use strict";
  const HEADERS = { "content-type": "application/json", "x-requested-with": "sshclaude" };
  const signedOut = () => { location.href = "/login"; return new Promise(() => {}); };

  async function invoke(cmd, args) {
    const r = await fetch("/api/invoke", { method: "POST", credentials: "same-origin", headers: HEADERS, body: JSON.stringify({ cmd, args: args || {} }) });
    if (r.status === 401) return signedOut();
    let j = {};
    try { j = await r.json(); } catch (e) { /* not JSON */ }
    if (!r.ok || j.error) throw (j.error || "HTTP " + r.status); // the desktop invoke() also rejects with plain text
    return j.ok;
  }

  const handlers = {};
  function emit(name, payload) {
    for (const cb of (handlers[name] || []).slice()) {
      try { cb({ event: name, payload }); } catch (e) { console.error(e); }
    }
  }
  async function listen(name, cb) {
    (handlers[name] = handlers[name] || []).push(cb);
    return () => { handlers[name] = (handlers[name] || []).filter(x => x !== cb); };
  }

  let delay = 500;
  function connect() {
    const ws = new WebSocket("wss://" + location.host + "/ws");
    ws.onopen = () => { delay = 500; emit("web-resync", null); }; // also on every reconnect: the page asks for the sessions' state again
    ws.onmessage = m => { try { const e = JSON.parse(m.data); emit(e.event, e.payload); } catch (err) { /* ignore */ } };
    ws.onclose = () => {
      setTimeout(async () => {
        const r = await fetch("/api/me", { credentials: "same-origin" }).catch(() => null);
        if (r && r.status === 401) signedOut(); else connect();
      }, delay);
      delay = Math.min(delay * 2, 10000);
    };
  }
  connect();

  // who is signed in, known before the page's own script starts
  const x = new XMLHttpRequest();
  x.open("GET", "/api/me", false);
  x.send();
  if (x.status !== 200) location.href = "/login";
  let me = {};
  try { me = JSON.parse(x.responseText); } catch (e) { /* signed out */ }

  window.__WEB__ = { user: me.user, role: me.role };
  window.__TAURI__ = {
    core: { invoke },
    event: { listen },
    window: { getCurrentWindow: () => ({ setSize: async () => {} }) }, // a browser tab sizes itself
    dpi: { LogicalSize: function (w, h) { this.w = w; this.h = h; } },
  };
})();
