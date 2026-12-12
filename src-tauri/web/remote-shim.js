// Runs first in a window that shows another computer's sessions (see remote.rs). The page is the normal UI; this makes its
// window.__TAURI__ calls go to the remote server through the desktop app, and its events come from the server's live stream:
//   invoke(cmd, args)  ->  the app's remote_invoke command, which sends it to the server over its pinned HTTPS connection
//   listen(event, cb)  ->  the "remote-event" events the app forwards from the server
(function () {
  "use strict";
  const cfg = /*CONFIG*/null; // { id, user, role, name }, filled in by the app
  window.__WEB__ = { user: cfg.user, role: cfg.role, remote: cfg.id, name: cfg.name };

  function wrap(real) {
    const handlers = {};
    let started = null;
    const invoke = (cmd, args) => real.core.invoke("remote_invoke", { id: cfg.id, cmd, args: args || {} });
    const listen = async (name, cb) => {
      (handlers[name] = handlers[name] || []).push(cb);
      if (!started) {
        started = real.event.listen("remote-event", e => {
          const { id, event, payload } = e.payload || {};
          if (id !== cfg.id) return; // another remote window's server
          for (const f of (handlers[event] || []).slice()) {
            try { f({ event, payload }); } catch (x) { console.error(x); }
          }
        });
      }
      await started;
      return () => { handlers[name] = (handlers[name] || []).filter(f => f !== cb); };
    };
    // the window API stays this computer's: it is this window that is resized or closed
    return { ...real, core: { ...real.core, invoke }, event: { ...real.event, listen } };
  }

  // Tauri adds window.__TAURI__ itself; if that has not happened yet, wrap it the moment it does.
  let wrapped = null;
  if (window.__TAURI__) {
    window.__TAURI__ = wrap(window.__TAURI__);
  } else {
    Object.defineProperty(window, "__TAURI__", {
      configurable: true,
      get() { return wrapped; },
      set(v) { wrapped = wrap(v); },
    });
  }
})();
