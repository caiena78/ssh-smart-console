# End-to-end check of the web interface over HTTPS against a RUNNING server (desktop app or `smart-ssh-console --headless`).
# Signs in, fetches the UI files, calls real commands, checks that closed commands stay closed, and tries the WebSocket.
#   SMOKE_PORT=8443 SMOKE_USER=<an admin> SMOKE_PW=<its password> python scripts/smoke-web.py
# Use a throwaway admin and a throwaway settings folder (SSH_CLAUDE_CONFIG_DIR) so nothing of yours is touched.
import http.client, json, os, re, socket, ssl, sys

PORT = int(os.environ["SMOKE_PORT"])
USER, PW = os.environ["SMOKE_USER"], os.environ["SMOKE_PW"]
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
fails = []


def check(ok, what, extra=""):
    print(("PASS " if ok else "FAIL ") + what + (f"  [{extra}]" if extra and not ok else ""))
    if not ok:
        fails.append(what)


def req(method, path, cookie=None, body=None, csrf=True):
    c = http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx, timeout=20)
    h = {}
    if cookie: h["Cookie"] = "sshc_sid=" + cookie
    if csrf: h["X-Requested-With"] = "sshclaude"
    data = None
    if body is not None:
        data = json.dumps(body); h["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    raw = r.read()
    return r.status, raw, r


# not signed in
st, raw, r = req("GET", "/", csrf=False)
check(st == 303 and r.getheader("location") == "/login", "unsigned-in page goes to /login", st)
st, raw, _ = req("GET", "/login", csrf=False)
check(st == 200 and b"Smart SSH Console" in raw, "sign-in page is served and named", st)
st, _, _ = req("POST", "/api/invoke", body={"cmd": "config_load"})
check(st == 401, "calls are refused without a sign-in", st)

# sign in
st, raw, _ = req("POST", "/api/login", body={"user": USER, "password": "wrong wrong wrong"})
check(st == 401, "wrong password refused", st)
st, raw, r = req("POST", "/api/login", body={"user": USER, "password": PW})
check(st == 200 and json.loads(raw)["role"] == "admin", "sign-in works", st)
flags = r.getheader("set-cookie") or ""
m = re.match(r"sshc_sid=([0-9a-f]+)", flags)
if not m:
    sys.exit("FAIL sign-in gave no session cookie: check SMOKE_USER and SMOKE_PW")
cookie = m.group(1)
check("HttpOnly" in flags and "Secure" in flags and "SameSite=Strict" in flags, "cookie is HttpOnly, Secure, SameSite=Strict")

# the real UI, served from the app's embedded files
st, raw, r = req("GET", "/", cookie, csrf=False)
html = raw.decode("utf8", "replace")
check(st == 200 and "<title>Smart SSH Console</title>" in html, "index.html is served by the app's asset resolver", st)
check('<script src="/__web/shim.js"></script>' in html, "the shim is injected before the page's scripts")
check(r.getheader("x-frame-options") == "DENY" and r.getheader("cache-control") == "no-store", "hardening headers are set")
st, raw, _ = req("GET", "/__web/shim.js", cookie, csrf=False)
check(st == 200 and b"__TAURI__" in raw, "shim.js is served", st)
assets = sorted(set(re.findall(r'(?:src|href)="((?!https?:|/|#|data:)[^"]+\.(?:js|css))"', html)))
print("assets referenced by index.html:", assets)
for a in assets:
    st, raw, r = req("GET", "/" + a, cookie, csrf=False)
    check(st == 200 and len(raw) > 100, f"asset /{a} is served ({len(raw)} bytes, {r.getheader('content-type')})", st)
st, raw, _ = req("GET", "/app-control.js", cookie, csrf=False)
check(st == 200 or st == 404, "app-control.js request answered", st)

# the command API
def call(cmd, args=None):
    st, raw, _ = req("POST", "/api/invoke", cookie, {"cmd": cmd, "args": args or {}})
    try:
        return st, json.loads(raw)
    except Exception:
        return st, raw.decode("utf8", "replace")[:200]


st, j = call("ssh_list")
check(st == 200 and j.get("ok") == [], "ssh_list over the web", f"{st} {j}")
st, j = call("web_me")
check(st == 200 and j["ok"]["role"] == "admin", "web_me")
st, j = call("config_load")
check(st == 200 and "ok" in j, "config_load runs the real command", f"{st} {str(j)[:100]}")
st, j = call("plugin_list")
names = [p["name"] for p in (j.get("ok") or [])]
check(st == 200 and "snmp" in names, "plugin_list runs the real command", f"{st} {names}")
st, j = call("ai_mode_get")
check(st == 200 and j.get("ok") in ("readonly", "review", "readwrite"), "ai_mode_get", f"{st} {j}")
st, j = call("quit")
check(st == 404, "quit does not exist for the web", st)
st, j = call("export_sessions")
check(st == 404, "export_sessions does not exist for the web", st)
st, j = call("web_configure", {"enabled": False})
check(st == 404, "the web settings cannot be reached from the web", st)
st, j = call("ssh_write", {"id": 99999, "data": "x"})
check(st == 200, "ssh_write to a session that is not there is harmless", f"{st} {j}")
st, j = call("ssh_connect", {"name": "x", "host": "127.0.0.1", "port": 1, "user": "u", "key": "", "password": "p", "credential": "", "poff": "", "pon": "", "rows": 24, "cols": 80})
check(st in (200, 400), "an admin may try any connection (it fails to connect here, as expected)", f"{st} {str(j)[:100]}")
st, j = call("web_users_list")
check(st == 200 and [u["name"] for u in j["ok"]] == [USER], "user list over the web")

# the live connection
s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
s = ctx.wrap_socket(s, server_hostname="127.0.0.1")
s.sendall((f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: https://127.0.0.1:{PORT}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: sshc_sid={cookie}\r\n\r\n").encode())
buf = b""
while b"\r\n\r\n" not in buf:
    d = s.recv(4096)
    if not d:  # the server closed the connection: stop waiting and let the check below fail
        break
    buf += d
check(buf.startswith(b"HTTP/1.1 101"), "WebSocket upgrade accepted with the cookie", buf[:40])
s.close()
s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
s = ctx.wrap_socket(s, server_hostname="127.0.0.1")
s.sendall((f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: sshc_sid={cookie}\r\n\r\n").encode())
buf = s.recv(4096)
check(buf.startswith(b"HTTP/1.1 403"), "WebSocket from another site's page is refused", buf[:40])
s.close()
s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
s = ctx.wrap_socket(s, server_hostname="127.0.0.1")
s.sendall((f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
buf = s.recv(4096)
check(buf.startswith(b"HTTP/1.1 401"), "WebSocket without a sign-in is refused", buf[:40])
s.close()

# sign out ends the session
st, _, _ = req("POST", "/api/logout", cookie)
check(st == 200, "sign-out")
st, _ = call("config_load")
check(st == 401, "the cookie stops working after sign-out", st)

print("\nFAILED: " + ", ".join(fails) if fails else "\nALL PASSED")
sys.exit(1 if fails else 0)
