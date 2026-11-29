# Data comes from the "data" requests in plugin.json (the app talks to NetBox; this script only formats):
#   req["data"]["device"] = {"name", "platform": {"slug"}, "site": {"id"}}
#   req["data"]["site"]   = {"name", "custom_fields": {"dns": [...], "syslog": [{"ip","port","protocol"}], "SNMP_LOCATION": "..."}}
import json
import sys

req = json.load(sys.stdin)


def fail(message):
    print(json.dumps({"error": message}))
    sys.exit(0)


wanted = [s.strip().lower() for s in (req["args"].get("sections") or "dns,syslog,snmp").split(",") if s.strip()]
for s in wanted:
    if s not in ("dns", "syslog", "snmp"):
        fail(f"Unknown section {s!r}. Use dns, syslog and/or snmp.")

device, site = req["data"]["device"], req["data"]["site"]
platform = ((device.get("platform") or {}).get("slug") or "").lower()
if "nx" not in platform and "ios" not in platform:
    fail(f"NetBox lists the platform of {device.get('name')} as {platform or 'nothing'}; this plugin knows IOS, IOS-XE and NX-OS.")
nxos = "nx" in platform
cf = site.get("custom_fields") or {}

commands, notes = [], []


def value(key):
    v = cf.get(key)
    if not v:
        notes.append(f"Site {site.get('name')} has no '{key}' in NetBox.")
    return v


if "dns" in wanted and (dns := value("dns")):
    commands.append("ip name-server " + " ".join(dns))
if "syslog" in wanted and (servers := value("syslog")):
    for s in servers:
        if nxos:
            commands.append(f"logging server {s['ip']} port {s['port']}")  # NX-OS: UDP; the protocol field is not used
        else:
            commands.append(f"logging host {s['ip']} transport {s['protocol']} port {s['port']}")
if "snmp" in wanted and (location := value("SNMP_LOCATION")):
    commands.append(f"snmp-server location {location}")

if not commands:
    fail(" ".join(notes) or "Nothing to configure.")
notes.append("Existing entries on the device are not removed.")
print(json.dumps({"commands": ["conf t", *commands, "end"], "notes": " ".join(notes)}))
