# data.device = {"name", "platform": {"slug"}, "site": {"id"}}, data.site = {"name", "custom_fields": {"dns": [...]}}
# (fetched by the app from the plugin.json "data" requests; this script only formats)
import json
import sys

req = json.load(sys.stdin)
device, site = req["data"]["device"], req["data"]["site"]
servers = (site.get("custom_fields") or {}).get("dns") or []
platform = ((device.get("platform") or {}).get("slug") or "").lower()

if not servers:
    print(json.dumps({"error": f"NetBox site {site.get('name')} has no 'dns' custom field value."}))
elif "ios" not in platform and "nx" not in platform:
    print(json.dumps({"error": f"NetBox lists the platform of {device.get('name')} as {platform or 'nothing'}; this plugin knows IOS, IOS-XE and NX-OS."}))
else:
    print(json.dumps({
        "commands": ["conf t", "ip name-server " + " ".join(servers), "end"],
        "notes": f"DNS servers of site {site.get('name')} for {device.get('name')}. Servers already on the device are not removed.",
    }))
