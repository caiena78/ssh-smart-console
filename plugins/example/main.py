# A plugin reads one JSON request on stdin and writes one JSON answer on stdout.
#   in:  {"args": {...}, "session": {"name", "host"}, "config": {...from config.json...}, "netbox": {"device", "site"} or null}
#   out: {"commands": ["line", ...], "notes": "optional text"}   or   {"error": "why"}
# Anything else is up to you: read files, call an API, compute. Whatever you return goes to a review box, never straight to a device.
import json
import sys

req = json.load(sys.stdin)
values = {**req.get("args", {}), **req["session"]}
try:
    commands = [line.format(**values) for line in req["config"].get("commands", [])]
except KeyError as missing:
    print(json.dumps({"error": f"The template uses {missing}, which was not given. Fill in the argument."}))
else:
    print(json.dumps({"commands": commands, "notes": "Built from the template in config.json."}))
