# req["args"]    what you typed in the form before it ran: sections, extra_acl
# req["answers"] what you typed when this plugin stopped to ask (v2c community strings), see ask() below
# req["data"]    device, site, snmp (from Vault), acl_ips_ios / acl_ips_nxos (NetBox addresses with the tag acl.tag from Vault)
# Anything you typed in a password field arrives as a {{secret:...}} placeholder, never as the text, exactly like the Vault passwords:
# copy it into the command as is. The app fills in the real values before the review box opens.
import ipaddress
import json
import sys

req = json.load(sys.stdin)
data, args, answers = req["data"], req.get("args") or {}, req.get("answers") or {}


def fail(message):
    print(json.dumps({"error": message}))
    sys.exit(0)


def ask(title, intro, fields):
    """Stop and ask you: the app shows the form and runs this plugin again with your answers in req["answers"]."""
    print(json.dumps({"ask": {"title": title, "intro": intro, "fields": fields}}))
    sys.exit(0)


sections = [s.strip().lower() for s in (args.get("sections") or "acl,location,groups,users").split(",") if s.strip()]
for s in sections:
    if s not in ("acl", "location", "groups", "users", "v2c"):
        fail(f"Unknown part {s!r}. Use acl, location, groups, users and/or v2c.")

device = data["device"]
platform = ((device.get("platform") or {}).get("slug") or "").lower()
nxos = "nx" in platform
if not nxos and "ios" not in platform:
    fail(f"NetBox lists the platform of {device.get('name')} as {platform or 'nothing'}; this plugin knows IOS, IOS-XE and NX-OS.")

section_name = "nxos_snmp" if nxos else "ios_snmp"
tree = (data["snmp"] or {}).get(section_name) or fail(f"The Vault secret has no {section_name} section.")
acl = (tree.get("acl") or {}).get("name") or fail("The Vault secret has no acl.name.")
groups = tree.get("groups") or {}
views = tree.get("views") or {}
context = tree.get("group_context") or {}

lines, notes = [], []


def placeholder(value, what):
    if not str(value).startswith("{{secret:"):
        fail(f"{what} was not a placeholder. Not building the commands.")
    return value


if "acl" in sections:
    tag = (tree.get("acl") or {}).get("tag") or fail("The Vault secret has no acl.tag.")
    # NetBox stores each address with its subnet mask (10.7.1.10/24 is the host 10.7.1.10), so every NetBox entry is ONE host, never its subnet
    entries = {(i_.ip, 32) for i_ in (ipaddress.ip_interface(i["address"]) for i in data["acl_ips_nxos" if nxos else "acl_ips_ios"] if i.get("address")) if i_.version == 4}
    from_netbox = len(entries)
    for raw in (args.get("extra_acl") or "").splitlines():
        text = raw.split("#")[0].strip()
        if not text:
            continue
        try:  # what you typed is taken as you wrote it: a bare address is a host, an address with / is a network
            net = ipaddress.ip_network(text, strict=False) if "/" in text else ipaddress.ip_network(text + "/32")
        except ValueError:
            fail(f"The extra ACL entry {text!r} is not an IPv4 address such as 10.1.2.3 or a network such as 10.9.0.0/16.")
        if net.version != 4:
            fail(f"The extra ACL entry {text!r} is not IPv4.")
        entries.add((net.network_address, net.prefixlen))
    if not entries:
        fail(f"NetBox has no IPv4 addresses tagged {tag}, and no extra entries were given.")
    lines.append(f"ip access-list {'' if nxos else 'standard '}{acl}")
    for addr, length in sorted(entries):
        if nxos:
            lines.append(f"permit ip {addr}/{length} any")
        elif length == 32:
            lines.append(f"permit host {addr}")
        else:
            lines.append(f"permit {addr} {ipaddress.ip_network(f'{addr}/{length}').hostmask}")
    lines.append("exit")
    notes.append(f"ACL {acl}: {from_netbox} host entries from NetBox addresses tagged {tag}"
                 + (f", {len(entries) - from_netbox} more from you" if len(entries) > from_netbox else "") + ". Entries already on the device stay; none are removed.")

if "location" in sections:
    location = (data["site"].get("custom_fields") or {}).get("SNMP_LOCATION")
    if location:
        lines.append(f"snmp-server location {location}")
    else:
        notes.append(f"Site {data['site'].get('name')} has no SNMP_LOCATION in NetBox, so no location line.")

if "groups" in sections:
    if nxos:
        notes.append("NX-OS uses its built-in roles, so there are no view or group lines.")
    else:
        ro, rw = groups.get("ro"), groups.get("rw")
        vro, vrw = views.get("ro"), views.get("rw")
        if not (ro and rw and vro and vrw):
            fail("The Vault secret needs groups.ro, groups.rw, views.ro and views.rw for IOS.")
        lines += [f"snmp-server view {vro} internet included", f"snmp-server view {vrw} internet included",
                  f"snmp-server group {ro} v3 priv read {vro} access {acl}",
                  f"snmp-server group {rw} v3 priv read {vro} write {vrw} access {acl}"]
        if context.get("enabled") and context.get("prefix"):
            lines += [f"snmp-server group {g} v3 priv context {context['prefix']} match prefix" for g in (ro, rw)]

if "users" in sections:
    users = tree.get("users") or fail("The Vault secret has no users.")
    if nxos:
        lines.append("snmp-server globalEnforcePriv")
    for u in users:
        name = u.get("username") or fail("A user in the Vault secret has no username.")
        group = groups.get(u.get("access")) or fail(f"User {name}: access must be ro or rw, with a group of that name.")
        for key in ("auth_proto", "auth_pass", "priv_proto", "priv_pass"):
            if not u.get(key):
                fail(f"User {name} has no {key} in the Vault secret.")
        for key in ("auth_pass", "priv_pass"):
            placeholder(u[key], f"User {name}: {key}")
        bits = u.get("priv_bits") or 128
        if nxos:
            priv = f"aes-{bits}" if u["priv_proto"].lower() == "aes" else u["priv_proto"].lower()
            lines += [f"snmp-server user {name} {group} auth {u['auth_proto'].lower()} {u['auth_pass']} priv {priv} {u['priv_pass']}",
                      f"snmp-server user {name} use-ipv4acl {acl}"]
        else:
            lines.append(f"snmp-server user {name} {group} v3 auth {u['auth_proto'].lower()} {u['auth_pass']} "
                         f"priv {u['priv_proto'].lower()} {bits} {u['priv_pass']} access {acl}")
    notes.append("Existing users are not removed first; the device may reject a user that already exists.")

if "v2c" in sections:
    if "v2c_ro" not in answers and "v2c_rw" not in answers:
        ask("SNMPv2c community strings",
            "Typed strings are kept by the app only; they are filled into the commands for you to review, and are not shown to the AI. Leave one empty to skip it.",
            [{"name": "v2c_ro", "label": "Read-only community string", "type": "password"},
             {"name": "v2c_rw", "label": "Read-write community string", "type": "password"}])
    for key, mode, role in (("v2c_ro", "RO", "network-operator"), ("v2c_rw", "RW", "network-admin")):
        community = answers.get(key)
        if not community:
            continue
        placeholder(community, f"The {mode} community")
        if nxos:
            lines += [f"snmp-server community {community} group {role}", f"snmp-server community {community} use-acl {acl}"]
        else:
            lines.append(f"snmp-server community {community} {mode} {acl}")
    notes.append("SNMPv2c sends the community string in clear text; prefer SNMPv3.")

if not lines:
    fail(" ".join(notes) or "Nothing to configure.")
print(json.dumps({"commands": ["conf t", *lines, "end"], "notes": " ".join(notes)}))
