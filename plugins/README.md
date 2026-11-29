# Example plugins

These folders are copied into the app's plugins folder (`%APPDATA%\dev.sshclaude.poc\plugins\`) the first time it does not exist.

- `dns/` - finds the device and its site in NetBox and builds the DNS server command from the site's `dns` custom field.
- `example/` - the smallest plugin: fills a command template from `config.json`, the session and your arguments. No outside data.
- `site_baseline/` - DNS, syslog and SNMP location from the site's NetBox custom fields.
- `snmp/` - ACL, location, SNMPv3 users and groups, and SNMPv2c strings for IOS / IOS-XE and NX-OS: settings and users from the Vault secret `network/snmp`, the ACL from the NetBox addresses tagged with `acl.tag`, extra ACL entries and community strings typed into forms; passwords as placeholders the app fills in before you review.

Copy a folder to start your own. The full guide (manifest, request and answer format, data requests, secrets, letting Claude write plugins) is the **Plugins** section of the main `README.md`.
