# Example plugins

The shared plugins now live in https://github.com/caiena78/ssh-smart-console-plugins. In the app, **View > Sync shared plugins** copies them into the plugins folder (`%APPDATA%\dev.smartsshconsole.poc\plugins\`); it never touches a plugin you wrote (or saved through the app) or a plugin's `config.json`. The copies below are what the tests use.

- `dns/` - finds the device and its site in NetBox and builds the DNS server command from the site's `dns` custom field.
- `example/` - the smallest plugin: fills a command template from `config.json`, the session and your arguments. No outside data.
- `site_baseline/` - DNS, syslog and SNMP location from the site's NetBox custom fields.
- `snmp/` - ACL, location, SNMPv3 users and groups, and SNMPv2c strings for IOS / IOS-XE and NX-OS: settings and users from the Vault secret `network/snmp`, the ACL from the NetBox addresses tagged with `acl.tag`, extra ACL entries and community strings typed into forms; passwords as placeholders the app fills in before you review.

Copy a folder to start your own. The full guide (manifest, request and answer format, data requests, secrets, letting Claude write plugins) is the **Plugins** section of the main `README.md`.
