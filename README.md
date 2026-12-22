# Smart SSH Console

A desktop SSH client for network engineers, built so that you, Claude, and any other AI tool can work in the **same live sessions**.

You connect to switches and routers in tabs. A terminal panel underneath runs PowerShell, your Mac or Linux shell, or an AI command-line tool such as Claude. The AI gets a small, controlled set of tools that type into the sessions you already have open, so you watch every command it runs, and a policy of rules you write decides what it may run: allow, confirm in a box you can edit, or block.

It is also a command-line tool: `sshctl` lets you drive an open session from PowerShell, Command Prompt, or a Mac/Linux terminal, so you can run `show run` and send it to a file.


---

## Features

- **SecureCRT-style basics.** Jump hosts, SSH agent login (Pageant and Windows OpenSSH), keepalive with automatic reconnect, telnet and raw TCP tabs, search in a terminal's scrollback, and an importer for SecureCRT's Sessions folder. See [Sessions](#sessions).
- **SSH tabs.** Open as many sessions as you like at once, with a colored link light on each tab (green connected, yellow when the connection is losing data or slowing down, red dropped). Hover over the light for the numbers. Sessions come from a saved list in the sidebar, organized in folders.
- **Serial consoles.** Console into a device through a USB or built-in serial port. A console is a tab like any other, with the same saved sessions, pager handling, and AI access as SSH, plus a **Send break** button for interrupting a boot. See [Serial consoles](#serial-consoles).
- **Terminal panel.** VS Code style: several terminals at once, listed on the right, each one renameable and killable. The default shell is PowerShell on Windows and your login shell on macOS and Linux, and you can choose any other.
- **AI access.** Claude connects to your open sessions through an MCP server that the app runs. It can list sessions, run a command in one, and read a screen. Other AI tools can use the same MCP server or the `sshctl` command.
- **A policy you control.** Rules, checked from the top down, decide what the AI and plugins may send to a device: **allow** it, **confirm** it (it goes to a box where you edit it and send it), or **block** it (refused, and you are shown which rule did it). Rules match by pattern (`show *`) or by regular expression. It starts as the old Review behaviour: `show`, `display` and `ping` run, everything else asks.
- **Pager handling.** The app turns the pager off around AI and CLI commands (`terminal length 0` on Cisco, for instance), restores it afterwards, and presses space if output stops at `--More--` anyway.
- **Encrypted vault.** Usernames, passwords, SSH key passphrases, and your NetBox address and token are stored in one encrypted file behind a master password. Sessions point at a saved login, and the secret never reaches the window.
- **NetBox sync.** Pull your device inventory from NetBox into the sidebar, with filters you choose, folders built from a template (tenant, region, site, role...), and overrides for special cases. A preview shows what would change before anything does. See [NetBox sync](#netbox-sync).
- **Command line.** `sshctl` works from any shell inside the app's terminals.
- **Plugins.** Your own scripts (Python) build command sets for a session; the AI can run them and write new ones for you to approve. See [Plugins](#plugins).
- **Logging.** Save any session to a file, with a log folder and file name you choose, optionally every session automatically, and starting a new file when one gets big.
- **Scripts and macros.** Send commands to several tabs at once, a command library with buttons under the tabs, scripts that wait for output, auto-login rules, and keyword colors. See [Automating sessions](#automating-sessions).
- **File browser (SFTP).** Browse, upload, download, rename and delete files on an SSH session. See [File browser](#file-browser-sftp).
- **Port forwards, terminal options and windows.** Local port forwards on an SSH session, a terminal type, font, Backspace key and color scheme per session (with defaults), and tabs that move to a window of their own for another monitor.
- **Split view and tab reordering.** Two tabs side by side; drag a tab to move it.
- **Secrets.** Plugins get `{{secret:...}}` placeholders that the app fills in only when you paste, optionally from HashiCorp Vault. The AI never sees the values.
- **Built-in TFTP server.** Copy configs and code to and from devices. Off until you turn it on; Claude can see whether it is on but cannot change it. See [TFTP server](#tftp-server).
- **Neighbor discovery.** Plug into a switch port and see which switch and port it is: listens for CDP and LLDP and shows the switch name, IP, port and software version. See [Neighbor discovery](#neighbor-discovery-cdp--lldp).
- **Import and export.** Move saved sessions in and out as a file.
- **Web interface.** Use the same sessions from a browser over HTTPS, with users and roles. See [Web interface](#web-interface).
- **Remote servers.** Open another computer's sessions in your window. See [Remote servers](#remote-servers).
- **Headless server mode.** Run the app with no window as a web server. See [Headless server mode](#headless-server-mode).

## Contents

1. [Quick start](#quick-start)
2. [The window](#the-window)
3. [Sessions](#sessions)
4. [Terminals and shells](#terminals-and-shells)
5. [Letting an AI use your sessions](#letting-an-ai-use-your-sessions)
6. [Command line: `sshctl`](#command-line-sshctl)
7. [Pagers (`--More--`)](#pagers---more--)
8. [The vault](#the-vault)
9. [NetBox sync](#netbox-sync)
10. [Plugins](#plugins)
11. [TFTP server](#tftp-server)
12. [Neighbor discovery](#neighbor-discovery-cdp--lldp)
13. [Web interface](#web-interface)
14. [Remote servers](#remote-servers)
15. [Headless server mode](#headless-server-mode)
16. [Keyboard shortcuts](#keyboard-shortcuts)
17. [Where things are stored](#where-things-are-stored)
18. [Security notes and limits](#security-notes-and-limits)
19. [Troubleshooting](#troubleshooting)
20. [Deployment](#deployment)
21. [Not built yet](#not-built-yet)

---

## Quick start

### Requirements

| | |
|---|---|
| **Windows 10/11** | [Rust](https://rustup.rs) (stable), a recent [Node.js](https://nodejs.org) (developed with v24), and WebView2 (already part of Windows 11) |
| **macOS** *(untested)* | Rust, Node.js, Xcode command-line tools (`xcode-select --install`) |
| **Linux** *(untested)* | Rust, Node.js, the Tauri system libraries (WebKitGTK 4.1 and its development packages; see the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/)), and the OpenSSL development package (`libssl-dev`) for the NetBox client |
| **Claude Code** *(optional)* | The `claude` command on your PATH, if you want to use Claude from the app |

### Run it

```powershell
cd ssh_smart_console
npm install
npm run dev
```

The first run compiles everything, which takes several minutes. Later runs take a few seconds. `npm run dev` builds the app and the `sshctl` tool, then starts the app.

### First connection

1. Press **Ctrl+Shift+N** to add a session. To just connect once without saving anything, press **Ctrl+Shift+K** (or the **+** next to the tabs) and fill in the protocol, host and login. Leave **Save session** ticked to keep it in the selected folder. Fill in the host, username, and either a private key file or nothing, in which case you'll be asked for a password each time you connect.
2. Click **Save and connect**. A tab opens with your device's prompt.
3. From then on, double-click the session in the sidebar to connect.

### Let Claude in

1. Open the terminal menu (the small arrow next to the **+** in the Terminal panel) and choose **Claude**.
2. Ask it something like "which ports on EC-2H4-9300S-4 are connected?". It lists your sessions, runs the commands in the one you name, and you watch them appear in that tab.

---

## The window

```
 File  Vault  View  Help                                   <- menu bar
+-------------+--------------------------------------------------+
| Sessions    | [tab] [tab] [+]                 Policy [4 rules · else confirm]
| (folders,   |--------------------------------------------------|
|  search)    |  SSH session (the active tab)                    |
|             |                                                  |
|             |--------------------------------------------------|
|             | Terminal                               [+][v][_] |
|             |  shell / Claude / any command          | list of |
|             |                                        | terms   |
+-------------+--------------------------------------------------+
 status bar: terminal | shell | session | pager | vault | AI server | help
```

- **Sidebar.** Your saved sessions, grouped by folder. Type in the search box to filter. Hover over a session for connect, edit, and delete (delete needs two clicks). A green light means a tab for it is open.
- **Tabs.** One per open session. Click to switch, **✕** or middle-click to close. Closing a tab disconnects it.
- **Link light (connection health).** Green: connected and healthy. Yellow: in the last minute more than 2% of the data sent had to be sent again, the connection timed out waiting for the other end, or the round trip rose above three times its normal level (and at least 20 ms above it, so a fast LAN does not flicker). It turns green again after a clean minute. Red: disconnected. Hover over the light for the round trip, how much was sent again, timeouts, and how long it has been connected. The app reads these from your operating system's own counters for the connection every 2.5 seconds; no admin rights are needed.
  - Only this computer's connection is measured. Through a **jump host** or a **proxy**, that connection goes to the jump host or proxy, so a bad link beyond it does not show; the hover text says what was measured.
  - A session with no traffic has nothing to measure. Keepalive (on by default) gives it some, so problems show while you are not typing.
  - Serial consoles have no network connection and keep the plain green/red light.
  - Each system reports a little differently. Windows (10 version 1703 or later) also counts how often the device reported missing data. macOS has no timeout count. Linux reports timeouts from kernel 6.7 and data that arrived out of order from 5.4; older kernels report less.
- **Policy button.** Top right. Shows how many rules there are and what happens to a line no rule matches (green = blocked, amber = asks you, red = allowed). Click it to see the rules, try a command against them, and (admins) change them. See [Policy](#policy-what-the-ai-and-plugins-may-send).
- **Terminal panel.** The **+** opens a terminal in your default shell. The arrow beside it offers Claude, another command, and any other shell on your machine. Double-click a terminal in the list to rename it.
- **Status bar.** Shows the active session and its pager setting (click it to change), the vault state (click to lock or unlock), and whether the AI server is listening.
- **Dividers.** Drag the lines between panes to resize. Sizes and the hidden or shown state of the sidebar and terminal panel are remembered.
- **Collapsing the sessions panel.** The button at the top of the sessions panel (beside **+**) hides it, and the tabs get the whole width. While it is hidden, a matching button at the left end of the tab bar brings it back. **Ctrl+Shift+B** and **View → Hide sessions panel** do the same, and the choice is remembered. (It is Ctrl+Shift+B, not Ctrl+B, because Ctrl+B moves the cursor back on a switch's command line.)

### Right-click menu on a saved session (sidebar)

| Item | What it does |
|---|---|
| **Connect** | Opens the session. |
| **Move to...** | Puts the session (or every selected session) in a folder you pick from a list, or in a new one you type. |
| **Cut**, **Copy**, **Paste** | Move or copy the session, or every selected session, to another folder: Cut or Copy, right-click a session or a folder, Paste. A copy drops the NetBox marker, so the sync does not manage it. |
| **Copy as path** | Puts `folder/name` on the clipboard. |
| **Duplicate** | A copy in the same folder, named `name (copy)`. |
| **Find...** | Jumps to the filter box. |
| **Delete** | Asks first, and deletes every selected session if several are selected. A NetBox session is added again by the next sync unless it no longer matches. |
| **Return to the NetBox tree** | Only on a NetBox session you moved. The next sync puts it back in its NetBox folder (or removes this extra copy if the tree already has the device). |
| **Rename** | Changes the saved name. |
| **Expand all folders** / **Collapse all folders** | |
| **Show descriptions** | Shows or hides the address under each name. |
| **Export selected session...** | Saves just this session to a file, without its vault login. A password typed into an auto-login rule is included; see [Importing and exporting](#importing-and-exporting). |
| **Properties...** | The same editor as the pencil button. |

### Folders of your own

The sessions are shown in folders, and you can make your own. A folder can be inside another one, and it stays even with nothing in it.

- **Make one.** Right-click the empty part of the list, or a folder, and choose **New folder...**. Type `Lab/Spares` to make both levels at once.
- **Move sessions into a folder.** Drag a session onto a folder (or onto another session, to put it beside that one). Or right-click it, **Move to...**, and pick a folder or type a new one.
- **Move many at once.** Click a session, then Ctrl+click to add or remove one, or Shift+click to select a range. Drag any of them to move them all, or use **Move to...**, **Cut**, **Copy** or **Delete** from a right-click on one of the selected sessions.
- **Move a folder.** Drag it onto another folder, or right-click it and choose **Rename or move...** (change the last part of the path to rename it, the parts before it to move it). Everything inside comes along. The top-level **Sessions** folder cannot be moved, renamed or deleted.
- **Delete a folder.** Right-click it and choose **Delete...**: either the sessions in it move up one level, or they are deleted with it.
- **Sessions that came from NetBox.** Moving one marks it as **moved** (its tag reads **NetBox · moved**), and the NetBox sync then treats it as you have chosen. See [Sessions you moved out of the NetBox tree](#sessions-you-moved-out-of-the-netbox-tree).
- Only admins can change folders in the web interface.

Not included, because the app has no such thing yet: tab groups and Arrange Tree. SFTP and a new window are on a tab's right-click menu; Refresh and **Create a desktop shortcut for the selected session** are buttons above the list (desktop window only).

### Right-click menu on a session tab

| Item | What it does |
|---|---|
| **Rename** / **Reset name** | Changes the tab's name. AI tools pick sessions by name, so the name changes for them too. Reset puts back the name it opened with. |
| **Reconnect** / **Disconnect** | Reconnect closes the tab and opens the same session again (you are asked for a password if it needs one). Disconnect drops the connection and leaves the tab showing `[disconnected]`. |
| **Close** (Ctrl+F4), **Close disconnected tabs**, **Close other tabs**, **Close tabs to the right**, **Close all tabs** | Closing several connected sessions at once asks first. |
| **Clone session** | Opens another connection to the same device. |
| **Session options...** | Edits the saved session this tab came from. Grey if the tab is not saved. |
| **Font...** | Terminal font size for this tab, or for all new tabs and terminals. |
| **Show beside the active tab** / **Close the split** | Shows two tabs side by side. Click into either pane to type there; clicking another tab replaces the pane you were in. |
| **Files (SFTP)...** | The file browser on this SSH tab. See [File browser](#file-browser-sftp). |
| **Send commands...** | Opens *Send to sessions* with this tab ticked. |
| **Move to a new window** | See [Moving a tab to its own window](#moving-a-tab-to-its-own-window). |
| **Start logging...** / **Stop logging** | Saves this tab to a file while it is open. See [Saving a session to a file](#saving-a-session-to-a-file-logging). |
| **Save session...** | Adds this tab's connection to your saved sessions. Grey if it is already saved. |

SecureCRT items that are not here, because the app has no such thing yet: Lock, tab groups and SecureFX.

### Menus

| Menu | Item | What it does |
|---|---|---|
| **File** | Connect | Connect the sessions selected in the list |
| | Quick Connect | Connect now without picking a saved session (Ctrl+Shift+K) |
| | Connect Local Shell | A new terminal in your default shell |
| | Reconnect, Reconnect All | Reconnect the active tab, or every disconnected tab |
| | Disconnect, Disconnect All | |
| | Clone Session | Another connection to the same device |
| | Connect SFTP Session | Browse, upload and download on the active SSH tab |
| | Log Session | Save the active tab to a file (the item reads Stop Logging while it runs) |
| | New session, New serial console | Open the session dialog |
| | Reopen closed terminal, Reopen closed session | Relaunch the last one you closed |
| | Sync with NetBox | Open the NetBox window on its Sync tab |
| | Import sessions, Export sessions | A JSON file, without vault logins (auto-login rules are included as typed) |
| | Exit | Close the app |
| **Edit** | Copy, Paste, Copy and Paste | On the active SSH tab |
| | Paste as Quotation | Paste with > at the start of each line |
| | Select All, Find | Ctrl+Shift+F finds in the tab |
| | Go to Command Window, Session Window, Command Manager | Jump to the terminal panel, the active tab, or the command library |
| | Clear Scrollback, Clear Screen, Clear Screen and Scrollback | Only what you see here; the device is not told |
| | Send Break, Reset | Break works on a serial console; Reset clears the terminal's state |
| **Vault** | Create / Unlock / Lock vault | |
| | Saved logins | Add, edit, copy, and delete logins; see how many sessions use each |
| | Apply a login to sessions | Point many sessions at one saved login at once |
| | NetBox settings | The NetBox window: connection, filters, how sessions appear, overrides, and sync |
| | Change master password | |
| | Auto-lock time | 5, 15, 30, 60 or 120 minutes of idle time, or Never |
| | Unlock with Windows Hello / Touch ID | Turn on (or off) unlocking with your fingerprint, face or PIN. The master password keeps working |
| | Back up vault | Copy the encrypted vault file somewhere |
| **View** | Hide/Show terminal panel | |
| | Hide/Show sessions panel | Ctrl+Shift+B |
| | Terminal shell | Choose which shell new terminals use |
| **Help** | How the AI uses your sessions | A summary of this README's AI section |
| | About... | The version and a link to the GitHub page |

---

## Sessions

A session is a saved connection. Its fields:

| Field | Meaning |
|---|---|
| Name | The label on the tab. It is also the name the AI and `sshctl` use, so make it recognizable. Names must be unique; a clash gets a `(2)` appended. |
| Host or IP address, Port | Where to connect (default port 22) |
| Saved login | A login from the vault. When chosen, the username and password come from the vault. |
| Username | Used when no saved login is chosen |
| Folder | The group in the sidebar |
| Private key file | Path to an SSH key. Leave empty to use a password. |
| Jump host | Another saved SSH session to connect through first (like `ssh -J`). The jump session's own login is used for the hop, and its host key is checked separately. |
| SSH agent | Log in with the keys held by an SSH agent: Pageant or Windows' OpenSSH agent on Windows, `SSH_AUTH_SOCK` elsewhere. At most three keys are offered, so a device that allows three attempts is not locked out. |
| Reconnect | Retry five times (after 5, 10, 20, 40 and 80 seconds) if the connection drops. It stops at once if the login is refused. A typed password is kept in the window's memory for this, only for sessions with this box ticked, and is never saved. |
| Port forwards | One per line, `8080:10.1.1.20:80`: opening `http://127.0.0.1:8080` on this computer reaches `10.1.1.20` port 80 from the device's side, through the session. An IPv6 address goes in brackets: `8080:[2001:db8::1]:80`. They listen on this computer only, close with the tab, and a port that is already taken is reported in the tab while the session still opens. Local forwards only: no remote, dynamic (SOCKS) or X11 forwarding. |
| Terminal type, Font size, Backspace sends, Color scheme | Per session. Empty uses the defaults below. Terminal type is what an SSH device is told your terminal is (default `xterm-256color`; some old gear wants `vt100`). Backspace sends Delete (default) or Ctrl+H. |
| Pager | A vendor preset, plus the two commands that turn the pager off and restore it. See [Pagers](#pagers---more--). |

**View → Terminal defaults and color schemes...** sets those four for every session that does not set its own, and keeps your saved color schemes (a name with background, text and cursor colors; three come built in). A scheme applies to one tab's terminal and survives a change of the app's own colors.

**View → Fonts and colors per area...** gives the SSH tabs, the session manager and the PowerShell/Claude panel each their own font, font size, text color and background. Anything left empty (or an untouched color) follows **Colors and fonts**. For an SSH tab the order is: the session's own color scheme and font size, then the SSH area, then the app-wide look. The settings are kept in `config.json`, so they are there the next time you open the app.

SSH sessions send a keepalive every 30 seconds, so a dead link is noticed and a firewall does not time the session out. Change it in **View > Terminal shell...** (SSH keepalive, in seconds; 0 turns it off). It applies to sessions opened after you save.

**Anti-idle.** In a session's dialog, set an anti-idle string and a number of seconds. When you have typed nothing for that long, the string is sent, so a device does not log you out. `\r` is Enter, `\n` a line feed, `\x00` a null byte, `\\` a backslash. At least 5 seconds.

**Proxy.** In an SSH session's dialog, a proxy of the form `socks5://host:port` or `http://host:port` (HTTP CONNECT) carries the connection to the device, or to the jump host when one is set. The proxy resolves the device's name. Proxy logins are not supported yet.

How the app signs in:

1. **Saved login chosen:** it uses the vault. The vault must be unlocked, and you're asked to unlock it if not. If a key file is also set, the login's key passphrase is used for it, otherwise its password is used.
2. **Key file, no saved login:** it uses the key. Keys protected by a passphrase need a saved login that holds the passphrase.
3. **Neither:** it asks for a password each time, and never stores it.

### Telnet and raw TCP

Choose **Telnet** or **Raw TCP** at the top of the session dialog for a terminal server, an old switch, or any device that listens on a TCP port. There is no login field: the device asks at its own prompt. They are tabs like the others, with the same saved sessions, logging, pager handling and AI access.

Telnet answers the device's option requests and hides them from the screen. It accepts echo and suppress-go-ahead, and when the device asks, it sends the window size (and every resize after that) and the terminal type (the session's terminal type, `xterm` if empty). Every other option is refused. Raw TCP sends and shows bytes exactly as they are.

### Importing from SecureCRT

**Import SecureCRT sessions...** (in the same menu as Import sessions) reads SecureCRT's Sessions folder (it opens at `%APPDATA%\VanDyke\Config\Sessions` when that exists) and keeps its folder tree. SSH, Telnet, Raw and Serial sessions come across with their address, port, username, key file, serial line settings and a firewall of type "Session:" as the jump host. SecureCRT's saved passwords are encrypted with its own key and are **not** imported: pick a vault login on the sessions you use. Sessions of other kinds (RLogin, TAPI) and SSH sessions with no username are skipped and counted. The reader follows SecureCRT's documented file format and was not tested against a real installation, so check a few imported sessions.

### Serial consoles

A session can be a **serial console** instead of SSH. Choose **Serial console** at the top of the session dialog (or **File → New serial console**).

| Field | Meaning |
|---|---|
| Serial port | The port to open. Pick from the detected ports, or type one: `COM3` on Windows, `/dev/ttyUSB0` on Linux, `/dev/cu.usbserial-…` on macOS. **Refresh** looks again after you plug a cable in. |
| Baud rate | Default 9600. Common choices are in the list; you can type any number. |
| Data bits, Parity, Stop bits | Default 8, None, 1 |
| Flow control | None, Hardware (RTS/CTS), or Software (XON/XOFF) |
| Pager | The same per-session pager commands as SSH |

Most network gear (Cisco, Aruba, Juniper, Arista) uses **9600 8N1 with no flow control**, which is the default.

How a console behaves:

- **Same tab, same features.** The screen, copy and paste, the status bar, saved sessions, reopening a closed tab, import and export, pager handling, and AI access all work as they do for SSH. In the sidebar a console shows its port and settings, such as `COM3 · 9600 8N1`.
- **Nothing to sign in to.** There's no password prompt from the app. The device's own login prompt appears in the tab, and you type into it.
- **Send break.** When a console tab is active, a **Send break** button appears in the status bar. It holds the line in the break state for about half a second, which is how a Cisco device is interrupted into ROMMON during boot. The AI cannot do this.
- **Closing the tab frees the port**, so another program can use it straight away.
- **Pulling the cable** turns the tab's light red and shows "disconnected". Use **File → Reopen closed session** after plugging back in.
- **Window size is not sent to the device.** A serial line has no way to carry it.
- **Only one program can have a port open.** If a terminal program or a flashing tool has it, opening fails with a message saying so.

### Saving a session to a file (logging)

Like PuTTY, a session can be saved to a text file as you work, for SSH and serial consoles. Everything that appears in the tab is saved, including what you type, what the device prints, and what an AI tool runs there.

- **For a saved session:** edit it (pencil, or right-click → Properties) and tick **Save this session to a file (logging)**. It starts logging every time it connects, from the first byte, so the login banner is saved too.
- **For a tab that is already open:** right-click the tab → **Start logging...** (and **Stop logging**). A red dot on the tab shows that it is being saved; hover it for the file name.
- **Log file:** a name with codes: `&N` session name, `&H` host, `&Y` `&M` `&D` date, `&T` time (`HHMMSS`), `&&` an ampersand. Folders that do not exist are created. Leave it empty to use **View → Terminal shell... → Log folder** (default `~/ssh-claude-logs`) with the name `&N_&Y&M&D_&T.log`, for example `core-1_20261128_091500.log`. `~` is your home folder, and a relative path starts from it. On Windows, a file name that is a device name (`CON.log`, `COM1.log`, as `&N.log` gives for a serial tab named after its port) is refused, since it would open the device rather than a file.
- **What to save:** *Readable text* removes colours, cursor movement and window-title codes and applies backspaces, so a `--More--` prompt leaves nothing behind. *Everything the device sent* keeps every byte.
- **Append or overwrite:** what to do when the log file already exists. *Append* adds to the end; *Overwrite* starts the file again each time the session connects or logging starts (and so do the numbered files below).
- **Time stamps:** optionally start every line with `[2026-11-28 09:15:00]`, the time the line arrived.
- **Every session, and big files:** in **View → Terminal shell...** tick *Save every session to a log file automatically* (each session uses its own log settings, or the defaults above), and set *Start a new log file at (MB)*. A log that reaches that size continues in `name.2.log`, `name.3.log` and so on in the same folder. Zero means never.

If a log file cannot be opened, the connection is not made and you are told why. If writing fails part-way (disk full, drive removed), logging stops with a message and the session carries on. The last, unfinished line (a prompt waiting for you) is saved when the next line arrives or logging stops. Logs are plain files with no encryption (on macOS and Linux a new log file is readable by you only): they contain whatever the device showed, which can include configuration and secrets, so keep the folder somewhere appropriate. Typed passwords are not echoed by devices, so they do not appear.

### File browser (SFTP)

Right-click an SSH tab → **Files (SFTP)...**. It opens the login folder; click a folder to go in, **.. (up)** to go back, or type a path and press Enter. Each file has Download, Rename and Delete (Delete asks again in place; a folder must be empty). **Upload files...** sends files you pick, and **New folder** makes one in the current folder. Local files are only ever chosen in the app's own file dialogs.

It opens a second channel on the same connection, so it needs no new login. Much network gear has no SFTP (it offers SCP only, or nothing); the browser then says so and closes. It is not offered for serial, telnet or raw TCP tabs, and it is never available in the web interface, because it reads and writes files on the computer running the app. Folders are not transferred recursively, and there is no drag and drop.

### Moving a tab to its own window

Right-click a tab → **Move to a new window**. A second window opens with that tab, with no sidebar or terminal panel, and the tab leaves the first window. The session keeps running and the new window owns it: scripts, anti-idle, reconnect and resizing work there, and the auto-login rules run again when it reconnects (not on the move itself: they already ran, and would type the password into the next prompt). Closing the window gives its tabs back to the main window as joined tabs (they keep running, but they no longer run rules, send the anti-idle string or reconnect on their own). A typed password is never handed over, so a moved tab that is set to reconnect only reconnects when it logs in with a vault login, a key or the agent. Only the main window answers the AI's requests.

### Automating sessions

**Tools → Send to sessions...** types the same commands into several tabs at once: tick the tabs, write one command per line, Send. Only sessions this window opened are listed. It uses the same script lines as the library below.

**Script lines** (in Send to sessions, the library and auto-login rules):

| Line | Meaning |
|---|---|
| `show version` | Type it and press Enter |
| `@send text` | Type it without Enter |
| `@ctrl c` | Press a control key (`@ctrl c` is Ctrl+C) |
| `@wait text` or `@wait text 10s` | Wait until the text appears in the output (not case sensitive; 30 seconds unless you say otherwise). On timeout the script stops with a message. Output from before the script started is not waited for. |
| `@sleep 500` | Pause for 500 ms (at most 60 s) |
| `# note` | A comment |
| `{{username}}`, `{{password}}` | Type the session's saved vault login. The secret goes from the app to the device and never into the window. |

**Command library** (*Tools → Command library...*): named scripts you run often. Each is in the *Tools* menu as `Run: name` and, if you tick *Show as a button*, as a button under the tabs. Running one sends it to the active tab. Only an admin edits the library when you use the web interface.

**Auto-login rules** (in the session's own dialog): one per line, `text to wait for => what to send`, for example `login: => {{username}}` then `Password: => {{password}}`. Each rule runs once per connection and works for SSH, serial, telnet and raw TCP. It is the way to sign in to a telnet or console device. A rule that types `{{username}}` or `{{password}}` needs a saved login on the session, and over the web only an admin's window can send one.

**Keyword colors** (*Tools → Keyword colors...*): one rule per line, a color then a regular expression, for example `red: down|err-disabled`. Not case sensitive. It colors new output in every tab and changes nothing in logs or in what the AI reads. A word split across two network reads is missed, and the color ends in the default color.

Scripts and rules run in the window that opened the tab, so a second window or a browser that only joined the session never types into it. If that window is closed, the rules stop.

### Importing and exporting

Export writes a JSON file; import reads one. Both use the same shape (a bare list also works for import):

```json
{
  "format": "ssh-claude-sessions",
  "version": 1,
  "sessions": [
    { "folder": "East Campus", "name": "EC-core-1", "host": "10.12.0.1",
      "port": "22", "user": "netops", "key": "", "poff": "terminal length 0", "pon": "terminal no length" }
  ]
}
```

- Only those fields are read, plus `type` (`serial`, `telnet`, `tcp`), a serial console's line settings, and `jump` (kept only if it names one of your saved SSH sessions, whose login is then used for the hop). Anything else in the file is ignored.
- A file can come from anyone, so the pager commands are kept only when they are one of the built-in presets (Cisco IOS, Aruba / HP, Juniper, Huawei); other pager commands are left empty, since the app types them around the AI's commands. Set them again in the session's options.
- A key file on a network share (`\\server\share\...` or `//server/...`) is dropped, so opening an imported session never makes this computer contact a server named in the file. Hidden characters (control, zero-width, text-direction) in names and folders become spaces. Files over 64 MB are refused. The same rules apply to a SecureCRT import.
- A session with the same folder, host, port, and username as an existing one is skipped.
- Exported files contain **no vault passwords** and no vault references. Every other field of a session is written as it is, including its auto-login rules, proxy, key file path and port forwards, so a password typed into an auto-login rule (rather than `{{password}}`) is in the file.

---

## Terminals and shells

Each terminal is a real pseudo-terminal running a shell, so full-screen programs and AI tools work.

**Which shell opens**

| OS | Default |
|---|---|
| Windows | PowerShell (`powershell.exe`) |
| macOS | Your `$SHELL` (zsh if it isn't set), started as a login shell like Terminal.app does |
| Linux | Your `$SHELL` (sh if it isn't set) |

Change it from **View → Terminal shell** or by clicking the shell name in the status bar. You can pick a detected shell (read from `/etc/shells` on macOS and Linux; PowerShell, PowerShell 7, Command Prompt and Git Bash on Windows) or type the path to any other. Leave it empty to use the system default.

The same dialog has **Open when the app starts**: the same terminals as last time (the default), no terminal, your shell, any installed shell, or Claude. "The same terminals as last time" reopens every terminal that was open when you quit (PowerShell, Claude, any command you ran) in the same order, with the same one selected. It restores the programs, not what was on their screens or what they were doing. If you closed them all, none open; the first time, you get your shell. An existing setup that still had the old default ("Your shell") is switched to this once, the first time it starts; pick "Your shell" again if you want that instead.

It also has a **Claude folder**, where Claude terminals start. It defaults to `~/ssh-claude`, created for you. Claude refuses to remember "trust this folder" for a home folder, so starting it there made it ask every time; in its own folder it asks once.

The same dialog has a **Start folder**: where new terminals open. Leave it empty and they open in your home folder (`%USERPROFILE%` on Windows, `$HOME` on macOS and Linux). If the folder you type does not exist, the home folder is used instead. `~` and `~/sub` mean your home folder.

**Running a command**

The terminal menu's **Other command…** runs any program in a new terminal, then leaves you at the shell prompt when it finishes. The command runs in your chosen shell, so normal shell syntax and quoting work. Two placeholders are replaced with correctly quoted paths:

| Placeholder | Becomes |
|---|---|
| `{mcp}` | The path of the generated MCP configuration file |
| `{prompt}` | The path of the file of instructions given to Claude |

**What every terminal gets**

- It starts in your home folder.
- `TERM` is `xterm-256color`.
- `SSH_CLAUDE_PORT` holds the AI server's port (8765, or the one it got if 8765 was taken), used by `sshctl`.
- `SSH_CLAUDE_TOKEN` holds the AI server's access token, used by `sshctl` (see [The access token](#the-access-token)).
- `SSH_CLAUDE_MCP` holds the path of the MCP configuration file.
- `SSH_CLAUDE_PROMPT` holds the path of Claude's instructions file.
- The folder containing `sshctl` is added to the front of `PATH`.

---

## Letting an AI use your sessions

### How it connects

When the app starts, it runs a small server on **`http://127.0.0.1:8765`** (or the next free port, if 8765 is taken), reachable only from your own machine. That server speaks MCP (the Model Context Protocol) at `/mcp`. The **Claude** entry in the terminal menu starts:

```
claude --mcp-config <generated config> --append-system-prompt-file <instructions>
```

The config tells Claude the server exists. The instructions tell it what the server is for and how to behave (name the session every time, never send paging commands, respect the policy, change nothing without being asked).

To start Claude yourself in any terminal in the app:

```powershell
claude --mcp-config $env:SSH_CLAUDE_MCP                 # PowerShell
claude --mcp-config "$SSH_CLAUDE_MCP"                   # bash, zsh
```

That gives Claude the tools but not the instructions, so it has to work out what they're for.

Other AI tools that support MCP can use the same address. Tools that can only run shell commands can use [`sshctl`](#command-line-sshctl).

### The tools

| Tool | Arguments | Result |
|---|---|---|
| `ssh_list_sessions` | none | Each open session: name, `user@host:port`, connected or disconnected, and which one is active |
| `ssh_send` | `text` (the command), `session` (optional), `max_wait_ms` (optional, default 10000) | Everything the command printed |
| `ssh_send_commands` | `commands` (a list), `session` (optional), `max_wait_ms` (per command) | A **set** of commands sent in order, for configuration changes. If any line needs confirmation the whole set is shown in **one box**. Everything they printed |
| `ssh_read_screen` | `session` (optional) | What is currently on that session's screen, without typing anything |

- **Choosing a session.** By name (case-insensitive) or numeric id. With no `session`, the tool uses your active tab. The instructions tell Claude to always name the session. A wrong name gets an error listing the open sessions.
- **Running a command.** The app waits until the previous command has finished (the prompt is back), types the command and Enter, then waits for the prompt to return. The result is the whole output, not just the visible screen, up to 4 MB.
- **One at a time.** Commands to a session are queued, so two requests never interleave.
- **You can see it all.** The commands are typed into the session's real tab.
- **Serial consoles work too.** A console is addressed by name like any session, and its entry in `ssh_list_sessions` shows the port and line settings instead of `user@host`. The AI is told that a console may be sitting at a login prompt or a bootloader, to read the screen first, and never to type credentials or boot commands itself. It has no tool to send a break.

### Policy: what the AI and plugins may send

The **Policy** button (top right) opens the rules that decide what the AI, `sshctl` and plugins may send to a device. This replaced the old Read-only / Review / Read-write switch: those are now three **starting points** you can load, and the old read-only check is one of the rules.

**How it decides.** Every line is checked against the rules **from the top down**. **The first rule that matches decides.** If no rule matches, the policy's **default** applies (the last row in the window). Each rule has:

| | |
|---|---|
| **Action** | **allow**: send it. **confirm**: show it in a box where you edit it and send it (or cancel). **block**: refuse it, and show you which rule did. |
| **Match** | **pattern**: the whole line, `*` is any text, `?` is one character (`show *`, `config t`). **regex**: a regular expression searched anywhere in the line (`^(show\|display)\b`, `\b(reload\|erase)\b`); use `^` and `$` to pin it. Rust regular expressions: fast and safe, but no look-ahead or look-behind. |
| **Applies to** | the AI and plugins (default), the AI only, or plugins only. |
| **Why** | A note shown to you when the rule asks or blocks, and to the AI when it blocks. |
| **On** | A rule can be switched off without deleting it. |

Case and runs of spaces are ignored. A **TAB** is not a space (a device treats it as "complete this command"), so it stays visible to the rules.

**What each action does.**
- **allow**: the line is sent. If every line of a set is allowed, it runs with no box.
- **confirm**: the whole set goes to **one box** (*Review before sending*) that also lists **why** you are being asked (the rule, or "no rule matched, so the default applies"). Edit it, add or delete lines, then **Send to device**, or **Cancel**. The AI is told if you edited it and what actually ran; if you cancel it is told not to retry. **What you type in the box is checked again**: a line the policy blocks is refused even if you add it by hand.
- **block**: **nothing in that set is sent**. A popup shows what was tried, by whom (an AI tool or a plugin) and on which session, and **the rule that blocked it**; admins get an **Open the policy...** button. The AI is told the same, and is told not to look for a way around it. Several blocked lines in one attempt make one popup.
- In a set, the **worst line decides**: any block refuses the set; otherwise any confirm puts the set in the box; otherwise it runs.

**The starting rules** (what the three modes did; the first policy is *Review*):

| # | Action | Match | Applies to | |
|---|---|---|---|---|
| 1 | block | regex `[\x00-\x08\x0B-\x1F\x7F-\x9F\p{Cf}\x{2028}\x{2029}]` | all | Control characters could hide what is really sent; the box cannot show them. Nor invisible format characters (bidi overrides that reorder what the box displays, zero-width spaces) or the Unicode line separators. |
| 2 | block | pattern `*{{secret:*` | AI | The app fills in secrets only when you paste: the AI sends commands with placeholders through `propose_commands`. |
| 3 | confirm (*Read-only*: block) | regex `\|\s*(a\|ap\w*\|red\w*\|te\w*\|sav\w*)\b` | all | A pipe that writes the output to a file or URL: `show run \| redirect tftp://host/x`, `\| append flash:x`, `\| tee x`, Junos `\| save x`. These start with `show`, so without this rule they would run unasked and could copy a config to another host. Abbreviations (`\| redir`, `\| app`) are matched too. Reading pipes (`\| include`, `\| begin`, `\| section`, `\| exclude`, `\| count`) are unaffected. |
| 4 | allow | regex `^(?-u:show\|display\|ping)\b(?-i:[^;&`$<>\|\x00-\x1F\x7F-\x{10FFFF}])*(\| *(?-u:include\|inc\|exclude\|exc\|begin\|beg\|section\|sec\|count\|grep\|egrep)\b(?-i:[^;&`$<>\|\x00-\x1F\x7F-\x{10FFFF}])*)*$` | all | The old read-only check: `show`, `display` and `ping` with nothing that chains, redirects or substitutes, in plain printable ASCII only (a 7-bit serial line drops the high bit, so a letter like `Í` would arrive as `C` and a carriage return: a line with any other character gets the default, so it asks, or under *Read-only* is refused). A pipe is allowed only into a filter word (`include`, `exclude`, `begin`, `section`, `count`, `grep`, and their short forms), so `show run \| include vlan` runs but `ping x \| sh` or `\| include a\|b` asks. |
| | **default** | | | **Review**: confirm. *Read-only*: block. *Read/write*: allow. |

In the window, **Load this starting point** replaces the editor's rules with *Review*, *Read-only* or *Read/write* (nothing is saved until **Save**). Rule 1 is in all three: control characters are always refused. Rule 3 is also in all three, and *Read-only* refuses a writing pipe instead of asking. The old read-only check is reproduced exactly, except that writing pipes are now asked about and a line with anything but printable ASCII is no longer read-only: a test checks the starting rules against the old read-only check on a list of tricky lines. A policy you saved before these rules existed (or before rules 1 and 4 took their current form) keeps the old ones; press **Load this starting point** again, or change the rules yourself.

**Where it applies.** Everything the **AI** sends (`ssh_send`, `ssh_send_commands`, `sshctl send`, the MCP tools); the commands a **plugin** builds (checked when it builds them: a blocked line stops the plugin with the rule shown; and again when you paste from its review box, after your edits); and what the AI proposes with `propose_commands` when you paste it. **Not governed:** what you type or paste into a terminal yourself.

**Not rules, still done:** paging lines (`terminal length 0`, `screen-length ...`) are dropped (the app manages paging, and they are invalid in configuration mode), and a set stops at the first line the device rejects (a response starting with `%`).

**The policy window.** Rows can be edited, switched off, reordered (↑ ↓) and deleted; **Add a rule** adds one at the end. **Try a command** takes lines (as the AI, or as a plugin) and shows, for each, ALLOW, CONFIRM or BLOCK and which rule did it, **using the rules as you are editing them**, before you save. **Save** checks every pattern (a bad one is refused with its rule number) and applies at once. If someone saved a different version in the meantime, your save is refused and the other version is loaded. The policy is kept in `policy.json` in the settings folder; if that file is damaged the built-in Review policy is used and the window says so.

**Who can change it.** Only you at the desktop, or an **admin** in a browser. Everyone signed in to the web interface can see it and try commands. **The AI can read the policy** (`app_control` action `policy_get`: the enabled rules in plain words, so it can avoid asking for what would be refused) **but has no way to change it.**

**Writing good rules.**
- Allow what you want, then end with a default that confirms or blocks. Lists of things to block are weak, because Cisco-style CLIs accept abbreviations: `reload` can be typed `rel`, `configure terminal` as `conf t`. When a rule must catch abbreviations, write them: `^conf\w*\s+t\w*$`, `^rel\w*\b`, `^wr\w*\s+er\w*`.
- Examples: *confirm* regex `^conf\w*\s+t` (every configuration session is reviewed); *block* regex `\b(erase\|format\|reload\|write\s+erase)\b` with a note ("Not from here"); *allow* pattern `show *` for the AI only, with default *block*, for a read-only AI that plugins can still go beyond (set the plugin rules above it).

**Sets of commands.** For a configuration change the AI sends the whole set in one call (`ssh_send_commands`, or text with line breaks), so you see **every line at once** in a single box, not one box per line. Edit any line, add or delete lines, then send. The lines are then typed one after another; if the device rejects a line (a response starting with `%`), the rest are not sent and the AI is told. Lines such as `terminal length 0` are **left out**.

### Claude's instructions (the prompt file)

The text Claude is given when you start it from the app (how to use your sessions, the app-control rules, how to find a device) is a normal file, **`prompt.md` in the config folder** (`%APPDATA%\dev.smartsshconsole.poc\` on Windows). It is created the first time from the built-in text and never overwritten after that, so your edits are safe. Change it from **View → Claude's instructions...**:

- **Open in editor** opens it in your default editor.
- **Choose location...** points the app at any other file (for example one in a shared folder or a git repo). A file that does not exist yet is created with the built-in text.
- **Use the default location** goes back to `prompt.md` in the config folder.
- **Reset to the built-in text** replaces the file's text with the version that came with the app. The old copy is kept as `prompt.md.bak`.

Claude itself can read and change this file: it is told the path in `$SSH_CLAUDE_PROMPT` and can use `app_control prompt_get` / `prompt_set`, which asks you to approve the change first. Changes apply the next time you start Claude; a Claude that is already running keeps what it started with. If the chosen file cannot be read, the app uses the default one and shows a message. The choice is saved in `config.json`. A new version of the app does not change a file you already have, so after an update you may want to Reset, or compare against the built-in text.

### Pasting into an SSH tab

Pasting more than one line into an SSH tab opens **Confirm paste**, showing exactly what is about to be sent. You can edit it, then **Paste** or **Cancel**. A single line pastes straight in. The box also has:

- **Do not show this again**, which turns the box off. Turn it back on under View → Terminal shell... → *Show the paste box for*.
- **Send one line at a time, waiting N milliseconds between lines**, for devices that drop characters when a block arrives at once.

The setting *Show the paste box for* can be pastes of more than one line (default), every paste, or never. It applies to SSH tabs, not to the terminal panel.

### Letting the AI use the app itself

Besides your sessions, the AI can look at and change the app, **with your approval every time**. It uses the `app_control` tool (MCP) or `sshctl app <action> '<json>'`.

| Action | Kind | What it does |
|---|---|---|
| `status`, `sessions`, `settings_get`, `netbox_preview` | looks | Answered at once. `sessions` takes `{folder?, text?}`; `netbox_preview` reads NetBox and says what a sync would add, update and remove. |
| `open {name}`, `close {name}` | change | Connects a saved session, or closes an open tab. |
| `add`, `edit {name, set}`, `delete {name}` | change | Add (SSH, or `type:"serial"`), edit or delete a saved session. |
| `apply_login {credential, scope}` | change | Point many sessions at a saved login **by its name**. `scope` is `all`, `netbox`, `folder:<path>` or `text:<match>`. Undo works from the Apply dialog. |
| `netbox_sync {remove?}` | change | Applies the NetBox sync. Refused if sessions would share a name. Undo works from the NetBox window. |
| `settings_set {shell?, idleLock?, highlights?}` | change | Only these three. The shell must be one of the installed shells. `highlights` is the keyword colors, a list of `{color, re}` rules (`null` restores the defaults; a rule with control or invisible characters is refused); `settings_get` shows the current rules and the prompt lists the new ones. |
| `propose_commands {commands, session?}` | box | For when you ask an AI **for** commands rather than to run them. The commands open in a box (*Commands from the AI*) where you can edit them, **Copy** them, or **Paste into <session>** yourself. Nothing is sent unless you paste, there is no Approve step because the box is the decision, and the AI is told only what you did. Commands with control or invisible characters (other than tabs and line breaks) are refused before the box opens. |
| `prompt_get`, `prompt_set {text}` | looks / change | Read Claude's own instructions file, or replace its whole text. The prompt shows what lines are added and removed, and the whole new text; a `.bak` copy is kept; it applies the next time Claude starts. |
| `plugin_list`, `plugin_read {plugin}`, `plugin_run {plugin, session?, args?}` | looks | List plugins, read a plugin's files, run a plugin for a session. `plugin_run` returns the commands **to the AI**; it then proposes them to you with `propose_commands`. See [Plugins](#plugins). |
| `policy_get {}` | looks | The enabled policy rules in plain words (action, pattern, who it applies to, why), and the default. The AI uses it to avoid asking for what would be refused. **There is no action to change the policy.** See [Policy](#policy-what-the-ai-and-plugins-may-send). |
| `vault_layout {path?}` | change | Asks you before showing the AI the **layout** (field names and types, never values) of the Vault secrets you allowed for plugins, so it can write a plugin's `vault` request. See [Plugins](#plugins). |
| `plugin_save {plugin, files}`, `plugin_delete {plugin}` | change | Create, replace or delete a plugin. The prompt shows **every file in full** (it is Python that will run on this computer); old files are kept as `.bak`. |

Every change pops up a prompt in the app listing exactly what will happen, with **Deny** focused. The AI's call waits; if you do nothing for 2 minutes it counts as denied. A prompt never replaces a dialog you have open; it waits for it to close. If what the prompt showed no longer holds when you approve (another approved change edited that session's host, login or key, or the name or old values an edit or delete prompt showed, the sessions a login or NetBox sync would touch changed, or the instructions file was changed meanwhile), nothing is changed and the AI is told to ask again. When the same prompt is shown in more than one place (the desktop window and an admin's browser), the first answer counts; approving in the other place afterwards changes nothing.

**The AI can never:** unlock the vault, see any password, change the policy, change the NetBox address or token, or quit. Those actions do not exist, and the app refuses them before they reach the window. **View → Turn off AI app control** refuses every app request at once (your sessions still work for the AI).

Example from a terminal in the app: `sshctl app edit '{"name":"core-1","set":{"host":"10.1.1.5"}}'`

### The access token

The local AI server needs a random token, new at every launch. The app's own terminals have it as `SSH_CLAUDE_TOKEN`, and the generated MCP config carries it, so Claude and `sshctl` started from the app just work. A program elsewhere on the machine that does not know the token gets 401. Anything that can read the token (your own user's files and environment) can still use it. A request whose `Host` or `Origin` header is not this computer (`127.0.0.1`, `localhost`, `[::1]`) is refused with 403, a second guard, beside the token, against a web page reaching the server (DNS rebinding).

---

## Command line: `sshctl`

`sshctl` sends commands to a session that is **already open in the app**, using that session's saved login and pager settings. It makes no new SSH connection.

### Commands

```
sshctl sessions
sshctl send [--session NAME] "<command>"
sshctl screen [--session NAME]
sshctl app <action> ['<json>']
```

| Command | What it does |
|---|---|
| `sshctl sessions` | Lists the open sessions, one per line |
| `sshctl send "<command>"` | Runs the command and prints what it printed |
| `sshctl screen` | Prints the session's current screen without typing anything |
| `sshctl app` | An `app_control` action; see [Letting the AI use the app itself](#letting-the-ai-use-the-app-itself) |

- `--session NAME` (or `-s NAME`) picks the session by name or id. Without it, the active tab is used. **Always pass it when more than one session is open.** Put it before the command: a `--session` or `-s` after the command's first word is refused (exit code 2), since it could be part of the command (`ping 10.0.0.1 -s 1500`).
- Words after `send` are joined with spaces, but quote the command anyway, especially if it contains `|`, `>` or other characters your shell would act on.

### Examples

PowerShell:

```powershell
sshctl sessions
sshctl send --session core1 "show version"
sshctl send --session core1 "show run" > run.txt
sshctl send -s core1 "show interfaces status" | Select-String connected
sshctl screen --session core1
```

Command Prompt:

```bat
sshctl send --session core1 "show version" > version.txt
```

bash and zsh:

```bash
sshctl send --session core1 "show ip route" | grep "^C"
sshctl send --session core1 "show run" > run.txt
```

### What to expect

- **The output includes the command you typed on its first line and the device prompt on its last.** When saving to a file you may want to drop them. In PowerShell:

  ```powershell
  sshctl send --session core1 "show run" | Select-Object -Skip 1 | Select-Object -SkipLast 1 | Set-Content run.txt
  ```

- **Wait time.** A command is given up to 10 seconds before the result is returned as it stands. There is no `--timeout` option yet.
- **The policy applies.** `sshctl` cannot tell whether you or an AI ran it, so it is held to the policy like the AI: a line that needs confirmation waits in the box (and `sshctl` waits for your answer), a blocked line is refused with the rule named.
- **The session is shared.** If you type in the tab while a command runs, your keystrokes and the command's can interleave.
- **The pager is handled** the same way as for the AI.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The command was blocked by the policy (the message names the rule), the session doesn't exist or is disconnected, or the app isn't reachable. The reason is printed to standard error. |
| 2 | Wrong usage. The usage line is printed. |

A device error such as `% Invalid input detected` is ordinary output and does **not** produce a non-zero exit code.

### Where it works

- **Inside the app's terminals**, `sshctl` is already on your PATH.
- **In a terminal outside the app**, run it by its full path (it sits next to the app binary, for example `src-tauri/target/debug/sshctl`), or add that folder to your PATH. It finds the app on port 8765, or on the port in `SSH_CLAUDE_PORT` if that variable is set, and it needs the app's token in `SSH_CLAUDE_TOKEN` (new at every launch; copy it from one of the app's terminals).

### The underlying HTTP interface

`sshctl` is a thin wrapper over plain HTTP on `127.0.0.1:8765`, which you can call with `curl` or any HTTP client:

| Method and path | Body | Header | Result |
|---|---|---|---|
| `GET /sessions` | | | The session list |
| `POST /send` | The command, as plain text | `X-Session: NAME` (optional) | The output; status 403 with a reason if refused |
| `GET /screen` | | `X-Session: NAME` (optional) | The current screen |
| `POST /app` | `{"action": ..., "args": {...}}` | | An `app_control` action |
| `POST /mcp` | JSON-RPC | | The MCP endpoint |

Every request needs `Authorization: Bearer <token>` (the token in `SSH_CLAUDE_TOKEN`), or it gets 401. See [The access token](#the-access-token).

---

## Pagers (`--More--`)

Switches page long output. With the pager on, a command like `show run` stops at `--More--` and waits for a key.

**Per-session pager commands.** Each session stores two commands: one to turn the pager off and one to restore it. Around every command the AI or `sshctl` runs, the app types the first, runs the command, then types the second. You see them in the tab. These presets fill the two boxes:

| Preset | Off | Restore |
|---|---|---|
| Cisco IOS | `terminal length 0` | `terminal no length` |
| Aruba / HP | `no page` | `page` |
| Juniper | `set cli screen-length 0` | `set cli screen-length 24` |
| Huawei | `screen-length 0 temporary` | *(none)* |
| None | | |

These come from memory of each vendor's syntax, so check them against your devices. "Restore" puts the device's default back, which may not match what the session had before.

**Fallback.** Whether or not the pager commands are set, if a command's output stops at a pager prompt (`--More--`, `-- MORE --`, `---(more 40%)---`, `---- More ----`), the app presses space until it finishes. If a session is left sitting at `--More--` when a new command arrives, the app sends `q` first.

The pager commands only apply to commands run through the app (AI or `sshctl`). Commands you type yourself behave as the device normally would.

---

## The vault

The vault is one encrypted file holding your logins and your NetBox connection. It is local to your machine and needs no network, so it works on an isolated network.

### Using it

1. **Vault → Create vault.** Choose a master password of at least 10 characters (four or five random words work well).
2. **Vault → Saved logins → Add login.** Give it a name and a username, and optionally a password and an SSH key passphrase.
3. Edit a session and choose it under **Saved login**. Connecting then needs the vault unlocked.
4. **Vault → NetBox settings** stores your NetBox address and API token (see [NetBox sync](#netbox-sync)).

A saved login can be copied (the password goes to your clipboard and is cleared after 30 seconds), edited, or deleted. A stored password is never displayed.

### One login for many devices

A session never holds a password. It holds only the **id** of a saved login, and the app looks the login up each time you connect. So:

- **Change a login once and every device using it follows.** Edit the password (or username, or key passphrase) under **Vault → Saved logins**, and each session that uses that login signs in with the new details the next time it connects. This is covered by a test that gives two sessions one login, edits it, and checks both pick up the change while a session on another login doesn't.
- **A connection that is already open keeps the old details** until you reconnect it.
- **The list shows how many sessions use each login** ("used by 9 sessions"), and the delete button tells you how many would be affected.

**To apply a login to many devices at once**, use **Vault → Apply a login to sessions** (or the plug icon beside a login, or **Apply to sessions…** in the Saved logins list). Choose the login, then which sessions:

| Apply to | Sessions affected |
|---|---|
| All sessions | Every SSH session |
| Sessions that came from NetBox | Those the NetBox sync created |
| Sessions in a folder | That folder and the folders inside it (not look-alike names) |
| Sessions whose name, address or folder contains… | A text match, ignoring case |

A live summary shows what would happen before you press Apply, for example "33 sessions will change. 9 already use it. 2 use a different login and are kept. 1 serial console skipped."

- **Sessions that already have a different login are kept**, unless you tick *Replace a different saved login*.
- **Sessions that sign in with a key file** won't use the saved password, because the key takes precedence. A tickbox switches them to password sign-in by clearing the key path, and the dialog says how many are affected.
- **Serial consoles are skipped**, since a console cable has no login.
- **Choose "None"** to remove the saved login from the chosen sessions. They keep their username and simply ask for a password.
- **Undo.** Before each bulk change the app keeps a copy of your sessions. The dialog then offers **Undo the last bulk change**, which puts your whole session list back after a second confirming click, so anything you changed after that is undone too. Only one copy is kept.

**For devices synced from NetBox,** set the login in **NetBox settings → How it appears → Saved login** instead. When NetBox settings set a login (a saved login or a username), a sync sets it on every synced session each time, so a login applied by hand to those sessions is replaced at the next sync. When they set none, a login applied by hand to a synced session is kept. The dialog warns you when your choice includes NetBox sessions.

Two housekeeping rules keep things consistent: editing a login's **username** updates the username shown on every session using it, and **deleting** a login detaches the sessions that used it (they fall back to asking for a password) instead of leaving them pointing at nothing.

### How it is protected

- The master password is turned into a key with **Argon2id** (64 MiB of memory, 3 passes), which makes guessing slow.
- The contents are encrypted with **XChaCha20-Poly1305**. A random data key does the encrypting, and the master key only protects that data key. Changing your password also makes a new data key, so the old password and an old copy of the file (a backup, a synced folder's history) cannot open anything saved afterwards.
- **Everything** is encrypted, including names and the NetBox address. Any edit to the file, however small, is detected and the vault refuses to open.
- Saves are crash-safe (write, then rename) and keep one backup copy.
- The cryptography comes from the audited RustCrypto libraries. Nothing is home-made.
- **Auto-lock:** after the idle time you choose (15 minutes by default; **Never** keeps it unlocked until you lock it or quit, so you unlock it once per run), the vault locks and its secrets are wiped from memory. Open connections keep working. Clicking or typing in the app counts as activity (checked every 30 seconds), and so does every use of a saved login (a connection with one (also one the AI opens with your approval, or a web user opens), a `{{password}}` auto-login rule, a remote server's sign-in), so a vault kept busy that way does not lock.
- The app's window never receives passwords, except briefly while you type one in a dialog or copy one. Secrets are looked up inside the app when you connect.
- No AI tool or `sshctl` command can read the vault.

### Things to know

- **A forgotten master password cannot be recovered.** Use **Vault → Back up vault** to keep an (encrypted) copy elsewhere.
- **Windows Hello and Touch ID** (desktop only). **Vault → Unlock with Windows Hello** (Touch ID on a Mac) seals the vault's key a second time under a key the operating system hands back only after your fingerprint, face or PIN: on Windows the TPM's Hello key signs a fixed challenge and the signature becomes the key, so nothing secret is stored; on a Mac a random key sits in the Keychain behind Touch ID, which needs the signed release. You are asked twice when you turn it on, once to set it up and once to prove it works. Anyone who can pass the prompt on that computer can open the vault, so it is a convenience, not extra protection. The unlock window then has a **Use Windows Hello** button. Changing the master password turns it off (the vault gets a new key), so turn it on again afterwards; **Turn off** removes it. If it stops working (new fingerprint set, Windows reset), unlock with the password and turn it on again.
- Malware running as you while the vault is unlocked could read it. The vault protects against a stolen disk or another user, not against that.
- The vault does not lock when the computer sleeps, only when idle. Time asleep counts as idle, so after a long sleep it locks within a few seconds of waking.

---

## NetBox sync

Reads your devices from [NetBox](https://netboxlabs.com/oss/netbox/) and turns them into saved sessions in the sidebar, so you don't type in each device by hand. Open **Vault → NetBox settings** (or **File → Sync with NetBox**). The window has five tabs:

| Tab | What it's for |
|---|---|
| **Connection** | NetBox's address and an API token, stored encrypted in the vault. **Test connection** reports NetBox's version, which proves both work. |
| **What to sync** | Which devices to bring in. |
| **How it appears** | Folder, name, port, login and pager for the sessions it creates. |
| **Overrides** | Exceptions: change a session's folder, name, address, login or pager for the devices that match a condition. |
| **Sync** | Fetch from NetBox, see a preview, and apply it. |

**Sharing the setup.** **Export settings...** on the Connection tab writes NetBox's address and your sync rules to a file that someone else can load with **Import settings...**. The API token, saved logins and private key path are left out. Usernames, filters and overrides are in the file as typed. Importing replaces your sync rules (your saved login, key and login overrides stay). If you already have a token saved, your NetBox address is kept too, so the token is never sent to an address from a file. Desktop window only.

### What to sync

Two layers, used together:

1. **NetBox query.** Filters NetBox applies itself before sending anything, written as API parameters, for example `status=active&site_group=hospitals`. It's the fastest way to narrow a large inventory, since only matching devices are downloaded. The default is `status=active`.
2. **Conditions.** After the download, keep only devices where **all** of your conditions are true. Each condition is a field, an operator, and a value:
   - **Fields:** device name, role, device type, manufacturer, platform, status, site, site group, region, tenant, location, rack, primary IP, tag, kind, each also available by slug where NetBox has one.
   - **Operators:** is, is not, is one of, is not one of, contains, does not contain, starts with, ends with, matches regex, does not match regex, is set, is empty. Comparisons ignore case. "Is one of" takes a comma-separated list. A tag condition looks at all of a device's tags, by name or slug.

**Virtual machines** can be included, with their own query. It's separate because NetBox rejects filters a type doesn't have.

### How it appears

| Setting | Meaning |
|---|---|
| **Folder** | A template such as `NetBox/{region}/{site}/{role}`. A `/` starts a new level, which the sidebar shows as nested folders. A level that comes out empty is dropped, and a `/` inside a NetBox value is not treated as a level. |
| **Session name** | A template, default `{device_name}`. |
| **Port, Username, Private key** | Applied to every synced session. |
| **Saved login** | A vault login, used for every synced session unless an override says otherwise. |
| **Pager** | Detect from the device's platform (Cisco, Aruba/HP, Juniper, Huawei), do not manage, or force one preset. A fallback applies when the platform is unknown. |
| **No primary IP** | By default a device with no primary IP is skipped, with the reason shown. A checkbox makes the sync connect using the device's name instead. |

Templates can use `{device_name}`, `{role}`, `{site}`, `{site_group}`, `{region}`, `{tenant}`, `{device_type}`, `{manufacturer}`, `{platform}`, `{location}`, `{rack}`, `{status}`, `{ip}`, `{serial}`, `{tags}`, the `_slug` variants, and `{cf_name}` for a custom field. An unknown placeholder comes out empty.

### Overrides

Each override sets one thing (**Folder, Name, Address, Port, Username, Saved login, or Pager**) to a value, when all of its conditions are true. Overrides run in order after the settings on the previous tab, and the last matching one wins. For example: set the Folder to `Stores/{site}` when the Site group is one of `stores`.

There are two ways to change a name, and they're easy to mix up:

- **Name (set to text)** replaces the name with a template. Use `{placeholders}` such as `{device_name} lab`. Typed with no placeholder and no conditions, it gives **every** device exactly that text, which the editor warns about.
- **Name (remove matching text)** keeps the name and deletes whatever a regular expression matches from it (matching ignores case). An invalid pattern changes nothing and is flagged in the editor, and a pattern that would leave an empty name keeps the name.

Switching an override between those two keeps what you typed.

Example: NetBox names the members of a switch stack `SW-A (1)`, `SW-A (2)` and so on. To drop that suffix, add an override with **Name (remove matching text)** and the value `\s*\(\d+\)$`, and leave its conditions empty so it applies to every device. It reads: optional spaces, then `(`, digits, `)`, at the end of the name. Only the stack member that has a primary IP address becomes a session, so you get one session per stack. (If you also turn on "connect using its name when there is no IP", the other members come back with the same name.)

### Sync

1. **Fetch from NetBox.** The app reads devices (and sites, for region and site group) and keeps the result in memory.
2. **Preview.** Counts of sessions **to add**, **to update**, **unchanged**, **no longer matching**, **skipped**, and **filtered out**, with the first entries of each list. Editing any rule updates the preview straight away without asking NetBox again.
3. **Apply changes.** Adds the new sessions and updates changed ones. Sessions that no longer match are only removed if you tick **Also remove the N sessions that no longer match**, which is off by default.

Two safety nets:

- **Duplicate-name check.** If several sessions in the same folder would get the same name, the preview shows an amber warning naming the culprit, such as "142 are all named `\s*\(\d+\)$`", and **Apply changes** stays disabled until you tick "These names are right. Apply anyway". That's almost always a wrong name rule, so look at the Overrides tab first.
- **Undo.** Before every apply, the app keeps a copy of your sessions as they were. **Undo the last sync** appears on the Sync tab and puts your session list back exactly as it was, after a second confirming click. It replaces the whole list, so anything you changed after that sync is undone too. The copy is kept in the app's browser storage and survives a restart, but only one is kept.

If a sync does produce wrong names and there's no undo copy, nothing is lost: names are recomputed from NetBox, so fix the rule and sync again. The preview lists every session under **To update** with its old and new value.

### Sessions you moved out of the NetBox tree

The sessions a sync adds go in the **NetBox tree** (the folders from the Folder template). You can move any of them into your own folders by dragging, or with **Move to...**. Moving one marks it as moved, and these options on the **Sync** tab decide what the sync does about it:

| Option | Default | What it does |
|---|---|---|
| **Keep the NetBox tree updated and add missing devices** | On | Updates the sessions in the tree, adds devices NetBox has that the tree does not, and offers to remove the ones that are gone. A device you moved counts as missing from the tree, so a copy is added there. |
| **Also keep the devices I moved out of the tree updated, where I put them** | Off | A moved session keeps being updated from NetBox (name, address, port, login, pager), but its folder is never changed. |
| **When both are on, also keep a copy of a moved device in the NetBox tree** | On | With the second option on, this decides whether the device also gets a copy in the tree. On: it shows twice (your folder and the tree), both kept up to date. Off: it shows once, in your folder. |

What that gives:

| Tree | Moved | Copy | A device you moved |
|---|---|---|---|
| on | off | | Left as it is. A fresh copy is added to the tree, once. |
| on | on | on | Updated where it is, and the tree has its own copy. |
| on | on | off | Updated where it is. Not added to the tree. |
| off | on | | Updated where it is. The tree is not touched and gets no new devices. |
| off | off | | The sync does nothing. |

The preview shows how many moved sessions are left as they are, and marks the moved ones in the lists. If you want a moved session back in the tree, right-click it and choose **Return to the NetBox tree**. A session you made yourself is never touched, whatever the options.

Rules for what a sync may touch:

- **It only changes sessions it created.** They're recognized by their NetBox ID and shown with a small **NetBox** tag in the sidebar. Sessions you made yourself are never changed or removed.
- **Updates change only the fields a sync owns:** folder, name, address, port, username, key, saved login, pager and console server port (removed from a device's session if set by hand). Anything else on a session is left alone. Editing a synced session by hand works, but the next sync replaces those fields (except the folder of one you moved), so change the rules instead.
- **Syncing twice changes nothing** the second time.
- **It only reads from NetBox.** A read-only token is enough.

Warnings in the preview: sessions that have no login (no saved login and no username), and a very large number of sessions to add.

### Good to know

- **Large inventories.** The app was checked against a NetBox of about 1,400 devices: a fetch took 7 seconds and the comparison under 100 ms. It stops at 25,000 items per request, and the sidebar shows the first 300 sessions in any one folder (search finds the rest), so narrow the query rather than syncing everything.
- **Half the inventory may lack an IP.** In the NetBox it was checked against, about half the devices had no primary IP, so expect a large "skipped" count unless you use the name-as-address option.
- **Offline use.** Nothing contacts NetBox until you press Fetch or Test. Sessions already synced keep working when NetBox isn't reachable, and the vault itself needs no network.
- **Certificates.** The client uses your operating system's certificate store, so a NetBox signed by an internal CA works once your computer trusts that CA.
- **Token styles.** Older NetBox tokens (`Token …`) and the newer `nbt_…` tokens (`Bearer …`) are both supported, chosen from the token's prefix.
- **Paging.** Offset and cursor paging both work, because the app simply follows NetBox's "next" link, always back to the address you configured.
- **Not included yet:** automatic periodic sync, and a command-line way to run a sync.

## Plugins

A plugin is a small Python program that **builds a set of commands** for a session. It can use data the app fetches for it (from NetBox today), settings of its own, and the arguments you type. What it returns lands in a box where you review and edit it; nothing reaches a device until you press the button. Plugins are not tied to NetBox or to any one task: a plugin with no data requests is just a script that gets the session and your arguments.

### Using one

**View → Plugins...** Pick a plugin, fill in its arguments, and choose *The active session* or *All open sessions*. For all sessions the plugin runs once per session, so every device gets its own result (for example the settings of its own site). The review box has one editable section per session with a checkbox; **Paste into the checked sessions** sends each section to its session (optionally one line at a time with a delay). A session where the plugin failed shows the reason instead.

The AI can use them too: `app_control` actions `plugin_list` and `plugin_run {plugin, session?, args?}` run a plugin and return the commands **to the AI** (not to your screen). The AI reads them, then uses `propose_commands` to open the review box for you. `plugin_run` runs a plugin that is already in the plugins folder (one you put there, approved, or brought in with **Sync shared plugins**), so it needs no extra approval.

### Where plugins are

`%APPDATA%\dev.smartsshconsole.poc\plugins\<name>\` (the app creates the folder but ships no plugins: the examples `dns`, `example`, `site_baseline` and `snmp` are in the repo's `plugins/` folder, so copy the ones you want here, or use **View → Sync shared plugins** to download the shared ones). A sync updates only plugins an earlier sync brought; once you save one of those through the app (or Claude does, with your approval), it is yours and later syncs leave it alone. A shared plugin you delete comes back at the next sync, unless you have made your own with that name. Each plugin is a folder:

| File | |
|---|---|
| `plugin.json` | The manifest (below). |
| `main.py` | The script (any `.py` name, set by `"script"`). Python must be installed and on the `PATH`. |
| `config.json` | Optional settings of the plugin's own, given to it as `config`. |
| other `.py`, `.json`, `.md`, `.txt`, `.csv` | Optional helpers. |

### `plugin.json`

```json
{
  "title": "Site baseline: DNS, syslog, SNMP",
  "description": "Shown in the Plugins window and to the AI.",
  "script": "main.py",
  "args": {"sections": "Which parts: dns, syslog, snmp"},
  "data": [ ...requests, see below... ]
}
```

`inputs` is the form shown before the plugin runs (next section); the older `args` (name → help text) still works and gives one text box each. `script` defaults to `main.py`. `data` is optional.

### What the script gets and returns

The app runs `python script` and sends one JSON object on **stdin**:

```json
{"args": {"sections": "dns"},
 "session": {"name": "sw1", "host": "10.1.1.1"},
 "config": { ...the plugin's config.json... },
 "data": { ...the answers to the "data" requests, by name... }}
```

It prints one JSON object on **stdout**: `{"commands": ["conf t", "..."], "notes": "shown above the box"}`, or `{"error": "why"}` to say it cannot (the reason is shown). `commands` may also be one text with line breaks. A non-zero exit, no JSON, or more than 30 seconds is an error (the 30 seconds also count while a process the script started keeps its output open). The plugin's environment does not contain the app's tokens.

Everything else is up to you. The script can read files, call other APIs, compute; it is ordinary Python. The simplest plugin:

```python
import json, sys
req = json.load(sys.stdin)
print(json.dumps({"commands": [f"show interfaces {req['args']['interface']} status"]}))
```

### Data requests: getting data from NetBox without handling the token

Each entry of `"data"` is asked **by the app**, in the order written, **before** the script starts; the answers arrive as `data.<name>`. The script never sees the NetBox address or token, and a request can only read: GET, under `/api/` of your configured NetBox, with every value encoded, paged and limited to 25,000 items. NetBox must be set up (Vault → NetBox settings) and the vault unlocked, or the plugin reports that it needs it. A plugin without `data` does not need NetBox at all.

A request has a `name` (letters, digits, `_`; not `session`, `args`, `answers`, `config`, `data`, `netbox`), a `source` (`"netbox"` or `"vault"`, below; the field is there so other sources can be added), and, for NetBox, either:

- **`path` and `query`**: any NetBox list or detail endpoint. A list comes back as a list, a detail path (`/api/dcim/sites/7/`) as one object. In `query`, a list repeats the parameter (`"platform": ["ios", "iosxe", "nxos"]` → `platform=ios&platform=iosxe&platform=nxos`); use NetBox's own filter names (`tag`, `has_primary_ip`, `cf_<name>`, `name__ic`, ...). `limit`, `offset`, `fields`, `brief` are set by the app.
- **`"lookup": "device"` and `by`**: finds one device by IP address or name. `by` is a list tried in order, for example `["{session.host}", "{session.name}"]`; entries that are empty for this session (a serial console has no host) are skipped.

…and optionally **`fields`**, to trim each result to what you need: `["name", "primary_ip4.address", "platform.slug", "custom_fields.dns", "custom_fields.*"]`. A dotted path keeps the same nesting; `custom_fields.*` keeps all of them; a field the object does not have comes back as `null`. Trimming matters when you fetch many objects.

**Placeholders.** Any text in a request may contain `{...}`, filled in from `{args.x}` (what you typed), `{session.name}` / `{session.host}`, `{config.x}`, and **earlier requests** by name (`{device.site.id}`). A placeholder with no value, or an empty one, stops the plugin with a clear message instead of sending an empty filter that would match everything.

Examples:

```json
"data": [
  {"name": "scan_ips", "source": "netbox", "path": "/api/ipam/ip-addresses/",
   "query": {"tag": "scan"}, "fields": ["address", "dns_name"]},

  {"name": "switches", "source": "netbox", "path": "/api/dcim/devices/",
   "query": {"platform": ["ios", "iosxe", "nxos"], "has_primary_ip": "true"},
   "fields": ["name", "primary_ip4.address", "platform.slug"]},

  {"name": "device", "source": "netbox", "lookup": "device", "by": ["{session.host}", "{session.name}"],
   "fields": ["name", "platform.slug", "site.id"]},
  {"name": "site", "source": "netbox", "path": "/api/dcim/sites/{device.site.id}/",
   "fields": ["name", "custom_fields.*"]}
]
```

The last two are what `site_baseline` does: find the device, find its site, hand the site's custom fields to Python, which formats DNS, syslog and SNMP lines per platform. The formatting is in the script (so it can differ by platform), the fetching in the manifest (so the script needs no NetBox code).

### Asking you for information

A plugin can put up a form to get what it needs from you: SNMP strings, ACL entries, a choice, anything. Two ways, which can be combined:

**1. Before it runs: `inputs` in `plugin.json`.** The Plugins window shows one form for the plugin and runs it with the answers in `args`:

```json
"inputs": [
  {"name": "sections", "label": "Parts to build", "type": "text", "default": "acl,location,groups,users", "help": "Any of ..."},
  {"name": "extra_acl", "label": "Extra ACL entries", "type": "textarea", "rows": 4, "help": "One per line."},
  {"name": "site", "label": "Site", "type": "select", "options": ["East", "West"], "required": true},
  {"name": "dry", "label": "Only show, do not change", "type": "checkbox", "default": true}
]
```

Field types: `text`, `password`, `textarea`, `number`, `select` (with `options`), `checkbox`. Optional keys: `label`, `help`, `placeholder`, `default`, `required`, `rows`. Any text field with `"secret": true`, and every `password` field, is masked.

**2. In the middle of a run: `ask`.** When the plugin cannot go on without an answer (for example only if the device is an NX-OS), it prints a form instead of commands and exits:

```python
if "v2c_ro" not in req["answers"]:
    print(json.dumps({"ask": {"title": "Community strings", "intro": "Shown above the form.",
                              "fields": [{"name": "v2c_ro", "label": "Read-only community", "type": "password"}]}}))
    sys.exit(0)
```

The window shows the form and runs the plugin **again**, now with what you typed in `req["answers"]` (the plugin starts from scratch each time, so keep it deterministic). It can ask again, up to 8 times. When you run a plugin for all open sessions, what you typed is reused for the next sessions. Cancelling stops the run.

**What you type in a masked field never reaches the plugin or the AI.** The app keeps it in memory (for at most 2 hours) and the plugin gets a placeholder such as `{{secret:ask/3f2a…#v2c_ro}}` in `args` or `answers`, to copy into a command, exactly like Vault secrets: the app fills in the real text when the review box opens. A plugin can only emit placeholders for things you really typed, and `{answers.x}` / `{args.x}` can be used in data requests too. An **empty** masked field counts as an answer (the plugin sees an empty string), so it is not asked again.

If the **AI** runs a plugin that asks, the form appears on **your** screen (one prompt at a time, like an approval), what you type in a masked field is not returned to the AI, and closing the form stops the run.

### Secrets: HashiCorp Vault and the local vault

Passwords (SNMPv3 keys, communities) must end up in commands, but **a plugin never receives them, and neither does the AI**. A plugin's `vault` data request returns the *structure* of a Vault secret in which every secret value is a placeholder like `{{secret:network/snmp#ios_snmp.users.0.auth_pass}}`; the plugin copies the placeholder into its commands. **The app fills in the real values before the review box opens**, so the box shows the complete commands (secrets included, in clear text) for you to check and edit before anything is sent. A placeholder that cannot be filled in stops everything: you never get a half-filled command.

```json
{"name": "snmp", "source": "vault", "path": "network/snmp",
 "plain":  ["*.acl.*", "*.users.*.username", "*.users.*.access"],
 "secret": ["*.users.*.auth_pass", "*.users.*.priv_pass"]}
```

- `path` is a KV version 2 secret under the KV mount you set (default `secret`). It may use `{placeholders}` like other requests. It must be under your **Allowed paths** (below), or the plugin stops without reading it: the arguments can come from the AI.
- `plain` lists fields the plugin may read as **real values** (names, protocols). `secret` lists fields it gets as **placeholders**. **Fields in neither list are not available at all** (a grab-bag secret holding other tokens stays out of reach). `*` matches one name or list position in the dotted path: `*.users.*.auth_pass` is `ios_snmp.users.0.auth_pass`, `nxos_snmp.users.3.auth_pass`, and so on. A field in both lists is a secret.
- The app checks what the plugin returns: it may only contain placeholders for fields its own manifest lists under `secret` (so a plugin Claude wrote cannot reach for another field). The approval prompt for a new plugin lists what it reads.
- A value containing a line break or other control character is refused: it could run extra commands on the device.

**Sign-in (Vault → HashiCorp Vault...).** Set the address, namespace, KV mount, OIDC mount and role (the address and mount start from `VAULT_ADDR` and `VAULT_MOUNT`), pick a browser, and press *Sign in*. The app runs `vault login -method=oidc -no-store` (the HashiCorp Vault CLI must be installed) and opens the sign-in link in a **private window** of Edge, Chrome or Firefox. The token is kept **in memory only**, for the lifetime Vault gives it but at most 8 hours, is sent only to the address you signed in to (a redirect to another address is refused, not followed), and is never shown to the window, the AI or a plugin. If you already signed in with `vault login -method=oidc` in a terminal, press *Use my vault CLI login* instead: the app asks the CLI for that token (`vault print token`), checks it, and keeps a copy in memory only. *Sign out* revokes it, and so does signing in again with a different token (after *Use my vault CLI login* that is the terminal's own token, so its `vault` login stops working too). **Allowed paths** (one per line, for example `network/snmp`) are the only paths the app will fill secrets from; only you can edit that list, the AI cannot.

**Offline copies (Vault → Offline copies of secrets...).** For when HashiCorp Vault cannot be reached, the local (encrypted) vault can hold copies of the same secrets at the same paths: type one in as a JSON object, or press *Copy the allowed paths from HashiCorp Vault* while the network is up. If you are not signed in, or HashiCorp Vault does not give the secret (unreachable, or it refuses or lacks the path), the app uses the local copy, and the review box says so (`the local copy, copied 2026-11-28 10:15`). A copy can be out of date if a password was rotated since: the date is the clue. A copy you typed in yourself is used for its path even while you are signed in. Helper programs in `providers/<name>/provider.json` in the settings folder, if you add any, are asked after HashiCorp Vault and before the local copy. The values are never displayed in the window; replace a copy by saving a new one at the same path. The app only ever **reads** HashiCorp Vault; it never writes to it.

**Helper programs (other secret stores).** To read secrets from somewhere else (a cloud secrets manager, a password manager), add a folder `providers/<name>/` in the settings folder with a `provider.json` such as `{"name": "aws", "command": ["python", "read.py"], "paths": ["team/*"]}`. For a secret that HashiCorp Vault does not give, the app runs `command` in that folder with `read <path>` added; it must print one JSON object (the secret's fields) and exit 0 within 20 seconds. `paths` (optional; a trailing `*` matches the rest) limits which paths it is asked for. Helpers are asked in folder-name order; the name is shown in the review box as where the value came from (letters, digits, `_` and `-`, and not `hashicorp`, `local` or `typed`), and a folder whose `provider.json` is broken is skipped. A helper runs with your permissions and environment whenever a secret is filled in, including for a plugin the AI runs, so add only programs you trust, and keep its credentials in its own login, not in `provider.json`.

**What the AI sees.** `plugin_run` returns commands with placeholders only. When the AI sends them with `propose_commands`, the app fills them in before showing you the box, and the AI is told only what you did. `ssh_send` and `ssh_send_commands` refuse commands containing placeholders. Values the app has filled in are also blanked out (`[secret]`) of what the AI reads from a session's screen or command output. **Not covered:** a device echoes what is typed, so a secret appears in the terminal window and in a **session log file** if logging is on for that session; the log is not scrubbed. To let the AI learn what fields a secret has (so it can write a plugin), it uses `vault_layout`, which asks you first and then shows only field names and types, never values, and only for your allowed paths.

Other secrets (an API key for another system) are not covered by `config.json`, which is plain text on disk: use a `vault` request for those too.

### Letting Claude write plugins

Ask the Claude in the app for a plugin ("make a plugin that sets NTP servers from the site's `ntp` field"). It reads the examples with `plugin_read`, then calls `plugin_save`. The app shows you **every file in full** and asks you to approve; replacing a plugin that exists is marked as a removal and keeps `.bak` copies, and `plugin_delete` also asks. Nothing is written before you approve; a file with invisible or text-direction (bidi) characters, which can make code read differently from how it runs, is refused (and control characters in the title or description), as are two file names that differ only in case, and a plugin name that differs from an existing one only in case. A plugin or file named after a Windows device (`con`, `nul.json`) is refused when it is saved, and is not copied by a sync. A plugin is Python that runs with your permissions, so **read the code before you approve it**. Claude can then test it with `plugin_run` and fix it with another `plugin_save` (which asks again). Plugins are not sandboxed: only keep plugins you trust.

### Good to know

- The script runs with the plugin folder as its working directory. Python is started as `python`, then `py`, then `python3` (the Windows Microsoft Store shortcut, which only says Python is not installed, counts as not found).
- The commands are only suggestions: the paste box and the AI review box are the decisions. The pager and `%` stop-on-error rules of `ssh_send_commands` apply when the AI sends them; pasting from the plugin box is a plain paste into the terminal.
- Syntax in the shipped example (`logging host ... transport udp port ...` for IOS, `logging server ... port ...` for NX-OS, `ip name-server`, `snmp-server location`) has not been tried on real devices; check it in the box, which is why it is a box.
- The commands only **add** lines. A plugin that should replace existing settings needs to emit the `no ...` lines itself.

---

## TFTP server

A small TFTP server is built in, so a switch or router can `copy` its config or a code image to or from this computer.

- **Off by default.** It never starts by itself, not even if it was on last time. Turn it on and off under **View → TFTP server...**, where you also pick the folder (default: a `tftp` folder in the settings folder) and the UDP port (default 69).
- **Connection log (off by default).** Tick **Log connections** in the TFTP window to keep `tftp-connections.log` in the settings folder (not the TFTP folder, so a device cannot read it): one line per request with the device's address, read or write, the file name, and whether it was done, failed or refused. It changes at once, even while the server is on. File contents are never logged.
- **One flat folder.** Files are served by plain name; names with a path (`../x`, `a/b`), a `:`, hidden characters (control, bidi, zero-width), a Windows device name (`COM1`, `con`, `nul.cfg`, which would open the device rather than a file), a trailing dot or space (Windows drops it, so `a.cfg.` would be `a.cfg`), or ending in `.part` (an upload still arriving) are refused. A file a device writes replaces one of the same name, up to 4 GiB, but only when the whole file has arrived: it is written to a temporary `name.<port>.part` file first, so an upload that fails or is cut off leaves the existing file alone. (If the app is stopped in the middle of an upload, a stray `.part` file can stay behind; delete it.)
- **Claude can see it, not change it.** `app_control tftp_status` (or `sshctl app tftp_status`) says whether it is on, the port, the folder, the files in it, and the address each open session should use to reach this computer. Claude then sends the device's own copy command with `ssh_send`, for example `copy running-config tftp://10.1.1.9/core-1.cfg` or `copy tftp://10.1.1.9/image.bin flash:`, under your normal policy. If it is off, Claude says so and asks you. It cannot be turned on from the web interface either.
- **No login, so it checks who is asking.** TFTP has no login, so while it is on only these source addresses are served: this computer, the **devices of your open sessions** (the address each session connects to; a host name is looked up), and any addresses or ranges you list under **Also allow these addresses** (for example `10.1.2.0/24, 10.5.0.9`; `0.0.0.0/0` allows every address). Anyone else gets a TFTP "Access violation" error and nothing is read or written. A device that sends TFTP from a different address than you SSH to (a loopback or source interface) must be listed. An allowed device can still read and replace the files in the folder, so turn it off when you are done, and allow UDP on the port in the firewall only where needed.

## Neighbor discovery (CDP / LLDP)

Plug this computer into a switch port, and the app tells you which switch and port that is. **View → Neighbor discovery...**, pick the network adapter that is plugged in, and **Start listening**. When the switch announces itself you get:

| Column | What it is |
|---|---|
| **Switch** | Its name (hover for the platform, for example `cisco C9300-24P`) |
| **IP** | Its management address (CDP's management address if it sends one, otherwise the sending interface's) |
| **Port** | The port you are plugged into, for example `GigabitEthernet1/0/24` |
| **Software version** | The short version (`17.9.4`); hover for the full text the switch sent |
| **Seen** | CDP or LLDP, and how long ago |

- **It only listens.** Nothing is sent, so it cannot disturb the switch. CDP and LLDP are sent every 30 to 60 seconds, so the first answer can take about a minute. A switch that stops announcing drops off the list after the hold time it advertised (at least a minute).
- **Only the directly connected switch is heard.** Both protocols are link-local: a switch further along is never seen, and a switch with CDP and LLDP both off says nothing.
- **It needs a packet-capture library, loaded only when you start listening.** Windows: install [Npcap](https://npcap.com) (the default options are fine). Linux: install libpcap (`sudo apt install libpcap0.8`) and run the app as root, or give it the right with `sudo setcap cap_net_raw,cap_net_admin=eip <program>`. macOS: libpcap is included; run as root or make `/dev/bpf*` readable. Without it the window says what to install, and the rest of the app is unaffected.
- **Desktop only.** It is closed to the web interface, because it listens on the computer the app runs on. Closing the window does not stop listening; use **Stop listening**.
- Not built: showing the result to Claude, VLAN and PoE details, and filling a new saved session from a neighbor.

## Web interface

The app can also be used from a browser: the same window, with the same open sessions, for the people you choose. **It is off until you turn it on**, and only the desktop app can turn it on, off, or change who may connect.

### Turning it on

**File → Web interface...** (desktop window only):

- **Listen on** and **Port**: `127.0.0.1` means only this computer; `0.0.0.0` means every network interface. The default port is 8443.
- **Who may connect**: either **only the addresses you list** (addresses like `10.1.2.3` or ranges like `10.20.0.0/16`, one per line; this computer is always allowed) or **every address that can reach it**. Listening beyond this computer with neither a list nor "every address" is refused: you have to say which.
- **The first admin**: the first time, you choose an admin user name and password (at least 10 characters). That person adds everyone else.
- Press **Apply**. Open `https://<this computer>:8443/` in a browser. A turned-on interface starts again when the app starts.

The connection is **HTTPS only**. The app makes a self-signed certificate the first time (`web-cert.pem` and `web-key.pem` in the settings folder; delete both to make a new one). Browsers warn about it once; the settings window shows the certificate's SHA-256 fingerprint so you can check the warning against it. If you have a certificate of your own, replace those two files.

### Users and roles

Users are kept in `web.json` in the settings folder, with **passwords only as argon2id hashes**. **File → Web interface... → Users and log...** (and **File → Web users...** for admins in the browser) adds, disables, deletes and changes users, resets passwords (that user is signed out at once) and shows the sign-in and action log. There is always at least one enabled admin: the last one cannot be deleted, disabled or demoted.

| | viewer | operator | admin |
|---|---|---|---|
| Watch the open sessions and the saved session list | yes | yes | yes |
| Type in sessions, paste, rename or close them | | yes | yes |
| Open a session | | **only sessions an admin saved** | any |
| Run plugins, read their files, and fill in their forms | | yes | yes |
| Add, edit or delete saved sessions; settings; logging | | | yes |
| Vault, saved logins, NetBox, HashiCorp Vault, plugin code (including syncing the shared plugins) | | | yes |
| Change the policy; AI approval prompts | | | yes |
| See the policy and try commands against it | yes | yes | yes |
| The terminal panel (a shell on this computer, Claude's terminal) | | | yes, opened by hand |
| Web users | | | yes |

The saved session list a viewer watches is the whole of `config.json` (every session's fields, including auto-login rules, and the settings). An operator also sees the saved logins' names, usernames and notes (never a password), to connect with them.

Never available in the browser, whatever the role: **Exit**, **Import/Export sessions**, **Back up vault**, choosing or opening Claude's instructions file (they open dialogs or editors on this computer), and the web interface's own settings. A command added to the app later is closed to the web until it is given a role.

### What is shared

- **The same sessions.** The browser shows the sessions open in the desktop window, and the desktop window shows the ones people open from a browser. A session joined from another window starts from the screen as it is now and then follows it live. Everyone who can type types into the same session, like sharing a screen; the web opens no terminal for you at start.
- **Shared terminals.** Admins (and the desktop window) see the same local terminals too: a PowerShell, shell or Claude terminal that one window starts appears in the others, which start from its screen as it is now and then follow it live. Everyone who can type types into the same terminal, and closing a terminal with its **x** closes it for everyone. A terminal started by another person is labelled with their name, such as `Claude (alice)`, or `desktop` for one started in the desktop window. The terminals you had open last time, which come back at start-up, are only your own.
- **A joined tab keeps the session's size.** Only the window that opened a session resizes it, so a second window does not disturb the first (a very large session scrolls in a smaller window).
- **Saved sessions and settings are shared too.** Windows reload when one saves. A save made from an out-of-date copy is refused (and reloaded), not merged, so two people cannot silently overwrite each other.
- **Connections use this computer's vault.** A saved session that uses a saved login connects with it without anyone seeing the password. The vault must be unlocked here. The **HashiCorp Vault** sign-in is also this app's: operators and admins who run a plugin use it.

### Who sees which sessions and terminals

By default (**shared**) everyone sees the same open sessions and terminals, as described above. Under **File → Web interface...** you can choose instead that each person sees only their own. A session or terminal belongs to whoever opened it; the desktop window counts as one person.

| Setting | What each person sees |
|---|---|
| **Everyone sees the same sessions and terminals** (default) | All sessions and terminals. |
| **Each web user sees only their own; this window sees all** | A web user sees only what they opened (admins too). The desktop window sees everything. |
| **Each web user sees only their own; admins and this window see all** | A web user sees only what they opened, except admins, who see everything. The desktop window sees everything. |
| **Everyone, this window included, sees only their own** | The strictest: the desktop window sees only what it opened, and cannot see what web users opened. |

- **It changes at once.** Pick a setting and it applies without restarting the web interface; nobody is signed out. Switching back to shared shows everything again, because nothing is deleted. Only the desktop window (or `smart-ssh-console web visibility MODE` with the app stopped: `shared`, `own-desktop`, `own-admins` or `own-strict`) can change it, never the web.
- **What "not yours" means.** Another person's session or terminal is left out of your lists, its screen is not sent to you, and a command that names it (typing, resizing, renaming, closing, logging) is refused as if it were not there.
- **Claude follows it.** A terminal a web user starts gets an AI token of its own, tied to that user, and it stops working when the terminal closes. The Claude in that terminal can list, read and type into only the sessions that person may see, and the box that asks you to approve its commands goes only to the people who may see its sessions. The desktop window's terminals use the app's own token, which is the desktop window's view.
- **Limits.** Sessions that were open before you switched are owned by whoever opened them (sessions opened in the desktop window belong to the desktop). The window you use as the desktop sees what its own setting allows, so in the strictest setting it cannot see or close a web user's session. The saved sessions list, the vault, plugins and settings are not per person: they stay shared (see below). Terminals are admin-only in the web, so a viewer or operator never sees any.

### Security notes

- **Do not put it on the open internet.** Listen on `127.0.0.1` unless others need it, list the addresses that may connect, and keep a firewall in front of the port. To report a security problem privately, see [SECURITY.md](SECURITY.md).
- Sign-in: five wrong passwords lock an address out for 30 seconds, doubling up to 15 minutes; many addresses guessing one user name lock that name out too. A wrong user name takes as long as a wrong password. Sessions are cookies that JavaScript cannot read, are only sent over HTTPS and only to this site, end after 2 idle hours or 12 hours, and end at once when the user is disabled, deleted, given a new password or given a different role (they sign in again to get the new one). A user who is disabled, deleted or loses admin also has the terminals they started ended.
- Every state-changing request needs a header a page on another site cannot add, and the live connection checks where it was opened from.
- **Nothing is masked in the web interface.** An operator or admin who runs the SNMP plugin sees the passwords it fills in, exactly as you do; a viewer cannot run plugins. An operator can also have the app fill in any `{{secret:...}}` placeholder under the allowed Vault paths. Give operator only to people you would trust with those.
- The log (`web-audit.log`, next to `web.json`) records sign-ins, refusals and which commands were used and by whom, not what was typed into sessions.
- **Connection log (off by default).** Tick **Log connections** in the web interface window to also keep `web-connections.log` in the settings folder: one line per page load, sign-in, sign-out, live-connection and refused address, with the client's address, the path (never the rest of the web address) and the answer. It does not log every command or file the page loads. It changes at once and the choice is saved in `web.json`. When the file passes about 1 MB it moves to `web-connections.1.log` and a new one starts.
- **Not covered:** what people type in a shared session is visible to everyone watching it and appears in a session log if logging is on; there is no per-user view. There are no two-factor codes or single sign-on yet, only local users.

---

## Remote servers

The desktop app can show another computer's sessions in a window of its own, instead of a browser: that computer runs this app with its **Web interface** turned on (see above), and you open it from **File → Remote servers...**.

**Adding a server.** Press *Add a server...* and enter a name, the address and port (8443 by default), and your user name and password there. Your password is saved **in this app's vault** (as a saved login called "Remote: name"), never in the settings file, so the vault must be unlocked. Then press **Check certificate**: the app connects, shows the certificate the server presents (its SHA-256 fingerprint) and sends nothing else. Compare it with the fingerprint shown in that server's own **File → Web interface** window, tick the box when they are the same, and save. The fingerprint is then **pinned** to that server.

**Opening it.** *Open* signs in and opens a window with the normal UI showing that computer's open sessions, with exactly the menus and rights your role there gives you (viewer, operator or admin). Closing the window disconnects; the server's sessions keep running. If the connection drops, the window says so, reconnects by itself, and shows the sessions again. If the server's session ends, the app signs in again for you; if the server turns the saved password down (it was changed, or the user disabled), it does not try it again and the window stops reconnecting and says why, so close the window, fix the password with *Edit* and open the server again. A remote window can reach only its own server, never this computer's sessions, terminals, vault or settings.

**Pinned means pinned.** A server that presents any other certificate (it was replaced, or someone is in the middle) is refused before your password is sent, with a message telling you to check the fingerprint again; to accept a replaced certificate on purpose, edit the server and press *Check certificate* again. **Ignoring the check.** The refusal dialog also offers *Connect anyway (this time)*, and the server's edit window has *Ignore certificate...* to skip the check for that server for good. Both show a warning first. With the check skipped, a man-in-the-middle would go unnoticed and would get your password, so use it only on a network you trust.

**Good to know.** A remote window uses the **remote** computer's saved sessions, settings, vault, plugins and HashiCorp Vault sign-in; what runs, runs there. Its terminal panel (admins only) is a shell on that computer. Settings that are about the window itself (size, theme of the page) stay local. Turning the web interface on, off, or changing who may connect is only possible at that computer's own desktop app. A computer with no screen can be set up from the command line: see [Headless server mode](#headless-server-mode).

---

## Headless server mode

For a computer nobody sits at (a server in a rack): run the app with **no window**, serving the web interface, and set it up from the command line.

```
smart-ssh-console --headless                 run without a window (the web interface must already be turned on)
smart-ssh-console web <command>              set the web interface up without the desktop app
smart-ssh-console --help                     the list of commands
```

### Setting it up

1. **Make the first admin** (the password is asked for twice, hidden; or send it on standard input, or put it in the `SSH_CLAUDE_PASSWORD` variable; it is never an argument, so it does not show in the process list):
   `smart-ssh-console web add-user alice --role admin`
2. **Turn the web interface on**, and say who may connect:
   `smart-ssh-console web enable --bind 0.0.0.0 --port 8443 --allow 10.20.0.0/16 --allow 10.1.2.3`
   Use `--open` to let every address connect, or leave `--bind` alone for this computer only. Listening beyond this computer without `--allow` or `--open` is refused.
3. **Note the certificate fingerprint**: `smart-ssh-console web fingerprint`. You compare it when you first connect (a browser's warning, or **Check certificate** in the desktop app's Remote servers window).
4. **Start it**: `smart-ssh-console --headless`. It prints the address and the fingerprint and runs until Ctrl+C or a termination signal (SIGTERM), which stops it cleanly.

Other commands: `web visibility shared|own-desktop|own-admins|own-strict` (who sees which sessions and terminals), `web status`, `web users`, `web add-user NAME --role ...`, `web set-password NAME`, `web set-role NAME ROLE`, `web disable-user NAME`, `web enable-user NAME`, `web delete-user NAME`, `web disable`. The last enabled admin cannot be removed, demoted or disabled, as everywhere else.

**A running server is not edited under its feet.** A running copy of the app holds a lock on its settings folder. While it runs, `web ...` commands that change anything (users, enable, disable, fingerprint) refuse to run, because the running copy would overwrite the change; `web status` and `web users` still work. Stop the server first, or manage users from a signed-in admin's **File → Web users...**. Two copies cannot run headless on the same settings folder either.

### Once it is running

- **Unlock the vault.** The server's local vault is locked at start. An admin unlocks it from a browser or from the desktop app's **Remote servers** window (**Vault → Unlock vault**), typing the master password over the HTTPS connection. Saved logins, plugins' Vault secrets and the HashiCorp Vault sign-in all live on the server, so everything runs from there.
- **Use it** from a browser (`https://server:8443/`) or from the desktop app (**File → Remote servers...**): the same sessions, the same roles.
- **Where things are kept:** the settings folder is the usual one for the account that runs it (`~/.config/dev.smartsshconsole.poc` on Linux), or the folder named in the `SSH_CLAUDE_CONFIG_DIR` variable, which both `smart-ssh-console web ...` and `--headless` honour.

### Running it as a service (Linux)

The app is built on the system's web-view toolkit, so even without a window it needs the toolkit's libraries installed, and on a machine with no display (the usual server) a **virtual display**. The simplest way is `xvfb-run`:

```ini
# /etc/systemd/system/smart-ssh-console.service
[Unit]
Description=Smart SSH Console
After=network-online.target

[Service]
User=sshconsole
Environment=SSH_CLAUDE_CONFIG_DIR=/var/lib/smart-ssh-console
ExecStart=/usr/bin/xvfb-run -a /opt/smart-ssh-console/smart-ssh-console --headless
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Install the web-view packages your distribution needs for Tauri apps (for Debian and Ubuntu: `libwebkit2gtk-4.1-0`) and `xvfb`. Run the `web ...` setup commands as the same user and with the same `SSH_CLAUDE_CONFIG_DIR`. On Windows, `smart-ssh-console.exe --headless` runs with no window and needs no extra display, and its command-line output appears in the console it was started from.

**Not covered:** this is the full app running without its window, not a separate small server, so it still carries the desktop toolkit's libraries. There is no way yet to unlock the vault or sign in to HashiCorp Vault at start without a person (both are done from a browser by an admin), and no log rotation for what the server prints.

---

## Keyboard shortcuts

| Keys | Action |
|---|---|
| **Ctrl+Shift+N** | New session |
| **Ctrl+Shift+K** | Quick connect (connect now, optionally saving the session) |
| **Ctrl+Shift+B** | Hide or show the sessions panel |
| **Ctrl+\`** | Hide or show the terminal panel |
| **Ctrl+Shift+\`** | New terminal |
| **Ctrl+Shift+T** | Reopen the terminal you closed |
| **Ctrl+Shift+F** | Search the scrollback of the terminal you are in (Enter next, Shift+Enter previous, Esc closes) |
| **Ctrl+PageUp / PageDown** | Previous or next SSH tab |
| **Ctrl+C** | Copy, when text is selected in a terminal (otherwise it is sent to the program, as usual) |
| **Ctrl+Shift+C** | Always copy |
| **Esc** | Close a dialog |
| **Enter** | Confirm a dialog (not on a destructive confirmation) |

These use Ctrl on every system, including macOS. They are available everywhere in the app, including inside terminals, so those key combinations are never sent to a program.

---

## Where things are stored

**Settings and sessions**

| Item | Location |
|---|---|
| `config.json` (sessions and settings, **no vault secrets**; a password typed into an auto-login rule is kept as typed) | Windows: `%APPDATA%\dev.smartsshconsole.poc\` · macOS: `~/Library/Application Support/dev.smartsshconsole.poc/` · Linux: `~/.config/dev.smartsshconsole.poc/` |
| `vault.json` (encrypted) | The same folder |
| `known_hosts.json` | The same folder: the SSH host key fingerprint of each device you have connected to |
| `tftp-connections.log`, `web-connections.log` | The same folder, only if you tick **Log connections** in that window (off by default): who connected to the TFTP server or the web interface, and what they asked for |
| `config.bak`, `vault.bak` | The same folder: the previous version, kept after each save. `vault.bak` is locked with the password it had when saved, so **changing the vault password deletes it**. A login you delete from the vault stays readable in `vault.bak` until the next save replaces it, and in any backup you made yourself with **Vault → Back up**. **Changing the password does not reach copies that already exist**: a synced folder's version history (OneDrive, Dropbox, iCloud) or a backup still opens with the old password, and holds the logins as they were then. If the old password may be known, also change the passwords stored in the vault, not just the vault's own. |

The macOS and Linux locations are the standard ones Tauri uses; only the Windows one has been checked on a running system.

**Other**

| Item | Location |
|---|---|
| Panel sizes, panel and sidebar visibility, window size | The app's browser storage (per user) |
| `mcp-PORT.json` | The settings folder (private to you), rewritten each time the app starts; PORT is the AI server port of that copy. A terminal a web user starts gets its own `mcp-PORT-ID.json`, deleted when it closes |
| `prompt.md` | The settings folder, unless you chose another file: Claude's instructions, created once and never overwritten (see [Claude's instructions](#claudes-instructions-the-prompt-file)) |

On first run with config files, any sessions saved by earlier versions in the browser storage are copied into `config.json` once.

---

## Security notes and limits

Read these before using it on real equipment.

- **Old SSH algorithms are allowed as a last resort.** Older switches that only offer `diffie-hellman-group14-sha1` (or `group1-sha1`), AES-CBC ciphers or `hmac-sha1` would fail with "No common Kex algorithm". The app lists these after the modern ones, so a current device still negotiates the strong choices and only an old device falls back. It applies to every host. Devices that only speak 3DES or `ssh-dss` still will not connect.
- **SSH host keys are checked, by default.** The first time you connect to a device, the app saves its key's fingerprint in `known_hosts.json` (next to `config.json`). Every later connection must present the same key, or it is refused before any password is sent. If a device was replaced or reset, the app shows the old and new fingerprints and asks before it forgets the old key. The very first connection to a device is trusted on sight (like OpenSSH's `accept-new`), so it cannot tell a fake from the real device that one time. You can turn the check off under **Terminal shell → Check SSH host keys**, which goes back to accepting any key.
- **A plugin is trusted code, not a sandbox.** It is a Python script that runs as you. The app keeps secrets out of everything it hands the plugin: the request carries placeholders instead of passwords, and the plugin starts with an almost empty environment (only `PATH`, the temp and home folder variables and the few others Python needs), so `VAULT_TOKEN`, cloud keys and similar variables are not passed on. It cannot stop a plugin from reading files you can read, such as a `~/.vault-token` left by the `vault` command. Read a plugin's code before you approve it, especially one the AI wrote.
- **The local AI server requires a token**, but any program that can read your user's files or environment can get it (it is in the generated MCP config in the settings folder). It listens on your own machine only.
- **A confirmation shows you what it was asked to run, not what it will do.** A command you confirm runs on the device with your login. The AI cannot send anything the policy does not allow or you did not confirm, but it can ask for something harmful, so read the box.
- **A policy is a guardrail, not a wall.** It matches the text of a line. A device's own abbreviations (`conf t`, `sh run`, `rel`) are different text, so a list of things to block can be walked around; prefer rules that allow what you want and a default that confirms or blocks the rest. Treat "allow everything" as access to the device.
- **The AI sees what your devices print.** Output from `show run` and similar commands goes to the AI tool you've connected, which may send it to its provider. Check that this fits your organization's policy for configuration and PHI-adjacent data.
- **One policy for everything.** It applies to the AI, to `sshctl` and to what plugins build, equally (a rule can be limited to one of them).
- **Consoles can be at a login prompt.** If an AI or `sshctl` sends `show version` to a console sitting at `Username:`, the text is typed in as a username, which can count as a failed login. The policy does not know what the device is waiting for. Look at the tab before letting the AI loose on a console.
- **Serial lines are not encrypted.** That's inherent to a console cable, which is why it needs physical access.
- **The vault is only as strong as your master password.** See [the vault section](#the-vault).
- **Keys and passphrases.** A key protected by a passphrase needs a saved login that holds the passphrase. RSA keys sign with SHA-1 by default, which some modern devices reject.
- **Legacy devices.** Older switches that only offer old key-exchange or cipher algorithms may fail to connect. This has not been tested against real switches.
- **Prompt detection is a heuristic.** A command is "finished" when the last line ends in `#`, `>`, `$` or `%` and output has paused (or after silence, or the time limit). For read-only commands (`show`, `display`, `ping`) the silence limit is 3 seconds, so a read-only command that stays silent that long can return early. A command that changes something (such as `copy run start` or `write memory`) waits for the prompt instead, up to 30 seconds of silence and at least a minute in total, so the next line of a set is not typed while the device is still busy. An unusual prompt that does not end in one of those characters makes such a command wait for the full 30 seconds of silence.
- **Output over 4 MB** from a single command is truncated.
- **The AI server tries port 8765 first.** If it is taken (by a second copy of the app, say), it uses the next free one up to 8784, then any free port. The app's own terminals are told the port it got; a terminal elsewhere must set `SSH_CLAUDE_PORT` to reach a copy not on 8765.
- **Only Windows has been tested.** Serial consoles have **not been tried on real hardware at all**. The session logic is tested against a simulated device, but opening a real port, a real break, and your adapter's driver are untested.

---

## Troubleshooting

| Symptom | What to try |
|---|---|
| **"AI server not running"** in the status bar | Port 8765 and the 19 after it are all in use and no other port was free. Close what is using them and restart. |
| **Claude says it can't find the SSH tools** | Open Claude from the terminal menu (**Claude**), not by typing `claude` yourself. Type `/mcp` inside Claude to see if the `ssh` server is connected. |
| **`claude` is not recognized** in a terminal | Check that `claude` works in a normal terminal. The app uses your PATH plus the `sshctl` folder. |
| **Output stops at `--More--`** | Set the session's pager commands (click **Pager** in the status bar). The fallback should also press space for you. If a session is already stuck, run any command and the app sends `q` first. |
| **"The vault is locked."** | Click **Vault locked** in the status bar, or **Vault → Unlock vault**. It locks itself after the idle time. |
| **Wrong password, or the vault file is damaged** | The two cannot be told apart. If you restore `vault.bak` or a backup, close the app first and replace `vault.json`. |
| **"config.json could not be read"** | The file is damaged. Fix or remove it and restart. While this message shows, the app will not overwrite it. |
| **Connection fails right away** | Check the host and port, that the account may log in, and the key file path. The toast shows the error. |
| **Commands are refused** | The policy blocked them. A popup shows the rule (and the AI is told). Open **Policy** (top right) to see the rules or try the command against them; an admin can change them. |
| **The `claude` sign-in expired** | Run `claude auth login` in a normal terminal. |
| **"No serial ports found"** | Plug in the cable and press **Refresh**. Check the adapter's driver is installed (many USB adapters need one on Windows and macOS). You can still type the port name. |
| **"Cannot open COM3… may already have it open"** | Another program holds the port. Close any terminal program or flashing tool using it. |
| **"Cannot open /dev/ttyUSB0… permission"** (Linux) | Add yourself to the `dialout` group (or `uucp` on some distributions), then sign out and in again. |
| **Garbled text on a console** | The baud rate is wrong. Try 9600 first, then 115200. Check data bits, parity and stop bits too. |
| **A console shows nothing** | Press Enter in the tab; many devices only show a prompt once they see a keystroke. Check the cable type and flow control (try None). |
| **Backspace misbehaves on a console** | Some devices expect a different erase character than the one the terminal sends. Set **Backspace sends** to Ctrl+H in the session's options. |

---

## Deployment

### macOS setup (from a fresh Mac)

Everything needed to build and run the app on a Mac that has nothing installed. The macOS build is untested (see [Requirements](#requirements)), so expect to fix problems on the first try. Both Apple Silicon and Intel Macs work the same way; the only difference is where Homebrew installs itself.

1. **Xcode Command Line Tools** (the compiler, linker and `git`). A dialog opens; accept it and wait for it to finish. You do not need the full Xcode app.

   ```bash
   xcode-select --install
   ```

2. **Homebrew** (the Mac package manager):

   ```bash
   /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
   ```

   On an **Apple Silicon** Mac (M1 and later) Homebrew lives in `/opt/homebrew`, which is not on your PATH yet. Add it, then check it works. (On an Intel Mac it installs to `/usr/local`, which is already on the PATH, so skip the first line.)

   ```bash
   echo 'eval "$(/opt/homebrew/bin/brew shellenv)"' >> ~/.zprofile && eval "$(/opt/homebrew/bin/brew shellenv)"
   brew --version
   ```

3. **Rust** (the compiler and `cargo`), from Homebrew:

   ```bash
   brew install rust
   rustc --version && cargo --version
   ```

   This installs the current stable Rust, which is all the project needs, and `brew upgrade` keeps it up to date. (If you want to switch between Rust versions or add other build targets, install `rustup` instead: `brew install rustup`, then run `rustup-init`.)

4. **Node.js** (the project was developed with v24; any recent version should do):

   ```bash
   brew install node
   node --version && npm --version
   ```

5. **Get the code, install, and run it:**

   ```bash
   git clone https://github.com/caiena78/ssh-smart-console.git
   cd ssh-smart-console
   npm install
   npm run dev
   ```

   The first run compiles everything and takes several minutes.

Nothing else is needed to build it. Unlike Linux, the Mac needs no WebKit or OpenSSL packages: the window uses the system's own web view, and the NetBox client uses the system certificate store. A USB serial adapter needs no extra driver for most devices (a few adapter brands need the maker's driver).

**Optional extras:**

| For | Install |
|---|---|
| **Plugins** (Python scripts) | `python3` is included with the Command Line Tools. Or `brew install python`. The app tries `python`, `py` and `python3`, in that order. |
| **HashiCorp Vault sign-in** | `brew tap hashicorp/tap && brew install hashicorp/tap/vault` (the app runs the `vault` command). |
| **Claude in the app's terminal** | The `claude` command on your PATH (see the Claude Code documentation for installing it). |
| **Neighbor discovery (CDP/LLDP)** | Nothing to install: it uses the Mac's built-in packet capture library. Capturing packets may need extra permission on macOS (access to the `/dev/bpf` devices, or running with administrator rights); this has not been tested. |

**To build an installer:** `npm run bundle` makes a `.dmg` in `deploy/installers/`. It is unsigned, so on another Mac the first launch needs a right-click on the app, then **Open** (macOS Gatekeeper blocks unsigned programs otherwise). See [Installers for each platform](#installers-for-each-platform).

### Commands

```powershell
npm install        # once
npm run dev        # build the app and sshctl, then run the app (no file watcher)
npm run build      # release build of the app, without an installer
npm run bundle     # release build plus installers for the platform you are on
```

`npm run dev` deliberately does **not** use `tauri dev`. Its file watcher restarted the app in the middle of launching when the project sat in a synced OneDrive folder, which made the new window fail to start.

### One program to hand out

A release build is a single `.exe` that needs nothing else from the project: the whole interface is compiled into it, so it doesn't use Node, `npm`, or any files beside it.

```powershell
npm run build                                   # builds the app
cd src-tauri; cargo build --release --bin sshctl  # builds the command-line tool
```

`npm run build` also copies both files into `deploy/` (replaced each build; the `installers/` folder there is left alone). The raw results are in `src-tauri/target/release/`:

| File | Size (checked) | What it is |
|---|---|---|
| `smart-ssh-console.exe` | about 15 MB | The whole app. Run it and you're done. |
| `sshctl.exe` | about 0.2 MB | The command-line tool. Keep it **next to** `smart-ssh-console.exe` so the app's terminals can find it. |

I checked that `smart-ssh-console.exe` starts and shows its interface when copied, with `sshctl.exe`, into an empty folder on a machine where Node isn't on the PATH, and that it is a GUI program (no console window opens behind it).

### Version

The version is **0.4.36** (semantic versioning: major.minor.patch; the tools need all three numbers, so "0.3" is written 0.3.0). It is kept in three files: `src-tauri/Cargo.toml` (the one the app, the installers and `smart-ssh-console --version` read), `package.json` and `package-lock.json` (change both to match: the lock file has it twice, at the top and under `packages` → `""`). `node scripts/test-versions.mjs` checks that they agree, and in CI that the tag matches, so a mismatch stops the release. `tauri.conf.json` has no version of its own, so it cannot drift. **Help → About...** shows the version and a link to the GitHub page, `repository` in `Cargo.toml`. To release: change the three files, commit, then tag `v<version>` (for example `v0.3.1`) to start the release workflow.

### Installers for each platform

```powershell
npm install        # once
npm run bundle     # builds the app and makes the installers for this computer
```

`npm run bundle` builds the release app, makes the installers for the computer it runs on, and copies them into **`deploy/installers/`** (replaced each time; `deploy/` itself, from `npm run build`, is left alone). Hand out the files from there. The first Windows run downloads WiX and NSIS, so it needs internet access once. Tauri puts the originals in `src-tauri/target/release/bundle/`, one folder per kind: Tauri does not cross-compile this app (it links WebView2 on Windows, WebKitGTK on Linux, OpenSSL and a native serial library), so build each platform on its own operating system, or on a CI runner for it.

| Built on | Installers (copied to `deploy/installers/`) |
|---|---|
| Windows | `msi/` (.msi) and `nsis/` (.exe setup) |
| macOS | `dmg/` (.dmg; the bare `.app` stays in `bundle/macos/`) |
| Linux | `deb/`, `rpm/` and `appimage/` |

- **`sshctl` is installed with the app.** Tauri bundles every program in the project, so the installer puts `sshctl` next to `smart-ssh-console`, where the app's terminals look for it. Do not also list it under `bundle.externalBin`: it is then installed twice and the `.msi` fails with an ICE30 error.
- **Bundling is a separate setting.** `src-tauri/tauri.conf.json` keeps bundling off, so `npm run dev`, `cargo test` and `npm run build` are unaffected. `npm run bundle` turns it on with `src-tauri/tauri.bundle.conf.json`, which also lists the icons.
- **WiX and NSIS** are downloaded on the first Windows bundle (to `%LOCALAPPDATA%\tauri`).
- **`sshctl` is not on your PATH after installing.** Run it from the app's own terminals, or add the install folder to PATH. It stays a separate program on purpose: the Windows app is a GUI program, and a GUI program cannot reliably send its output to a pipe or file the way `sshctl send "show run" > run.txt` needs.
- **Only the Windows installers have been built and checked.** The macOS and Linux ones have never been run; expect to fix build problems on the first try. Also, I confirmed the Windows installers are produced, but have not installed one to confirm `sshctl.exe` lands beside the app.
- **Unsigned.** See the warning below about code signing.
- **Building all platforms on GitHub.** `.github/workflows/release.yml` builds Windows and macOS (Apple Silicon only) on their own runners (Linux is not built), beside a Windows test job (the Rust tests and `node scripts/test-*.mjs`) that the release waits for. Its jobs get a read-only token; only the release job may write, to make the draft release. A push to `main` also runs it, to keep the build cache warm for tag builds. A pull request or a manual run (Actions tab → Build and release → Run workflow) builds and keeps the installers as run artifacts for 7 days. Pushing a tag such as `git tag v0.3.0 && git push origin v0.3.0` also creates a **draft** GitHub release with every installer and a standalone `sshctl` per platform; review it and publish it yourself. Keep the tag the same as the version (see [Version](#version)).

Before you give it to other people, know that:

- **The computer needs the WebView2 runtime.** It's built into Windows 11. Older Windows 10 machines may need it installed, and a machine on an isolated network can't download it.
- **Unsigned programs raise warnings.** Windows SmartScreen and macOS Gatekeeper flag programs without a code-signing certificate, and some organizations block them outright.
- **The installers are barely tried.** `npm run bundle` and the release workflow make them (see above), but no installer has been installed and tried yet, and only the Windows release build has been run.

### Tests

```powershell
cd src-tauri
cargo test --bin smart-ssh-console          # the Rust tests
cd ..
node scripts/test-netbox-sync.mjs    # the NetBox sync logic
node scripts/test-session-tools.mjs  # applying one login to many sessions, folders, imports
node scripts/test-app-control.mjs    # what the AI may ask the app to do
node scripts/test-modal.mjs          # dialogs, and dialogs opened from dialogs
node scripts/test-output-tap.mjs     # stripping and coloring device output
node scripts/test-versions.mjs       # the three version files agree (and, in CI, the tag matches)
```

Two more need a running app and are not run in CI: `node scripts/smoke-ui.mjs` clicks through the real window of a Windows release build, or the program you name (close any running copy first; it uses a throwaway settings folder, so your own sessions and vault are not touched), and `scripts/smoke-web.py` checks the web interface of a running server over HTTPS (`SMOKE_PORT`, `SMOKE_USER`, `SMOKE_PW`; use a throwaway admin and settings folder).

There are **258 Rust tests** in the app (one of them, a live capture, needs Npcap or libpcap and runs only with `--ignored`; CI runs `cargo test --bins`, which also runs `sshctl`'s one test) (the vault's cryptography, shell handling, the policy engine, pager and prompt detection, output capture, serial consoles, the NetBox client, plugins and secrets, the web interface and its roles, remote servers, the command line), plus the Node tests: **34** of the NetBox sync logic, **21** of the bulk login tools and folders, **26** of the AI app-control rules, **5** of the dialogs, **4** of how device output is stripped and colored, and **1** that the version files agree (`node scripts/test-*.mjs`). The console tests run the real session code against a **simulated router**. The NetBox client tests run against a small **fake NetBox server**.

### How it fits together

```
 UI (HTML, xterm.js)  <--Tauri messages-->  Rust core  --SSH (russh)-->  devices
   SSH tabs, terminals                         |  a screen per session (vt100)
                                               |  vault, config, pseudo-terminals
 Claude / AI tool --MCP over HTTP--> 127.0.0.1:8765 ----+
 sshctl ----------plain HTTP---------------------------+
```

| File | Role |
|---|---|
| `src-tauri/src/main.rs` | The app's start-up: the shared state, the AI's starting instructions, the window and its command list, auto-lock |
| `src-tauri/src/session_cmds.rs` | The SSH and serial session commands (open, write, resize, close, rename, logging, pager) |
| `src-tauri/src/policy_cmds.rs` | The policy: where it is saved and the commands that read, change and test it |
| `src-tauri/src/config_cmds.rs` | The saved sessions and settings file, importing and exporting them, and quitting |
| `src-tauri/src/prompt_cmds.rs` | The instructions Claude gets: the editable file and its commands |
| `src-tauri/src/pty_cmds.rs` | Local terminals in the window, and the shell and start-folder choices |
| `src-tauri/src/web_backend.rs` | The web interface's side of the app: which commands a web user may run, by role, and the desktop-only web settings |
| `src-tauri/src/web/` | The web server: `mod.rs` (server, users, certificate), `roles.rs` (who may send which command), `auth.rs` (passwords, sign-in limits), `access.rs` (allowed client addresses), `http.rs` (routes, sign-in, event stream), `tests.rs` |
| `src-tauri/src/ssh.rs` | One SSH session: connect, keep a screen, run a command and capture its output, pager handling |
| `src-tauri/src/mcp.rs` | The AI-facing server: the session list, MCP and plain HTTP, command sets checked against the policy |
| `src-tauri/src/policy.rs` | The policy: rules, matching (glob and regex), the three starting presets |
| `src-tauri/src/netbox.rs` | The read-only NetBox client: fetches devices and sites, follows paging, and flattens them into simple records |
| `src-tauri/src/vault.rs` | The encrypted vault |
| `src-tauri/src/vault_cmds.rs` | The vault's commands: create, unlock, lock, change password, saved logins, NetBox address and token, backup, auto-lock |
| `src-tauri/src/secrets.rs` | `{{secret:...}}` placeholders: what a plugin is shown, what the app fills in when you paste, and what you typed into a plugin's form |
| `src-tauri/src/hashicorp.rs` | The HashiCorp Vault client: sign-in with the `vault` CLI and reading secrets |
| `src-tauri/src/secret_cmds.rs` | The commands for secrets: HashiCorp sign-in, filling in placeholders, the local copies in the vault |
| `src-tauri/src/plugin_cmds.rs` | The plugin commands: list, run, read, write, remove (the plugin files and the Python runner are `plugins.rs`) |
| `src-tauri/src/remote_cmds.rs` | The remote-server commands: look at a certificate, open a server's sessions in a window (the connection is `remote.rs`) |
| `src-tauri/src/hostkeys.rs` | The remembered SSH host keys (`known_hosts.json`) |
| `src-tauri/src/serial.rs` | Serial ports: listing, line settings, opening one, and error messages |
| `src-tauri/src/shell.rs` | Default shell per OS and how to run a command in each kind of shell |
| `src-tauri/src/bin/sshctl.rs` | The command-line tool |
| `src-tauri/examples/ssh_cli.rs` | End-to-end check of SSH, pager and paging fallback against a test server |
| `ui/index.html` | The page, and the order in which it loads the interface's scripts (`ui/*.js`, sharing one scope) and styles (`ui/app.css`) |
| `ui/netbox-sync.js` | The NetBox sync rules: filters, templates, overrides, and the comparison with saved sessions. Plain functions, tested in Node. |
| `scripts/test-netbox-sync.mjs` | Tests for `ui/netbox-sync.js` |
| `ui/session-tools.js` | Bulk login changes: which sessions a login applies to, and keeping usernames in step. Plain functions, tested in Node. |
| `scripts/test-session-tools.mjs` | Tests for `ui/session-tools.js` |
| `ui/app-control.js` | What the AI may ask the app to do, and the text of the approval prompts. Plain functions, tested in Node (`scripts/test-app-control.mjs`). |
| `scripts/test-modal.mjs`, `scripts/test-output-tap.mjs` | Tests for the dialogs in `ui/core.js` and the output stripping in `ui/macros.js` |
| `scripts/test-versions.mjs` | Checks that `src-tauri/Cargo.toml`, `package.json` and `package-lock.json` give the same version, and that a release tag matches it |
| `scripts/smoke-ui.mjs`, `scripts/smoke-web.py` | Checks against a running app: the real window, and the web interface |
| `scripts/vendor.mjs` | Copies the xterm.js files next to the page, so there is no bundler |

### Main dependencies

Tauri 2.12 (window and webview), russh 0.65 (SSH, using the `ring` crypto backend, which avoids needing NASM on Windows), portable-pty 0.9, vt100 0.18, axum 0.8 (the local server), serialport 4, ureq 2 with native-tls (the NetBox client, using the operating system's certificate store), xterm.js 6, argon2 0.5 and chacha20poly1305 0.10.

### A local test server (Windows, no admin rights)

Git for Windows includes an SSH server. This runs one on port 2222 with a throwaway key:

```bash
mkdir ~/sshtest && cd ~/sshtest
ssh-keygen -q -t ed25519 -N "" -f host_key
ssh-keygen -q -t ed25519 -N "" -f client_key
cp client_key.pub authorized_keys
cat > sshd_config <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey $PWD/host_key
AuthorizedKeysFile $PWD/authorized_keys
PidFile $PWD/sshd.pid
PasswordAuthentication no
PubkeyAuthentication yes
StrictModes no
EOF
/usr/bin/sshd -D -e -f ~/sshtest/sshd_config
```

Then add a session for `127.0.0.1` port 2222 with your account name and `client_key` as the key file. Run the end-to-end check with:

```powershell
cd src-tauri
cargo run --example ssh_cli -- 127.0.0.1 2222 <user> <path-to-client_key>
```

---

## Not built yet

- **Terminals:** Xmodem, Ymodem and Zmodem file transfer on serial, custom key mappings, remote and dynamic port forwards, X11 forwarding, SFTP of whole folders, and SCP
- **Connections:** proxy logins (user and password), and flow control when importing SecureCRT serial sessions
- **NetBox extras:** automatic periodic sync, and running a sync from the command line
- **Serial extras:** DTR/RTS control
- **A discovery file** so `sshctl` works from a terminal that was not started by the app (today it needs `SSH_CLAUDE_TOKEN`)
- **`sshctl` improvements:** output without the echoed command and prompt, `--timeout`, a command file as input, running one command on several devices, a PowerShell module with tab completion, and an `attach` mode
- **Split terminals** in the terminal panel (the SSH tabs do split)
- **Scripting:** loops, variables and branches in scripts, and running scripts from the command line or without a window
- **Testing on macOS and Linux**, and their installers
- **Locking the vault when the computer sleeps**

---

## License

Smart SSH Console is open source under the [MIT License](LICENSE). Copyright (c) 2026 Chad Aiena.

**No warranty, no liability.** This software is provided "as is". It opens connections to network devices and can send commands to them, including commands chosen by an AI. Anyone who uses it does so at their own risk. The author and contributors are not responsible or liable for any damage, outage, data loss, security incident, or other consequence of using this project, however it comes about. The full legal wording is in the [LICENSE](LICENSE) file.
