# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/) from the first public release.

## [1.59.19] — 2026-12-01

### Fixed
- **Installer:** a leftover `_internal.old` from an earlier failed update can no longer destroy a healthy install: the setup restores only what it moved itself, never reuses a leftover folder (it is deleted, or another name is used) and always tries to start the server again when the program is intact. Leftover `_internal.old*` / `_internal.bad-*` folders are cleaned after a successful update.
- **Security (desktop app):** in "Full lock" the API bridge now refuses everything except unlocking (before, settings and monitors could be changed from the keyboard), and the sidebar and content behind the lock screen can no longer be focused.
- **Event rules:** the regular-expression check now analyses the pattern structure instead of its look, so normal patterns such as `(\d{1,3}\.){3}\d{1,3}` or `(port \d+, )*down` are accepted while exponential ones such as `(a|a)+$`, `((a+))+$` or `(.*a)+$` are rejected.
- **Trap/Syslog alerts:** at most 20 alerts per device per 5 minutes (one message tells that the rest is only counted); the history row now shows the number of suppressed similar alerts.
- **Trap/Syslog status:** the receiver status is rebuilt from the current errors (no stale or duplicated "access denied" text after a reopen); a busy TCP port is described as "in use or access denied".
- **File transfer:** deleting a non-empty folder shows a clear message instead of a raw server error.
- **Interface:** the "no recovery code" button is no longer cut off in the English sidebar.

## [1.59.18] — 2026-11-28

### Fixed
- **Installer, failure in the middle of the copy:** the previous program is now put back completely (program file and `_internal` folder). A half-copied folder that is locked is renamed to `_internal.bad-N`; as a last resort the old files are copied back with robocopy. Nothing is deleted before a successful update.
- **Installer, repair install:** a damaged install (for example a missing `base_library.zip` or UI) is detected and repaired instead of hanging; closing a running copy has a 100-second limit and a broken program file no longer blocks the repair.
- **Trap/Syslog receiver:** generic Syslog messages without a rule name are no longer suppressed after the first one (similar messages are grouped with digits ignored, and the next alert says how many were suppressed); a busy or forbidden port is retried every 60 seconds with a clear message; rules with nested repetition (like `(a+)+`) are rejected.
- **Settings:** the Trap/Syslog, Active Directory and audit-forwarding forms now ask before being discarded when you leave the page, and the top Save button saves them.
- **Web login:** a second submit (double Enter) while the first is in progress is ignored; the login history shows the browser, version and system (for example "Edge 142 / Windows").

## [1.59.17] — 2026-11-28

### Fixed
- **Installer, failed update:** the installer no longer deletes the old program files before the copy. They are set aside (`_internal.old`) and removed only after a successful update; if the setup fails or is cancelled they are put back, so the installed program keeps working. Before anything is changed it checks that the program file can be replaced (otherwise it stops with a clear message), and a "repair" install works even when the old program folder is damaged. The server is started again only when the program is intact, and the installer no longer waits for it.
- **Installer, slow server shutdown:** if the old server needs more than 25 seconds to close, the setup stops without changes and starts the server again only after the old process is really gone; the restart request is kept until the server is confirmed running.
- **Closing a running copy:** a stale process id of the "Server (background)" window is checked against the program file before anything is closed, so an unrelated program is never stopped.
- **SNMP device → Ports:** an open port chart now refreshes by itself (at most every 25 seconds) without rebuilding the card.
- **Settings:** leaving the Settings page from the side menu with an unsaved form (Web server, Auto lock) asks first.
- **Sign-in history:** each web sign-in row now shows a short session id and the browser, so repeated sign-ins can be told apart.

## [1.59.16] — 2026-11-28

### Fixed
- **Updating with the setup file while the server runs in the background** could fail (exit code 5, "file in use") and leave the server off: the separate "Server (background)" window kept the program file locked. `--quit-running` now closes that window too and waits for the real process to exit (not the port). If something still runs, the setup stops before copying anything and starts the server again; a cancelled or failed setup also starts the background server again.
- **SNMP device → Ports tab with fast polling:** the table is updated in place every few seconds. Scroll position, focus, the open port chart and the auto-refresh list no longer jump.
- **Settings → Security:** "Undo changes" also reverts the Web server and Auto lock forms; leaving the tab with an unsaved form of this kind asks first; the range error names the field as shown in the page (no technical key).

## [1.59.15] — 2026-11-28

### Fixed
- **Settings → Security → Web server:** the session idle timeout and the block duration were not saved by the big top "Save settings" button (only the small "Save" under the box worked, and the page then showed the old values). The top button now saves that form too; the same for the client's "Auto lock" field. The two labels are clearer ("Block duration after failed sign-ins").
- **Second `--headless` start without a console** crashed with "'NoneType' object has no attribute 'write'" and stayed open; it now exits with code 1 and writes the reason to `logs/duplicate_start.txt`.
- **Fast port polling:** the in/out columns of the ports table now refresh every polling interval (they used to wait for the next normal check); the "⚡ n/8" tag updates right after ticking a port; chart captions under 60 s read "Each point = 5 s".
- **SSH:** a device that accepts the login but never shows a prompt is now cut off at the timeout you set, and "Stop" works at any moment (≤ 2 s) with the message "cancelled" instead of "timeout". A silent port gives a clear message instead of "Error reading SSH protocol banner".

### Changed
- The monitoring-only build starts with a 12-hour idle timeout for new installs (existing installs keep their value). For a wall display use a read-only account with "Wall display (NOC)".
- Removed the "My tools" button; tools hidden through it earlier are visible again.

## [1.59.14] — 2026-11-28

### Added
- **Fast port polling (SNMP):** tick ⚡ next to an important port in an SNMP device's "Ports" tab (or list it in the device dialog) and its traffic and status are read every 5 seconds, while the rest of the device keeps its normal check (for example every minute). Only those ports are read, with one small request, so the device load stays low. Up to 8 ports per device; total limit, interval (5–60 s) and how long the 5-second data is kept (default 7 days) are in Settings → Monitoring. Port charts up to 24 hours use the 5-second data with true peaks; longer ranges and older data use the device's normal history. Works with file, MySQL/MariaDB and PostgreSQL storage.
- **Terminal → file transfer:** a "File transfer" button in the terminal opens SFTP to the same server as the same user, on the terminal's own SSH connection (no new sign-in, also for temporary connections), in the terminal's current folder when the prompt shows it. "Back to terminal" returns to the same session.

## [1.59.13] — 2026-11-27

### Fixed
- **SSH / device backup:** a refused connection on Windows showed raw text ("ConnectionRefusedError … Unknown error"); it now says the connection was refused. Unreachable and reset connections also get short messages.
- **SSH timeout is respected while connecting.** The whole connection phase (host key, connect, sign-in) now ends within the timeout you set; before, internal timeouts added up (an 8-second timeout could take over 20 seconds on a silent device).
- **Stopping an SSH run on a silent device is immediate** (about 1 second instead of about 10).
- **Master password setup:** clicking "Continue" right after typing the password could do nothing the first time.

### Added
- Settings → Data folder shows the log status: size, last write and any log write errors (also written to `logs/log_errors.txt`, without log content). Successful web sign-ins are logged.
- A second `--headless` server start now explains on the console why it stopped (another AutoKRP is already running on this computer).

## [1.59.12] — 2026-11-26

### Fixed
- **Monitoring-only and other custom builds: the main dashboard and live events stayed empty for every non-admin user** ("Invalid input" from the state request), a regression in 1.59.11.
- **Windows server mode: the app log could stop being written.** When the log reached its size limit while another AutoKRP process (the server window) had it open, rotation failed and every later line was dropped. The log now keeps writing and retries rotation later.
- Monitoring: HTTP checks show short messages ("Timed out", "Connection refused (port closed)", "Host name not found"…) instead of raw `<urlopen error …>` text; Ping/TCP timeouts say "Timed out".
- Monitoring report: `true`/`false` is no longer accepted as a target ID.

## [1.59.11] — 2026-11-26

### Security
- **Sign-in: an account can no longer be locked for 15 minutes from many addresses.** Failed attempts on one user name from several addresses now only slow that account down (2, 4, 8 … up to 30 seconds per attempt) instead of locking it. The per-address lock (5 attempts) is unchanged. A successful sign-in removes the slow-down.
- **Idle sessions now really end.** Only real user activity (click, key, scroll, touch) keeps a web session alive; background refreshes of open pages (monitoring table, NOC, dashboards) no longer do. An empty or zero idle timeout now means 30 minutes.
- **Monitoring report:** asking for a target the user cannot see now returns "Target not found" instead of a report of all visible targets. A single ID is accepted; invalid IDs give a clean message.
- **Live events:** each user only sees events for the sections they can access and for monitoring targets they can see (others' personal targets, security and system events are admin-only).

### Added
- **Wall display (NOC) accounts:** a "Wall display" checkbox in the user form (read-only role only). The session of such an account does not end when idle, so a NOC wall screen stays signed in.
- Users list: tags "Wall display" and "Old access — review" (old operator accounts that still see monitoring through the pre-1.59.10 access model).

### Changed
- Viewers see the "+" (add to dashboard) button and can add charts and tables to their own personal dashboards.
- An invalid TLS certificate is reported with a short reason (self-signed, expired, untrusted issuer, wrong host name) instead of the raw OpenSSL text.

## [1.59.10] — 2026-11-26

### Added
- **"+" on every chart and table of a device's details (Monitoring).** Click the small + to add that chart or table to a dashboard: pick the dashboard and page (or create a new personal dashboard); your last choice is remembered. Works for Ping/TCP/HTTP (availability, response time, summary, outages) and SNMP (CPU, memory, temperature, disk, response time, sessions, port traffic, custom/MIB OIDs, port/hardware/OID tables, busiest ports). Replaces the old "Add to dashboard…" button.
- Dashboard widgets: **Availability chart** and **Recent outages**; the "Value chart" widget can also show active sessions and custom/MIB OIDs.
- Monitoring, HTTP check: optional **"Verify TLS certificate"** per target (off by default). An invalid, expired or wrong-name certificate is reported as down with the reason.
- Monitoring, TCP check: a hint about Windows taking about 2 seconds to refuse a loopback connection.
- Dashboards: the admin can list and delete users' personal dashboards (👥 button).

### Changed
- **Each user can have at most 20 personal dashboards**; shared dashboards have their own limit of 200 (before, personal dashboards counted against the shared limit). Deleting a user also deletes their personal dashboards.
- **History for non-admin users:** security rows show only the user's own actions; rows about other users' personal objects (targets, dashboards, SNMP/credential profiles) are hidden, including in search, totals and the detail view.
- A new operator without any section tools no longer sees monitoring. Viewers still do.
- Error messages no longer show raw Python text; unexpected errors say "details were written to the app log".

### Fixed
- **Server window: "Update Windows Firewall" (and enabling auto-start) before the first web sign-in no longer deletes the Trap/Syslog rules.** Until the ports are known, the saved ports are used; the status says "known after the first web sign-in" instead of "out of date".
- Server window fits a 1024×768 screen with the "previous version" warning, and opens centred in the work area.
- Device names and IP addresses keep Latin digits in the NOC view, chart legends and SNMP hardware tables.
- English UI: the "Current problems" widget translates the reason; "High" is capitalised.
- Settings → Database: data folder path is left-aligned with a monospace font in the Persian layout.
- A fresh install no longer creates a useless "upgrade backup" containing only the first-run choices.
- `installer/AutoKRP.iss` uses CRLF line endings.

## [1.59.9] — 2026-11-26

### Fixed
- **Server window: Windows Firewall status.** After an update with the installer the rules existed but the window said "No rule yet"; it now says the rules do not match the current settings until you press "Update Windows Firewall" (the installer cannot know the Trap/Syslog ports of installations older than 1.59.7).
- **Server window fits small screens.** The window is lower (640 px instead of 700) and the layout is more compact, so the bottom buttons are no longer cut off on a 1366×768 screen.
- **Uninstall also removes the small result/marker files** the installer leaves in the data folder (`.svc_result`, `.resume_task`). No other data is touched.
- Settings → Database: the data folder path is shown left-to-right and wraps inside the card instead of being cut off in right-to-left layout.
- Monitoring, TCP check: a connect that ran out of time (Windows reports error 10035) is now shown as "timeout" instead of the misleading "port closed (10035)". A refused connection still says "port closed".
- The release headings of 1.59.5 and 1.59.6 were missing from this changelog (their notes were merged into the next release); restored.

## [1.59.8] — 2026-11-25

### Fixed
- **First start after installing with the "Windows Firewall" option no longer rejects the default data folder.** The installer leaves a small result file in it; the first-run page now treats it (and the "restart background server" marker) as not-data.
- **Uninstall now removes the "AutoKRP Server" auto-start task** when it points to the program being removed (a task of another AutoKRP edition is left alone). Before, it stayed and pointed to a missing file. Data is still never deleted.
- The server window (and its process) now closes when the installer or `--quit-running` stops the server. Before, only the server stopped and the window kept the process alive.

## [1.59.7] — 2026-11-24

### Fixed
- **Single-mode builds (e.g. the monitoring server build) now ask for the data folder on first start**, together with the terms. Before, they skipped the first-run page and always created the data in the Windows user folder.
- On the first-run page, the default folder was rejected ("already exists and is not AutoKRP data") after switching the language or accepting the terms.
- **Updating with the installer removed the Windows Firewall rules for SNMP Trap/Syslog**, so traps and syslog stopped arriving after every update. The installer now keeps the Trap/Syslog ports of the last rules created from the server window (installations from before 1.59.7 keep their existing Trap/Syslog rules as they are).
- **The background server (auto-start task) stayed off after an update** until the next Windows restart. The installer now starts the task again if the update stopped it.

### Added
- **Backup before each update.** When the app version changes, the main data files (local database, settings, secrets, server users, certificate) are copied to `upgrade_backups` in the data folder before they are opened; the last two backups are kept. Skipped (with a log warning) when free disk space is low.
- An older version no longer opens data written by a newer version (it stops with a message instead of risking the data); the same check applies to the database structure, including a shared MySQL/PostgreSQL database.
- The first-run "Where to keep the data" dialog and Settings → Database show the local data folder.

## [1.59.6] — 2026-11-23

### Added
- **Allowed names (server mode).** Settings → Security → Web server has a new "Allowed names" list (e.g. `mon.test.com`). When it is set, the server only answers that name: opening it with an IP address or any other name is dropped during the TLS handshake (the browser just shows a connection error, no page from the app). `localhost` keeps working only on the server machine itself (first setup, password recovery). Saving a list that does not include the name you are using is refused so you cannot lock yourself out, and you are warned when the current certificate does not cover a name. The server window shows these names instead of IP addresses.
- Security warnings in the web server settings: allowed networks empty or very large ranges (bigger than /16), no allowed names, and requests from a reverse proxy on the same machine.

### Security
- Session cookie renamed to `__Host-akrp_sid` (and `__Secure-akrp_pre` before sign-in), so another host or subdomain cannot set or replace it. Everyone signs in once more after the update.
- TLS 1.2 now only allows ECDHE key exchange with AES-GCM/ChaCha20 (forward secrecy; no CBC or static RSA); TLS 1.3 unchanged. Compression and renegotiation are off.
- Requests from the server machine that carry reverse-proxy headers (`X-Forwarded-For`, `Forwarded`, …) are no longer treated as local (no setup, full reset or lockout exemption through a proxy).
- Before sign-in, remote users can no longer tell whether the server is set up or still locked (only the server machine itself is told).
- Extra response headers: `Cross-Origin-Resource-Policy` and `Permissions-Policy`.

## [1.59.5] — 2026-11-22

### Added
- **Excel-style column filters on the Addresses page.** Every column except IP has a ▾ button that opens a list of its values with counts, which you can tick (with search, select all, sort, and from–to ranges for numbers and dates). For example, in the FortiGate column you can show only "Already Banned", "Blocked" or "Address". Column filters work together with the filters at the top (such as "Non-malicious"). Active filters appear as removable chips above the table, and "Select all of these" selects the result.

### Fixed
- "Clear filters" stayed hidden when a filter left no rows.

## [1.59.4] — 2026-11-22

### Added
- **Open in a new tab (server mode, in the browser).** Right-click a menu item, the dashboard selector, a dashboard page tab, "NOC view" or a NOC dashboard to get "Open in new tab" and "Copy address"; middle-click and Ctrl/Shift+click also open a new tab. Every page has its own address (`#p/monitor`, `#p/dash/<id>/<page>`, `#noc/<id>`), so a new tab opens in the same place and stays signed in.

### Fixed
- Installer build failed at `SetupIconFile` (installer script line 39) when your own icon was put in `assets`: Inno Setup only accepts a clean .ico, while the portable build converts any image. `build.bat` now converts `assets\app.ico` (or `app.png`, or another .ico/.png in `assets`) to a standard multi-size `build\setup.ico` first; with no usable icon, the installer uses the default icon instead of failing.

## [1.59.3] — 2026-11-22

### Added
- **Windows Firewall rules for server mode.** The installer has a "Allow the web server through Windows Firewall" option (on by default) and uninstalling removes the rules. The server window shows whether the rules match the current settings and has an "Update Windows Firewall" button (UAC):
  - Web: TCP, tied to the program file, so changing the port does not break it; only from the server's allowed networks (any address when none are set).
  - Trap/Syslog: UDP on the enabled ports, plus TCP for Syslog when TCP is on.
- Settings → Security → Web server shows the Windows Firewall status and warns after saving when the rules no longer match.
- Command line: `--firewall-apply` and `--firewall-remove`.

### Fixed
- The full and monitoring editions used the same firewall rule name and removed each other's rule. Each edition now has its own rule names; the old shared rule is removed only for the same program file.
- Removing server auto-start no longer removes the firewall rule.

## [1.59.2] — 2026-11-22

### Changed
- **Blocking non-malicious IPs is now done directly from the Addresses page.** Filter by "Review days ≥" (quick buttons 2, 4, 7 or a custom number), status and country; "Select all of these" selects the filtered IPs; "Block in FortiGate" asks for the duration (7, 30, 90 days, custom or permanent) once and blocks right away. The confirmation shows how many are malicious, already blocked or in excluded ranges; excluded ranges are never blocked. When block duration rules exist, "By duration rules" keeps the previous behaviour, with the final list confirmed on the Tools page.
- **After a timed block ends**, "Review days" count from zero, and when the IP shows up in the reports again AbuseIPDB checks it again instead of using the cached result. A malicious result is blocked by the main rule as before. A still non-malicious IP that already had a timed block is shown as **"Non-malicious (repeat)"** (with its own filter button) so you can decide on a permanent block. IP details show how many timed blocks it had.

### Removed
- Block rules for non-malicious IPs (Settings → FortiGate and "Save as block rule") and the attack-days and attacks filters on the Addresses page. Existing rules are ignored and no longer block anything.

## [1.59.1] — 2026-11-18

### Changed
- **Block rules for non-malicious IPs** now count **appearances in reports**: how many Splunk runs reported the IP in the last N days (for example "3 times in 30 days"). "Attack days" stays as an optional second condition; the unreliable attack-total condition was removed from the rule editor. New rules default to 3 appearances in 30 days.
- **Addresses page**: the attack-count columns were removed. The table shows "Appearances in reports (30 days)" and "Attack days (30 days)"; the filter uses appearances.
- **Rule preview** now splits matching IPs into new blocks, already blocked and excluded ranges, so the numbers add up.
- **Monitoring**: the top toolbar is compact. Main actions stay visible; SNMP credentials, maintenance windows, policies, NOC dashboards and the sound test moved to a "More" menu, and the sound switch is an icon. The group list shows the number of targets in each group and no longer stretches.
- **Device backups**: the versions side panel is compact (time with lines and size, change, icon buttons) and never scrolls sideways.

### Fixed
- Dashboards: the target list in widget settings is now a searchable checkbox list filtered by the chosen group and service type, with "All shown" and "None"; selecting and removing targets works without Ctrl-click. The services widget explains its columns.
- Dashboards: right-to-left and left-to-right alignment of table columns.
- Dashboards: the response-time chart fits its widget instead of scrolling.
- Settings → Supplementary check: long addresses or paths no longer run into the "Type" column.
- NOC: the auto-rotation time setting explains when it applies, and the view tells you when only one dashboard has a rotation time.

## [1.59.0] — 2026-11-17

### Added
- **Block rules for non-malicious IPs** (Settings → FortiGate). The main rule does not change: only malicious IPs are blocked. In addition, you can define rules that also bring non-malicious IPs for blocking when all of a rule's conditions are met:
  - attack days in the last N days (different days on which the IP was in the Splunk output);
  - total attacks in the same window;
  - AbuseIPDB score range;
  - supplementary check result;
  - countries (in / not in);
  - ISP or usage type.
  Each rule has its own block duration in days. They follow the same path as malicious IPs: blocked when auto-block is on, otherwise sent to the approval list; excluded ranges always apply. After a block placed by a rule ends, counting starts again from zero. A preview shows how many IPs match now.
- **Addresses page**:
  - New columns "Attack days (30 days)" and "Attacks (30 days)". Attacks are now stored per day; for each day, the highest count reported by that day's Splunk runs is kept. The old "Attack count" column is now "Attacks (last Splunk run)".
  - Compact, searchable country picker with "only these" / "all except these".
  - Quick buttons for attack days (≥ 2, 5, 10 or a custom number).
  - "More filters": AbuseIPDB score range, attacks in 30 days, AbuseIPDB check days, supplementary check result, ISP/usage type.
  - When a filter is active, a bar offers "Block all of these…" (with the duration in days; already-blocked IPs are skipped; the final list is still approved on the Tools page) and "Save as block rule…".
- **Supplementary check: source manager** (Settings → Supplementary check). Every source, including the defaults (FFraud, FireHOL, IPsum, AFTA, internal list), can be edited, turned off or removed; "Restore defaults" brings them back.
  - New sources can be an internet address, a file on this computer (read on every run) or an uploaded file (stored encrypted).
  - Formats: one IP/CIDR per line, CSV (IP column, optional score column and minimum) or IPsum.
  - "Test" downloads or reads a source and shows the count and a sample before saving.
  - Same safety as before: only public IPs from internet sources, fingerprint check of the saved copy, and an enabled source that cannot be read stops the check instead of marking IPs clean.
- **Dashboards: five new widgets**:
  - Services table: Ping/HTTP/TCP status, current, average and maximum response time, availability, trend and HTTPS certificate days; sortable.
  - Response-time chart for up to 8 services.
  - Status tiles for NOC screens.
  - 24-hour availability bar.
  - SNMP table: ports (all / up / down / watched / busiest), hardware or OIDs of one device.
  Clicking a service opens its chart window.
- **Service chart window** (Ping/HTTP/TCP): cards for current, average and maximum response time, availability and outages, plus "Add to dashboard…" which adds a response-time chart for that service to a dashboard you can edit.
- About: an "Other apps by this publisher" section (shown when there are any).

### Changed
- Pages use the full window width on large screens (previously limited to 1500 px).
- The supplementary check log and summary list the matches per source.

## [1.58.1] — 2026-11-16

### Fixed
- **Linux folder backup could save a truncated `.tar.gz`** ("Unexpected end of archive" in WinRAR/7-Zip). OpenSSH can report that `tar` has finished before the last part of its output has arrived, and the download stopped at that point. The app now reads until the server closes the stream.
- Every archive is now checked as a complete gzip file before it is saved, and a single file is checked against its size on the server. An incomplete or broken download is not saved and the run is reported as failed.

## [1.58.0] — 2026-11-16

### Added
- **Text editor in file transfer.** Double-click a text file on the remote side (or select it and press "Edit") to open it in an editor like Notepad++: line numbers, syntax highlighting (shell, nginx, YAML, INI, JSON, XML/HTML, Python, SQL, TOML, Dockerfile, and more), find & replace with regular expressions (Ctrl+F / Ctrl+H), go to line (Ctrl+G) and save back to the server (Ctrl+S).
  - The file's encoding (UTF-8, UTF-8 BOM, Latin-1) and line endings (LF/CRLF) are kept; mixed line endings are reported.
  - If the file changed on the server since it was opened, saving asks whether to overwrite or reload.
  - Optional "Keep the previous version inside the app": before each save the current server content is kept encrypted (last 5 versions per file) and can be loaded back into the editor. Off unless you turn it on.
  - Binary files and files over 5 MB are not opened.
- **Linux folder backup** (Device access → Folder backup). A job backs up one or more folders or files of a shared Linux device over SSH into a folder you choose, as `<device>/<job>_YYYY-MM-DD_HHMM.tar.gz` (compressed, not encrypted).
  - `tar` runs on the server and its output streams straight to the destination; nothing is written on the server.
  - Exclude patterns, an optional sudo mode for files only root can read, and "keep the last N versions".
  - If a job has a single path and it is a file (for example an existing `.tar.gz`), that file is saved as it is, without being packed again.
  - If `tar` is missing on the server, files are copied over SFTP and packed by the app.
  - "Check paths" shows what each path is before saving. Each job keeps the history of its last 20 runs (size, files, duration, warnings).
  - Schedules: Automation → SSH schedules → type "Linux folder backup".
  - New access sub-section "Linux folder backup" under Device access (admins).

### Changed
- **Config backup page reworked for many devices.** Search, filter (backup on/off, failed, no version) and sort the device list. Shift+click selects a range and Ctrl+A selects all filtered rows. A bar that stays on screen offers "Back up now", "Download latest (zip)", backup on/off and "Clear selection" for the selection. Ticking no longer jumps the list back to the top. Clicking a row opens that device's versions in a side panel. After a group backup finishes, "Download these (zip)" saves exactly the devices that were just backed up.
- "My tasks" (checklists, to-dos, messages) is only part of the full build, not of custom builds.

### Fixed
- Persian interface: in the network scan and DNS results, the table header and cells were not aligned (header right, data left). Both are left-aligned now.

## [1.57.0] — 2026-11-15

### Fixed
- **Modular builds: Settings → General → "Active parts and tools" listed every section** (security, device access, …) even in a monitoring-only build. It now shows only the sections that are part of the build, and the preset buttons ("Monitoring only", …) are hidden when the build has a single section.
- After sign-in, a user who may not open the current page is sent to the first page that exists in this build (it was always the security dashboard).

### Security
- **dnspython ≥ 2.9.2** (CVE-2026-128089, reported by pip-audit for 2.9.0). `build.bat` also applies the minimum versions of `requirements.txt` when a `requirements-lock.txt` is used, so an older lock file cannot bring back a vulnerable version.

### Changed
- Release notes on GitHub now include the changes of every version since the last published release (not only the newest one).
- `build.bat portable` (used by the release script) builds the full app without showing the build menu, and the menu falls back to the defaults when there is no keyboard input. Before, publishing stopped with `EOFError` at the menu.

## [1.56.0] — 2026-11-15

### Added
- **Modular builds.** `build.bat` now asks what should be inside the exe, or takes it as arguments:
  `build.bat full`, `build.bat monitor`, `build.bat monitor server`, `build.bat sec+dev client portable`.
  - Sections: `sec` (security), `dev` (device access), `monitor` (monitoring), `asset` (assets), `offline` (offline tools). Modes: `both`, `client`, `server`.
  - A section that is left out is really not in the exe: its engine code is replaced by empty stubs, its scripts are not shipped, its API methods are removed and blocked, and its libraries are not bundled (for example no netmiko/paramiko/pyserial/dnspython in a monitoring-only build). What a kept section needs from another one stays (assets keep the SSH and SNMP engines).
  - Sign-in, users and groups, encryption, database, settings, history and audit log, tasks, notifications, About, licence and author are part of every build.
  - A custom build has its own exe name and installer (`AutoKRP-Monitor.exe`, `AutoKRP-Monitor-Setup-X.Y.Z.exe`, own install folder) and uses the same data folder as the full app; data of missing sections is left untouched. About shows the build type and its sections.
  - A build made for one mode only starts in that mode and refuses the other one.
  - The full build is unchanged, and the working tree is never modified (the source is staged in `build\stage\`). See "Modular builds" in the README, `dev\mkbuild.py` and `autokrp\buildcfg.py`.

### Changed
- In a build (or for a user) without the security section, pages and controls that only make sense with it are hidden: security dashboard, Tools, Addresses, general statistics, the scheduled security jobs tab, test-mode banner and switch, and the related history filters. The app opens on the first page that exists.

## [1.55.0] — 2026-11-14

A review release: every page was checked in Persian and English, dark and light, and at a small window size; the heavy pages were measured with 50,000 addresses.

### Fixed
- **Addresses table:** the ISP and Categories columns were squeezed and broke words letter by letter ("Digi / talO / cea / n"), making every row several lines tall. Text columns now keep a sensible width, and categories show at most two lines (full text on hover).
- **"Label: value" lists (IP details, About, …):** Latin values (IP data, versions, paths) were pushed to the far edge of the window, away from their labels. Values now sit next to the label in both languages.
- **About page:** the contact links were dark blue on the dark background and hard to read.
- **IP details:** the title showed the IP with Persian digits; Tor / Whitelisted showed raw `False`; "Last reported" showed a raw ISO timestamp.
- **Dashboards:** a small traffic widget with several ports could still end up with a scroll bar after the window was resized (the one-step size estimate was sometimes a few pixels short).
- **Network tools:** the Search button stretched across the whole form.
- **SNMP:** an unexpected error in the worker watchdog or in the live-chart poller could stop that background thread until the app was restarted (workers were then never restarted / live charts froze). Both loops now log the error and continue.

### Changed
- **Addresses with tens of thousands of IPs load lighter.** The list sent to the window is packed: empty columns are left out and repeated texts (ISP, categories, usage type, timestamps) are sent once. With 50,000 synthetic addresses the response went from about 18 MB to about 4 MB, and the window keeps far fewer duplicate strings in memory.
- Sorting the address list by IP is about ten times faster with large lists; typing in the search box of a large list no longer rebuilds the table on every keystroke.
- Dashboard "Live events": long messages show three lines; click a message to expand it.

## [1.54.0] — 2026-11-10

### Added
- **Temporary blocks on FortiGate (in days).**
  - Addresses → select IPs → "Block on FortiGate": choose the duration (by rules, permanent, 1 / 7 / 30 / 90 days or a custom number of days). It also works for IPs that are **already blocked**: after approval their block is removed and added again with the new duration (for example permanent → 30 days).
  - Settings → FortiGate → **Block duration (rules)**: conditions checked from the top, the first match sets the duration — country, AbuseIPDB score, ISP, usage type, Tor or source; for example "country is one of IR → 30 days", everything else the device default. The rules apply to manual and scheduled runs.
  - The approval page shows the duration of every IP; the Addresses list shows "until <date>" next to a temporary block. When the time is over FortiGate removes the block itself; the app notices it ("the temporary block ended") and, if the IP is seen again, checks and blocks it again from scratch.
  - Temporary blocks made by the app are no longer turned into permanent ones by "Convert automatic blocks to Administrative".
- **Terminal: search and session log.** Ctrl+Shift+F (or the Search button) opens a search bar for the active terminal: match count, next/previous (Enter / Shift+Enter), match case, all matches highlighted, Esc closes. "Save log" saves the text of the **whole session** from its start as a `.txt` file (plain text without colour codes). The log is kept in memory only (up to 20 MB per session) and is cleared when the terminal is closed; near the limit the app warns so you can save it, after that the oldest part is dropped.

### Changed
- FortiGate "ban expiry" is now set in **days** ("Default block duration"; 0 = permanent). An existing value in seconds is converted to days, rounded up.
- Search in the terminal uses the official xterm.js search add-on (MIT), shipped in `ui/vendor`.

### Fixed
- **File transfer: transfers that hung forever and could not be cancelled.** An SFTP transfer had no timeout, so on a dropped or silent connection it waited forever without an error; the files queued behind it stayed "transferring", and Cancel only set a flag that a stuck transfer never saw. Now:
  - files waiting for their turn are shown as **Queued** and can be cancelled at once;
  - SFTP reads and writes time out after 60 seconds with a clear message, and a transfer without any progress for 2 minutes is stopped; the queue then continues with the next file;
  - Cancel closes the data stream, so a stuck transfer stops immediately;
  - closing a connection (or an idle timeout) ends its transfers with an error instead of leaving them behind.

## [1.53.0] — 2026-11-10

### Added
- **PostgreSQL 16+ as the app database** (Settings → Database, and the first-run choice), in both client and server mode, on a separate server. Same options as MySQL/MariaDB: storage mode (encrypt sensitive columns / readable / fully encrypted), TLS (default, required, verify CA, verify CA and server name) and a connection test that shows the server version, TLS and whether the database exists.
  - The current data (local file or MySQL) is moved to PostgreSQL automatically; the database and tables are created and updated automatically (the user needs `CREATEDB`, or create the database yourself with `ENCODING 'UTF8'`, plus `CREATE` on its `public` schema).
  - Chart data and Traps/Syslog can also be stored in PostgreSQL (daily/monthly partitions; old data is removed by dropping partitions).
  - Only one AutoKRP uses a database at a time (advisory lock). RESET also removes the AutoKRP tables in PostgreSQL.
  - Driver: `pg8000` (pure Python, BSD-3).

### Changed
- Database texts in the UI are no longer MySQL-specific; the side bar and the database status show which engine is in use.

## [1.52.0] — 2026-11-10

### Added
- **Windows installer (build from source).** `build.bat` now builds the portable `dist\AutoKRP.exe` **and** an installer `dist\AutoKRP-Setup-X.Y.Z.exe` (Inno Setup, installs to `C:\Program Files\AutoKRP`, Start menu, uninstall entry). `build.bat portable` builds only the portable exe. **Releases still contain only the portable exe**; see "Installer (build it yourself)" in the README and `vendor/README.md`.
  - The installed app **continues with the existing data**: it uses the same data folder as the portable exe for the same Windows user (nothing is moved or copied). Uninstalling never deletes data.
  - A running AutoKRP (also the portable exe in the tray, or the background server) is closed before installing; after setup the app starts as the user who ran it, not as Administrator.
  - Build tools go into `vendor\` (not committed): the Python 3.14 Windows installer (used only if no Python 3.14 is found; installed into `.pybuild\`, no PATH change) and the Inno Setup installer (used only if Inno Setup is not installed; installed into `.innosetup\` for the current user). The build venv is re-created when the build Python version changes.
- `--quit-running`: closes a running AutoKRP of the same Windows user (desktop, server window, background server, Demo). Used by the installer.
- Server window: if auto-start still points to another copy of the program (for example the portable exe after installing), it says so and offers **Update to this copy**.

### Changed
- Desktop mode: the instance-control "STOP" command now closes the app completely (before, it was ignored by the desktop window).

## [1.51.0] — 2026-11-08

### Added
- **Dashboards — map widget "Focus" view.** Pick a central device (for example the core router) and depth 1 or 2: the widget shows only that device and the devices linked to it, laid out automatically around it and large enough to read. A down link is thick, red and dashed, and the number of down links is shown on the widget.
- **Map widgets stay readable when small.** Nodes, links and labels no longer shrink below a readable size (without overlapping); when space is tight, names are shown only for devices with a problem (hover for the rest).

### Changed
- **Closing the window while the interface is locked** no longer quits silently and stops monitoring. The usual "Close the app" dialog appears on top of the lock screen: "Keep running in background" needs no password; "Close completely" needs the master password (or an admin's user name and password) and is recorded in History. A full lock still closes directly, because monitoring is already stopped.
- The "Full lock" description now says that data the app has already opened stays in its memory until it is closed.

### Fixed
- English UI: several texts stayed in Persian — the "Export configuration package" history entry, the App CPU / data size figures on the health card, the SNMP "no answer" outage reason with the v3 hint, and numbers followed or preceded by Persian words in general.
- English UI: chart axes in dashboard widgets showed Persian digits.
- Desktop with a master password: when the terms of use change, they are now asked again after unlocking (before, the check ran while the app was still locked and was skipped).
- The sign-in file of a password-protected desktop (`.client_auth.json`) is re-created on every unlock if an earlier write failed; RESET also overwrites `.data_key.k` before deleting it.

## [1.50.0] — 2026-11-06

### Security
- **Desktop (client) mode with a master password now protects all data, not only the secrets.**
  - Before 1.50 the master password only locked the vault (API tokens and device passwords). The key for everything else — settings, database, IP history, device list, config backups, logs, monitoring data, My tasks and messages — was kept with Windows DPAPI. Any program running as the same Windows user, for example a modified build of AutoKRP made from the source, could read that data without the password.
  - Now that key is encrypted with the password-derived key (`.data_key.k`). Without the master password, a user's password or the recovery code, nothing can be opened, even by modified code. Until the password is entered the app shows only the lock screen; nothing else is loaded and no automation runs.
  - Before sign-in only `.client_auth.json` is readable: for each user the name and their key encrypted with their own password, plus the recovery-code record (encrypted with the code). Roles and settings are not in it, and changes to it (for example showing a disabled user as enabled) are rejected after unlocking.
  - **Upgrade:** existing data is moved automatically the first time you unlock 1.50 with your password; the old DPAPI key file is overwritten and deleted. Nothing to do. Simple mode (no password) works as before.
  - Changing the password, enabling/disabling users and the recovery code keep working; an interrupted key change can still be opened with the old or the new password.
- **Clear warnings for "Open automatically" (desktop) and "Auto-unseal" (server).** While either is on, a key is kept with DPAPI, so any program running as that Windows user / on that server — including a malicious or modified build of AutoKRP — can open all data and secrets and use them against FortiGate, Splunk, Redmine and devices. The security settings now show whether data can be opened without a password.
- A locked settings file is no longer treated as damaged (it was renamed to `settings.bad.dat` and replaced with defaults if something tried to read it without the key).

### Fixed
- **Dashboards: chart widgets (port traffic, metrics) show the whole min / average / max / last table without scrolling.** The chart shrinks to the free space; in small widgets the table gets more compact and, if needed, smaller. In a very small widget with many ports only the numbers are shown (a tooltip says to enlarge the widget). Short charts use fewer grid lines so the labels do not overlap.

### Changed
- Repository: `.bat`, `.cmd` and `.ps1` files always use CRLF line endings (also in GitHub's "Download ZIP"); new runtime files are in `.gitignore`.

## [1.49.0] — 2026-11-05

### Added
- **Sharing tasks between users** (available when users are set up, in server mode or desktop multi-user mode).
  - **Checklist tasks** can be personal, or shared with the team in one of two ways:
    - **One tick for all**: one person ticks, and everyone sees it done, by whom and with the note.
    - **Each person ticks**: every member has their own tick, missed items and history.
  - A shared task can go to all users or only to chosen members. Only its creator can edit or delete it.
- **Assigning To-do tasks**: a To-do task can be assigned to another user.
  - The assignee sees it with "from …", can tick it and gets an automatic message.
  - When the assignee marks it done, the creator gets a message.
  - Only the creator can edit or delete the task.
- **Messages** (My tasks → Messages): short direct messages between users.
  - A list of people with unread counts, a conversation view that updates every few seconds, read marks (✓✓), and Enter to send.
  - Unread messages count in the sidebar, and a notice appears when a new message arrives.
- **Remind…** on any checklist or To-do task sends the task, with its title and an optional note, to another user as a message.
- Messages are kept for one year and are stored in the app database (encrypted columns in MySQL "cols" mode). Users can only read their own conversations.

## [1.48.0] — 2026-11-05

### Added
- **My tasks → To-do** (one-off tasks with an optional due date).
  - **Quick add**: type a title and press Enter. You can also pick the due date from the calendar and mark the task as important (★).
  - The list is grouped into **Overdue** (in red; stays until done), **Today**, **Tomorrow**, **Next 7 days**, **Later**, **No date** and **Done** (last 30 days, collapsed). Important tasks come first.
  - Each task has an optional time, a multi-line note, an in-app reminder on the due date and an optional **reminder email** on the due date (at the set time, or 09:00).
  - Overdue and today's To-do tasks also appear on the **Today** tab and in the sidebar count.
- **Month calendar** beside the To-do list (Persian or Gregorian, following the app setting). Days are marked with dots for open, overdue and checklist tasks.
  - Click a day to see that day's To-do tasks, checklist items and completed tasks, or to add a task for that day.
- Each user sees only their own tasks (all roles). Sharing between users and messages come in 1.49.

### Changed
- The reminder email subject is now "Reminder (My tasks)".

## [1.47.0] — 2026-11-05

### Added
- **My tasks: recurring checklist** (new page in the sidebar, with a count of what is left today).
  - Repeat a task **daily** (on the company's workdays), **weekly** on any days you pick, **monthly** on a day of the month or the last day (Persian or Gregorian calendar, following the app's calendar setting; a day the month doesn't have falls on the month's last day), or **one time** on a date.
  - **Today** lists what is due, with a progress bar. Tick a task when it's done, skip it, or add a short note to the tick.
  - A task that wasn't done shows at the top on the following days, marked **Missed**, until it is ticked or skipped (up to 60 days back). All missed occurrences of a task can be ticked or skipped at once.
  - **Coming up** shows the next occurrences. **Checklists** lists all tasks with their rule, next due date, the last 30 days (done of due) and the tick history.
  - Optional **reminder time**: an in-app notice if the task hasn't been ticked by then, and optionally a **reminder email** (to addresses set on the task, or to the recipients in Notifications settings). At most one email per occurrence.
  - **Workdays** (which days count as "daily") are chosen by an admin, because they differ between companies. The default is Saturday to Thursday.
  - Dates are picked from a calendar.
  - Each user sees and ticks only their own tasks (all roles, including read-only). Sharing between users and messages come in a later version.
  - Data is stored in the app database (encrypted columns in MySQL "cols" mode).

## [1.46.1] — 2026-11-05

### Changed
- **Extra check sources look and work the same.** FFraud, FireHOL Level 1, IPsum, AFTA IOC and the local list are now identical cards: on/off switch, short description, action button, status line (saved copy, IP and range counts, last error) and a collapsible **Settings** part.
  - Each online list's URL can now be changed (empty = default, https only), e.g. for an internal mirror. Changing the URL forces a fresh download before the list is used.
  - Download settings shared by all online sources (refresh interval, stale-copy limit, timeout, SSL check) are in one section below the cards.

### Fixed
- Web mode: the sidebar showed an unneeded scrollbar at 100% browser zoom on some screen heights. Compact spacing now starts earlier, so the sidebar fits from 700 to 1040 px height without scrolling.

## [1.46.0] — 2026-11-05

### Added
- **Tamper-evident audit log** (Settings → Audit log, main admin only).
  - Every History event (sign-in, sign-out and failed sign-in with the client IP, changes to users, access and settings, tool runs, blocks, terminal, file transfer, …) is also written to an audit log.
  - Records are chained with HMAC-SHA256 using a key derived from the app's data key. **Integrity check** reports any changed, deleted or reordered record, including records removed from the end (signed chain head).
  - There is no way inside the app to edit or delete audit records (only a full RESET).
  - Cost: about 160 bytes and under half a millisecond per event; checking 60,000 records takes about a second.
- **Audit log forwarding to Syslog/SIEM**: RFC 5424 Syslog (structured data) or **CEF**, over **UDP, TCP or TLS** (certificate check optional), with selectable categories (sign-in, users/access/settings, security tools, device access, monitoring). Each message carries its chain signature.
  - With TCP/TLS, records are queued while the destination is unreachable and sent when it is back.
  - Optionally send earlier records when turning it on. A test message button is included.
  - The destination can only be changed by the main admin and is not taken from imported settings files.

### Note
- The audit log starts when you upgrade; earlier History rows are not added to it.

## [1.45.1] — 2026-11-05

### Fixed
- Network tools → MAC vendor: the IEEE update now sends normal browser headers and retries once (the IEEE server sometimes drops other clients). If the main list still cannot be downloaded, the message explains what to do. Only the main list (MA-L) is required; MA-M and MA-S are added when they download.

### Added
- **Import IEEE file…**: for networks where the IEEE site does not open, download `oui.csv` (and optionally `mam.csv`, `oui36.csv`) in a browser from standards-oui.ieee.org and import them; they are merged into the current table.

## [1.45.0] — 2026-11-05

### Added
- Network map editor: **⇄ Discover connections (ARP/MAC)** — no LLDP/CDP needed.
  - Select one SNMP device on the map to check only that device, or select nothing to check all SNMP devices on the map.
  - Reads the same tables as the "IP/MAC location" tool (ARP, MAC table, port names) plus the device's own interface MACs. Read-only, only when you press the button; no periodic polling is added and all the work is done inside the app.
  - Optionally reads just the interface MACs of the other devices on the map (one small column) so it can tell which device is behind each port.
  - Finds links between monitored devices with the ports on both sides and a confidence level. A switch is not linked directly to a device that is reached through another monitored switch. When a port sees several known devices and the direct neighbour cannot be told, you can pick it yourself.
  - Devices behind access ports become new map objects, named by IP (from ARP) or MAC vendor. Several devices on one port are shown behind an "unmanaged switch". Ports with many MACs (uplinks, virtual servers) are skipped; the limit is adjustable.
  - Results are reviewed in a window before anything is added; new objects are placed in free space, and Undo removes them.
  - Each device's result is saved (encrypted) and reused in other maps without reading the device again, unless you choose "Read again". It is removed when the monitoring target is deleted.

## [1.44.1] — 2026-11-05

### Changed
- Extra check, AFTA IOC list: accepted even when it holds only a few IPs (one IP per line). The other lists still need at least 50 entries, so an error page is never taken as a list.

## [1.44.0] — 2026-11-05

### Added
- Extra check: two free **public downloadable lists** as extra sources, each with its own switch and "Download now" (Settings → Extra check):
  - **FireHOL Level 1** — DShield, Feodo Tracker (abuse.ch) and Spamhaus DROP combined; few false positives.
  - **IPsum** — IPs that appear on several public blocklists; an IP counts as malicious from a minimum number of lists (default 3).
  - **AFTA IOC** — the IOC IP list published by Iran's AFTA center (afta.gov.ir).
  
  The lists are plain text, read only as data: lines that are not a valid IP or CIDR are skipped, internal and reserved ranges are never counted as malicious, size is capped, and the saved copy is checked against a fingerprint. No IP from your network is sent out and there is no per-IP quota. A failed download falls back to the saved copy within the allowed age, otherwise the check stops instead of treating IPs as clean.

## [1.43.0] — 2026-11-05

### Added
- Addresses: **Remove from list** (admin only) for the selected IPs. They are checked again from scratch (AbuseIPDB and extra check) the next time they arrive from Splunk or another input. Past statistics and history are kept; an existing FortiGate block is not removed.
- Config backup: **several commands per device type** (one per line). All outputs are saved in one backup file, in order, each under a `##### command` heading. A single command is stored exactly as before, so comparisons with older versions are unaffected.
- A faint handle in the middle of the side menu's edge collapses or expands the menu (same as the button next to the logo).

### Changed
- Extra check results in a run now list only malicious IPs; the number checked and the number clean are shown above (the full report is still in the exported files).
- SNMPv3: the DES privacy option is now labelled "DES (DES-56, CBC)".

### Fixed
- Server health: "data growth per day" could show a huge value (for example 139 MB/day) because the difference between two samples 30 minutes apart was multiplied by 48, so a temporary file (backup zip, export, database save) looked like daily growth. It is now estimated from at least 6 hours (up to 24 hours) of samples, ignoring short spikes, and is shown only after 6 hours of running.

## [1.42.1] — 2026-11-02

### Fixed
- Desktop: clicking an export button again while its **Save as** window was still open opened a second file window, which could freeze or crash the app. Only one file open/save window can be open at a time now (a second request shows a message), and the configuration/settings export buttons are disabled while their window is open.

## [1.42.0] — 2026-11-02

### Added
- **Widget dashboards** (new **Dashboards** page in the side menu), similar to OpManager or Zabbix:
  - Each dashboard has **several pages**; each page is a 12-column grid of widgets you can **drag, resize, configure, duplicate and delete**. Add widgets by clicking them in the widget list or dragging them onto the page.
  - Widgets (monitoring only): device status counts, problems by severity, current problems, port traffic chart (up to 4 ports), value chart (CPU, memory, temperature, disk, response time), gauge with warning/critical thresholds, single value with trend, Top-N (CPU, memory, temperature, response time, port traffic, lowest availability), availability table, network map, clock, latest traps and syslog, and free text.
  - Each widget can be limited to a group or to selected targets, and chart widgets can use their own time range.
  - **Shared dashboards** are created and edited by an admin or a user with Monitoring "Run" access; **personal dashboards** can be made by any user and are visible only to their owner.
  - **Slideshow** of pages with a per-page time, **fullscreen** (F), and a sample layout for a quick start.
  - Widget data comes only from the normal monitoring checks; dashboards add no extra load on devices.
  - New access item and on/off switch: Monitoring → Dashboards.
  - Shared dashboards are included in the configuration package (targets and maps are matched to the new IDs on import).
- **Collapsible side menu**: the side menu can be collapsed to icons only for more room (names show as tooltips). The choice is remembered in this browser.
- Temporary live check: click a port in the port list to chart it live (up to 5 ports).

### Fixed
- Temporary live check: after **Stop**, or after the session ended, choosing an interval did not start it again; there is now also a **Start again** button. The first values now appear within a few seconds even with the 30-second interval, and the live tab works even before the first normal check of the target.
- Configuration package: importing several access groups on a fresh installation could fail with "only the main admin…" after the first group.

## [1.41.2] — 2026-11-02

### Changed
- Configuration package: **saved Splunk queries, FortiGate tasks** (for example block an IP or create an Address) **and Redmine ticket templates** are now their own import items, add-only like everything else. Existing queries, tasks and templates are kept, new ones are added and same-name ones are skipped. Applying the Splunk, FortiGate or Redmine settings section no longer replaces these lists.

## [1.41.1] — 2026-11-02

### Changed
- Configuration package import: the settings in the file can now be applied **per section**:
  - Splunk; AbuseIPDB; FortiGate (all devices and Python tasks); Redmine; email and notifications; DNS, scan and extra check
  - monitoring; Trap/Syslog; config backup, terminal, file transfer and offline updates
  - assets; automation; general and appearance; Active Directory
  
  Connections that are not yet set up on this installation are ticked by default. Sections that would overwrite an existing setup are marked. Trap/Syslog settings (previously skipped) and Active Directory settings (server mode) are now imported too.
- Settings exports and the configuration package no longer contain SNMP trap communities (treated as secrets, like tokens and passwords).

## [1.41.0] — 2026-11-02

### Added
- **Full configuration package** (Settings → General, main admin only): export and import the whole configuration in one JSON file, **without any passwords, secrets or tokens**.
  - **Included**: settings, credential profiles (name and username only), devices, scripts, monitoring targets (with dependencies, policies and display templates), monitoring policies, display templates, NOC dashboards, network maps (with background images and submaps), maintenance windows, API connections and their saved requests, access groups, automation jobs and SSH schedules.
  - **Not included**: users, uploaded icons and MIB files, and data (history, addresses, chart data, config backups).
  - **Import only adds**: nothing is deleted or overwritten.
    - An item whose name already exists is skipped, and references point to the existing item (for example, a device on an imported map links to the device you already have).
    - References between items are rebuilt with the new IDs.
    - Imported jobs and schedules arrive turned off for review.
    - Applying the file's settings is optional; passwords, users, access, accepted terms and active parts are never changed.
  - A preview shows new and same-name items per section. Afterwards a report lists what was added or skipped, any errors, and which devices, profiles and API connections still need a password or token.
  - Importing the same file twice adds nothing.

## [1.40.1] — 2026-11-02

### Changed
- The exe now carries Windows version information (Properties → Details): product name, version, description, author, copyright and the source link. Executables without it are more often flagged by antivirus heuristics. Generated from `autokrp/__init__.py` by `dev/version_info.py` in `build.bat` and the release workflow.

## [1.40.0] — 2026-11-01

### Added
- **API tool** (Device access → API), a simple request tool in the spirit of Bruno and Insomnia:
  - **Connections**: name, base URL and authentication (none, Basic, Bearer token, API key in a header or in the URL), TLS certificate check, timeout and default headers.
    - Passwords, tokens and keys are stored in the encrypted secret store and never sent back to the interface.
    - Admins create shared connections; operators create personal ones.
  - **Requests**: GET, POST, PUT, PATCH or DELETE with a path, parameters, headers and a body (JSON with "Format JSON", text or form).
    - Pasting a URL with `?a=1&b=2` splits it into parameters.
    - Enter or Ctrl+Enter sends. POST, PUT, PATCH and DELETE ask for confirmation first, unless switched off until the app closes.
    - Requests can be saved under their connection.
  - **Responses**: status, time and size; formatted, coloured JSON, the raw text and the response headers; copy, or save as a file.
    - Responses over 5 MB are truncated.
  - **Request log in the database**:
    - Records who, when, which connection, method, URL, status, duration, the request headers and body, and the first 4 KB of the response.
    - Passwords, tokens, keys and sensitive field values are masked.
    - Admins see everyone's requests; others see only their own. Each request is also recorded in History.
  - It appears in the parts tree ("API tool" under Device access): it can be turned off for everyone or limited per user and group (view = connections and log, run = send and edit).

### Fixed
- In server mode on short browser windows, the bottom of the side menu (language, version, user) was cut off. The menu is now more compact on short screens and scrolls when needed.

### Changed
- THIRD_PARTY_NOTICES lists `autokrp/trapdb.json` (trap names and descriptions extracted from vendor MIB files).
- The exe build explicitly includes the map, terms and API tool modules.

## [1.39.0] — 2026-11-01

### Added
- **Terms of use and disclaimer**:
  - Shown on the very first start, before the data folder and run mode (client or server) are chosen, and again inside the app before anything else.
  - The program cannot be used until the text is accepted. "I do not accept" closes the app (desktop) or signs out (server).
  - Acceptance is recorded with its time and text version. The desktop accepts once per installation; in server mode every user accepts once. Everyone is asked again only when the text changes.
  - The text can be read again under About.
- **Parts and tools as a tree** (Settings → General):
  - Each section (Security, Device access, Monitoring, Assets, Offline tools) has a switch, and its sub-items have tick boxes:
    - Device access: devices and commands, config backup, terminal, file transfer, TFTP server, serial console, network tools
    - Monitoring: Trap/Syslog, maps, automatic LLDP map, NOC, live check
    - Assets: asset scan
  - Turning something off **really stops it** for everyone, not only hides it:
    - Monitoring checks, SNMP workers and Trap/Syslog listeners stop.
    - Open terminal and file-transfer sessions are closed and the TFTP server is stopped.
    - Scheduled config backups and asset scans are skipped.
    - The matching API calls are refused.
  - Before saving, a confirmation lists what will be turned off. Presets: all on, monitoring only, device access only, security only.
- **Access per sub-item** (Settings → Users → Access):
  - Groups and per-user exceptions use the same tree with hidden / view / run.
  - A sub-item is "same as section" by default and can never have more access than its section.
  - Access only limits those users and never stops a service.
  - Existing groups and users keep exactly the access they had.

## [1.38.0] — 2026-11-01

### Added
- **Network maps** (Monitoring → Maps): hand-drawn maps of your network. They do not need LLDP or CDP, which are often turned off for security.
  - **Maps list**: one card per map with a preview, the number of devices that are up, down or warning, a group filter and "problems only".
  - **Live view**:
    - Devices are colored by state. A device that is down glows red. A device whose parent is down is purple. A device with an alert is orange.
    - Links connect port to port and are colored by load (green, yellow, orange, red). A port that goes down turns the link red with a ✕. A link to a device that is down is red and dashed. VPN and wireless links are drawn dashed.
    - Hover a device or link for details (ports, speed, in/out, how long it has been down). Click a device for its details, or a link for that port's chart.
  - **Labels** can be chosen per map and switched in the view:
    - device: name, name and IP, name and CPU/memory, or none
    - link: load %, in/out bps, port names, or none
  - **Problems only**: healthy parts are dimmed and a list of problems is shown. Click a problem to zoom to it.
  - **Submaps**: a map can contain another map, shown with the worst state inside it. Click it to open, with a path back.
  - **Editor**:
    - Drag (or click) monitored devices onto the map.
    - Draw a link by clicking two devices and choosing the port on each side from the device's port list, with up/down state, speed, ports already used, and the LLDP neighbour if a scan exists. Line types: cable, fiber, VPN, wireless, or no port (state from the two devices only).
    - Add areas (room, floor, building), text labels, clouds/ISPs, unmonitored devices and submaps.
    - Optional background image (PNG/JPG up to 2 MB, e.g. a floor plan), snap to grid, auto layout, undo/redo (Ctrl+Z / Ctrl+Y) and Delete. You are asked before leaving with unsaved changes.
    - "Suggest links from LLDP" is optional and only uses the last neighbour scan.
  - **Full screen / wall display**: full screen with a status summary and clock, rotating between maps every 30 s to 5 min.
  - Map state comes from normal monitoring data. **No extra SNMP requests** are sent to devices.
  - Anyone who can see Monitoring can view maps. Creating and editing needs "Run" access to Monitoring.
  - A device the viewer may not see is shown without its name or state, and other users cannot add it to their own maps.

### Changed
- The 1.26 neighbour map tab is now called "Automatic map (LLDP)" and comes after "Maps".

## [1.37.0] — 2026-11-01

### Fixed
- A chart tooltip could stay on screen after its window closed or the chart redrew. It now disappears when the chart redraws, the window closes, the page scrolls or the mouse leaves.
- The "close the app" question opened behind the NOC view. Windows opened over the NOC are now shown on top.
- History looked like it lost older entries. Only the latest 3,000 rows were loaded. History is now searched, filtered and paged on the server across all entries, with a time-range filter.
- The chart range controls were unclear. The buttons now have labels (Previous, Next, Wider range, Auto refresh). Auto refresh redraws immediately when switched on and shows the time of the last refresh. It explains that it only works for ranges ending "now".

### Added
- **Addresses**:
  - an exact **country filter** (a list of countries with counts, instead of a text search that also matched ISP/domain)
  - a **"days checked ≥ N"** filter, to select, for example, clean IPs of one country seen on many days and block them by hand
- **Temporary live check** (SNMP detail → "● Live"): CPU, memory and the traffic of every port every 5, 10 or 30 seconds, for troubleshooting.
  - Nothing is stored, and normal checks, counters, alerts and charts are untouched.
  - It stops when the window closes or after 15 minutes, and needs "Run" access to Monitoring.
- **Traffic of all ports** in one view (SNMP detail → Charts): a heatmap with one row per port over the chosen time range.
  - Colors show % of port capacity, or are relative to the busiest port when the speed is unknown.
  - Click a row to open that port's chart.
- **"Monitoring only"** preset (Settings → General): turns off every tool except Monitoring. When a user has no security tools, the menu hides the security pages and opens on Monitoring.
- An approximate data-size note next to the detailed-data resolution: 1-minute data is kept unmerged for the whole retention period, and retention 0 keeps it forever.

### Changed
- **Run files**: when a run ends, its log text is stored (compressed) in the database and the run folder, including its CSV files, is deleted. Existing run folders are converted the same way at startup. History "View" shows the log from the database. File export is only available while a run is in progress.

## [1.36.0] — 2026-10-31

### Added
- **Vendor display templates** for **Cisco** (Catalyst / Nexus / ISR), **Juniper** (EX / MX / SRX), **Extreme** (EXOS) and **FortiGate**. An SNMP device without a chosen template gets its vendor's template automatically once the vendor is detected (sysObjectID). A template picked by hand, or a server/PC/storage icon, still wins.
- **Summary blocks** for the SNMP detail page, ordered and switched on/off per template:
  - indicators, including a warning when the device restarted in the last 24 hours
  - hardware health tiles for temperature, fans, power supplies and sensors
  - CPU per stack member or module, and memory pools
  - Juniper component table (Routing Engines, FPC, PIC, fans, PSUs) with state, temperature and CPU, from the same `jnxOperatingTable` that was already read
  - busiest ports, with in/out bars
  - ports with errors or discards
  - alarms and device details
- New card fields: **hardware health** and **ports with errors**.
- FortiGate **active sessions** are now kept in history, with a 24-hour sessions chart.
- The demo mode includes Juniper, Extreme and FortiGate devices (by device type or name).

### Changed
- Card values are shown as separate chips, so mixed right-to-left and left-to-right text no longer wraps into one jumbled line. Latin device and component names keep Latin digits.
- No new SNMP OIDs are read; the new blocks only display data the app already collects.

## [1.35.0] — 2026-10-31

### Added
- **Table view** on the Monitoring page, next to cards (in the style of PRTG): one row per target, with these columns:
  - status, name, address, group, policy
  - response time, 24-hour availability, CPU, memory, temperature, disk, uptime
  - ports up, traffic of the display ports with a small chart, alerts, last check, interval, method

  The table can be sorted, filtered (problems / down / alerts / maintenance / paused), searched and filtered by group. It is paged at 25 to 200 per page.
- **Customize mode**: change columns and their order, page size, display templates of selected devices and the display ports of each SNMP device. Nothing is saved until **Apply**; **Cancel** discards everything.
- **Saved views** per user (layout, columns, filter, search, group, sort).
- **Device display templates**: what is shown, and in which order, on the card and on the SNMP detail page (sections and summary charts).
  - Five built-in templates: switch, router/link, firewall, server, generic. A device without a template gets one automatically from its icon.
  - Admins can copy and edit templates.
  - Templates only change the display; what is read is still set by the monitoring policy.
- **Display ports**: up to 4 ports per SNMP device whose traffic is shown in the table, the card and the NOC. By default these are the watched ports, otherwise the fastest ports that are up. A short in-memory history feeds the small charts.
- **NOC dashboards**: named dashboards (admins) with:
  - their own targets (all, groups or individual targets)
  - a tiles, table or mixed layout
  - large tiles for important devices
  - up to 12 uplink traffic charts
  - optional problems column and recent-events feed

  Each dashboard has a fixed address (`#noc/<id>`) that opens directly after sign-in. `#noc/rotate` cycles through dashboards that have a rotation time.
- **Trap/Syslog events in MySQL/MariaDB** (table `akrp_ev`, daily partitions), using the same "monitoring data location" setting as chart data.
  - Type, target and source are filtered in the database; message text follows the database mode (the source address is hidden too in "fully encrypted" mode).
  - Existing event files are moved in the background, and searches read both files and MySQL.

### Changed
- The Monitoring page now refreshes with `mon_rows` every 5 s: only changed targets are sent (about 24 KB instead of about 0.5 MB with 500 targets). The full list is reloaded only when targets, policies or templates change.
- New targets get their first check within 10 s (was up to 30 s).
- The 24-hour availability bar on cards is cached per minute (cheaper with many targets).
- MySQL reset also removes `akrp_ev`.

## [1.34.0] — 2026-10-31

### Added
- **SNMP worker processes (multi-core)**: SNMP polling now runs in separate worker processes (the same AutoKRP executable started with `--snmpworker`), so it uses several CPU cores. Default is automatic (CPU cores minus one, up to 8); it can be set from 0 (inside the app, as before) to 16 in Settings → Monitoring. Workers only run while there is an active SNMP target.
  - Workers talk to the app over 127.0.0.1 with a one-time token (the same method as FortiGate Python tasks). Credentials never leave the machine.
  - On Windows, workers are placed in a Job Object, so they close when the app closes or crashes. They have no window. A crashed or hung worker is restarted, and its in-flight polls are re-run inside the app, so devices are not falsely reported down. Workers are recycled after 50,000 polls or 600 MB of RAM.
  - Measured on a 2-core Linux test machine with net-snmp agents (54 interfaces each):
    - 500 devices every 60 s: kept up, about 0.8 core.
    - 1,000 devices every 60 s: kept up, using both cores.
    - SNMPv3 (SHA/AES) costs about the same as v2c.
    - Unresponsive devices do not delay healthy ones.
- **Monitoring policies**: named profiles that set the check interval, failures before "down", SNMP retries, what to read (CPU, memory, disk, hardware, ports), which port counters to read (traffic, errors, discards), whose port history to store (all enabled / only up / only watched / none), whether to store history for system values, ports and custom OIDs, detailed-data resolution (**1 or 5 minutes**) and retention for detailed and hourly data.
  - Each target uses a policy or stays "Custom" (its own settings, as before).
  - Three presets are included: Critical (1 min, 1-minute data), Standard (5 min) and Light (10 min, status and CPU only).
  - Settings → Monitoring shows disk usage per policy.
- **Chart data in MySQL/MariaDB** (optional, when the app database is MySQL): monitoring time series go to the tables `akrp_ts_d` and `akrp_ts_h` over a separate connection.
  - The tables are partitioned by day/month when the server allows it, and old data is removed with `DROP PARTITION`; otherwise batched `DELETE` is used.
  - The format follows the database mode: readable JSON in "plain", compressed and encrypted otherwise.
  - Existing local files are moved to MySQL in the background. If MySQL is unreachable, data is written to local files and moved later. Charts always read both.
- Monitoring page warns admins when targets fall behind schedule or workers keep failing.

### Changed
- The monitoring target limit is now 2,000 (was 200).
- Checks are spread evenly over each target's interval instead of starting together.
- Static SNMP data (port names, descriptions, aliases, speeds, entity names) is cached for about 20 minutes and refreshed on reboot or when ports change. This cuts the work per poll by about a quarter.
- A device that does not answer the first request is reported after one timeout, without a second "is it alive" query.
- Ping on Windows uses the system ICMP API (`IcmpSendEcho`) instead of starting `ping.exe` for every check (IPv6 still uses `ping.exe`).
- MySQL reset also removes the monitoring time-series tables.

## [1.33.0] — 2026-10-31

### Added
- **About → Updates and security** (admins): checks whether a newer AutoKRP release is published on GitHub (with a link to the download page) and checks every library bundled in the app against the OSV vulnerability database (the same source pip-audit uses), showing the package, installed version, advisory ID, severity and the fixed version.
- The check runs **automatically once a day** (can be turned off) or with **Check now**. New findings are shown as an app notification and a badge on "About", and can be e-mailed (new notification event "Updates and security"). Each finding is reported once, not every day. Accepted risks (paramiko SHA-1 advisory) are listed but do not raise alerts.
- `build.bat` and the release workflow now bundle the exact list of shipped libraries (`dev/deps_snapshot.py` → `autokrp/build_deps.txt`) so the check knows what is inside the exe.
- Only the app version and the library names/versions are sent to GitHub and osv.dev; no organisational data.

### Fixed
- Console-cable dialog: listing COM ports can take several seconds on Windows; the list is now cached briefly and refreshed without overlapping requests (found in a memory-diagnostics log).

## [1.32.0] — 2026-10-31

### Added
- **Access groups** (Settings → Users and access), similar to the Django admin: each group sets a level for every tool and section — **Hidden**, **View** (results and information only) or **Run** (run and change) — and which shared devices its members see (all, by device group, or individual devices).
- Users belong to one or more groups and get the highest level among them; a per-user exception can replace any tool level or the device list. The "Read-only" role is capped at View.
- **Main admin**: one local admin (the first one by default) always has everything and is the only one who can change users, groups and access. Other admins are limited by their groups like everyone else.
- The interface follows the levels: hidden tools disappear, view-only tools have no run/change buttons, and the "Device Access" page opens on whatever the user may use (e.g. terminal only). History rows of hidden tools are not shown.

### Changed
- Every API call checks the user's level for the tool it belongs to, in both server and multi-user client mode; a tool switched off in Settings → General stays off for everyone.
- Existing users keep exactly their previous access until the main admin edits them (old role + tool ticks become user exceptions).

### Security
- Includes the 1.31.1 fix: `pyasn1>=0.6.5` (CVE-2026-119194, CVE-2026-119195, CVE-2026-119196, CVE-2026-119197).

## [1.31.1] — 2026-10-31

### Security
- Require `pyasn1>=0.6.5` (dependency of pysnmp and ldap3) to fix CVE-2026-119194, CVE-2026-119195, CVE-2026-119196 and CVE-2026-119197 reported by pip-audit during the build.

## [1.31.0] — 2026-10-30

### Added
- **Device Access** (the former "SSH" page): the terminal can connect over **SSH, Telnet or a console cable** (USB/serial COM port).
  - Console cable: ports are detected automatically when the cable is plugged in; speed (9600 by default), data bits, parity, stop bits, flow control; **Break** button (e.g. Cisco password recovery). Desktop (client) mode only — hidden in server mode.
  - Telnet: temporary connections and saved devices, with optional automatic login and `enable` using stored credentials (never sent to the browser). Clear warning that Telnet is not encrypted.
  - **MultiExec**: type once, send to all ticked terminals; **saved command buttons** per user.
- Saved devices have a **protocol** (SSH or Telnet); Telnet devices work for runs, connection tests, config backups and asset scans (network device types that netmiko supports over Telnet).
- **Network tools** tab: locate an IP or MAC on the network (switch, port, VLAN from SNMP ARP and MAC tables of the monitoring SNMP targets; Cisco per-VLAN tables), traceroute (the OS's own tool), IP owner lookup with RDAP, and MAC vendor lookup from the IEEE registry (bundled, updatable by an admin).
- Monitoring: optional **HTTPS certificate expiry warning** for HTTP(S) targets (n days before; e-mail event "certificate about to expire").
- Sections can now be marked client-only or server-only; client-only parts are neither shown nor callable in server mode.

### Dependencies
- Added `pyserial` (BSD-3-Clause).

## [1.30.0] — 2026-10-29 — first public release

First release on GitHub. Highlights of the current version:

- **Default language is English** on first run (Persian is one click away); first-run window, tray menu, server status window and messages follow the chosen language.
- Response pipeline: Splunk → AbuseIPDB → FortiGate → Redmine, manual or scheduled, with preview, approval and test mode.
- Tools page with table (CSV) hand-off between tools; saved and scheduled jobs.
- Several FortiGate devices; **Python tasks** (`plan(fg, rows, ctx)`) with dry-run, approval of each proposed request and change history.
- SSH: script library, multi-device runs, last-command output as CSV, config backups with diff and multi-device download, live terminal, file transfer, offline FortiGate updates.
- Monitoring (Ping/TCP/HTTP, SNMP v2c/v3, traps, syslog), asset inventory, statistics, offline tools.
- Client (DPAPI or master password, recovery code) and multi-user HTTPS server mode; everything encrypted at rest.

Earlier versions (1.0–1.29) were developed privately.
