<div align="center">

<img src="public/assets/img/logo.svg" alt="MSP Sentinel logo" width="96" height="96">

# MSP Sentinel

**Self-hosted security monitoring for MSPs.** Find what attackers can see and reach, across every client,
inside and outside the network, and get it fixed on time.

![Version 1.86.0](https://img.shields.io/badge/version-1.86.0-ff5a1f?style=flat-square)
![License AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue?style=flat-square)
![PHP 8.4](https://img.shields.io/badge/PHP-8.4-777bb4?style=flat-square&logo=php&logoColor=white)
![MariaDB](https://img.shields.io/badge/MariaDB-10.6%2B-003545?style=flat-square&logo=mariadb&logoColor=white)
![Self-hosted](https://img.shields.io/badge/self--hosted-your%20data%20stays%20yours-2ea44f?style=flat-square)

[Features](#features) · [Screenshots](#screenshots) · [How it stays safe](#how-it-stays-safe) · [Install](#install) ·
[Documentation](#documentation) · [What's new](#whats-new)

</div>

<p align="center"><img src="docs/images/dashboard.webp" alt="The MSP Sentinel dashboard: threat level, open findings, client risk grid, top exposures and live activity" width="900"></p>

## What it is

MSP Sentinel is a security product an MSP runs on its own server and brands as its own. It finds what attackers can
see and reach at each client, from the internet and inside the network, alerts on it, and tracks the fixes until a
check proves them. Its companion product, **MSP Align**, plans, reports and proves, using Sentinel's findings.

## Features

- **External exposure:** forgotten hostnames (DNS, certificate logs), gentle port scans, more than 30 firewall, VPN,
  hypervisor, NAS, backup and remote-access products recognized with their versions, TLS certificates.
- **Website and email:** HTTPS and security headers, cookies, exposed `.git`/`.env`/backups, CMS versions, SPF, DMARC
  and DKIM, DNS zone transfers and subdomain takeover.
- **Vulnerabilities:** matched with NVD, CISA's known-exploited list (KEV) and EPSS; "confirmed" and "possible" kept
  apart, versions never guessed.
- **Inside the network:** an outbound-only on-premises agent finds devices, services, certificates, risky protocols
  and Active Directory weaknesses; NinjaOne adds installed software, updates, antivirus and encryption.
- **Firewalls and switches:** read-only SNMP reads of Fortinet, SonicWall, UniFi and Cisco/Meraki devices: model,
  firmware, uptime, firmware vulnerabilities and end-of-life.
- **Linux servers:** the agent signs in read-only over SSH (its own key, pinned host keys) and Sentinel lists missing
  security updates from Debian, Ubuntu, Alpine, Red Hat, AlmaLinux and Rocky Linux data; package lists stay local.
- **Windows servers:** the agent signs in read-only over WinRM (HTTPS, pinned certificates, no admin rights) and
  Sentinel lists missing Windows updates from Microsoft's security data, plus vulnerable installed programs.
- **Windows, Mac and Linux:** computers the RMM doesn't manage are flagged, with Macs and Linux desktops recognized
  from the network (only when two signs agree).
- **Change tracking:** new Domain Admins, newly exposed ports and changed email records, with before and after.
- **Breached accounts:** weekly check of your clients' domains against known data breaches.
- **Prospect scans:** a quick, public-only check of a prospect's domain with a one-page branded snapshot for sales.
- **Fix workflow:** triage, owners, due dates, daily reminders and *verify fix* rechecks of one finding.
- **Pen-test engagements:** time-boxed deeper tests, approved before anything runs (by a second admin unless you turn that off), with a report and a retest letter.
- **Alerts and reports:** bell, email and Teams/Slack; branded executive and technical reports, frozen with a SHA-256.
- **Integrations:** ITFlow (clients and tickets), MSP Align (compliance), NinjaOne (devices), API and signed events.
- **Operations:** one-command installer, Update now, encrypted backups, health checks, audit log.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/images/client.webp" alt="A client's overview: risk gauge, open findings and attack surface (light theme)"><br><sub><b>Client overview</b> (light theme): risk score, findings, attack surface.</sub></td>
    <td width="50%"><img src="docs/images/findings.webp" alt="All findings with owner and due-date filters"><br><sub><b>Findings</b>: owners, due dates, overdue and due-soon quick links.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/finding.webp" alt="One finding with its fix card and history"><br><sub><b>A finding</b>: owner, due date, <i>verify fix</i> and full history.</sub></td>
    <td><img src="docs/images/website-email.webp" alt="Website and email security results"><br><sub><b>Website and email</b>: headers, exposed files, CMS versions, SPF/DMARC/DKIM.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/agents.webp" alt="On-premises agents for a client site"><br><sub><b>On-premises agents</b>: signed internal authorization, check-ins, kill switch.</sub></td>
    <td><img src="docs/images/device.webp" alt="An internal device with its services and findings"><br><sub><b>Internal device</b>: open services, certificates, software and findings.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/network-device.webp" alt="A firewall read over SNMP: brand, model, firmware, uptime and findings"><br><sub><b>Network device</b>: model, firmware and uptime read over SNMP.</sub></td>
    <td><img src="docs/images/devices.webp" alt="Internal devices with how each operating system was worked out"><br><sub><b>Devices</b>: Windows, Mac and Linux, with why each was recognized.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/changes.webp" alt="A client's change log: new Domain Admins, new ports and changed email records"><br><sub><b>Changes</b>: what changed since the last scan, risky ones flagged.</sub></td>
    <td><img src="docs/images/prospect-report.webp" alt="A one-page external security snapshot for a prospect"><br><sub><b>Prospect snapshot</b>: a one-page sales report from public checks.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/report.webp" alt="Executive summary report"><br><sub><b>Executive report</b>: branded, plain English, frozen with a SHA-256.</sub></td>
    <td><img src="docs/images/login.webp" alt="Sign-in page"><br><sub><b>Sign-in</b>: two-factor authentication is mandatory.</sub></td>
  </tr>
</table>

All screenshots use made-up clients and documentation addresses only.

## How it stays safe

- **Authorized targets only.** Nothing is scanned unless the client approved it in writing and you recorded it.
  Scope is checked again at the moment of scanning, and every active scan is logged.
- **Gentle by default.** Slow, rate-limited scans inside each client's scan window, with a global kill switch and a
  pause per client and per site.
- **Signed agent jobs.** Agents scan only the networks approved for their site, checked against a signature that the
  database alone can't forge.
- **Locked-down sign-in.** Mandatory two-factor authentication, built-in and custom roles (limited to chosen clients if you like), your own password for powerful actions,
  secrets encrypted at rest.

More in [docs/security.md](docs/security.md) and [docs/responsible-use.md](docs/responsible-use.md). Sentinel is
**not a PCI ASV scan** and not a substitute for an independent penetration test.

## Install

One line on a fresh **Debian 13** VM (Debian 12 and Ubuntu 24.04 also work):

```sh
curl -fsSL https://raw.githubusercontent.com/MSP-ALIGN/MSP-Sentinel/main/install.sh | sudo -E bash
```

A guided install asks seven questions (host name, HTTPS, firewall, fail2ban, automatic updates, backup passphrase,
first admin), shows a summary, then sets up Nginx, PHP 8.4, MariaDB, nmap, cron jobs and HTTPS. Upgrade later with
**Update now** under Administration → System, or `sudo msp-sentinel-update`.

Requirements, a development server, unattended installs and signed release archives: see
[docs/install.md](docs/install.md). Agents for client sites: see [docs/guides/agents.md](docs/guides/agents.md).

## Documentation

**New here? [Start here](docs/README.md)**: your first day, step by step.

| Guide | |
|---|---|
| [Your first client](docs/guides/first-client.md) | Add a client, record the authorization, run the first scan |
| [Findings](docs/guides/findings.md) | Read, triage and fix findings; owners, due dates, verify fix |
| [Search](docs/guides/search.md) | The top-bar search and the filters |
| [Coverage and metrics](docs/guides/coverage-and-metrics.md) | What is not checked yet; time to fix and fixes on time |
| [Reports](docs/guides/reports.md) | Executive and technical reports, monthly reports, PDF and CSV |
| [Pen-test engagements](docs/guides/engagements.md) | Create, approve, run and report a deeper test |
| [Changes](docs/guides/changes.md) | The change log: new admins, ports and email records |
| [Prospect scans](docs/guides/prospect-scans.md) | A quick public check of a prospect's domain, with a one-page report |
| [On-premises agents](docs/guides/agents.md) | Scan inside a client's network; Active Directory checks; network devices over SNMP |
| [Agent in Docker](docs/guides/docker-agent.md) / [on Proxmox](docs/guides/proxmox-agent.md) | Run the agent as a container or in an LXC |
| [Integrations](docs/guides/integrations.md) | ITFlow, MSP Align, NinjaOne, breach monitoring, API |
| [Alerts](docs/guides/alerts.md) | Email, Teams/Slack, notifications, fix reminders |
| [Users and security](docs/guides/users-and-security.md) | Roles, two-factor sign-in, users, API tokens, audit log |
| [Running the server](docs/guides/admin-system.md) | System page, updates, backups, retention, demo data |

Reference: [install](docs/install.md), [configuration](docs/configuration.md), [upgrade](docs/upgrade.md),
[backup](docs/backup.md), [operations](docs/operations.md), [API](docs/api.md) and more in
[docs/README.md](docs/README.md#reference). The same help is built into the app (**Help** in the menu).

## What's new

### 1.86.0 (2026-12-24): A cleaner, faster interface

The whole program was gone through page by page. Same colors, glow and radar; calmer pages, and fewer clicks per finding.

- **Findings open beside the list.** Click a finding and it slides in: assign it, verify the fix or decide it, then go to
  the next one (**J** and **K**, or the arrows) without losing your place. Works from Findings, a client's pages, the
  dashboard and Fix first. The full page is one click away, and Ctrl-click still opens it in a new tab.
- **The main menu no longer changes inside a client.** A client has a header with its name, risk, **Scan now** and
  **Create report**, and its sections as tabs. Click the name to switch to another client on the same page.
- **Findings views in one row:** All open, Fix first, Assigned to me, Unassigned, Overdue, Due soon, Accepted risks and
  False positives, with counts. One filter row applies as you choose; filters in use show as chips you can remove.
- **The dashboard and a client's Overview start with the work:** totals in one row, then Fix first beside the risk.
- **Shorter pages.** Agents shows the daily controls first and folds each setup part with its state. System is in tabs.
  Help lists its topics and opens the one you pick. A device lists each problem once.
- **Phones:** devices and agents fit the screen, and tab rows scroll sideways.
- Press **/** to search from anywhere.
- No migrations; agents don't need updating. Old links and bookmarks keep working.

### 1.85.4 (2026-12-24): Complete CVE lookups

**Sentinel missed most known vulnerabilities (CVEs) of the products it found.** It asked the NVD for one exact version,
and the NVD then leaves out most CVEs that give their affected versions as a range. Checked against the live NVD, it
found none of 16 for 7-Zip 23.01 (one of them known to be exploited), 2 of 73 for Samba 4.6.3 and 24 of 100 for FortiOS
7.2.5. This affected services on the internet, websites and installed programs; not Windows updates or Linux packages.

- **The fix.** Sentinel now asks for all CVEs of a product and compares the versions itself. One download also serves
  every version of that product.
- **Expect many findings after the update.** They are real, but most are not new. The first complete lookup starts by
  itself at the next vulnerability data run and can take an hour or more without an NVD API key.
- **No flood.** From that first lookup, only known-exploited findings alert people and open or reopen ITFlow tickets. The others
  show in Sentinel; start with **Fix first**. One message tells the team when it is done. "Open tickets for existing
  Fails" on the ITFlow page still opens tickets for them if you want that. Outbound event webhooks do report them all.
- **One ITFlow ticket per product and client.** CVEs of the same product share a ticket that lists them with the affected
  addresses, because one update usually fixes them all. Open tickets stay as they are.
- **Earlier decisions** on a program reopen when it turns out to have CVEs the decision didn't cover (a false positive), or
  serious ones (an accepted risk), as since 1.85.1.
- **Dry run first:** `php bin/cve-recheck.php [--client=ID] [--csv=FILE]` now also lists what would open. It changes
  nothing.

### 1.85.3 (2026-12-24): One computer, one device, and honest counts

The remaining medium fixes from the full review of the program.

- **Devices.** "localhost" is no longer used as a device's name: Sentinel takes its NinjaOne display name, DNS name or
  address instead, also for devices stored before. A computer that is off for a few days stays one device (it came apart
  into two, with a false "not managed" warning), and a device that got a new address no longer keeps the old one as its
  name. If NinjaOne suddenly reports no missing updates at all for a client, the earlier ones are kept until a sync about
  a day later says the same.
- **Scanning.** HTTPS on unusual ports (8006, 5001) is tested as HTTPS. DNS and email checks don't run after a scan was
  canceled or its window ended. Without nmap no scans are queued, instead of a failed one and an email every minute.
- **Default-password tests** stop trying logins on a host at the first lockout or block, whatever the service. Each
  account is written down before Sentinel tries it, so a run from Sentinel that dies halfway never leads to a second
  try. (An agent that dies during an internal test doesn't remember this yet.)
- **Reports** count only real fixes, like the Metrics page: not devices that are gone or an unlinked NinjaOne.
- **Vulnerabilities.** Exploit likelihood (EPSS) is fetched for installed software and missing updates too, not only for
  services on the internet.
- **Users.** A password or two-factor reset no longer locks out someone who signs in only with Microsoft. Unlinking
  someone's Microsoft account asks for your own password and says when it lifts a block. Breached addresses are masked in
  a finding's notes and history as well. A role with only the "due dates" right sees that form.
- **Running the server.** The System page and `bin/doctor.php` report a worker that starts but never finishes, and NVD,
  Microsoft, Linux and end-of-life data that got old. Data older than a week, no backup two days after installing or an
  almost full disk is now a failure. Failed NVD lookups and a feeds job that stopped alert admins. An upgrade that fails
  after the code was replaced keeps the scheduled jobs paused and says what to do. Signed pen-test authorizations up to
  10 MB can be uploaded (it was 3 MB); the upgrade raises Nginx's limit too.
- **Agents** get one job at a time, and a revoked agent also deletes its SSH key. Update the agents for the second part.

### 1.85.2 (2026-12-22): Missing evidence is never a fix

Fixes from a full review of the program.

- **No answer is not "fixed".** A port known to be open that suddenly gives no answer is no longer closed at once: never
  while Sentinel itself is offline, otherwise when a second scan at least 20 hours later finds the same. A port that
  refuses still closes at once, and **Verify fix** is believed at once when Sentinel is online, so use it after closing a
  port at the firewall. The scan log names the ports. The agents' scans follow the same rule for a whole device, and a
  scan stopped partway through a device no longer clears its certificate and login page findings.
- **Retest letters** say "fixed" only when that test really ran to the end on that host, not when it was only chosen. A
  host that answers nothing (the client's firewall may block Sentinel), a password test that met an error or a lockout,
  or a check run cut short gives "not retested". Findings from a pen test close when two retests in a row, at least 20
  hours apart, get no answer at all.
- **Vulnerability data.** An NVD answer without data, or shorter than its own count, and a known-exploited list with far
  fewer entries than before are refused; what is stored stays. Website CVEs wait for data when a site moves to a new
  version. A lookup that keeps failing is tried again daily; it used to stop for good after five failures, so that
  product never got CVEs. Lookups given up on earlier are tried again at the next run.
- **Internal scans stop when their authorization ends**, also in the middle of a scan: Sentinel tells the agent at its
  next check-in, and updated agents stop by themselves.
- **Backups** are checked before they count: every write, and the finished file is read back. A full disk is now an
  error and never replaces good backups. Databases over 4 GB are backed up whole. Backups are put together in the backup
  folder instead of `/tmp`, so it needs room for the unpacked database too.
- **Agent updates from Sentinel** no longer run into Sentinel's own request limit, which ended them with a misleading "does
  not match the signed release". A **scan result that is too large** is sent compressed (up to 16 MB unpacked); if it still
  doesn't fit, the scan ends with that reason instead of holding up every later result, and a full scan that failed is
  tried again after a day.
- **Missing server updates** marked as a false positive reopen when one of them becomes known exploited, as accepted ones do.
- One migration. Update the agents too: the large results and stopping by themselves need the new agent.

### 1.85.1 (2026-12-22): CVE matches checked against each CVE's own version range

- **Fewer false "confirmed" CVEs.** NVD's product search also returns CVEs whose own version ranges exclude the
  installed version (for Firefox 162 it returned CVEs listing only Firefox 3.5 to 3.6.11). Sentinel now checks each
  CVE's affected ranges itself: a version inside a range is **confirmed**, outside every range the CVE is dropped.
- **Unverified.** A CVE NVD lists with no usable range, or a version too vague to check (such as "4"), is now
  **unverified**: still shown, a Warning when it is known exploited, High or Critical, but never a Fail, never its
  own ticket, never on Fix first and never the short known-exploited deadline.
- **Debian and Ubuntu packages** reported by NinjaOne (such as `1:2.47.3-0+deb13u1`) count as distribution builds, so
  their CVEs are never confirmed (the fix may be backported).
- **False positives stay decided** when only the installed version changes. They reopen when a CVE appears that the
  finding didn't list, or when better data makes the match stronger (for example unverified to confirmed).
  This is checked for each CVE, also inside a finding that lists several.
- **Accepted risks reopen for something new and serious.** A program's finding (or a server's missing updates) that you
  accepted reopens, with an alert, when a CVE joins it that is known exploited, or when an accepted CVE becomes known
  exploited. For programs, a new Fail-grade CVE does too.
- **Findings with several CVEs** take the confidence of their strongest CVE and are led by it: an unverified CVE is
  named as unverified and never makes the finding "known exploited".
- **Dry run first:** `php bin/cve-recheck.php [--client=ID] [--csv=FILE]` reads NVD again and lists which CVE findings
  would close, change or stay, and which known-exploited ones would close, without changing anything.
- One migration (match ranges, the unverified confidence, the CVEs each finding listed). Cached NVD answers are
  fetched again first, a few hundred at NVD's normal pace; until then they are used as before. Agents don't need
  updating.

### 1.85.0 (2026-12-18): Coverage and metrics

- **Coverage.** A new page (and a card on each client's Overview) lists where Sentinel isn't watching a client as it
  should: no authorization covering today, no scan in 14 days, a site authorized for internal scanning without an
  agent, an agent not heard from in a day, computers in the RMM the agents' network scans never found, and clients
  not linked to the RMM. Each line links to where you fix it.
- **Metrics.** Time to fix for the last 30, 90, 180 or 365 days: fixes, median days and share fixed on time, per
  client and grade, overdue now and by week. Per technician with the new **View team metrics** permission (admins).
- **Scope suggestions.** The public addresses a client's computers use (from NinjaOne) and the single addresses in its
  SPF records are suggested on its Discovery page, so a new client's first authorization can include its office
  connection. Nothing is scanned until an authorization is recorded.
- No migrations; agents don't need updating.

### 1.84.0 (2026-12-18): Alerts you can act on

- **Buttons in Teams and Slack.** A new Fail alert has **Open in Sentinel**, **Assign to me** and **Accept the risk**;
  the scan summary has **Fix first**. They open Sentinel with that action ready (the finding with Assign to me
  highlighted, or with Accept the risk chosen and the note ready); you sign in and confirm there, nothing is done from
  the chat. New-Fail emails list the same links. Signed out? Sentinel opens the same page after you sign in.
- **Authorization reminders.** 30 and 7 days before a client's authorization to scan (or a site's internal one) ends
  with no renewal recorded that follows on without a gap, the users who can manage authorizations and see that client
  get a notification and an email, once each, so scanning never stops unnoticed. A renewal that starts later is named
  in the reminder as a gap.
- One migration (which reminders were sent); agents don't need updating.

## Contributing

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Commits carry a DCO sign-off (`git commit -s`).

## Tests

The end-to-end suite creates a throwaway database, starts PHP's built-in web server on `127.0.0.1` and drives the
real application. It never contacts any other host, and it uses only made-up data.

```sh
php tests/run.php            # all tests
php tests/run.php users      # only tests whose name contains "users"
```

The database admin used to create and drop the test database is set with `SENTINEL_TEST_DB_ADMIN_DSN`,
`SENTINEL_TEST_DB_ADMIN_USER` and `SENTINEL_TEST_DB_ADMIN_PASS`. By default it uses `root` over the local socket.

## Project layout

| Path | What |
|---|---|
| `public/` | Web root: front controller and static assets (Bootstrap 5.3, AdminLTE 4 and Bootstrap Icons, all served locally) |
| `src/` | Application code (`Core`, `Auth`, `Scope`, `Discovery`, `Scanning`, `Web`, `Vulns`, `Findings`, `Inventory`, `Agent`, `AgentClient`, `Alerts`, `Reports`, `Dashboard`, `Api`, `System`, `Controllers`) |
| `views/` | PHP templates (every value is escaped with `e()`) |
| `migrations/` | Idempotent database migrations |
| `bin/` | CLI tools, including the on-premises agent (`sentinel-agent.php`) and demo data (`demo.php`) |
| `lang/` | Interface translations (English is the source language) |
| `help/` | In-app help and "What's new" entries |
| `tests/` | End-to-end and unit tests |
| `docs/` | Guides, design, roadmap and README screenshots (`docs/images/`) |
| `install/` | Server and agent installers, and config templates |

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## Third-party components

Served from `public/assets/vendor/`, each with its license file: Bootstrap 5.3.8 (MIT), AdminLTE 4.10.0 (MIT),
Bootstrap Icons 1.13.1 (MIT), qrcode-generator 2.0.4 (MIT, license notice in the file header), and the fonts
Chakra Petch and JetBrains Mono (SIL Open Font License 1.1, license files in `public/assets/vendor/fonts/`).

The check-template pack in `src/Checks/pack/` is converted from the nuclei-templates library by ProjectDiscovery
(MIT license, `src/Checks/pack/LICENSE-nuclei-templates.md`; the source commit is in `meta.json`).
