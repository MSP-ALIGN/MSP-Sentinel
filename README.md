<div align="center">

<img src="public/assets/img/logo.svg" alt="MSP Sentinel logo" width="96" height="96">

# MSP Sentinel

**Self-hosted security monitoring for MSPs.** Find what attackers can see and reach, across every client,
inside and outside the network, and get it fixed on time.

![Version 1.75.1](https://img.shields.io/badge/version-1.75.1-ff5a1f?style=flat-square)
![License AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-blue?style=flat-square)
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

### 1.78.0 (2026-12-05): Signed-in Linux servers over SSH

- **Missing security updates on Linux servers.** The site agent signs in to the Linux servers an admin lists, reads the
  OS release and the installed packages (dpkg, rpm or apk), and Sentinel compares them with the distribution's own
  security data: Debian, Ubuntu, Alpine, Red Hat Enterprise Linux, AlmaLinux and Rocky Linux. Versions are compared the
  way each package manager does, so distribution builds with backported fixes are not mistaken for vulnerable ones.
- **One finding per server:** "Security updates missing", graded by the worst fix it lacks. A known-exploited CVE
  (CISA KEV) or a critical rating is a Fail, a high rating a Warning; medium and low ones are listed with it. The
  device page shows a Linux server card with each package, its installed and fixed version and the CVEs.
- **Read-only, with the agent's own key.** The agent makes an SSH key of its own; admins add its public key for a
  dedicated, unprivileged user on each server (the Agents page shows the `authorized_keys` line, which pins the one
  command the agent runs). Never sudo, nothing is written on the server. A password is optional (Linux agents),
  sealed in the browser for that agent like the Active Directory password.
- **Only listed addresses, and pinned host keys.** Admins list each server's private address per site (inside the
  site's internal authorization; at most 64 per site). The host key is pinned at first contact; if it changes, the
  agent stops signing in, admins are alerted, and sign-in resumes only after an admin accepts the new fingerprint.
- **Package lists never leave Sentinel.** The security data is downloaded in bulk from OSV.dev, once a day with the
  other feeds and only for the releases your servers run, and matched locally. Agents need 1.78.0.

### 1.77.0 (2026-12-05): Edge devices and admin pages in the daily scan

- **Firewalls, VPNs and admin consoles recognized every day.** The daily external scan now recognizes more than 30
  products that attackers go after first: firewall and VPN admin pages and portals (Fortinet, SonicWall, Palo Alto
  Networks, Citrix, Ivanti, Cisco, Check Point, WatchGuard, Sophos, F5, Juniper, Zyxel, pfSense, OPNsense, MikroTik,
  UniFi), hypervisors (VMware ESXi and vCenter, Proxmox), NAS (Synology, QNAP), backup consoles (Veeam), remote-access
  and file-transfer tools (ScreenConnect, SimpleHelp, Kaseya VSA, RD Web Access, MOVEit, GoAnywhere,
  CrushFTP), Exchange Outlook on the web and phpMyAdmin. The finding names the product.
- **Severity follows what is exposed.** A management page of infrastructure (firewalls, hypervisors, NAS, backup
  consoles, remote-access tools) reachable from the internet is a Fail. VPN and file-transfer login portals, and
  application admin pages, are Warnings: they are often meant to be reachable, so keep them patched and use two-factor
  authentication. An Exchange server past end of support is a Fail.
- **Versions are matched like any other software.** When the device shows its version (MikroTik, Veeam, ScreenConnect,
  SimpleHelp), known vulnerabilities for that exact version are found, so a version in a known-exploited range is a
  Fail. Ivanti Connect Secure, Sophos and Exchange versions are shown but not matched: their build numbers don't line
  up with how vulnerability data names releases, and a wrong match is worse than none.
- **Gentle and read-only.** About 27 plain GET requests per web service (at most 8 web services per address), each
  sent once, at the daily scan's pace. Nothing is signed in to and no exploit is ever tried. Every match needs markup
  only that product serves (never a product name in a page's text), and one request to a random address first: a site
  that answers every address with the same page is not mistaken for a device. A check that gets no answer keeps the
  earlier result.
- **Six more exposed files in the daily website checks:** a `.git/config`, a Subversion working copy, backup copies of
  PHP configuration files, `.htpasswd` and a Spring Boot settings page, each reported only when its content proves it.
- **Pen-test engagements get Sentinel's own exposure checks** too: backups, database dumps, configuration copies,
  version-control folders, debug consoles, info pages, directory listings and log files (about 60 paths, each proven by
  content), alongside the edge-device checks and the template pack. Agents need 1.77.0 to run them inside.

Older releases: [release history](docs/whats-new.md). Every change: [CHANGELOG.md](CHANGELOG.md).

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
