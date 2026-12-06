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

### 1.79.1 (2026-12-05): Security review fixes

- **Sign-in limits can't be raced.** Each password or two-factor attempt is counted before it is checked, so many
  attempts sent at once no longer slip past the limit. A correct attempt is not counted.
- **Admins limited to some clients stay within them.** They no longer see or open users of other clients, can't change
  a role held by someone who sees more clients, and can't link a client to a NinjaOne organization or an MSP Align
  client (those lists span every client). Adding an address or domain that is already in another client's scope is
  refused for them, without naming that client; admins who see every client still get the warning.
- **Verify fix no longer runs outside the scan window by default.** An admin's recheck now waits for the window like
  everyone's; tick **Now, even outside the scan window** to run it at once. Bulk rechecks always wait.
- **Safer check templates.** Eight templates that could change something on the tested server (database resets,
  plugin disconnects, installer steps) were removed from the pack (3,970 checks now), and templates that name such
  actions in their title or query are refused when the pack loads.
- **Smaller fixes.** Prospect scans stop while all scanning is paused; the worker cancels any job for a demo client;
  breach results mask addresses with accents or apostrophes in full; agents refuse an internal authorization larger
  than the agent allows; an agent can't flood the audit log with reports, and an address it reports is kept only when
  it is a plain web address; the agent installer copies its settings file without following links; the API no longer
  runs a query for a page past the end.
- No migrations. Agents don't need updating for the server-side fixes; the authorization size check and the installer
  fix come with agent 1.79.1.

### 1.79.0 (2026-12-05): Signed-in Windows servers over WinRM

- **Missing Windows updates on servers that aren't in the RMM.** The site agent signs in to the Windows servers an admin
  lists and reads the Windows build and update revision, the installed updates and the installed programs. Sentinel
  compares the build with Microsoft's own security update data (the public MSRC feed, the last 12 monthly releases)
  and lists every fix the server is missing, with its KB number, CVE, severity and the build that fixes it.
- **One finding per server:** "Windows updates missing", graded by the worst missing fix. A CVE Microsoft marks as
  exploited, one on CISA's known-exploited list, a critical rating, or two or more monthly updates missing is a Fail;
  an important rating is a Warning. Moderate and low ones are listed with it. Installed programs are matched against
  the vulnerability feeds like NinjaOne software.
- **Read-only, with a dedicated account.** HTTPS (port 5986) and NTLM only. The account is a member of Remote
  Management Users and needs no admin rights; the agent runs one fixed PowerShell script that only reads the registry
  and two WMI classes, and changes nothing. The password is sealed in your browser for the site's agent, like the
  Active Directory password.
- **Only listed addresses, and pinned certificates.** Admins list each server's private address per site (inside the
  site's internal authorization; at most 64 per site). The listener certificate's public key is pinned at first
  contact; if it changes, the agent stops signing in before sending any credentials, admins are alerted, and sign-in
  resumes only after an admin accepts the new certificate.
- **Server data never leaves Sentinel.** Microsoft's update data is downloaded once a day with the other feeds (only
  once a Windows server has been read) and matched locally. Agents need 1.79.0.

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
