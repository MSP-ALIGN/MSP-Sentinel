# MSP Sentinel: roadmap to a full security suite

Status: **draft**. The details of each phase are agreed with the owner before that phase is built.

Sentinel is built for **any MSP**, not only ours. Each MSP self-hosts its own copy and owns its data. Reports can be
fully white-labelled.

The goal is one self-hosted product that covers an MSP client's security from three angles:

| Angle | Question it answers | Phase |
|---|---|---|
| **External** | What can an attacker on the internet see and reach? | 1.x |
| **Internal** | What is exposed or vulnerable inside the client's network? | 2.x |
| **Testing** | Can the weaknesses actually be used, and how far could an attacker get? | 3.x |

All three feed one findings list per client, one alert system, one set of reports and one API for MSP Align.
Each finding records its **source** (external, internal, authenticated, or pen test).

---

## Road to 2.0.0: the first public release, mid-January 2027

Agreed with the owner on 2026-12-04; moved on 2026-12-18 from December 30 to mid-January to fit four more features
that make Sentinel faster to run (the "Smoother to run" weeks below). Sentinel stays focused on security scanning,
monitoring and management: documents and compliance come from MSP Align. 2.0.0 is the first public, supported
release. Each feature is designed with the owner before it is built, reviewed independently, tested end to end with
mocks, and released as its own 1.x step on the way. **Feature freeze: Friday, January 8.** After the freeze, only
fixes.

### Week 0, December 4–8: release machinery (blocker)

- [x] **Automated tests on every pull request:** a GitHub Actions workflow runs the full suite (PHP 8.4, MariaDB).
- [ ] **Release dry run:** tag a 1.x release, build and sign the archive (`bin/build-release.sh`,
  `bin/release-sign.php`), publish the GitHub Release, build the agent image and make it public. Then update a test
  server from an older version with **Update now**. Nothing has ever been released this way yet: the update check reads
  GitHub's releases, and the Docker agent's image only exists once a tag is pushed. Prepared: the archive builds and
  is reproducible, and [releasing.md](releasing.md) has the steps; the tag, signatures and GitHub Release are the
  owner's (one-time setup there first).
- [x] Merge the open pull request (1.75.0, admin-side Microsoft sign-in).
- [x] 1.80.0 polish and 1.81.0 (the weekly Warnings ticket can be turned off), merged 2026-12-12.

### Week 1, December 7–12: pen-test detection engine (1.76, 1.77)

- [x] **1.76: check-template engine** (shipped 2026-12-04). Sentinel's own engine (no outside program) runs a vetted,
  read-only subset of a public open-source template library (MIT license kept): almost 4,000 HTTP and TCP checks in
  engagements, from Sentinel and through the agent. The pack ships with each release (rebuilt by the maintainers)
  rather than updating on a schedule, so every check that runs has passed the rules and the test suite.
- [x] **1.77: edge devices and deeper web checks** (shipped 2026-12-05). Sentinel's own curated checks: more than 30 edge
  devices and admin consoles recognized with their versions in the daily external scan (infrastructure management
  pages Fail, portals Warn, versions matched to vulnerabilities), six more exposed files in the daily website checks,
  and about 60 exposure paths in engagements. No exploit is ever tried.

### Week 2, December 12–19: signed-in scans through the agent (1.78, 1.79)

- [x] **1.78: signed-in Linux scans (SSH)** (shipped 2026-12-05). The agent signs in read-only with its own SSH key
  (a password, sealed in the browser for that agent, is optional) to the private addresses admins list per site, pins
  each host key at first contact and stops on a change until an admin accepts it. It lists installed packages (dpkg,
  rpm, apk) and the OS release; Sentinel matches them locally against the distributions' own security data (OSV.dev
  bulk downloads for Debian, Ubuntu, Alpine, Red Hat, AlmaLinux and Rocky Linux), with each package manager's version
  order. Never sudo; nothing is changed.
- [x] **1.79: signed-in Windows scans (WinRM)** (shipped 2026-12-05). For Windows servers not in NinjaOne: the agent
  signs in over HTTPS with NTLM, with a dedicated account in Remote Management Users (no admin rights, password sealed
  for that agent), pins each listener certificate's public key at first contact and stops on a change until an admin
  accepts it. One fixed read-only PowerShell script reads the build, updates and installed programs; Sentinel matches
  the build against Microsoft's MSRC security update data and the programs against the vulnerability feeds.

### December 18 – January 8: smoother to run (agreed 2026-12-18)

Order to be agreed; each is designed with the owner first.

- [ ] **Release dry run** with 1.81.x (this week; see Week 0).
- [x] **Fix first** (1.82.0). A short "fix these first" list per client and across clients, ranked by known exploitation (CISA
  KEV), the EPSS score and whether the problem is reachable from the internet, so a long findings list becomes the
  few that matter.
- [x] **Faster triage** (1.83.0). Decide once for many clients (accept-risk or false-positive rules by finding type, product or
  device model), and recheck straight away when NinjaOne reports a patch installed.
- [x] **Alerts you can act on** (1.84.0). Teams and Slack alerts with buttons (assign to me, accept the risk, open a ticket),
  and reminders before a client's authorization expires so scans never stop quietly.
- [x] **Coverage and metrics** (1.85.0). Scope suggestions when a client is onboarded (NinjaOne public addresses, mail records,
  public certificate logs); a coverage view (devices never scanned, agents offline, gaps in scope); time to fix per
  client and per technician.

### January 9–12: hardening

- [ ] Install and upgrade test matrix on real VMs:
  - fresh Debian 13 and Ubuntu 24.04 installs;
  - an upgrade from about 1.60 to the current version;
  - the Windows agent, the Docker agent and the Proxmox LXC;
  - a full backup-and-restore drill.
- [ ] An independent security review of the whole application (not only the latest changes), and fixes.
- [ ] Pilot feedback from production clients: triage false positives.

### January 13–15: release candidate and release

- [ ] 2.0.0-rc1 on the owner's production server; fixes only.
- [ ] Docs: refreshed screenshots, the 2.0.0 release notes (`docs/releases/2.0.0.md`), "What's new", install guide.
- [ ] **About January 15: 2.0.0.** Tag `v2.0.0`, signed archive, GitHub Release, public agent image, announcement.

### In parallel: the owner's decisions (not code)

- [ ] Business model alongside the public AGPL repository: support, hosting, a commercial license, or bundling with
  MSP Align.
- [ ] Legal review: the authorization form, responsible-use terms and terms of service, plus insurance for scanning.
- [ ] Privacy notes: what leaves the server (vulnerability feeds, breach monitoring, the IEEE list, the update check,
  Microsoft Graph).
- [ ] Support channel and response times; check that the security contact in `SECURITY.md` reaches someone.
- [ ] Book an outside penetration test of Sentinel itself (before or soon after release).

### After 2.0.0

The rest of the firewall item (admin pages reachable from the internet or guest networks, the default SNMP community
test, vendor APIs), wider end-of-life coverage, two-part version matching, and re-confirming powerful actions with
Microsoft instead of the Sentinel password.

---

## Phase 1: external exposure (v1.0 to v1.x)

**v1.0** (see `DESIGN.md`):
- external port and service scan
- admin and VPN page detection
- TLS certificate checks
- DNS and crt.sh discovery
- NVD, KEV and EPSS matching
- findings and triage
- alerts by email, webhook and in-app
- **reports: Executive Summary and Technical Findings** (print-ready HTML/PDF, MSP branding)
- the Align API

**v1.x follow-ups:**
- ITFlow: automatic tickets for new FAIL findings, and asset matching
- More reports: Change/Trend report, Compliance Evidence Pack, scheduled monthly email delivery
- Nuclei, limited to safe detection templates, to identify products better
- Optional monthly top-1000 port sweep inside the client's scan window
- Remote scanner node, so scans run from an IP other than the web server
- SSO (OIDC, including Entra ID) alongside local logins with 2FA
- **Email and domain security:** SPF, DKIM, DMARC, MTA-STS and DNSSEC checks, plus domain expiry warnings
- **Lookalike domains:** detects newly registered domains that imitate a client's domain
- **Subdomain takeover:** DNS records that still point at deleted cloud resources
- **Web exposure basics** (safe checks only): missing security headers, exposed `.git` and `.env` files, directory
  listing, outdated CMS
- **Fix workflow:**
  - assign findings to people
  - due dates by severity, for example KEV within 7 days, critical within 14, high within 30 (configurable)
  - overdue alerts
  - a **"verify fix"** button that rescans just that one item
- **MSP-wide risk dashboard:** ranks all clients by risk (KEV + EPSS + exposure), so you can see who needs attention
  first

## Phase 2: internal scanning with the Sentinel Agent (v2.x)

> **Brought forward:** the agent's first steps shipped early, inside phase 1: on-premises agents with discovery,
> ports, certificates and new-device alerts in **1.6.0**, and risky internal protocols in **1.7.0** (see
> [`agent.md`](agent.md)). The version numbers below are the original plan; 2.x is kept for the later steps.

A small **collector** installed at each client site. It can see inside the network, which an outside scan can't.

**How it works (safe by design):**
- **Outbound only.** The agent connects out to Sentinel over HTTPS. The client's firewall needs no inbound rules.
- **Enrollment:** an admin creates a one-time enrollment code for a site. The agent then exchanges it for its own key.
  Each agent can be revoked on its own.
- **Signed jobs.** Sentinel signs every job, and the signed job includes its scope. The agent checks the signature
  and the scope itself before scanning. Even a compromised Sentinel database can't make an agent scan outside its
  approved site scope.
- The agent returns results only. It never takes arbitrary commands, and it has no remote shell.
- Each site gets its own rate limits, scan window and kill switch.

**What it does, in steps:**
1. **v2.0, discovery and unauthenticated scan:**
   - finds live hosts and their open ports and services
   - internal certificates
   - legacy and risky protocols: SMBv1, SMB signing off, Telnet, cleartext admin, SNMP with default communities
   - CVE matching with the same confirmed/possible rules as v1
2. **v2.1, asset inventory:**
   - new-device alerts ("unknown device joined the network")
   - matches devices to ITFlow assets
   - feeds Align's lifecycle data
3. **v2.2, authenticated scans** (optional, per site):
   - logs in with read-only credentials (Windows over WinRM, Linux and network devices over SSH)
   - reads exact patch levels and installed software, so most CVE findings become **confirmed**
   - credentials are encrypted at rest and never shown again after they're saved
4. **v2.3, optional deep-scan engine:** Greenbone/OpenVAS as an add-on for full vulnerability scans. It runs as a
   separate program, and its license is checked before we package it.
5. **Internal reports:** internal findings are added to the existing reports. Adds a network inventory report and a
   patch-status report (from authenticated scans).
6. **Hardening checks through the agent:** checks devices against public baselines, such as host firewall off,
   disk encryption off, too many local admins, or outdated OS builds.
7. **Microsoft 365 / Entra ID checks:**
   - read-only API access, with the narrowest permissions possible
   - detects misconfigurations: MFA gaps, legacy authentication still allowed, risky external sharing, mail
     forwarding to outside addresses
   - Align keeps *reporting* on M365. Sentinel only *detects* problems.
8. **Breach / leaked credentials:** alerts when accounts on a client's domain appear in breach data. The data source
   and its terms still need choosing. Sentinel stores only the account and the breach name, never passwords.
9. **Firewall config review:** upload a firewall config export and get a check for risky rules (any-any rules,
   admin access from the internet, unused rules). It needs no live access. Uploaded files are treated as untrusted
   and parsed safely.
10. **Later candidates:** Active Directory hygiene checks (stale accounts, risky delegation, weak password policy),
    and Wi-Fi exposure.

## Phase 3: penetration testing (v3.x)

Until this phase ships, Sentinel is called **vulnerability scanning**, never pen testing.

**Engagements come first. Nothing runs without one.** Each engagement records:
- the client, and a **signed authorization document** (uploaded, plus the signer's name and role and the date)
- an exact scope (IPs, domains and sites), plus explicit exclusions
- a time window. Testing outside it is refused.
- a **second person** who approves the engagement before it can start (two-person rule)
- the allowed test types, chosen from a fixed list
- a **kill switch** that stops every running test for the engagement immediately, on the server and on the agents
- a full audit trail: who started what, when, against which target, and the result

**Steps, from least to most risky:**
1. **v3.0, safe checks:**
   - default credentials against a short, vetted list, with lockout-aware limits
   - weak TLS
   - exposed admin interfaces
   - anonymous access (FTP, SMB shares, SNMP)
2. **v3.1, guided testing:**
   - password-policy testing within strict, lockout-safe limits
   - intrusive templates that are allowed only inside an engagement
   - internal tests through the agent
3. **v3.2, controlled exploitation:**
   - only vetted modules, only inside an approved engagement and window
   - each module is labeled with its risk (for example "may crash the service") and needs explicit opt-in
4. **Pen-test report:** an executive summary, the engagement scope and authorization, a methodology section, attack
   paths, findings with evidence (screenshots and request/response excerpts with secrets redacted), the fixes, and a
   **retest workflow** that issues a retest letter once fixes are verified.

5. **Phishing simulation (v3.x, later):**
   - campaigns only inside an approved engagement, with a written sign-off from the client
   - no collection of real passwords: the landing page records the click or submit only, and never stores what was
     typed
   - training pages after each click, and results reported by department, not used to name and shame individuals
   - the legal and HR points are checked before this is built

Pen-test results never replace an independent third-party test where a regulator or insurer requires one. Sentinel
helps prepare for that test and track the fixes.

---

## Reports across the suite

One report engine serves every phase, so all reports look and read the same.

| Report | Audience | Phase |
|---|---|---|
| Executive Summary | Client owner / management | v1.0 |
| Technical Findings | Technicians | v1.0 |
| Change / Trend | MSP and client, monthly | v1.x |
| Compliance Evidence Pack | Auditors, cyber-insurance | v1.x |
| Network Inventory and Patch Status | Technicians, Align lifecycle | v2.x |
| Penetration Test Report and Retest Letter | Client, auditors | v3.x |

Each report is a frozen snapshot that never changes after it's issued, carries the MSP's branding, prints cleanly,
and never shows severity by color alone.

## Built into v1.0 now, so later phases don't need a rewrite

These cost little in v1.0 and avoid redesigning later:

1. **Scanner nodes:** v1.0's local worker is registered as scanner node #1. Jobs are assigned to a node, so later
   the remote scanner and agents are simply more nodes.
2. **Findings carry `source`**, plus an optional `site_id` and `engagement_id` (left empty in v1.0).
3. **Clients have sites:** each client gets one default site in v1.0, ready for agents later.
4. **Jobs are self-contained:** each job carries its target list and its scope, so it can be signed later without
   changing the job format.
5. **A global and per-client kill switch** exists from v1.0. It pauses all scanning straight away.

## Next up (agreed 2026-11-29, details agreed before each is built)

From a comparison with similar MSP security tools. Each is designed with the owner first, as usual.

1. **Prospect scan (sales tool), done in 1.69.0** ([guide](guides/prospect-scans.md)). A quick external scan of a domain that isn't a client yet, with a one-page branded
   report to open a conversation. Safe, public checks only (DNS and email records, public certificate logs, one visit
   to the home page), never port scans or anything that needs an authorization. Breach exposure was left out: the
   breach service only covers domains verified in the MSP's own account. Kept apart from clients (no findings,
   tickets or alerts) and deleted after 90 days.
2. **Configuration change tracking, done in 1.70.0** ([guide](guides/changes.md)) for exposed ports, email records
   and Domain Admins. Alerts when something security-relevant changes rather than only when it is
   wrong: a new admin account in Active Directory or a new local admin on a device, a new port or service exposed,
   a protection turned off in the RMM data, a DNS or email security record changed. Each change is a finding or an
   event with before and after, and can be marked expected.
3. **Firewall and network device checks, first part done in 1.71.0** (SNMP reads of model, firmware and uptime;
   SNMPv2c and uptime checks; [guide](guides/agents.md#read-network-devices-over-snmp)); firmware vulnerabilities and
   end-of-life done in 1.72.0 (end-of-life data covers FortiOS and Cisco IOS XE only). Firewalls, switches and access points found on the network: firmware age
   and known vulnerabilities, end-of-life hardware, admin pages or SSH reachable from the internet or guest networks,
   default community strings. Read-only, through SNMP (v3 preferred) or the vendor's API with read-only credentials
   relayed through the agent like the Active Directory ones.
4. **Mac and Linux coverage, done in 1.73.0.** Better identification of macOS and Linux computers from the agent's network checks
   and the RMM data, so unmanaged-computer findings and the inventory cover more than Windows, without flagging
   appliances (NAS boxes, phone systems, printers) as computers.

## Covered by MSP Align, so not planned here

Microsoft 365 security checks, compliance framework mapping (CIS, NIST CSF, HIPAA, CMMC), the cyber insurance
readiness report, backup and EDR coverage checks, and the client portal. Sentinel's findings reach Align through the
API and outbound events.

## On hold

- More PSAs and RMMs (ConnectWise, Autotask, HaloPSA, Datto RMM, N-able): the adapter layers for them exist
  (`src/Psa`, the RMM source registry); held until there is a need.

## Parked ideas (not planned yet)

- SIEM / syslog (CEF) export of findings
- Multi-MSP hosting (multi-tenancy). Deliberately left out: each MSP self-hosts.

## Principles for every phase

- Authorized targets only. Scope is checked when the job is scheduled and again right before the scan.
- Gentle by default, run only inside each client's scan window.
- Honest findings: show the "last checked" date, keep confirmed and possible separate, and never guess.
- Prefer mature open-source engines, and check each one's license before bundling anything.
- Self-hosted. The MSP owns its data.
