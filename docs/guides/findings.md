# Findings

Read what Sentinel found, decide what to do with each finding, and get it fixed on time.

## Before you start

- Everyone can read findings. **Technicians and admins** triage, assign and verify fixes. Only **admins** change
  due dates.

## Read the findings

1. Open **Findings** in the menu for every client, or a client's own **Findings** page.
2. Each finding is graded:
   - **Fail**: fix now. For example Remote Desktop or a database open to the internet, an expired certificate, an
     exposed firewall or NAS admin page, an exposed `.git` folder or `.env` file, an SPF record that lets anyone send
     as the domain, an open DNS zone transfer, a name that can be taken over, or a confirmed critical or
     known-exploited vulnerability.
   - **Warning**: fix soon. For example a certificate expiring within 14 days, old TLS versions, an exposed VPN
     portal, missing HSTS or Content-Security-Policy, missing SPF or DMARC, or a confirmed high-severity
     vulnerability.
   - A certificate that expires soon and then expires stays **one finding**: it moves from Warning to Fail, keeping
     its owner, history and ticket. If the Warning was accepted or marked a false positive, it opens again as a Fail
     with a new deadline: the decision was about the Warning.
   - **Info** items are shown on the client's pages but are not findings.
3. Use the filters (client, status, grade, type, owner, due) and the quick links **Fix first**, **Assigned to me**,
   **Overdue** and **Due soon**. To find one finding by text, see [Search](search.md).
4. Open a finding. Its page shows the evidence, **Why it matters** and **How to fix**, the owner and due date, and the
   full history.

## Triage rules: decide once for many clients

When the same issue is the same decision everywhere (a lab console the clients agreed to keep, a scanner result
that is always wrong on one product), make a **triage rule** instead of deciding it client by client (1.83). It needs
the **Make triage rules** permission (admins have it; it can be given to senior technicians in **Roles**).

1. Open one finding of the issue. Under **Decide for many clients**, Sentinel says how many open findings of the same
   issue your clients have.
2. Choose **Accept the risk** or **False positive**, the clients (**This client only**, **Chosen clients**, or, if
   you see every client, **Every client, also clients added later**), and a note saying why.
3. **Make rule**. The matching open findings of those clients are decided now, and new or returning ones are decided
   as soon as they appear, without an alert or ticket, for 12 months.

A rule matches the issue as the findings list groups it (the same finding type and the same CVE, or, without a CVE,
the same title), from the same kind of check, at the grade the rule was made on. It never decides:

- a known-exploited finding (one that becomes known-exploited later is reopened);
- the issue at another grade (a Warning that became a Fail needs a look);
- a bundle of many vulnerabilities in one finding (missing updates on a server, a program with several CVEs);
- a false positive that reopened because its evidence changed.

Each decided finding's history names the rule and its note, and each decision is sent as a `finding.triaged` event.

**Findings → Triage rules** lists the rules with what each decided and when it expires. **Renew** keeps a rule for
another 12 months (an expired rule then decides its open findings again). When a rule expires, the risks it accepted
reopen so someone looks at them again; false positives stay. **Delete** stops a rule deciding new findings; what it
already decided stays decided, and its accepted risks are no longer reopened for review. Users who see only some
clients make, see and manage rules for those clients only. Every rule change is in the audit log.

## Fix first

**Fix first** (1.82) is the short list of open problems to fix before anything else, in four steps:

1. **Known to be exploited**: the vulnerability is in CISA's known-exploited list (KEV), whatever its grade and
   wherever it was found.
2. **Reachable from the internet and likely to be exploited**: a Fail from the external scan whose vulnerability has
   an EPSS score of 10% or more (EPSS estimates the chance of exploitation in the next 30 days).
3. **Any other Fail reachable from the internet.**
4. **Inside the network and likely to be exploited**: a Fail from the agents or RMM data with an EPSS score of 10% or
   more.

Within each step, overdue problems come first, then the more likely exploit. The same problem on several targets
counts once. Each item says why it is there, its owner and its open ticket: a problem someone is working on stays in
place until it is fixed. Accepted risks and false positives leave the list. Warnings and other internal Fails are not
on it; they stay in the full list.

It is on the dashboard (the top five across your clients, in place of the earlier Top exposures), on each client's
**Overview** (that client's top five), as the first quick link on **Findings** (the whole list, grouped or one row
per target), and in reports: the executive summary's **Top risks** follow the same order with **Why first**, and the
technical report starts with **Fix these first**.

Vulnerabilities say whether they are **confirmed** for the exact version or only **possible** (version unknown, or a
distribution build that may already carry the fix). Sentinel never guesses a version.

## Where findings come from

- **Scans** of the authorized addresses: open services, certificates, exposed admin pages and portals, and
  vulnerabilities in the versions found.
- **Website and email checks**, with each scan and once a day: HTTPS, headers, cookies, a short list of commonly
  exposed files (reported only when their content proves it, and never stored), CMS and library versions, and SPF,
  DMARC and DKIM by DNS. Results are on the client's **Website and email** page.
- **DNS checks**, once a day: zone transfers from the domain's own nameservers, and names pointing at a cloud service
  that no longer exists (subdomain takeover). Both are Fails.
- **Pen-test engagements**: the Fails and Warnings of an approved engagement (type **Pen test**). A retest that runs
  the same test on the same host and no longer finds the problem resolves them. See
  [Pen-test engagements](engagements.md#pen-test-findings).
- **Agents and NinjaOne** for internal devices, and **breach monitoring** for breached accounts: see
  [On-premises agents](agents.md) and [Integrations](integrations.md).

## Work through the list

Click a finding and it opens beside the list (1.86): the evidence, why it matters, how to fix it, and the forms to
assign it, verify the fix or decide it. After each action you are back in the list at the same place, with the finding
still open; the arrows, or the **J** and **K** keys, go to the next and previous one. **Open full page**, or Ctrl-click in
the list, shows the finding on its own page, which also has **Decide for many clients**.

The row above the list has ready-made views with counts. Filters apply as you choose them and show as chips; click a
chip to remove its filter.

## Work on a group at once

The same problem on several targets of one client (one CVE on three servers, a missing header on two sites) is one
row, "on 3 targets". **Per target** switches back to the plain list.

1. Open the row to see each target.
2. Act on all of them at once: assign, accept the risk or mark false positive (one note for all), reopen, or verify
   the fix on each. Admins can also set one due date.

Each target is still its own finding: it is checked, rechecked, resolved and audited on its own.

**Pick findings yourself:** in **Per target**, tick the findings you want (or the box in the header for the
whole page), choose an action above the list (assign, accept risk / false positive / reopen, due date for admins,
verify fix) and click **Apply to selected**. Up to 500 at once; each is checked and audited on its own.

## Triage a finding

1. On the finding (or a group), choose a decision and write a note:
   - **Accept risk**: the client knows and accepts it. It stays accepted until the problem goes away.
   - **False positive**: it isn't really a problem. It reopens by itself if the evidence changes.
2. Save. To undo a decision, **Reopen** the finding.

You never resolve a finding by hand. A finding resolves when a check really sees the problem gone; a host that simply
wasn't scanned keeps its findings. A problem that comes back reopens the same finding, marked "Reappeared".

## Assign an owner and a due date

1. On the finding, pick an owner (an active technician or admin), or click **Assign to me**. The owner gets a
   notification and an email.
2. Every open finding has a due date: 7 days for known-exploited vulnerabilities, 14 for other Fails, 30 for
   Warnings. Admins change these days under **Administration → Settings → Due dates**, or set a different date on one
   finding with a reason.

Owners get one daily reminder of their overdue findings and those due within 2 days.

## Verify a fix

1. After fixing something, open the finding and click **Verify fix**.
2. Sentinel rechecks just that target: one address and port, or one domain's email records.
   - The recheck waits for the client's scan window (it runs now if the window is open).
   - **Admins** (anyone allowed to scan outside the window) can tick **Now, even outside the scan window** to run it
     straight away. Rechecks of several findings at once always wait for the window.
3. The result appears in the history, and you get a notification: Fixed, Still present, No longer reachable, Already
   resolved, or Not verified (with the reason).

## How the risk score is worked out

Each client gets a risk score from 0 to 100 (higher is worse) from its open Fail and Warning findings. Since 1.74 the
score has four parts, each with a ceiling, so one noisy area can't fill it. The ceilings add up to 100 (1.74.1):

| Part | What counts | Ceiling |
|---|---|---|
| Internet exposure | Everything found from the internet: open ports, admin pages, certificates, website and email problems, vulnerable services | 42 |
| Known exploited inside | Vulnerabilities inside the network on CISA's known-exploited list | 24 |
| Risky configuration | SMBv1, Remote Desktop without NLA, default SNMP communities, missing antivirus or encryption, end-of-life systems, unmanaged computers, Active Directory | 17 |
| Routine patching | Missing updates and software vulnerabilities inside the network that aren't known to be exploited | 17 |

- **Each problem counts once per client, not once per computer.** Out-of-date Chrome on six PCs (whatever versions) is one
  problem, with a little extra for each additional machine. One internet-facing service with twenty vulnerabilities is
  one problem too, and so is the same check (a self-signed certificate, a missing header) on several addresses.
- Inside a part, each problem adds less than the one before, so a part only gets close to its ceiling with a lot wrong.
- **Routine patching alone never passes 17**, so a client with only missing app updates is never at risk. A high score means internet exposure or known-exploited problems.
- **Levels:** At risk at 50 or more, with any known-exploited Fail reachable from the internet, or with internet
  exposure of 25 or more (about four serious internet-facing problems, such as Remote Desktop or Telnet open to the
  internet); Needs attention at 15 or more, or with any open Fail; Good otherwise.
- The client's **Overview** shows each part under the gauge. The dashboard, reports and the API use the same score.

## Good to know

- A recheck only runs while the target is in an active authorization and scanning isn't paused, at most once every 10
  minutes per finding.
- Accepted risks and false positives never cause alerts and don't count towards the risk score or report totals;
  reports list them in their own section with their notes.
- Every decision is in the finding's history and the audit log.
- With ITFlow tickets turned on, Fail findings also become tickets: see [Integrations](integrations.md#itflow).
  Technicians can also mark them false positive or accepted risk from the ticket in ITFlow (1.68); the history shows
  which ticket decided it, and reopening the finding here undoes it.
