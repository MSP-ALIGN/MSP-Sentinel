# Changes

Sentinel compares each look at a client with the last one and lists what changed (1.70). It answers "what is
different since last week?", not only "what is wrong?".

## Where to find them

- **A client's Changes page:** in the client's menu, under Findings. The number next to it counts risky changes
  nobody has reviewed yet.
- **All clients:** **Changes** in the main menu lists the changes of every client you can see.
- **Risky, not reviewed** shows only the risky changes still waiting for someone.

## What is tracked

| What | From | A change is |
|---|---|---|
| Exposed ports | The regular external scans | A port opened or closed on one of the client's internet-facing addresses |
| Email records | The email checks of each client domain | SPF, the DMARC record, the DMARC policy or the DKIM selectors added, removed or changed |
| Domain Admins | The on-premises agent's directory checks | Someone added to or removed from Domain Admins |

## Risky changes

These alert you in the app, by email (if your alerts are set to immediate or both) and on Teams/Slack:

- a port newly exposed to the internet;
- an SPF or DMARC record removed;
- a weaker DMARC policy (for example reject to none);
- an SPF record that lets every server send for the domain (`+all`);
- someone added to Domain Admins.

Other changes (a port closed, a DKIM selector added, someone removed from Domain Admins) are listed but don't alert.

## Mark a change expected

When you know why a change happened (a new web server, a planned DNS change), type a short note and click **Mark
expected** on the client's Changes page. You need the **Triage findings** permission. The note, who marked it and
when stay with the change, and the audit log records it.

## How Sentinel avoids false alarms

- **Quiet start:** on the first day Sentinel tracks a client, it records what it sees as the starting point, without
  listing or alerting anything. After that, a new address with open ports or a new domain counts as a change.
- **Only proven changes:** a port only counts as closed after a complete scan of that address; a scan that stopped
  early can only add. A failed DNS lookup never counts as a record removed. Domain Admins changes only count when the
  agent read the whole group.

The change history is kept for a year, then removed automatically.
