# Integrations

Connect Sentinel to ITFlow, MSP Align, NinjaOne and breach monitoring, and send its data to other tools. All of
these are set up by an **admin** under **Administration → Integrations**.

## Before you start

- Every key you enter is stored encrypted and never shown again. Leave a key field empty to keep the saved key.
- **Changing an integration's address clears its saved key.** Enter the key again for the new address.
- Use **Test connection** after saving to check each one.

## ITFlow

Keeps Sentinel's clients in step with ITFlow and puts security work on the ITFlow ticket board.

1. In ITFlow, add an agent named MSP Sentinel with a role that has **Clients** at Read and **Support** at Modify, with
   access to all clients and ticketing switched on. Create an API key for it (with an expiry date): **Admin → API
   Keys**, or **Admin → Users → API Keys** in ITFlow 26.12. ITFlow checks this role on every call.
2. In Sentinel, under **ITFlow**, enter ITFlow's address and the key, tick **Sync clients from ITFlow**, save, then
   click **Test connection** and **Sync now**. **Test connection** reads the clients and one ticket (nothing is
   written); when ITFlow refuses, it shows ITFlow's reason, such as the access the key's user is missing.
3. To open tickets, tick **Open ITFlow tickets for findings** and save. **Also open tickets for existing Fail
   findings** catches up on findings from before (20 at a time).
4. **Service boards** (ITFlow builds with board support, such as the MountaineerIT build): choose the **Board for new
   tickets**. By default it is the board named **Alerts**. Sentinel moves each new ticket there right after opening
   it, unassigned, so the board's auto-assign and notifications pick it up. Choose **Leave on ITFlow's default board**
   to skip the move. On stock ITFlow (no boards), or when ITFlow refuses the board API (ITFlow 26.12 refuses API calls that have no
   permission rule), tickets stay where ITFlow puts them. If a move is refused, the
   ticket stays on ITFlow's default board and the last ticket run says so. The ITFlow agent needs the Support role at
   edit level to move tickets. The board list is read by **Test connection**, the sync and ticket runs, so the page
   never waits on ITFlow; click **Test connection** after adding or renaming a board.
5. **Only some clients** (ITFlow builds with the tags API, `api/v1/tags/read.php`): tick **Only sync ITFlow clients
   with this tag** and enter the tag name (default **Sentinel**, any case). Tag the clients in ITFlow. Clients without
   the tag are not added; ones already in Sentinel are archived, and restored when the tag is added back. Tag the
   clients before turning this on: the first sync archives every linked client without the tag. The sync stops and
   changes nothing when the tags can't be read, no client tag has that name, ITFlow doesn't say which clients have it,
   or no client has it, so a typo or an odd answer never archives every client. Only client tags count, never a
   contact or location tag of the same name. The ITFlow agent needs read access to tags.
6. **Priority and category** (1.56): **Priority for Sentinel tickets** is *Automatic* (High, Urgent when known
   exploited, Medium for the weekly Warnings ticket) or one priority for every ticket. ITFlow sets a ticket's SLA from
   its priority, so to keep SLAs off Sentinel's tickets, choose a priority that has no SLA in ITFlow. ITFlow's API
   can't set a category directly: create a ticket template in ITFlow (**Admin → Ticket Templates**) with the category
   you want and enter its number as **Ticket template**. New tickets get its category (and any tags, tasks and due
   time it has); Sentinel's subject, details and priority are kept. If ITFlow refuses the template (deleted or
   archived), tickets are retried later and the reason shows on the finding.
7. **Decide findings from ITFlow** (1.68, optional): create two statuses of your own in ITFlow (**Admin → Ticket
   Statuses**), for example *False positive* and *Risk accepted*, and type their names under **Decide findings from
   ITFlow** (ITFlow's API can't list statuses; case and extra spaces don't matter, ITFlow's own New, Open, On Hold,
   Resolved and Closed can't be used). When a technician moves a Sentinel ticket to one, Sentinel marks every open
   finding on the ticket as a false positive or an accepted risk, adds a note and resolves the ticket. Tick **Also
   when a ticket is resolved with a reply that starts with "False positive:" or "Accept risk:"** to let a resolving
   reply decide too; the rest of the reply becomes the reason. Only replies written by ITFlow users count, never a
   client's emailed reply, and only the newest one written when the ticket was resolved (an older note such as "False
   positive: checking with the vendor" never decides a later resolve). The tag needs a colon or a spaced dash. Resolving replaces a custom status in ITFlow, so a
   ticket resolved without a tag is checked again as before. The finding's history and the audit log name the ticket
   and status; reopen the finding in Sentinel to undo it.
8. **Leave one client out**: on the client's **Edit** page, tick **Don't sync with ITFlow**. The sync then never
   renames, archives or restores it, an ITFlow client with the same name is neither linked to it nor added beside it,
   it is not linked to MSP Align by ITFlow ID, and Sentinel opens and updates no ITFlow tickets for it. Tickets already
   open in ITFlow are no longer followed: close them in ITFlow if they are not needed. When you turn the switch off
   again, only findings from then on get tickets. Its ITFlow client ID is kept, and its overview shows **Not synced**.
   Anyone who can edit clients can set it; the change is in the audit log.

What happens next:

- **Clients**, every 15 minutes: new ITFlow clients are added (not scanned until you record their authorization),
  renames are applied, and archiving in ITFlow archives in Sentinel. A client with the same name is linked, not
  duplicated. A client you archived or restored yourself in Sentinel is left as you set it.
- **Tickets**: Sentinel opens an internal ticket for each Fail and known-exploited finding (High, or Urgent when
  exploited), with what was found, why it matters, how to fix it and a link back. The same problem on other targets
  of the client joins the open ticket, and known vulnerabilities of one product share one ticket that lists them all
  (1.85.4). Warnings go into one ticket per client a week, when there are new ones. If the
  Fail tickets are enough, untick **Weekly Warnings ticket** (1.81): other Warnings then get no ticket
  (known-exploited ones still get their own) and stay in Sentinel's findings, dashboard and reports. Ticked again
  later, only Warnings found from then on count as new, so the next weekly ticket comes with the next new Warning; it
  still lists every open Warning. Warnings found while it was off are not ticketed as new.
- **Both ways**, every 5 minutes: when Sentinel no longer sees a problem (or it is accepted or marked false positive),
  it adds a note and resolves the ticket. When it stopped tracking a problem without seeing it fixed (the device left
  the inventory source, or the client was unlinked from it), the note says exactly that and the ticket stays open
  for a technician to decide. When a ticket is resolved or closed in ITFlow while the problem is open,
  Sentinel rechecks it: gone closes the finding; still there reopens the ticket (or opens a new one, since ITFlow
  can't reopen a closed ticket). Without a clear answer within 10 days, Sentinel stops waiting and says so on the
  finding. A ticket moved to the status chosen for false positive or accept the risk, or resolved with a tagged
  reply, marks its findings instead (step 7).
- **Archived clients**: when a client is archived in Sentinel, each of its open tickets gets one note saying Sentinel
  no longer follows it, so nothing is left hanging silently. Resolve them in ITFlow when they are dealt with. If the
  client is restored while a problem is still open, Sentinel opens a new ticket for it.
- No backlog: a client linked to ITFlow later (by hand or by name), or restored from the archive, gets tickets only
  for findings from then on. Breached email addresses are masked in tickets, as in alerts.
- A ticket ITFlow refuses is retried later and the reason shows on the finding. Every change is in the audit log as
  "itflow-sync" and in the finding's history.

## MSP Align (compliance)

Shows each client's compliance frameworks from MSP Align, with what Sentinel found for each control. Sentinel only
reads; control statuses stay in MSP Align.

1. In MSP Align, under **Settings → API**, turn the API on and create a key named MSP Sentinel with
   **clients:read** and **compliance:read** only.
2. In Sentinel, under **MSP Align**, enter MSP Align's address and the key, tick **Show compliance from MSP Align**,
   save, and click **Test connection**.
3. On a client's **Compliance** page, link it to its MSP Align client. Only admins who see every client can link
   (the list spans every client).

Each control in an area Sentinel checks shows **Open problems** (with links), **No problems found** (checked in the
last 30 days; it supports the control but doesn't prove it) or **Not checked yet**. With ITFlow as MSP Align's PSA,
clients are linked automatically by their ITFlow ID.

## NinjaOne (devices)

Reads each client's computers from NinjaOne every 6 hours. It never changes anything in NinjaOne.

**Patch quick check** (1.83): every 30 minutes, Sentinel also asks NinjaOne which computers installed an OS or software
patch recently. When one of them has open missing-update or vulnerability findings, that client is synced right away
(like **Sync now**), so a fixed problem closes, and its ticket resolves, within minutes instead of hours. A client is
re-synced this way at most once every 2 hours, and nothing is scanned. NinjaOne plans without the software-patch
report still get the check for OS patches.

1. In NinjaOne, under **Administration → Apps → API → Client App IDs**, add a client app: platform **API Services
   (machine-to-machine)**, scope **Monitoring** only, grant type **Client credentials**. Copy the client ID and secret.
2. In Sentinel, under **NinjaOne**, enter the instance (the address you sign in at, for example `eu.ninjarmm.com`),
   the client ID and the secret. Tick **Sync linked clients**, save, and click **Test connection**.
3. On each client's **Devices** page, click **Link to an organization** and pick its NinjaOne organization. Only
   admins who see every client can link.

What comes over: approved computers with their operating system, antivirus, disk encryption, missing and failed
Windows updates, and installed software (matched to known vulnerabilities). Anything NinjaOne doesn't report stays
unknown and is never a finding.

- **Unknown is not fixed.** When a sync says nothing about a device's antivirus, disk encryption or programs (it was
  offline, or a report came back empty), Sentinel keeps the last known state, so findings don't close and reopen.
- **CVEs for the right platform.** A CVE NVD limits to some operating systems (for example Chrome on Android) is
  reported only on devices running them.
- **MAC addresses** of each device's network cards come over too, so an agent's device is matched to the right
  NinjaOne device even when addresses are reused (see Agents).
- **Unmanaged computers** (1.65). With an on-premises agent too, a computer the agent finds on the network that
  NinjaOne doesn't manage becomes a Warning: "Computer not managed by NinjaOne". It counts after it has been on the
  network for 3 days, so visitors and new PCs waiting for their install aren't flagged. Computers count when the agent
  is sure: Windows identified by its version, and since 1.73 Macs (an Apple network card and Screen Sharing or Remote
  Login) and Linux desktops (Ubuntu or Debian in the SSH banner, a PC maker's network card, and nothing but remote
  access open; the maker is only seen on the agent's own network segment). A bare "Windows" guess, other Linux and BSD machines, and an Apple card alone (an iPhone
  or Apple TV) are left out, since they can't be told apart from NAS boxes, phones and appliances. A computer with a
  randomized Wi-Fi address has no known maker, so it can't be recognized this way.
  Only while the last NinjaOne sync succeeded in full within two days: while it is failing, existing findings are
  held (not closed as fixed), and the Overview says the RMM data isn't current.
  Each client's **Devices** page has an **Unmanaged computers** filter, the Overview shows the count, and the
  technical report lists them. Already managed under another name? Merge the two on the device's page.
- **Not in RMM by design** (1.66). For computers that can't be in NinjaOne (a lab machine without internet, a kiosk,
  a vendor-managed PC), mark them on the device's page, or tick several under **Unmanaged computers** on the Devices
  page, and say why. They're no longer checked, their finding closes as exempt (not as fixed, so reports don't count
  it as a fix), and they're listed under **Not in RMM by design** with the note and who marked them. **Check it
  again** undoes it. Anyone who may triage findings can do this; every change is in the audit log.
- **One RMM per client.** A client is linked to one RMM at a time, so the same machines never come in twice with
  duplicate findings. To move a client to another RMM, unlink it first.
- **Linking another organization** to a client unlinks the old one first: its devices leave the client and their
  findings close as "unlinked" (not as fixed).

## Breach monitoring

Finds your clients' email addresses in known data breaches, once a week, using XposedOrNot.

1. Sign in to your XposedOrNot account and **verify each client domain** there (you prove you control it).
   "Verified domains" are the domains you have proved you own in that account.
2. In Sentinel, under **Breach monitoring**, paste the API key and tick **Check weekly**. **Check now** runs at most
   once an hour.

Each address becomes one finding for the client whose authorization lists its domain: **Fail** if a breach happened
in the last 12 months, **Warning** if all its breaches are older. Passwords are never stored or shown. Addresses are
masked in titles and alerts (`j***@client.example`). Verified domains in no client's register are listed and ignored.

## Sign in with Microsoft

Your team signs in with their Microsoft 365 work account (Entra ID). Set-up steps and how accounts are matched:
[Users and security](users-and-security.md#sign-in-with-microsoft).

## API and outbound events

- Admins create API tokens under **Administration → API** (your own password is needed). **API reference** on that
  page lists every endpoint and offers the OpenAPI JSON to download.
- Under **Administration → API → Outbound events**, Sentinel can send signed events to an https address when findings
  change, a scan finishes or a report is created.
- Details, endpoints and how to check signatures: [API](../api.md).

## Good to know

- A failed sync or check changes nothing; the next run tries again.
- The Sentinel server needs outbound HTTPS to each service you connect.
- XposedOrNot's free key is meant for low-volume use; paid xonAPI+ keys work the same way.
