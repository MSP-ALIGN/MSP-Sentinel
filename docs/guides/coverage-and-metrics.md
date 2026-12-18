# Coverage and metrics

Two pages (1.85) that show whether Sentinel is watching every client as it should, and how fast problems get fixed.
Both show only the clients you can see.

## Coverage

**Coverage** (in the main menu) lists, per client, what Sentinel isn't watching as it should:

- **No authorization covers today**: nothing is scanned from the internet. Record one on the client's
  **Authorizations** page.
- **No scan in 14 days** (or never): the client is authorized but no scan has finished (failed and canceled scans
  don't count). Check its scan window, the scan log and the worker.
- **A site authorized for internal scanning without an agent**: install an agent at that site.
- **An agent not heard from in a day**: the agent's computer is off, or it can't reach Sentinel.
- **Computers in the RMM the agents' network scans never found**: computers NinjaOne reports inside a site's internal
  range that the site's agent hasn't seen; check the agent's range and that it runs.
- **Not linked to the RMM** (when NinjaOne is set up): link the client on its **Devices** page so its computers are
  checked.

Each line links to the page where you fix it. A client's own gaps are also on its **Overview**.

## Scope suggestions

When a client's computers are synced from NinjaOne, the public addresses they reach the internet from are suggested on
the client's **Discovery** page ("public address of 3 computers in NinjaOne"), so a new client's first authorization
can include its office connection. Only an address a server uses, or one two or more computers share: a single
laptop's address is often a home, hotel or cafe connection, which is someone else's network. Discovery also suggests the single addresses in a domain's SPF record (usually the
client's own mail server or firewall). Private addresses, ranges and addresses already in scope are never suggested,
and a suggestion grants nothing until you record an authorization with it.

## Metrics

**Metrics** (in the main menu) shows, for the last 30, 90, 180 or 365 days:

- **Fixed**, the **median days to fix** and the share **fixed on time** (by the due date), for all your clients;
- per client: Fails and Warnings fixed and their median days, on time, and **overdue now** (a link to the list);
- **overdue findings by week**, rebuilt from each finding's dates (an estimate);
- **per technician** (only with the **View team metrics** permission, which admins have): fixes while they were the
  owner, median days, on time, and what they own and have overdue now.

A fix is an open finding Sentinel's own checks no longer see, counted from when it was opened (or last reopened).
Findings that were accepted risks or false positives when they went away, and findings closed because their device
left the RMM, was marked not-in-RMM by design, or the client was unlinked, are not fixes.
