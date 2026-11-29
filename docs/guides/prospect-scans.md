# Prospect scans

A prospect scan (1.69) grades a company that isn't a client yet, from what anyone on the internet can see, and gives
you a one-page branded report to send them. It is a sales tool: quick, safe, and kept apart from your clients.

## Run one

1. **Prospect scans** in the left menu.
2. Type the **company name** and **their domain** (a pasted web address works too; `www.` is dropped).
3. **Scan now.** It takes up to a minute, then the result opens.

![The result of a prospect scan: the grade and what was found for email, the website and the public footprint](../images/prospect.webp)

You need the **Run prospect scans** permission: admins have it, and you can add it to any role under **Users →
Roles**. Each person can run 20 scans an hour (deleting scans doesn't reset that), one at a time, and at most three
scans run at once on your Sentinel. International domain names are converted automatically.

## What it checks

| Area | Checks |
|---|---|
| Email | Who hosts it (from the MX records); SPF, DMARC and DKIM (common names): can others send email in the company's name? |
| Website | One ordinary visit to the home page, over HTTP and HTTPS: the redirect to HTTPS, the certificate (trusted, right name, expiry), the encryption version, security headers, cookies, visible software and server versions |
| Public footprint | How many names under the domain appear in public certificate logs (crt.sh) |

Nothing else: no port scans, no other pages or files, no logins, nothing that needs the company's permission. The
site is tried on the domain itself, then on `www.`. A domain that points at a private or reserved address is never
visited; only its DNS records are read. A public address is visited whoever it belongs to, so only give the
permission to people you trust with it. Breach exposure isn't included, because the breach service only covers
domains verified in your own account.

## The grade

Each check starts from 100 and every problem takes points off, for example:

| Problem | Points |
|---|---|
| Sign-in page without encryption, or an expired certificate | 25 |
| No DMARC policy, SPF that allows every sender, no HTTPS, or an untrusted certificate | 20 |
| No SPF record, or the website not forced to HTTPS | 15 |
| DMARC that only monitors, outdated encryption, a file listing, or a certificate expiring within 14 days | 10 |
| Missing HSTS header, unprotected cookies | 5 |
| No content security policy | 3 |

90 and up is **A**, 80 **B**, 70 **C**, 60 **D**, below that **F**. Notes (visible software versions, names in the
certificate logs) don't change the grade. When neither email nor a website could be checked (a typo, a parked or
unknown domain), there is **no grade** rather than an A for knowing nothing. A subdomain uses its organization's
DMARC policy, as mail servers do.

## The report

<p align="center"><img src="../images/prospect-report.webp" alt="A one-page external security snapshot for a made-up prospect: grade F and the top issues" width="560"></p>

**Open the one-page report** and print it or save it as PDF from the browser. It carries your report branding (Administration →
Settings → Branding): your logo, the grade, the top five issues in plain language, what is already fine, and your
contact details with an invitation to a full assessment. Sentinel never emails prospects; you send it yourself.

## Afterwards

- Scans are kept for **90 days**, then deleted automatically. **Delete** removes one sooner.
- **Make a client** opens the Add client form with the company name and a note naming the scan. Nothing is put in
  scope: scanning the new client still needs an authorization, as for any client.
- Prospect scans never create findings, tickets or alerts. Every scan, report view and deletion is in the audit log.
