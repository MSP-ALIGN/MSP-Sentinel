# On-premises agents

Scan inside a client's network with a small agent at their site, keep it up to date, and turn on Active Directory
checks. The full detail (safety model, schedule, updates, release key, grading) is in the
[agent reference](../agent.md); the Windows version is in [windows-agent.md](../windows-agent.md).


The agent also runs [in Docker](docker-agent.md) (a container on a Linux Docker host) and [on Proxmox](proxmox-agent.md)
(an LXC container); Windows has its own [installer](../windows-agent.md).

## Before you start

- You need the **admin** role.
- Prepare a machine at the site that stays on: a mini-PC or VM with Debian 13 (or Debian 12 / Ubuntu 24.04), 2 CPU
  cores, 2 GB memory, 20 GB disk. It must sit on the network it scans (a VM needs a bridged adapter, not NAT) and
  reach Sentinel over outbound HTTPS. Nothing inbound is needed.
- Each client has a **Default** site. Add more sites on the client's **Overview** (Sites card) if it has several offices.

## Add an agent

1. **Record the internal authorization first.** On the client's **Agents** page, click **Record a new internal
   authorization** for the site: who at the client approved internal scanning, the dates, and the private networks
   (for example `10.20.0.0/24`; each at most a /16). The enrollment button only appears once the site has one.
2. Click **Create an enrollment code** for the site. The code is shown once and works once, within 24 hours.
3. The next page shows the install command for your Sentinel address with a copy button. Run it on the machine at
   the site, for example:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/MSP-ALIGN/MSP-Sentinel/main/install-agent.sh | sudo SENTINEL_SERVER=https://sentinel.msp.example bash
   ```

   Type the code when asked.
4. **Check it worked.** The agent appears on the Agents page within a minute. On the machine,
   `journalctl -u sentinel-agent` shows its log.

After that the agent runs a full scan weekly and a light sweep daily, inside the client's scan window. Admins can
press **Scan now** for the site, with a reason. Internal devices and their findings show on the client's **Devices**
page.

## Update agents

1. On the client's **Agents** page, click **Update to x.y.z** for one agent, or **Update all agents**. Or update every
   client's agents at once under **Administration → System**.
2. Each agent updates at its next check-in between scans and only installs code signed with your release key. Create
   the release key once under **Administration → System → Release key**, and **Sign this version** after each
   Sentinel update. Signing asks for the **expected manifest SHA-256**: copy it from the release notes
   (`AGENT-MANIFEST-SHA256`) or compute it on your own computer with `php bin/release-sign.php hash --ref vX.Y.Z`.
   Your browser signs only if it matches. See [the agent reference](../agent.md#updates-from-sentinel-122).
3. The Agents page shows "Updated to x.y.z", or why it was refused. If the new version doesn't stay running, the
   agent goes back to the previous one by itself.
4. The root update helper runs from a frozen copy that remote updates never change, so a new release never runs as
   root (or SYSTEM on Windows). When a release changes the helper or the services, its notes ask for a one-off manual
   upgrade (`agent-install.sh --upgrade`, or `install-agent.ps1 -Upgrade` on Windows).

## Turn on Active Directory checks

1. Create an ordinary domain user for Sentinel (no admin rights), for example `svc-sentinel`.
2. On the **Agents** page, under **Active Directory checks** for the site, enter the domain (`corp.example`), the
   domain controller's IP address (inside the site's internal authorization), the account and its password. Save.
   Open Sentinel through its `https://` address: your browser seals the password for that agent, so Sentinel never
   sees it.
3. At the next full scan the agent fetches the domain controller's certificate. Check the fingerprint shown and click
   **Trust this certificate**. From the next full scan, the agent signs in and reads the directory.

The agent **remembers the domain controller address it first signed in to** for that domain, in `dc-pins.json` in
its state folder (on Linux `/var/lib/sentinel-agent/dc-pins.json`). It won't send the password to any other address,
even if Sentinel asks. If the domain controller really moves, someone on the agent machine deletes that file; the
agent then pins the new address at its next sign-in.

## Read network devices over SNMP

Since 1.71 the agent can read your firewalls, switches and access points over SNMP during full scans.

![A firewall's device page: brand, model, firmware, uptime and SNMP version, with the SNMPv2c finding](../images/network-device.webp)

1. On your devices, create a **read-only** SNMP account: SNMPv3 with SHA (or SHA-256) authentication and AES
   encryption is best; an SNMPv2c community works too.
2. On the client's **Agents** page, open **Network devices (SNMP)** for the site and enter the version, user name,
   protocols and passwords (or the community), and the **addresses of your network devices** (one address or range
   per line, inside the site's internal authorization). Your browser seals the secrets for the site's agent before
   anything is sent: Sentinel only relays them and can't read them. The agent needs version 1.71 or newer.
3. At the next full scan, the agent sends one read-only request to each listed device it found. The credentials only
   ever go to those addresses, never to other computers on the network. Each device's page then shows
   its brand, model, firmware and uptime, and the Agents page shows how many devices answered (and why others didn't).

Fortinet (FortiOS), SonicWall (SonicOS), Ubiquiti UniFi, Cisco (IOS and IOS XE) and Meraki are recognized; Meraki
devices are cloud managed and don't report their firmware. New findings: **SNMPv2c in use** and **Not restarted for
over a year** (from SNMPv3's engine time; with SNMPv2c, the device's uptime counter wraps after about 497 days, so very
long uptimes can show smaller than they are). Changing the version, user name or protocols needs the credentials
again, since the agent takes them from the sealed box.
**Turn off** clears what the devices reported and tells the agent to delete the credentials.

**Firmware vulnerabilities and end-of-life (1.72).** The firmware version is matched against the vulnerability feeds
like installed software (FortiOS, SonicOS and Cisco IOS XE; actively exploited or critical vulnerabilities are a
Fail, high ones a Warning). A daily end-of-life feed (the public endoflife.date data; nothing about your clients is
sent) covers FortiOS and Cisco IOS XE: firmware on a release line that no longer gets security updates is a Warning,
and the device page shows **Vendor support**. For other firmware the support status shows as not known. Only exact
versions are matched: UniFi, classic Cisco IOS, Cisco ASA and NX-OS firmware, or a version that couldn't be read in
full, is shown but not matched against vulnerabilities, and the device page says so.

## Read Linux servers over SSH

Since 1.78 the agent can sign in to your Linux servers during full scans and list their installed packages, so
Sentinel can tell which security updates are missing. Supported: Debian, Ubuntu, Alpine, Red Hat Enterprise Linux,
AlmaLinux and Rocky Linux. Other distributions are read and shown, but not matched. The agent needs version 1.78 or
newer, with the OpenSSH client: the installer and the Docker image include it from 1.78; on a Linux agent installed
earlier, run `sudo apt install openssh-client` if `ssh -V` isn't found; on Windows, the built-in **OpenSSH Client**
feature (Settings → Optional features). Without it, the Agents page says the agent hasn't sent its SSH key yet.

1. On each server, create a dedicated, unprivileged account (for example `sentinel`). It needs no sudo and no group
   memberships: reading the package list works for any user.
2. On the client's **Agents** page, open **Linux servers (signed in over SSH)** for the site and copy the
   `authorized_keys` line into that account's `~/.ssh/authorized_keys`. It holds the agent's own public key with
   `restrict,command="..."`, so the key can run only the one read-only command (the OS release, the running kernel
   and the package list) with no terminal, forwarding or other commands. The private key never leaves the agent.
3. Add the server: its private address (inside the site's internal authorization), the SSH port and the user name.
   Up to 64 servers per site. Sign-in uses the agent's key; a password is possible on Linux agents (your browser seals
   it for the site's agent, like the Active Directory password), but the key is safer.

**Host keys are pinned.** At the first full scan the agent reads the server's strongest host key (ed25519, then
ECDSA, then RSA) without signing in, signs in allowing only that key type, and Sentinel pins it. If the key ever changes, the agent stops signing in to that server, admins with the Manage
directory checks permission are alerted, and a **SSH host key changed** Warning opens. Compare the new fingerprint
with the server (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) before you click **Accept new key**. A key
nobody expected can mean something is intercepting the connection. **Forget pinned key** (for a server you rebuilt) makes the agent
pin whatever key the server presents next.

**How matching works.** The package lists stay in Sentinel. Once a day, with the other feeds, Sentinel downloads the
distribution security data from OSV.dev (public bulk files; nothing about your clients is sent), only for the
releases your servers run, and compares each installed version with the fixed one the way the package manager does
(dpkg, rpm or apk), so a distribution's own patched build is not mistaken for a vulnerable one. Debian, Ubuntu and
Alpine are matched by source package, Red Hat, AlmaLinux and Rocky Linux by package name.

Each server gets one **Security updates missing** finding, graded by the worst missing fix: a CVE on CISA's
known-exploited list or a critical rating is a Fail, a high rating a Warning. Medium, low and unrated fixes are
listed with it but never open a finding alone. The device page shows a **Linux server** card with each package's
installed and fixed version and the CVEs. Vulnerabilities without a published fix are not reported. Kernels are
installed side by side, so only the newest installed kernel is compared (restart the server to run it). A read that
was cut short (a timeout, a stopped scan, a dropped connection) keeps the previous package list.

**Download size.** Ubuntu's data is about 150 MB per release, Debian's and Red Hat's a few tens of MB, the others
less. Each file is downloaded again only when it changed (most days it hasn't), and at most 400 MB per file.

**Remove** stops signing in to a server and deletes its package list and findings. Removing the password tells the
agent to delete it.

## Read Windows servers over WinRM

Since 1.79 the agent can sign in to your Windows servers during full scans, for servers that NinjaOne doesn't manage.
It reads the Windows build and update revision, the installed updates and the installed programs, so Sentinel can tell
which Microsoft security updates are missing and which programs have known vulnerabilities. Covered: Windows Server
2012 to 2025 (also Server Core) and supported Windows 10 and 11 releases. The agent needs version 1.79 or newer.

1. On each server, turn on the WinRM HTTPS listener (port 5986) and add a dedicated account to the local **Remote
   Management Users** group. It needs no admin rights. The Agents page shows the PowerShell to run in an elevated
   window on the server (a self-signed certificate is fine: the agent pins it rather than trusting a CA). Use a
   domain account or a local one; never a domain admin.
2. On the client's **Agents** page, open **Windows servers (signed in over WinRM)** for the site and add each server:
   its private address (inside the site's internal authorization) and the HTTPS port. Up to 64 servers per site.
3. Enter the account (`DOMAIN\user`, `user@domain` or a local name) and its password. Your browser seals the password
   for the site's agent, like the Active Directory password: Sentinel never sees it in clear text.

**Read-only.** Only HTTPS and NTLM are used, never plain HTTP, Basic or CredSSP, and the account's password is never
delegated. The agent runs one fixed PowerShell script (the same every time; Sentinel can't send another) that reads
the registry and two WMI classes. Nothing is installed or changed on the server.

**Certificates are pinned.** At the first full scan the agent reads the listener's certificate without signing in,
then signs in only to a server presenting that same public key, and Sentinel pins it. If the key ever changes, the
agent stops before sending the password, admins with the Manage directory checks permission are alerted, and a
**WinRM certificate changed** Warning opens. Compare the new thumbprint with the server (`Get-ChildItem
WSMan:\localhost\Listener` and the certificate in `Cert:\LocalMachine\My`) before you click **Accept new
certificate**. A certificate nobody replaced can mean something is intercepting the connection. **Forget pinned
certificate** (for a server you rebuilt) makes the agent pin whatever certificate the server presents next.

**The first contact is trusted as it comes.** NTLM has no channel binding here, so whoever answers at the first full
scan gets the sign-in. Add servers while you trust the network path to them, and check that the thumbprint the Agents
page shows matches the server (`Get-ChildItem WSMan:\localhost\Listener`) after the first scan. A thumbprint you
don't recognize: remove the server, change the account's password and find out why.

**How matching works.** Once a Windows server has been read, Sentinel downloads Microsoft's public security update
data (the MSRC feed: the last 12 monthly releases, about 35 MB each, downloaded again only when Microsoft revises one;
nothing about your clients is sent) with the other daily feeds. A fix is missing when it is for the same Windows
product and build and brings a higher update revision than the server has. The device page shows a **Windows server**
card with each missing fix (CVE, KB, severity, fixed build) and the installed programs, which are matched against the
vulnerability feeds like NinjaOne software. Programs need the device the full scan found at that address.

Each server gets one **Windows updates missing** finding, graded by the worst missing fix: a CVE Microsoft marks as
exploited or one on CISA's known-exploited list, a critical rating, or two or more monthly updates missing is a Fail;
an important rating is a Warning. Moderate and low fixes are listed with it but never open a finding alone. Install the
latest cumulative update to clear it. A read that was cut short (a timeout, a stopped scan) keeps the previous data.
When Microsoft's data can't be compared fully (a monthly document failed to download, no updates listed for the
server's build, an update revision the server didn't report), the device page says so, and the fixes already known
to be missing stay listed until the server's build has them: a download problem never makes a server look patched.
A broken or partial document is refused, and the previous data kept.

**Remove** stops signing in to a server and deletes its programs, updates and findings. Removing the account tells the
agent to delete the password.

## Devices the agent finds

Since 1.73 each device's page says how its operating system was worked out (for example "Apple network card and
Screen Sharing answering"). Network-card makers come from the public IEEE registry, downloaded monthly with the
feeds; nothing about your clients is sent.

![A client's Devices list: each device's operating system and how it was worked out](../images/devices.webp)

The client's Overview counts devices by operating system:

![Devices by operating system on a client's Overview](../images/os-families.webp)

- **Operating system and type:** the agent works them out from the network without logging in. Windows machines give
  their exact version and build over SMB (the same read-only handshake as nmap's ntlm-info); other devices are
  recognized from their service banners and web pages (Linux distributions, NAS boxes, printers, firewalls,
  hypervisors). The result sets the device type (workstation, server or other). A few Windows builds are shared by a
  client and a server release; then server clues (a domain controller's ports, IIS, SQL Server) decide, or both names
  are shown.
- **Same machine, new address:** a device keeps its record when DHCP gives it another address (matched by its MAC).
  An address that DHCP hands to a different machine (another MAC) gets a new record, so the new machine never
  inherits the old one's name or findings. Phones and laptops that use private (rotating) MAC addresses are
  recognized by their address instead, so a new private MAC isn't a new device.
- **One device per machine:** when NinjaOne also reports a machine the agent finds, the Devices list shows one row.
  Sentinel matches them on the strongest evidence it has, in this order: the network card's MAC address (when it
  belongs to exactly one NinjaOne device and isn't a private or shared one); then the address, but only from a
  NinjaOne device seen in the last day, only where one site's networks cover it (two sites using the same 192.168.1.x
  range prove nothing, even after one site's authorization lapses), and only when the name matches or the agent saw
  none; then a name exactly one NinjaOne device seen in the last day has. A MAC that answers on several addresses (a
  router, firewall or VPN server) is never used to tell devices apart, and a real MAC the NinjaOne device doesn't list
  rules that device out. The device page then shows NinjaOne's OS, antivirus and patches together with the agent's open
  services, certificates and findings. Admins can **split** a wrong match, or **merge** an agent device into a NinjaOne
  device by hand (on the agent device's page). Nothing is deleted either way.

## Good to know

- **Pause** on the site stops agent scans within a minute. **Revoke** stops an agent's token at once.
- Agents only connect out, scan only the networks in the signed internal authorization, and never run commands they
  receive.
- Under **Administration → System**, **Move agents** moves every agent to a new Sentinel address.
- Scan gentleness, check-in interval, **Diagnostics** and **Restart** are set per site on the Agents page.
- A failed directory read (wrong password, changed certificate) keeps the earlier results and shows the error.
