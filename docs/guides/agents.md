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
