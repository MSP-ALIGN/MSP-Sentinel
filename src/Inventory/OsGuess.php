<?php

declare(strict_types=1);

namespace Sentinel\Inventory;

/**
 * The operating system and device type of a device the agent found (1.38), from what a scan already learns: the
 * Windows version a server gives in its NTLM challenge (SmbShares::ntlmInfo), and clues in service banners and web
 * page categories (SSH banners name the Linux distribution, printers, NAS boxes and network devices name themselves).
 * Never logs in and sends nothing new beyond the SMB handshake; a guess, shown as such ("from the network").
 *
 * Windows 10/11 and Server share version 10.0: the build tells them apart, except three builds used by both a client
 * and a server release (14393, 17763, 26100), where server clues (a domain controller's Kerberos/LDAP ports, IIS, SQL
 * Server) decide, else both names are shown.
 *
 * Untrusted: every input (it comes from the network through the agent): only matched against fixed patterns, values
 * shortened; the result is plain text, escaped where shown.
 */
final class OsGuess
{
    /** Builds that are a client and a server release at once. */
    private const SHARED_BUILDS = [14393 => ['Windows 10 1607', 'Windows Server 2016'], 17763 => ['Windows 10 1809', 'Windows Server 2019'],
                                   26100 => ['Windows 11 24H2', 'Windows Server 2025']];

    /**
     * 1.73: Macs and Linux desktops, only when sure (two independent signs, as agreed):
     * - macOS: an Apple network card (IEEE registry, not a randomized address) AND a Mac-only service answering (Screen
     *   Sharing or Remote Login's OpenSSH without a Linux distribution; file sharing adds to the reason but isn't enough
     *   alone, since a Time Capsule serves files too). An Apple card alone could be an iPhone, iPad or Apple TV: "Apple
     *   device", not a computer.
     * - Linux desktop: Debian or Ubuntu named in the SSH banner AND a PC or laptop maker's network card AND nothing open
     *   but remote access (SSH, RDP, VNC). Anything less stays a Linux server or "Linux or Unix", as before.
     * - The maker is only known on the agent's own network segment (MAC addresses don't cross routers).
     * device_class "workstation" marks a computer someone works at; the reason says which signs decided.
     *
     * @param array<string,mixed>|null $ntlm  major, minor, build (from the agent; validated here)
     * @param list<array<string,mixed>> $ports port, product, version, extra_info, web (category) per open port
     * @param string $vendor the network card's maker from the IEEE registry ('' unknown or randomized)
     * @return array{os_name:string, os_build:string, device_class:string, reason:string}|null null when nothing is known
     */
    public static function guess(?array $ntlm, array $ports, string $vendor = ''): ?array
    {
        $open = array_map(static fn (array $p): int => (int) ($p['port'] ?? 0), $ports);
        $products = strtolower(implode(' | ', array_map(static fn (array $p): string => trim((string) ($p['product'] ?? '') . ' ' . (string) ($p['version'] ?? '') . ' ' . (string) ($p['extra_info'] ?? '')), $ports)));
        $categories = array_map(static fn (array $p): string => (string) (is_array($p['web'] ?? null) ? ($p['web']['category'] ?? '') : ''), $ports);
        $serverClues = array_intersect($open, [88, 389, 636, 3268, 1433]) !== [] || str_contains($products, 'microsoft-iis') || str_contains($products, 'microsoft sql server');

        // Windows (or Samba) from the NTLM challenge.
        $major = is_int($ntlm['major'] ?? null) ? $ntlm['major'] : 0;
        $minor = is_int($ntlm['minor'] ?? null) ? $ntlm['minor'] : 0;
        $build = is_int($ntlm['build'] ?? null) ? $ntlm['build'] : 0;
        // Samba answers NTLM too, with build 0 (Windows always gives its build): not Windows, and the banner rules
        // below (a NAS names itself) decide, with "Linux or Unix (Samba)" as the fallback (1.39).
        $samba = $major > 0 && ($build === 0 || str_contains($products, 'samba'));
        if ($major > 0 && !$samba) {
            [$name, $class] = self::windows($major, $minor, $build, $serverClues);
            return ['os_name' => $name, 'os_build' => $build > 0 ? (string) $build : '', 'device_class' => $class, 'reason' => 'Windows version from the SMB handshake'];
        }
        $distroRe = '/ubuntu|debian|fedora|linux mint|pop!_os|arch linux|red hat|rhel|centos|rocky|almalinux|raspbian/';
        // macOS: an Apple network card and a Mac-only service.
        if ($vendor !== '' && preg_match('/^Apple\b/i', $vendor) === 1) {
            $signs = [];
            if (str_contains($products, 'apple remote desktop') || str_contains($products, 'mac os x') || str_contains($products, 'macos')) {
                $signs[] = 'Screen Sharing';
            }
            if (in_array(548, $open, true)) {
                $signs[] = 'file sharing (AFP)';
            }
            if ($samba || in_array(445, $open, true)) {
                $signs[] = 'file sharing (SMB)';
            }
            if (in_array(22, $open, true) && str_contains($products, 'openssh') && preg_match($distroRe, $products) !== 1) {
                $signs[] = 'Remote Login (SSH)';
            }
            // File sharing alone isn't enough (1.73 review): a Time Capsule or AirPort Extreme serves AFP and SMB with an
            // Apple card too. Screen Sharing or Remote Login must be among the signs.
            $macOnly = in_array('Screen Sharing', $signs, true) || in_array('Remote Login (SSH)', $signs, true);
            return $macOnly
                ? ['os_name' => 'macOS', 'os_build' => '', 'device_class' => 'workstation', 'reason' => 'Apple network card and ' . implode(', ', $signs) . ' answering']
                : ['os_name' => 'Apple device (Mac, iPhone, iPad or Apple TV)', 'os_build' => '', 'device_class' => 'other', 'reason' => 'Apple network card, no Mac-only service seen'];
        }
        if ($vendor !== '' && preg_match('/^Raspberry Pi/i', $vendor) === 1) {
            return ['os_name' => 'Raspberry Pi', 'os_build' => '', 'device_class' => 'other', 'reason' => 'Raspberry Pi network card'];
        }
        // A Linux desktop: a distribution in the SSH banner, a PC or laptop maker's card, and nothing but remote access open
        // (1.73 review): any other open port (web admin, Proxmox 8006, rpcbind, Webmin...) means a server or appliance.
        // Makers whose cards are mostly in servers or virtual machines don't count: Microsoft (Hyper-V's 00:15:5D),
        // Intel, Hewlett Packard Enterprise. Only Debian and Ubuntu (and their derivatives) name themselves in the banner.
        $pcMaker = $vendor !== '' && preg_match('/^(Dell|Lenovo|LCFC|Hewlett Packard(?! Enterprise)|HP Inc|ASUSTek|Micro-Star|GIGA-BYTE|Framework|Acer)\b/i', $vendor) === 1;
        $otherPorts = array_diff($open, [22, 3389, 5900]);
        $applianceClue = preg_match('/synology|diskstation|qnap|truenas|freenas|vmware esxi|proxmox|idrac|lights-out|\bilo\b|ipmi/', $products) === 1
            || array_intersect($categories, ['nas_admin', 'oob_admin', 'hypervisor_admin', 'firewall_admin']) !== [];
        if ($pcMaker && $otherPorts === [] && !$applianceClue && preg_match('/\b(ubuntu|debian)\b/', $products, $dm) === 1) {
            $distro = ['ubuntu' => 'Ubuntu Linux', 'debian' => 'Debian Linux'][$dm[1]];
            return ['os_name' => $distro, 'os_build' => '', 'device_class' => 'workstation',
                'reason' => $distro . ' in the SSH banner, a ' . mb_substr($vendor, 0, 40) . ' network card, and nothing but remote access open'];
        }
        // Clues from banners and pages, most specific first.
        $rules = [
            ['/synology|diskstation/', 'Synology DSM (NAS)', 'other'], ['/qnap|qts/', 'QNAP QTS (NAS)', 'other'], ['/truenas|freenas/', 'TrueNAS (NAS)', 'other'],
            ['/vmware esxi/', 'VMware ESXi', 'server'], ['/proxmox/', 'Proxmox VE', 'server'],
            ['/idrac|integrated lights-out|\bilo\b|ipmi|supermicro bmc/', 'Server remote management (iDRAC, iLO, IPMI)', 'other'],
            ['/fortigate|fortinet|fortios/', 'Fortinet FortiOS (firewall)', 'other'], ['/pfsense/', 'pfSense (firewall)', 'other'], ['/opnsense/', 'OPNsense (firewall)', 'other'],
            ['/mikrotik|routeros/', 'MikroTik RouterOS', 'other'], ['/cisco/', 'Cisco network device', 'other'], ['/ubiquiti|unifi|edgeos/', 'Ubiquiti network device', 'other'],
            ['/jetdirect|printer|laserjet|brother|canon|epson|lexmark|xerox|ricoh|kyocera|konica|sharp mx/', 'Printer', 'other'],
            ['/samba/', 'Linux or Unix (Samba)', 'server'],
            ['/ubuntu/', 'Ubuntu Linux', 'server'], ['/debian/', 'Debian Linux', 'server'], ['/red hat|rhel|centos|rocky|almalinux/', 'Red Hat family Linux', 'server'],
            ['/freebsd/', 'FreeBSD', 'server'], ['/raspbian/', 'Raspberry Pi OS', 'other'], ['/openssh/', 'Linux or Unix', 'server'],
        ];
        foreach ($rules as [$re, $name, $class]) {
            if (preg_match($re, $products) === 1) {
                return ['os_name' => $name, 'os_build' => '', 'device_class' => $class, 'reason' => 'service banners'];
            }
        }
        foreach (['nas_admin' => 'NAS', 'oob_admin' => 'Server remote management (iDRAC, iLO, IPMI)', 'hypervisor_admin' => 'Hypervisor', 'firewall_admin' => 'Firewall'] as $cat => $name) {
            if (in_array($cat, $categories, true)) {
                return ['os_name' => $name, 'os_build' => '', 'device_class' => $cat === 'hypervisor_admin' ? 'server' : 'other', 'reason' => 'its admin page'];
            }
        }
        if ($samba) {
            return ['os_name' => 'Linux or Unix (Samba)', 'os_build' => '', 'device_class' => 'server', 'reason' => 'the SMB handshake (Samba)'];
        }
        if (array_intersect($open, [9100, 631, 515]) !== []) {
            return ['os_name' => 'Printer', 'os_build' => '', 'device_class' => 'other', 'reason' => 'printer ports open'];
        }
        if (array_intersect($open, [135, 139, 445]) !== [] || in_array(3389, $open, true)) {
            return ['os_name' => 'Windows', 'os_build' => '', 'device_class' => $serverClues ? 'server' : 'other', 'reason' => 'Windows ports open (version unknown)'];
        }
        return null;
    }

    /** @return array{0:string, 1:string} the Windows name and device class for an NTLM version */
    private static function windows(int $major, int $minor, int $build, bool $serverClues): array
    {
        if ($major === 10 && $minor === 0) {
            if (isset(self::SHARED_BUILDS[$build])) {
                [$client, $server] = self::SHARED_BUILDS[$build];
                return $serverClues ? [$server, 'server'] : [$client . ' or ' . $server, 'other'];
            }
            return match (true) {
                $build === 20348 => ['Windows Server 2022', 'server'],
                $build >= 22000 && $build < 26100, $build > 26100 => ['Windows 11' . self::release($build), 'workstation'],
                $build >= 10240 && $build < 22000 => ['Windows 10' . self::release($build), 'workstation'],
                default => ['Windows 10/11 or Server', $serverClues ? 'server' : 'other'],
            };
        }
        $name = match ($major . '.' . $minor) {
            '6.3' => 'Windows 8.1 or Server 2012 R2', '6.2' => 'Windows 8 or Server 2012', '6.1' => 'Windows 7 or Server 2008 R2',
            '6.0' => 'Windows Vista or Server 2008', '5.2' => 'Windows Server 2003', '5.1' => 'Windows XP', default => 'Windows',
        };
        return [$name, $serverClues ? 'server' : 'other'];
    }

    /** The feature release of a Windows 10/11 build ('' when unknown). */
    private static function release(int $build): string
    {
        $r = [19045 => '22H2', 19044 => '21H2', 19043 => '21H1', 19042 => '20H2', 19041 => '2004', 22000 => '21H2', 22621 => '22H2', 22631 => '23H2', 26200 => '25H2'];
        return isset($r[$build]) ? ' ' . $r[$build] : '';
    }
}
