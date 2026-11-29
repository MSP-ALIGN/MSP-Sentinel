<?php

declare(strict_types=1);

namespace Sentinel\Agent;

/**
 * Grading of risky internal protocols found by the on-premises agent
 * (Balanced, as agreed with the owner):
 *
 * - Fail: SMBv1 enabled; Telnet open; SNMP answering the default "private"
 *   community (usually read-write).
 * - Warning: SMB signing not required; RDP without Network Level
 *   Authentication; FTP open; SNMP answering "public"; a login page over
 *   plain HTTP; since 1.71, a network device answering SNMPv2c with the site's
 *   credentials, and one not restarted for over a year (from its SNMP uptime).
 *
 * Only definite answers count: a check that couldn't decide (null) is never a
 * finding. Untrusted: stored check results (server-validated booleans).
 */
final class ProtocolRules
{
    /** Uptime in days after which a network device counts as not updated (1.71). */
    public const LONG_UPTIME_DAYS = 365;

    /**
     * Issues for one agent device.
     *
     * @param array<string,mixed>       $device devices row (checks JSON).
     * @param list<array<string,mixed>> $ports  device_ports rows (checks and web JSON).
     * @return list<array{code:string, severity:string, text:string, detail:string}>
     */
    public static function issues(array $device, array $ports, ?\Sentinel\Vulns\EolFeed $eol = null): array
    {
        $out = [];
        foreach ($ports as $p) {
            $port = (int) $p['port'];
            $checks = json_decode((string) ($p['checks'] ?? ''), true) ?: [];
            $web = json_decode((string) ($p['web'] ?? ''), true) ?: [];
            if (($checks['smb1'] ?? null) === true) {
                $out[] = ['code' => 'smb1', 'severity' => 'fail', 'text' => __('SMBv1 is enabled'), 'detail' => __('Port {p}/tcp accepts the old SMBv1 protocol (used by WannaCry-style worms).', ['p' => $port])];
            }
            if (($checks['signing_required'] ?? null) === false) {
                $out[] = ['code' => 'smb_signing', 'severity' => 'warn', 'text' => __('SMB signing is not required'), 'detail' => __('Port {p}/tcp: connections can be relayed or tampered with.', ['p' => $port])];
            }
            if (($checks['nla_required'] ?? null) === false) {
                $out[] = ['code' => 'rdp_no_nla', 'severity' => 'warn', 'text' => __('Remote Desktop without Network Level Authentication'), 'detail' => __('Port {p}/tcp shows the Windows login screen before anyone has signed in.', ['p' => $port])];
            }
            // By the service nmap identified (on any port), not by the port number alone.
            $service = strtolower((string) ($p['service'] ?? ''));
            if ($service === 'telnet') {
                $out[] = ['code' => 'telnet', 'severity' => 'fail', 'text' => __('Telnet is open (passwords sent in clear text)'), 'detail' => __('Port {p}/tcp.', ['p' => $port])];
            }
            if ($service === 'ftp') {
                $out[] = ['code' => 'ftp', 'severity' => 'warn', 'text' => __('FTP is open (unencrypted unless the server requires TLS)'), 'detail' => __('Port {p}/tcp.', ['p' => $port])];
            }
            if (($web['login_over_http'] ?? false) === true) {
                $out[] = ['code' => 'http_login', 'severity' => 'warn', 'text' => __('Login page over plain HTTP'), 'detail' => __('Port {p}/tcp: "{title}".', ['p' => $port, 'title' => (string) ($web['title'] ?? '')])];
            }
        }
        $dev = json_decode((string) ($device['checks'] ?? ''), true) ?: [];
        if (($dev['snmp_private'] ?? null) === true) {
            $out[] = ['code' => 'snmp_private', 'severity' => 'fail', 'text' => __('SNMP answers the default "private" community'), 'detail' => __('Usually read-write: anyone on the network may change the device\'s settings.')];
        } elseif (($dev['snmp_public'] ?? null) === true) {
            $out[] = ['code' => 'snmp_public', 'severity' => 'warn', 'text' => __('SNMP answers the default "public" community'), 'detail' => __('Anyone on the network can read the device\'s configuration and details.')];
        }
        // 1.72: firmware end-of-life from the last firmware the device reported, however old the read (a device that stops
        // answering is no evidence of an upgrade). The evidence names the release line, so a decision is reviewed when it changes.
        $snmpAny = json_decode((string) ($device['snmp'] ?? ''), true);
        if (is_array($snmpAny)) {
            $snmp = $snmpAny;
            // 1.72: firmware whose release line the vendor no longer supports (end-of-life feed; only covered products).
            $fw = $eol !== null ? \Sentinel\Agent\NetworkDevices::firmware($snmp) : null;
            $life = $fw !== null && $fw['eol'] !== '' ? $eol->lookup($fw['eol'], $fw['version']) : null;
            if ($life !== null && $life['ended']) {
                $out[] = ['code' => 'firmware_eol', 'severity' => 'warn', 'evidence' => 'firmware_eol|' . $fw['name'] . '|' . $life['cycle'],
                          'text' => $life['eol_date'] !== null ? __('Firmware no longer supported ({fw} {c}, support ended {d})', ['fw' => $fw['name'], 'c' => $life['cycle'], 'd' => $life['eol_date']])
                              : __('Firmware no longer supported ({fw} {c})', ['fw' => $fw['name'], 'c' => $life['cycle']]),
                          'detail' => __('{fw} {v} gets no more security updates from the vendor. Upgrade to a supported release{latest}.',
                              ['fw' => $fw['name'], 'v' => $fw['version'], 'latest' => $life['latest'] !== '' ? ' ' . __('(the latest in this line is {l}; check the vendor for supported lines)', ['l' => $life['latest']]) : ''])];
            }
        }
        // 1.71: what the device reported over SNMP with the site's credentials, while fresh (read within 30 days).
        $snmp = json_decode((string) ($device['snmp'] ?? ''), true);
        if (is_array($snmp) && isset($device['snmp_seen_at']) && strtotime($device['snmp_seen_at'] . ' UTC') > time() - 30 * 86400) {
            if (($snmp['version'] ?? '') === '2c') {
                $out[] = ['code' => 'snmp_v2c', 'severity' => 'warn', 'text' => __('SNMPv2c in use (community string sent in clear text)'),
                          'detail' => __('The device answered the site\'s SNMPv2c community. SNMPv3 with authentication and encryption keeps it private.')];
            }
            // sysUpTime counts hundredths of a second in 32 bits, so it wraps after about 497 days: a year is still visible.
            if (is_int($snmp['uptime_s'] ?? null) && $snmp['uptime_s'] > self::LONG_UPTIME_DAYS * 86400) {
                $days = intdiv($snmp['uptime_s'], 86400);
                $out[] = ['code' => 'long_uptime', 'severity' => 'warn', 'text' => __('Not restarted for over a year ({n} days)', ['n' => $days]),
                          'detail' => __('{what} has been running for {n} days. Firmware updates need a restart, so it is probably missing them.',
                              ['what' => trim(($snmp['vendor'] ?? '') . ' ' . ($snmp['model'] ?? '')) ?: __('The device'), 'n' => $days])];
            }
        }
        // One finding per code per device (several SMB ports give one finding).
        $unique = [];
        foreach ($out as $i) {
            $unique[$i['code']] ??= $i;
        }
        return array_values($unique);
    }
}
