<?php

declare(strict_types=1);

namespace Sentinel\Inventory;

/**
 * Grading of internal devices (from inventory sources): unsupported OS,
 * antivirus, disk encryption, missing OS patches, and stale data.
 *
 * - Fail: Windows version without security updates; antivirus missing or off.
 * - Warning: antivirus definitions out of date; disk encryption off on a
 *   workstation; security or critical OS patches missing for more than 30
 *   days, or patches that failed to install.
 * - Info (shown, not a finding): encryption off on a server; device not seen
 *   by the source for 30 days or more (its data may be out of date).
 *
 * Untrusted: device data from the source; only compared with fixed values.
 */
final class DeviceRules
{
    /** Missing patches older than this become a finding. */
    public const PATCH_GRACE_DAYS = 30;
    /** Windows builds that also ship as a long-term (LTSC) edition, supported far longer than the feature release. */
    private const LTSC_BUILDS = ['10240', '14393', '17763', '19044'];

    /** A device the source hasn't heard from for this long is "stale". */
    public const STALE_DAYS = 30;
    /** An agent-found computer counts as unmanaged after it has been on the network this long (1.65). */
    public const UNMANAGED_GRACE_DAYS = 3;

    /**
     * The family of an operating-system name (1.73), for counts on the Overview and in reports: Windows, macOS, Linux,
     * Network device, Printer, NAS, Apple device, Other or Unknown. Names come from OsGuess and inventory sources.
     */
    public static function osFamily(string $osName): string
    {
        $os = strtolower(trim($osName));
        return match (true) {
            $os === '' => 'Unknown',
            str_starts_with($os, 'windows') => 'Windows',
            str_starts_with($os, 'macos') || str_starts_with($os, 'mac os') || str_starts_with($os, 'os x') => 'macOS',
            str_starts_with($os, 'ipados') || str_starts_with($os, 'ios ') || $os === 'ios' => 'Apple device',
            str_starts_with($os, 'apple device') => 'Apple device',
            str_contains($os, '(nas)') || $os === 'nas' => 'NAS',
            $os === 'printer' => 'Printer',
            preg_match('/firewall|fortios|routeros|cisco|ubiquiti|network device|remote management/', $os) === 1 => 'Network device',
            preg_match('/linux|ubuntu|debian|fedora|red hat|unix|freebsd|raspberry|pop!_os/', $os) === 1 => 'Linux',
            default => 'Other',
        };
    }

    /**
     * True when the agent's OS guess (OsGuess) is clearly a Windows computer (1.65): Windows identified by its version
     * over SMB ("Windows 11 23H2", "Windows Server 2022", "Windows 7 or Server 2008 R2", ...). Left out because a network
     * guess can't tell them from appliances: the bare "Windows" guessed from file-sharing ports alone (NAS boxes and
     * printers answer there too), Linux/BSD guesses (NAS, Raspberry Pi, phone systems and firewalls run them), Samba,
     * hypervisors, printers and network gear.
     * 1.73: also Macs and Linux desktops the guess marked as workstations, which it only does when sure (two independent
     * signs: OsGuess). A plain Linux or "Apple device" guess is still not a computer.
     */
    public static function isComputer(string $osName, string $deviceClass = ''): bool
    {
        $os = trim($osName);
        return preg_match('/^Windows \S/', $os) === 1
            || ($deviceClass === 'workstation' && preg_match('/^(macOS|Ubuntu Linux|Debian Linux)$/', $os) === 1);
    }

    /**
     * Issues for one device.
     *
     * @param array<string,mixed>       $device  devices row.
     * @param list<array<string,mixed>> $patches device_patches rows.
     * @return list<array{code:string, severity:string, text:string, detail:string}>
     */
    public static function issues(array $device, array $patches, ?int $now = null): array
    {
        $now ??= time();
        $out = [];
        $eos = OsLifecycle::endOfSupport((string) $device['os_name'], (string) $device['os_build']);
        // An agent device's OS is a guess from the network (OsGuess, 1.38): the edition is unknown, so builds that also
        // ship as a long-term (LTSC/IoT) edition, supported for years longer, are not judged, and the rest is a Warning
        // worded as a guess. Only an inventory source (which reads the installed OS) raises the Fail (1.39).
        $guessed = (string) ($device['source'] ?? '') === 'agent';
        if ($guessed && in_array((string) $device['os_build'], self::LTSC_BUILDS, true)) {
            $eos = null;
        }
        if ($eos !== null && $guessed && strtotime($eos . ' 23:59:59 UTC') < $now) {
            $out[] = ['code' => 'os_unsupported', 'severity' => 'warn', 'text' => __('Operating system looks out of support (seen from the network)'),
                      'detail' => __('{os} (build {build}), as the network scan saw it: security updates for this version ended on {date}. The edition is not visible from the network: check the device, and mark this as an accepted risk if it has Extended Security Updates or a long-term edition.',
                          ['os' => $device['os_name'], 'build' => $device['os_build'] ?: '?', 'date' => $eos])];
        } elseif ($eos !== null && strtotime($eos . ' 23:59:59 UTC') < $now) {
            $out[] = ['code' => 'os_unsupported', 'severity' => 'fail', 'text' => __('Operating system no longer gets security updates'),
                      'detail' => __('{os} (build {build}): Microsoft security updates ended on {date}. If the device is enrolled in Extended Security Updates, mark this as an accepted risk.',
                          ['os' => $device['os_name'], 'build' => $device['os_build'] ?: '?', 'date' => $eos])];
        }
        $av = (string) $device['av_state'];
        if ($av === 'missing') {
            $out[] = ['code' => 'av_missing', 'severity' => 'fail', 'text' => __('No antivirus or EDR reported'), 'detail' => ''];
        } elseif ($av === 'off') {
            $out[] = ['code' => 'av_off', 'severity' => 'fail', 'text' => __('Antivirus or EDR is turned off'), 'detail' => (string) $device['av_product']];
        } elseif ((string) $device['av_definitions'] === 'outdated') {
            $out[] = ['code' => 'av_outdated', 'severity' => 'warn', 'text' => __('Antivirus definitions are out of date'), 'detail' => (string) $device['av_product']];
        }
        if ((string) $device['encryption'] === 'off') {
            $server = (string) $device['device_class'] === 'server';
            $out[] = ['code' => $server ? 'encryption_off_server' : 'encryption_off', 'severity' => $server ? 'info' : 'warn',
                      'text' => __('Disk encryption is off'), 'detail' => ''];
        }
        $late = [];
        $failed = [];
        foreach ($patches as $p) {
            if ((string) $p['status'] === 'failed') {
                $failed[] = $p;
            } elseif (in_array(strtolower((string) $p['severity']), ['critical', 'important', 'security', 'high'], true)
                // Missing since the source says it appeared, else since Sentinel first saw it missing.
                && ($since = $p['detected_at'] ?? $p['first_seen'] ?? null) !== null && strtotime($since . ' UTC') < $now - self::PATCH_GRACE_DAYS * 86400) {
                $late[] = $p;
            }
        }
        $list = static fn (array $ps): string => implode(', ', array_slice(array_map(static fn (array $p): string => (string) ($p['kb'] !== '' ? $p['kb'] : $p['name']), $ps), 0, 10))
            . (count($ps) > 10 ? ' …' : '');
        if ($late !== []) {
            $out[] = ['code' => 'patches_missing', 'severity' => 'warn', 'text' => __('Security updates missing for more than {d} days', ['d' => self::PATCH_GRACE_DAYS]),
                      'detail' => __('{n} update(s): {list}', ['n' => count($late), 'list' => $list($late)])];
        }
        if ($failed !== []) {
            $out[] = ['code' => 'patches_failed', 'severity' => 'warn', 'text' => __('Updates failed to install'),
                      'detail' => __('{n} update(s): {list}', ['n' => count($failed), 'list' => $list($failed)])];
        }
        // 1.65: a computer the agent found that the client's RMM doesn't manage (InventoryRepository sets 'unmanaged' to
        // the RMM's name, only while that RMM's sync is healthy).
        if (is_string($device['unmanaged'] ?? null) && $device['unmanaged'] !== '') {
            $out[] = ['code' => 'unmanaged', 'severity' => 'warn', 'text' => __('Computer not managed by {rmm}', ['rmm' => $device['unmanaged']]),
                      'detail' => __('{os} at {ip}, on the network since {date}, but not in {rmm}. Install the {rmm} agent; if it is already managed under another name, merge it with that device on the Devices page; if it is unmanaged on purpose, accept the risk with a note.',
                          ['os' => (string) ($device['os_name'] ?: __('Computer')), 'ip' => str_replace(',', ', ', (string) $device['ip_addresses']), 'date' => substr((string) $device['first_seen'], 0, 10), 'rmm' => $device['unmanaged']])];
        }
        if ($device['last_contact'] !== null && strtotime($device['last_contact'] . ' UTC') < $now - self::STALE_DAYS * 86400) {
            $out[] = ['code' => 'stale', 'severity' => 'info', 'text' => __('Not seen for {d} days or more: data may be out of date', ['d' => self::STALE_DAYS]), 'detail' => ''];
        }
        return $out;
    }

    /** Finding type for a code: missing/failed patches are "patch", the rest "device". */
    public static function type(string $code): string
    {
        return str_starts_with($code, 'patches_') ? 'patch' : 'device';
    }
}
