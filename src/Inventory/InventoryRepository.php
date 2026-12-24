<?php

declare(strict_types=1);

namespace Sentinel\Inventory;

use PDO;

/**
 * Stores internal devices from inventory sources: a sync saves a whole
 * snapshot of one client's devices (with their software and missing
 * patches), and devices that are gone from a COMPLETE snapshot are marked as
 * removed (their findings then resolve). Also the client <-> organisation
 * links, and the software-to-CVE matches.
 *
 * Untrusted: every value in a snapshot comes from the outside source. It is
 * validated against fixed lists or cleaned (control characters removed) and
 * shortened to the column sizes; counts are capped so a huge answer can't
 * fill the database.
 */
final class InventoryRepository
{
    public const MAX_DEVICES = 5000;
    public const MAX_SOFTWARE = 1000;
    public const MAX_PATCHES = 500;
    /** Most program rows in one snapshot; beyond this the snapshot is saved as partial. */
    public const MAX_SOFTWARE_TOTAL = 200000;
    /** A complete snapshot that drops more than half of at least this many devices is treated as partial. */
    public const SHRINK_MIN_DEVICES = 4;

    /** Works on the given connection. */
    public function __construct(private readonly PDO $db)
    {
    }

    /**
     * Save one client's snapshot from a source.
     *
     * @param array{devices:list<array<string,mixed>>, complete:bool} $snapshot
     * A "complete" snapshot that is empty, or drops more than half of the client's devices, is treated as
     * partial (nothing is removed): that usually means the source lost access, not that the devices are gone.
     *
     * @return array{devices:int, removed:int, software:int, patches:int, complete:bool, warning:string, linked:bool}
     */
    public function saveSnapshot(int $clientId, string $source, array $snapshot): array
    {
        $stats = ['devices' => 0, 'removed' => 0, 'software' => 0, 'patches' => 0, 'complete' => false, 'warning' => '', 'note' => '', 'linked' => true];
        $devices = array_slice(array_values(array_filter((array) $snapshot['devices'], 'is_array')), 0, self::MAX_DEVICES);
        $complete = ($snapshot['complete'] ?? false) === true && count((array) $snapshot['devices']) <= self::MAX_DEVICES;
        $this->db->beginTransaction();
        try {
            // The link must still exist (an admin may have unlinked while the source was being read).
            $link = $this->db->prepare('SELECT id FROM source_links WHERE client_id = :c AND source = :s FOR UPDATE');
            $link->execute(['c' => $clientId, 's' => $source]);
            if ($link->fetchColumn() === false) {
                $this->db->rollBack();
                $stats['linked'] = false;
                return $stats;
            }
            $activeStmt = $this->db->prepare('SELECT COUNT(*) FROM devices WHERE client_id = :c AND source = :s AND removed_at IS NULL');
            $activeStmt->execute(['c' => $clientId, 's' => $source]);
            $active = (int) $activeStmt->fetchColumn();
            if ($complete && $active > 0 && (count($devices) === 0 || ($active >= self::SHRINK_MIN_DEVICES && count($devices) < $active / 2))) {
                $complete = false;
                $stats['warning'] = __('The source reported far fewer devices than before ({n} of {m}); nothing was removed. Check the source\'s access to this organization.', ['n' => count($devices), 'm' => $active]);
            }
            $softwareLeft = self::MAX_SOFTWARE_TOTAL;
            $upDevice = $this->db->prepare(
                'INSERT INTO devices (client_id, source, source_id, name, dns_name, device_class, os_name, os_build, os_release, ip_addresses, mac_addresses, last_contact,
                                      av_product, av_state, av_definitions, encryption, first_seen, last_seen, removed_at)
                 VALUES (:c, :s, :sid, :n, :dns, :cls, :os, :b, :r, :ip, :macs, :lc, :avp, :avs, :avd, :enc, UTC_TIMESTAMP(), UTC_TIMESTAMP(), NULL)
                 ON DUPLICATE KEY UPDATE client_id = VALUES(client_id), name = VALUES(name), dns_name = VALUES(dns_name), device_class = VALUES(device_class),
                    os_name = VALUES(os_name), os_build = VALUES(os_build), os_release = VALUES(os_release), ip_addresses = VALUES(ip_addresses),
                    mac_addresses = IF(VALUES(mac_addresses) = \'\', mac_addresses, VALUES(mac_addresses)),
                    last_contact = VALUES(last_contact),
                    av_product = IF(VALUES(av_state) = \'\', av_product, VALUES(av_product)), av_definitions = IF(VALUES(av_state) = \'\', av_definitions, VALUES(av_definitions)),
                    av_state = IF(VALUES(av_state) = \'\', av_state, VALUES(av_state)),
                    encryption = IF(VALUES(encryption) = \'\', encryption, VALUES(encryption)), last_seen = UTC_TIMESTAMP(), removed_at = NULL'
            );
            // Unknown is not "fixed" (1.49): a device the antivirus or disk report says nothing about this time (offline,
            // or the report came back empty) keeps its last known antivirus and encryption state above (av_state is
            // updated after the columns that test it, so every IF() reads the old value: MariaDB applies SET from left to right), and a device with no
            // programs in this snapshot keeps its previous list below. Otherwise its findings would resolve and then
            // reopen, with a new due date, alert and ticket, when the data comes back.
            $find = $this->db->prepare('SELECT id FROM devices WHERE source = :s AND source_id = :sid');
            $keepPatches = $this->patchGap($clientId, $source, $devices);
            if ($keepPatches) {
                $stats['note'] = __('The source reported no missing updates at all; the earlier ones are kept until the next sync confirms it.');
            }
            $seen = [];
            foreach ($devices as $d) {
                $sid = self::clean(($d['source_id'] ?? ''), 64);
                if ($sid === '' || isset($seen[$sid])) {
                    continue;
                }
                $lc = is_int($d['last_contact'] ?? null) && $d['last_contact'] > 0 && $d['last_contact'] < time() + 86400 ? gmdate('Y-m-d H:i:s', $d['last_contact']) : null;
                // Whole addresses only, as many as fit the column.
                $ips = [];
                foreach ((array) ($d['ip_addresses'] ?? []) as $ip) {
                    if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                        $ip = inet_ntop((string) inet_pton($ip)); // canonical, so addresses compare reliably
                        if (strlen(implode(',', [...$ips, $ip])) <= 500) {
                            $ips[] = $ip;
                        }
                    }
                }
                $upDevice->execute([
                    'c' => $clientId, 's' => $source, 'sid' => $sid, 'n' => self::deviceName($d, $ips, $sid), 'dns' => \Sentinel\Agent\AgentService::hostname($d['dns_name'] ?? ''),
                    'cls' => in_array($d['device_class'] ?? '', ['workstation', 'server'], true) ? $d['device_class'] : 'other',
                    'os' => self::clean(($d['os_name'] ?? ''), 255), 'b' => self::clean(($d['os_build'] ?? ''), 64), 'r' => self::clean(($d['os_release'] ?? ''), 64),
                    'ip' => implode(',', $ips), 'lc' => $lc,
                    'macs' => mb_substr(implode(',', array_filter((array) ($d['mac_addresses'] ?? []), static fn ($m): bool => is_string($m) && preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $m) === 1)), 0, 500),
                    'avp' => self::clean(($d['av_product'] ?? ''), 200), 'avs' => in_array($d['av_state'] ?? '', ['on', 'off', 'missing'], true) ? $d['av_state'] : '',
                    'avd' => in_array($d['av_definitions'] ?? '', ['current', 'outdated'], true) ? $d['av_definitions'] : '',
                    'enc' => in_array($d['encryption'] ?? '', ['on', 'off'], true) ? $d['encryption'] : '',
                ]);
                $find->execute(['s' => $source, 'sid' => $sid]);
                $deviceId = (int) $find->fetchColumn();
                $seen[$sid] = $deviceId;
                $stats['devices']++;
                $sw = array_slice((array) ($d['software'] ?? []), 0, max(0, min(self::MAX_SOFTWARE, $softwareLeft)));
                if (count((array) ($d['software'] ?? [])) > count($sw) && $softwareLeft < self::MAX_SOFTWARE) {
                    $complete = false; // too much data in total: keep it partial rather than drop programs silently
                }
                if ($sw !== []) {
                    $saved = $this->saveSoftware($deviceId, $sw);
                    $softwareLeft -= $saved;
                    $stats['software'] += $saved;
                }
                if (!$keepPatches) {
                    $stats['patches'] += $this->savePatches($deviceId, (array) ($d['patches'] ?? []));
                }
            }
            // Gone from a complete snapshot: removed (kept for history; their findings resolve).
            if ($complete) {
                $params = ['c' => $clientId, 's' => $source];
                $not = '';
                if ($seen !== []) {
                    $not = ' AND id NOT IN (' . implode(',', array_map('intval', $seen)) . ')';
                }
                $stmt = $this->db->prepare("UPDATE devices SET removed_at = UTC_TIMESTAMP() WHERE client_id = :c AND source = :s AND removed_at IS NULL{$not}");
                $stmt->execute($params);
                $stats['removed'] = $stmt->rowCount();
            }
            $stats['complete'] = $complete;
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        return $stats;
    }

    /**
     * Replace a device's software list (catalogue products get their CPE for matching).
     *
     * @param list<mixed> $software
     */
    private function saveSoftware(int $deviceId, array $software): int
    {
        // Keyed by a hash of the exact name and version; a changed catalogue identification re-queues matching.
        $up = $this->db->prepare(
            'INSERT INTO device_software (device_id, name, publisher, version, product, cpe, distro, name_hash, match_pending, first_seen, last_seen)
             VALUES (:d, :n, :p, :v, :pr, :cpe, :dist, :h, :pend, UTC_TIMESTAMP(), UTC_TIMESTAMP())
             ON DUPLICATE KEY UPDATE publisher = VALUES(publisher), product = VALUES(product), distro = VALUES(distro),
                match_pending = IF(cpe <> VALUES(cpe), VALUES(match_pending), match_pending), cpe = VALUES(cpe), last_seen = UTC_TIMESTAMP(), id = LAST_INSERT_ID(id)'
        );
        $keep = [];
        foreach (array_slice(array_values(array_filter($software, 'is_array')), 0, self::MAX_SOFTWARE) as $s) {
            $name = self::clean(($s['name'] ?? ''), 255);
            if ($name === '') {
                continue;
            }
            $version = self::clean(($s['version'] ?? ''), 100);
            $id = SoftwareCatalog::identify($name, $version);
            $up->execute(['d' => $deviceId, 'n' => $name, 'p' => self::clean(($s['publisher'] ?? ''), 255), 'v' => $version,
                          'pr' => $id['product'] ?? '', 'cpe' => $id['cpe'] ?? '', 'dist' => self::isDistroVersion($version) ? 1 : 0,
                          'h' => hash('sha256', $name . "\0" . $version), 'pend' => isset($id['cpe']) ? 1 : 0]);
            $keep[] = (int) $this->db->lastInsertId();
        }
        // Earlier versions are gone, but their matches are kept on the device until the new version has data
        // (see devicesAwaitingData), so findings don't resolve just because an update landed before NVD data did.
        if ($keep === []) {
            return 0; // no usable entry at all (1.49.1): a gap in the data, never "everything was uninstalled"
        }
        $this->db->prepare('DELETE FROM device_software WHERE device_id = ? AND id NOT IN (' . implode(',', $keep) . ')')->execute([$deviceId]);
        // A program no longer identified by the catalogue keeps no matches.
        $this->db->prepare("DELETE sv FROM software_vulns sv JOIN device_software s ON s.id = sv.software_id WHERE s.device_id = ? AND s.cpe = ''")->execute([$deviceId]);
        return count($keep);
    }

    /**
     * True for a Linux distribution package version (1.85.1), e.g. Debian's "1:2.47.3-0+deb13u1" (epoch, upstream
     * version, Debian revision) or Ubuntu's "2.34.1-1ubuntu1.11". Only the upstream part is compared with NVD, and the
     * distribution may have backported the fix, so its matches are never "confirmed" (see setMatchesForCpe). Untrusted
     * version text: only matched against fixed patterns.
     */
    public static function isDistroVersion(string $version): bool
    {
        return preg_match('/^\d{1,4}:\d/', $version) === 1
            || preg_match('/\b(ubuntu|debian|deb\d+u\d+|el\d+|centos|rhel|rocky|alma(linux)?|suse|sles|amzn|fedora|raspbian)\b|~deb\d|\+deb\d|\dubuntu\d|\.el\d/i', $version) === 1;
    }

    /**
     * Replace the installed programs of a device Sentinel found itself (1.79: a Windows server's programs read over
     * WinRM), so they are matched against vulnerability data like an RMM's software list. Untrusted: names, versions and
     * publishers (cleaned and cut short by saveSoftware; at most MAX_SOFTWARE kept). An empty list changes nothing (a gap
     * in the data, never "everything was uninstalled"). Returns how many were kept.
     *
     * @param list<array{name:string, version:string, publisher:string}> $software
     */
    public function replaceSoftware(int $deviceId, array $software): int
    {
        if ($software === []) {
            return 0;
        }
        $this->db->beginTransaction();
        try {
            $n = $this->saveSoftware($deviceId, $software);
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        return $n;
    }

    /**
     * What to call a device (1.85.3): the source's name, unless it is a loopback name (some Linux systems and NAS boxes report
     * "localhost"), then its DNS name's first part, its address, or its ID at the source. Untrusted: all from the source.
     *
     * @param array<string,mixed> $d   device from the source
     * @param list<string>        $ips its checked addresses
     */
    private static function deviceName(array $d, array $ips, string $sourceId): string
    {
        $name = \Sentinel\Agent\AgentService::hostname($d['name'] ?? '');
        if ($name !== '' || self::clean($d['name'] ?? '', 255) === '') {
            return $name;
        }
        $dns = \Sentinel\Agent\AgentService::hostname($d['dns_name'] ?? '');
        return $dns !== '' ? explode('.', $dns)[0] : ($ips[0] ?? __('Device {id}', ['id' => $sourceId]));
    }

    /** Hours between two syncs without any missing update before that is believed. */
    private const EMPTY_PATCH_HOURS = 20;

    /**
     * Whether a snapshot without a single missing update, for a client that had some, is held back for now (1.85.3). Usually
     * that is a report the source couldn't make, and saving it would close every missing-update finding as fixed. When a sync
     * EMPTY_PATCH_HOURS later still says so, it is true and saved.
     *
     * @param list<array<string,mixed>> $devices
     */
    private function patchGap(int $clientId, string $source, array $devices): bool
    {
        if ($devices === []) {
            return false; // no devices at all says nothing about updates (nor starts the clock)
        }
        $set = $this->db->prepare('UPDATE source_links SET patches_empty_since = IF(:empty = 1, COALESCE(patches_empty_since, UTC_TIMESTAMP()), NULL) WHERE client_id = :c AND source = :s');
        foreach ($devices as $d) {
            if ((array) ($d['patches'] ?? []) !== []) {
                $set->execute(['empty' => 0, 'c' => $clientId, 's' => $source]);
                return false;
            }
        }
        $had = $this->db->prepare('SELECT EXISTS (SELECT 1 FROM device_patches p JOIN devices d ON d.id = p.device_id WHERE d.client_id = :c AND d.source = :s AND d.removed_at IS NULL)');
        $had->execute(['c' => $clientId, 's' => $source]);
        if ((int) $had->fetchColumn() === 0) {
            return false;
        }
        $since = $this->db->prepare('SELECT patches_empty_since IS NOT NULL AND patches_empty_since <= UTC_TIMESTAMP() - INTERVAL ' . self::EMPTY_PATCH_HOURS . ' HOUR FROM source_links WHERE client_id = :c AND source = :s');
        $since->execute(['c' => $clientId, 's' => $source]);
        $set->execute(['empty' => 1, 'c' => $clientId, 's' => $source]);
        return (int) $since->fetchColumn() !== 1;
    }

    /**
     * Replace a device's missing-patch list.
     *
     * @param list<mixed> $patches
     */
    private function savePatches(int $deviceId, array $patches): int
    {
        $up = $this->db->prepare(
            'INSERT INTO device_patches (device_id, patch_id, name, kb, severity, status, detected_at, first_seen, last_seen)
             VALUES (:d, :pid, :n, :kb, :sev, :st, :det, UTC_TIMESTAMP(), UTC_TIMESTAMP())
             ON DUPLICATE KEY UPDATE name = VALUES(name), kb = VALUES(kb), severity = VALUES(severity), status = VALUES(status),
                detected_at = IF(detected_at IS NULL OR (VALUES(detected_at) IS NOT NULL AND VALUES(detected_at) < detected_at), VALUES(detected_at), detected_at), last_seen = UTC_TIMESTAMP(), id = LAST_INSERT_ID(id)'
        );
        $keep = [];
        foreach (array_slice(array_values(array_filter($patches, 'is_array')), 0, self::MAX_PATCHES) as $p) {
            $pid = self::clean(($p['patch_id'] ?? ''), 100);
            $status = in_array($p['status'] ?? '', ['pending', 'failed'], true) ? $p['status'] : null;
            if ($pid === '' || $status === null) {
                continue;
            }
            $det = is_int($p['detected_at'] ?? null) && $p['detected_at'] > 0 && $p['detected_at'] < time() + 86400 ? gmdate('Y-m-d H:i:s', $p['detected_at']) : null;
            $kb = preg_match('/^KB\d{6,8}$/i', (string) ($p['kb'] ?? '')) === 1 ? strtoupper((string) $p['kb']) : '';
            $up->execute(['d' => $deviceId, 'pid' => $pid, 'n' => self::clean(($p['name'] ?? ''), 300), 'kb' => $kb,
                          'sev' => strtolower(self::clean(($p['severity'] ?? ''), 20)), 'st' => $status, 'det' => $det]);
            $keep[] = (int) $this->db->lastInsertId();
        }
        $this->db->prepare('DELETE FROM device_patches WHERE device_id = ?' . ($keep === [] ? '' : ' AND id NOT IN (' . implode(',', $keep) . ')'))->execute([$deviceId]);
        return count($keep);
    }

    /**
     * SQL: the device (alias $a) is not shown merged into another (1.38.1/1.39). A merge counts only while its target
     * still exists, is current and belongs to the same client, so a removed, deleted or moved target never hides the
     * agent's device, even before refreshMerges() releases it. $a is a fixed alias from this code, never input.
     */
    public static function notMerged(string $a): string
    {
        return "({$a}.merged_into IS NULL OR NOT EXISTS (SELECT 1 FROM devices mt WHERE mt.id = {$a}.merged_into AND mt.client_id = {$a}.client_id AND mt.removed_at IS NULL))";
    }

    /**
     * Current (not removed) devices of a client, with counts. No limit for findings (every device counts);
     * the client page passes a limit.
     *
     * @return list<array<string,mixed>>
     */
    public function devicesForClient(int $clientId, ?int $limit = null): array
    {
        $stmt = $this->db->prepare(
            "SELECT d.*, (SELECT COUNT(*) FROM device_patches p WHERE p.device_id = d.id) AS patch_count,
                    (SELECT COUNT(DISTINCT sv.cve_id) FROM software_vulns sv JOIN device_software s ON s.id = sv.software_id WHERE s.device_id = d.id) AS vuln_count,
                    (SELECT COUNT(*) FROM device_software s WHERE s.device_id = d.id) AS software_count,
                    (SELECT COUNT(*) FROM findings f WHERE f.device_id IN (SELECT m.id FROM devices m WHERE m.id = d.id OR (m.merged_into = d.id AND m.client_id = d.client_id AND m.removed_at IS NULL))
                        AND f.status = 'open' AND f.severity = 'fail') AS open_fail,
                    (SELECT COUNT(*) FROM findings f WHERE f.device_id IN (SELECT m.id FROM devices m WHERE m.id = d.id OR (m.merged_into = d.id AND m.client_id = d.client_id AND m.removed_at IS NULL))
                        AND f.status = 'open' AND f.severity = 'warn') AS open_warn,
                    (SELECT COUNT(*) FROM devices m WHERE m.merged_into = d.id AND m.client_id = d.client_id AND m.removed_at IS NULL) AS merged_count
             FROM devices d WHERE d.client_id = :c AND d.removed_at IS NULL AND " . self::notMerged('d') . " ORDER BY d.name, d.id" . ($limit !== null ? ' LIMIT ' . max(1, $limit) : '')
        );
        $stmt->execute(['c' => $clientId]);
        $rows = $stmt->fetchAll();
        // 1.65: mark unmanaged computers (the RMM's name), so DeviceRules turns them into findings and badges.
        $unmanaged = [];
        foreach ($this->unmanaged($clientId) as $u) {
            $unmanaged[(int) $u['id']] = $u['unmanaged'];
        }
        foreach ($rows as &$r) {
            $r['unmanaged'] = $unmanaged[(int) $r['id']] ?? '';
        }
        unset($r);
        return $rows;
    }

    /**
     * Whether unmanaged computers can be judged for a client (1.65): the RMM's name when its link's last sync succeeded
     * in full within two days; '' when the client has an RMM link whose data isn't current (a failed, partial or old
     * sync: existing unmanaged findings are then held, not closed); null when it has no RMM link at all.
     */
    public function unmanagedRmm(int $clientId): ?string
    {
        $links = $this->linksFor($clientId);
        foreach ($links as $source => $link) {
            $type = Sources::type((string) $source);
            if ($type !== null && (string) ($link['last_sync_status'] ?? '') === 'ok' && $link['last_sync_at'] !== null
                && strtotime($link['last_sync_at'] . ' UTC') > time() - 2 * 86400) {
                return $type->label();
            }
        }
        return $links === [] ? null : '';
    }

    /**
     * Computers the agent found that the client's RMM doesn't manage (1.65): agent devices still on the network, not
     * matched (merged) to an RMM device, first seen at least DeviceRules::UNMANAGED_GRACE_DAYS ago and seen within that
     * time, whose OS is a computer (DeviceRules::isComputer). Only while the client has a link to a registered RMM whose
     * last sync succeeded in full within two days: without one (no RMM, a failed or partial sync), every device would
     * look unmanaged, so none is reported. Each row gets 'unmanaged' set to the RMM's name.
     *
     * Security assumptions: the client ID is an integer checked by the caller; the queries use bound values only.
     *
     * @return list<array<string,mixed>>
     */
    public function unmanaged(int $clientId): array
    {
        $rmm = (string) $this->unmanagedRmm($clientId);
        if ($rmm === '') {
            return [];
        }
        $grace = DeviceRules::UNMANAGED_GRACE_DAYS;
        $stmt = $this->db->prepare("SELECT d.id, d.name, d.source_id, d.os_name, d.device_class, d.ip_addresses, d.first_seen, d.last_seen, d.site_id FROM devices d
            WHERE d.client_id = :c AND d.source = 'agent' AND d.removed_at IS NULL AND " . self::notMerged('d') . "
              AND d.rmm_exempt_at IS NULL
              AND d.first_seen <= UTC_TIMESTAMP() - INTERVAL {$grace} DAY AND d.last_seen >= UTC_TIMESTAMP() - INTERVAL {$grace} DAY
            ORDER BY d.name, d.id");
        $stmt->execute(['c' => $clientId]);
        $out = [];
        foreach ($stmt->fetchAll() as $d) {
            if (DeviceRules::isComputer((string) $d['os_name'], (string) ($d['device_class'] ?? ''))) {
                $d['unmanaged'] = $rmm;
                $out[] = $d;
            }
        }
        return $out;
    }

    /**
     * Match the agent's devices to the inventory source's (1.38; stricter evidence in 1.50). An agent device is the
     * same machine as one active inventory device of the client, in this order of evidence:
     *  1. MAC: the agent saw a real (not private, not shared) MAC that the inventory device reports; a real MAC the
     *     inventory device doesn't list among the MACs it does report rules that device out of steps 2 and 3 (1.50.1);
     *  2. address: the agent's address belongs to exactly one inventory device seen in the last day or with no known
     *     last contact (an offline PC's last address proves nothing), the names match or the agent saw no name, and no other site of the client
     *     covers that address (two offices often use the same range, so the address alone can't tell them apart;
     *     lapsed authorisations and agents at other sites seeing the address count too, since 1.50.1);
     *  3. name: exactly one inventory device has the agent's host name, and it was seen in the last day (1.50.1).
     * A match that no longer holds is undone. Devices an admin merged ('manual') or split ('split') are left as they
     * are. Nothing is deleted: lists show one row, the device page combines both. Returns how many changed.
     */
    public function refreshMerges(int $clientId): int
    {
        $short = static fn (string $n): string => strtolower(explode('.', trim($n))[0]);
        // A merge into a device the source no longer reports is released (else the agent's device would vanish too).
        // So is one whose target was deleted, moved to another client (its source re-linked elsewhere) or is no longer an
        // inventory device: manual merges too, as the device they named is no longer this client's.
        $released = $this->db->prepare("UPDATE devices a LEFT JOIN devices t ON t.id = a.merged_into SET a.merged_into = NULL, a.merge_state = NULL
                                        WHERE a.client_id = :c AND a.merged_into IS NOT NULL
                                          AND (t.id IS NULL OR t.removed_at IS NOT NULL OR t.client_id <> a.client_id OR t.source = 'agent' OR t.merged_into IS NOT NULL)");
        $released->execute(['c' => $clientId]);
        $others = $this->db->prepare("SELECT id, name, dns_name, ip_addresses, mac_addresses, UNIX_TIMESTAMP(last_contact) AS contact, (last_contact IS NULL OR last_contact > UTC_TIMESTAMP() - INTERVAL 1 DAY) AS fresh
                                      FROM devices WHERE client_id = :c AND source <> 'agent' AND removed_at IS NULL AND merged_into IS NULL");
        $others->execute(['c' => $clientId]);
        $byIp = [];
        $byMac = [];
        $byName = [];
        $names = [];
        $macsOf = [];
        $fresh = [];
        $contact = [];
        foreach ($others->fetchAll() as $o) {
            $id = (int) $o['id'];
            $fresh[$id] = (int) $o['fresh'] === 1;
            $contact[$id] = $o['contact'] !== null ? (int) $o['contact'] : null;
            $names[$id] = array_filter([$short((string) $o['name']), $short((string) $o['dns_name'])]);
            foreach (array_unique($names[$id]) as $n) {
                $byName[$n][$id] = true;
            }
            foreach (array_filter(explode(',', (string) $o['mac_addresses'])) as $mac) {
                $byMac[$mac][$id] = true;
                $macsOf[$id][$mac] = true;
            }
            if ((int) $o['fresh'] !== 1) {
                continue; // not seen in the last day: its addresses may belong to someone else by now
            }
            foreach (explode(',', (string) $o['ip_addresses']) as $ip) {
                if (($ip = trim($ip)) !== '') {
                    $byIp[$ip][$id] = true;
                }
            }
        }
        // The client's sites and the internal ranges each covers. Lapsed authorisations count too (1.50.1): a site whose
        // authorisation expired still uses its range, so an address two sites share stays ambiguous.
        $siteRanges = [];
        $auths = $this->db->prepare('SELECT site_id, ranges FROM internal_authorisations WHERE client_id = :c');
        $auths->execute(['c' => $clientId]);
        foreach ($auths->fetchAll() as $row) {
            foreach (preg_split('/[\s,]+/', (string) $row['ranges']) ?: [] as $cidr) {
                if ($cidr !== '') {
                    $siteRanges[(int) $row['site_id']][] = $cidr;
                }
            }
        }
        $sitesCovering = static function (string $ip) use ($siteRanges): int {
            $n = 0;
            foreach ($siteRanges as $cidrs) {
                foreach ($cidrs as $cidr) {
                    if (\Sentinel\Agent\InternalRanges::within($ip, $cidr)) {
                        $n++;
                        break;
                    }
                }
            }
            return $n;
        };
        $agents = $this->db->prepare("SELECT id, name, dns_name, ip_addresses, mac, site_id, merged_into, merge_state, UNIX_TIMESTAMP(last_seen) AS seen FROM devices WHERE client_id = :c AND source = 'agent' AND removed_at IS NULL");
        $agents->execute(['c' => $clientId]);
        $agentRows = $agents->fetchAll();
        // 1.50.1: a MAC on several agent devices (a router or VPN server answering for others) identifies none of them;
        // agents at different sites seeing the same address show the address is shared, whatever the ranges say.
        $agentsPerMac = [];
        $agentSitesAt = [];
        foreach ($agentRows as $a) {
            if ((string) $a['mac'] !== '') {
                $agentsPerMac[(string) $a['mac']] = ($agentsPerMac[(string) $a['mac']] ?? 0) + 1;
            }
            foreach (array_filter(array_map('trim', explode(',', (string) $a['ip_addresses']))) as $ip) {
                $agentSitesAt[$ip][(int) $a['site_id']] = true;
            }
        }
        // When the client's RMM last answered (a failed sync says nothing). During a sync this is still the previous one, so a
        // merge is undone one sync later at most.
        $stmt = $this->db->prepare("SELECT COALESCE(MAX(IF(last_sync_status IN ('ok', 'partial'), UNIX_TIMESTAMP(last_sync_at), 0)), UNIX_TIMESTAMP()) FROM source_links WHERE client_id = :c");
        $stmt->execute(['c' => $clientId]);
        $synced = (int) $stmt->fetchColumn();
        $set = $this->db->prepare('UPDATE devices SET merged_into = :t, merge_state = :s WHERE id = :id');
        $changed = 0;
        foreach ($agentRows as $a) {
            if (in_array($a['merge_state'], ['manual', 'split'], true)) {
                continue;
            }
            // The agent stores the address as the name when a device has no host name: that is no name (1.39).
            $ips = array_values(array_filter(array_map('trim', explode(',', (string) $a['ip_addresses']))));
            $ownName = (string) $a['name'];
            if (filter_var($ownName, FILTER_VALIDATE_IP) !== false) { // any address, also an earlier one (1.85.3)
                $ownName = '';
            }
            $own = array_values(array_unique(array_filter([$short($ownName), $short((string) $a['dns_name'])])));
            $target = null;
            // 1. MAC (a private, locally administered MAC identifies nothing; nor does one several agent devices share).
            $mac = (string) $a['mac'];
            $realMac = $mac !== '' && !(ctype_xdigit($mac[1] ?? '') && (hexdec($mac[1]) & 2) === 2) && ($agentsPerMac[$mac] ?? 0) === 1;
            if ($realMac && count($byMac[$mac] ?? []) === 1) {
                $target = (int) array_key_first($byMac[$mac]);
            }
            // A real MAC the inventory device doesn't list, while it lists others, says they are different machines.
            $contradicts = static fn (int $id): bool => $realMac && ($macsOf[$id] ?? []) !== [] && !isset($macsOf[$id][$mac]);
            // 2. Address, with the name check, among devices seen lately, only where one site covers the address.
            if ($target === null) {
                $candidates = [];
                foreach ($ips as $ip) {
                    if ($sitesCovering($ip) <= 1 && count($agentSitesAt[$ip] ?? []) <= 1) {
                        $candidates += $byIp[$ip] ?? [];
                    }
                }
                if (count($candidates) === 1) {
                    $id = (int) array_key_first($candidates);
                    // A different name on the same address is not proof (a reused address): only a matching or missing name.
                    if (($own === [] || array_intersect($own, $names[$id] ?? []) !== []) && !$contradicts($id)) {
                        $target = $id;
                    }
                }
            }
            // 3. Name: exactly one inventory device has it.
            if ($target === null && $own !== []) {
                $byOwn = [];
                foreach ($own as $n) {
                    $byOwn += $byName[$n] ?? [];
                }
                // Only a device seen lately (a default name like a laptop model's may come back on another machine).
                if (count($byOwn) === 1 && ($fresh[$id = (int) array_key_first($byOwn)] ?? false) && !$contradicts($id)) {
                    $target = $id;
                }
            }
            // 4. Already merged, and the RMM lost contact with that computer: still the same one while the agent hasn't seen the
            // address answer for more than a day after that either (1.85.3: a PC that was off for a weekend came apart into two
            // records, and a false "not managed" warning). When it answers again, the RMM gets the chance to say so first: only
            // after a later good sync that still has no contact may it be another machine.
            $was = $a['merged_into'] !== null ? (int) $a['merged_into'] : null;
            if ($target === null && $was !== null && ($contact[$was] ?? null) !== null && !$fresh[$was] && ((int) $a['seen'] <= $contact[$was] + 86400 || (int) $a['seen'] > $synced)
                && !$contradicts($was) && ($own === [] || array_intersect($own, $names[$was]) !== [])) {
                $target = $was;
            }
            if ($target !== $was) {
                $set->execute(['t' => $target, 's' => $target !== null ? 'auto' : null, 'id' => (int) $a['id']]);
                $changed++;
            }
        }
        return $changed + $released->rowCount();
    }

    /**
     * Mark agent-found computers of a client as "Not in RMM by design" with a note, or clear the mark ($note null)
     * (1.66). Marked computers aren't checked for being unmanaged. Only the client's own agent devices change; returns
     * the IDs that changed.
     *
     * Untrusted: the device IDs and the note (the controller checks the note's length and characters). Only integer IDs
     * reach the query, always together with the client ID.
     *
     * @param list<int> $deviceIds
     * @return list<int>
     */
    public function setRmmExempt(int $clientId, array $deviceIds, ?string $note, int $userId): array
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $deviceIds), static fn (int $id): bool => $id > 0)));
        if ($ids === []) {
            return [];
        }
        $in = implode(',', $ids); // integers only
        // Current, unmerged agent devices only (a merged one is its RMM device's; a removed one is gone).
        $find = $this->db->prepare("SELECT d.id FROM devices d WHERE d.client_id = :c AND d.source = 'agent' AND d.removed_at IS NULL AND " . self::notMerged('d') . " AND d.id IN ({$in})"
            . ($note === null ? ' AND d.rmm_exempt_at IS NOT NULL' : ' AND d.rmm_exempt_at IS NULL'));
        $find->execute(['c' => $clientId]);
        $changed = array_map('intval', $find->fetchAll(PDO::FETCH_COLUMN));
        if ($changed === []) {
            return [];
        }
        $set = $note === null
            ? $this->db->prepare('UPDATE devices SET rmm_exempt_at = NULL, rmm_exempt_by = NULL, rmm_exempt_note = NULL WHERE client_id = :c AND id IN (' . implode(',', $changed) . ')')
            : $this->db->prepare('UPDATE devices SET rmm_exempt_at = UTC_TIMESTAMP(), rmm_exempt_by = :u, rmm_exempt_note = :n WHERE client_id = :c AND id IN (' . implode(',', $changed) . ')');
        $set->execute($note === null ? ['c' => $clientId] : ['c' => $clientId, 'u' => $userId, 'n' => $note]);
        return $changed;
    }

    /** An admin's merge (into an inventory device of the same client) or split (1.38). Returns whether it applied. */
    public function setMerge(int $clientId, int $agentDeviceId, ?int $targetId): bool
    {
        if ($targetId !== null) {
            $t = $this->db->prepare("SELECT COUNT(*) FROM devices WHERE id = :t AND client_id = :c AND source <> 'agent' AND removed_at IS NULL AND merged_into IS NULL");
            $t->execute(['t' => $targetId, 'c' => $clientId]);
            if ((int) $t->fetchColumn() !== 1) {
                return false;
            }
        }
        $stmt = $this->db->prepare("UPDATE devices SET merged_into = :t, merge_state = :s WHERE id = :id AND client_id = :c AND source = 'agent'");
        $stmt->execute(['t' => $targetId, 's' => $targetId !== null ? 'manual' : 'split', 'id' => $agentDeviceId, 'c' => $clientId]);
        return $stmt->rowCount() === 1;
    }

    /**
     * The agent devices of the same client merged into a device (1.38; client-checked since 1.39).
     *
     * @return list<array<string,mixed>>
     */
    public function mergedInto(int $clientId, int $deviceId): array
    {
        $stmt = $this->db->prepare('SELECT id, name, dns_name, ip_addresses, merge_state, site_id, checks, snmp, snmp_seen_at FROM devices
                                    WHERE merged_into = :d AND client_id = :c AND removed_at IS NULL ORDER BY id');
        $stmt->execute(['d' => $deviceId, 'c' => $clientId]);
        return $stmt->fetchAll();
    }

    /**
     * One device of a client (or null), with its software (matched first) and missing patches.
     *
     * @return array<string,mixed>|null
     */
    public function device(int $clientId, int $deviceId): ?array
    {
        $stmt = $this->db->prepare('SELECT * FROM devices WHERE id = :id AND client_id = :c');
        $stmt->execute(['id' => $deviceId, 'c' => $clientId]);
        $d = $stmt->fetch();
        if ($d === false) {
            return null;
        }
        $sw = $this->db->prepare("SELECT s.*, (SELECT GROUP_CONCAT(sv.cve_id ORDER BY sv.cve_id SEPARATOR ',') FROM software_vulns sv WHERE sv.software_id = s.id) AS cves
                                  FROM device_software s WHERE s.device_id = :d ORDER BY s.cpe = '', s.name LIMIT 2000");
        $sw->execute(['d' => $deviceId]);
        $d['software'] = $sw->fetchAll();
        $p = $this->db->prepare('SELECT * FROM device_patches WHERE device_id = :d ORDER BY status = \'failed\' DESC, detected_at, name');
        $p->execute(['d' => $deviceId]);
        $d['patches'] = $p->fetchAll();
        // 1.66: who marked it "Not in RMM by design".
        $d['rmm_exempt_by_name'] = '';
        if ($d['rmm_exempt_by'] !== null) {
            $u = $this->db->prepare('SELECT display_name FROM users WHERE id = :id');
            $u->execute(['id' => (int) $d['rmm_exempt_by']]);
            $d['rmm_exempt_by_name'] = (string) ($u->fetchColumn() ?: '');
        }
        // 1.65: the same "unmanaged" mark as in the list, so the device page shows it too.
        $d['unmanaged'] = '';
        if ((string) $d['source'] === 'agent') {
            foreach ($this->unmanaged($clientId) as $u) {
                if ((int) $u['id'] === $deviceId) {
                    $d['unmanaged'] = $u['unmanaged'];
                }
            }
        }
        return $d;
    }

    /**
     * Patches of a client's current devices, grouped by device ID.
     *
     * @return array<int, list<array<string,mixed>>>
     */
    public function patchesByDevice(int $clientId): array
    {
        $stmt = $this->db->prepare('SELECT p.* FROM device_patches p JOIN devices d ON d.id = p.device_id WHERE d.client_id = :c AND d.removed_at IS NULL');
        $stmt->execute(['c' => $clientId]);
        $out = [];
        foreach ($stmt->fetchAll() as $p) {
            $out[(int) $p['device_id']][] = $p;
        }
        return $out;
    }

    /**
     * Vulnerabilities in installed software of a client's current devices (one row per device, product and CVE), handed
     * over one by one: a large client has over 100,000 (1.85.4).
     *
     * @return iterable<array<string,mixed>>
     */
    public function softwareVulns(int $clientId): iterable
    {
        $stmt = $this->db->prepare(
            'SELECT d.id AS device_id, d.source, d.source_id, d.name AS device_name, s.product, s.version, sv.cve_id, sv.confidence,
                    c.cvss_score, c.cvss_severity, (k.cve_id IS NOT NULL) AS in_kev
             FROM software_vulns sv JOIN device_software s ON s.id = sv.software_id JOIN devices d ON d.id = s.device_id
             JOIN cves c ON c.cve_id = sv.cve_id LEFT JOIN kev_catalog k ON k.cve_id = sv.cve_id
             WHERE d.client_id = :c AND d.removed_at IS NULL'
        );
        $stmt->execute(['c' => $clientId]);
        while (($row = $stmt->fetch()) !== false) {
            yield $row;
        }
    }

    /**
     * Devices of a client with installed software still waiting for vulnerability data. Their software
     * vulnerability findings must not resolve yet: missing data is not evidence of a fix.
     *
     * @return array<int,true> device IDs
     */
    public function devicesAwaitingData(int $clientId): array
    {
        $stmt = $this->db->prepare("SELECT DISTINCT s.device_id FROM device_software s JOIN devices d ON d.id = s.device_id WHERE d.client_id = :c AND d.removed_at IS NULL AND s.cpe <> '' AND s.match_pending = 1");
        $stmt->execute(['c' => $clientId]);
        return array_fill_keys(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)), true);
    }

    /** Mark every installed copy of one CPE as still waiting for vulnerability data (for one client or all). */
    public function markPending(?int $clientId, string $cpe): void
    {
        $scope = $clientId !== null ? ' AND d.client_id = ' . (int) $clientId : '';
        $this->db->prepare("UPDATE device_software s JOIN devices d ON d.id = s.device_id SET s.match_pending = 1 WHERE s.cpe = :cpe{$scope}")->execute(['cpe' => $cpe]);
    }

    /**
     * Certificate summaries of internal services on a client's current devices (agent full scans).
     *
     * @return list<array{device_id:int, source:string, source_id:string, device_name:string, port:int, tls:array<string,mixed>}>
     */
    public function internalTls(int $clientId): array
    {
        $stmt = $this->db->prepare('SELECT d.id AS device_id, d.source, d.source_id, d.name AS device_name, p.port, p.tls FROM device_ports p JOIN devices d ON d.id = p.device_id
                                    WHERE d.client_id = :c AND d.removed_at IS NULL AND p.tls IS NOT NULL');
        $stmt->execute(['c' => $clientId]);
        $out = [];
        foreach ($stmt->fetchAll() as $r) {
            $tls = json_decode((string) $r['tls'], true);
            if (is_array($tls)) {
                $out[] = ['device_id' => (int) $r['device_id'], 'source' => (string) $r['source'], 'source_id' => (string) $r['source_id'], 'device_name' => (string) $r['device_name'], 'port' => (int) $r['port'], 'tls' => $tls];
            }
        }
        return $out;
    }

    /**
     * Current devices of a client per operating-system family (1.73), most first (DeviceRules::osFamily).
     *
     * @return array<string,int>
     */
    public function osFamilies(int $clientId): array
    {
        $stmt = $this->db->prepare('SELECT d.os_name FROM devices d WHERE d.client_id = :c AND d.removed_at IS NULL AND ' . self::notMerged('d'));
        $stmt->execute(['c' => $clientId]);
        $out = [];
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $os) {
            $f = DeviceRules::osFamily((string) $os);
            $out[$f] = ($out[$f] ?? 0) + 1;
        }
        arsort($out);
        return $out;
    }

    /** The name_hash of the firmware row a network device's SNMP read adds to its software (1.72). */
    public const FIRMWARE_HASH = 'e3f8c2a1d4b5a6978869504132a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3';

    /**
     * Keep a network device's firmware as one software row (1.72), so the vulnerability feeds match it like installed
     * software (VulnMatcher::matchSoftware) and its findings follow the usual rules. A changed CPE waits for new data
     * (match_pending). null removes the row. Untrusted: the values came from the device (validated by NetworkDevices).
     *
     * @param array{name:string, version:string, cpe:string, eol:string}|null $fw
     */
    public function setFirmware(int $deviceId, ?array $fw): void
    {
        if ($fw === null) {
            $this->db->prepare('DELETE FROM device_software WHERE device_id = :d AND name_hash = :h')->execute(['d' => $deviceId, 'h' => self::FIRMWARE_HASH]);
            return;
        }
        $cpe = $fw['cpe'] !== '' && \Sentinel\Vulns\Cpe::parse($fw['cpe']) !== null ? $fw['cpe'] : '';
        // Other firmware (an upgrade, or no product ID any more): the old version's matches go now, not when new data
        // arrives, so they are never shown under the new version.
        $this->db->prepare('DELETE sv FROM software_vulns sv JOIN device_software s ON s.id = sv.software_id WHERE s.device_id = :d AND s.name_hash = :h AND (s.cpe <> :c OR s.version <> :v)')
            ->execute(['d' => $deviceId, 'h' => self::FIRMWARE_HASH, 'c' => $cpe, 'v' => mb_substr($fw['version'], 0, 100)]);
        $this->db->prepare("INSERT INTO device_software (device_id, name, publisher, version, product, cpe, name_hash, match_pending, first_seen, last_seen)
                            VALUES (:d, :n, '', :v, :p, :c, :h, :pend, UTC_TIMESTAMP(), UTC_TIMESTAMP())
                            ON DUPLICATE KEY UPDATE name = VALUES(name), version = VALUES(version), product = VALUES(product),
                               match_pending = IF(cpe <> VALUES(cpe), VALUES(match_pending), match_pending), cpe = VALUES(cpe), last_seen = UTC_TIMESTAMP()")
            ->execute(['d' => $deviceId, 'n' => mb_substr($fw['name'] . ' (firmware)', 0, 255), 'v' => mb_substr($fw['version'], 0, 100), 'p' => mb_substr($fw['name'], 0, 80),
                'c' => $cpe, 'h' => self::FIRMWARE_HASH, 'pend' => $cpe !== '' ? 1 : 0]);
    }

    /**
     * Current agent devices of a client with their open ports (for the protocol rules).
     *
     * @return list<array<string,mixed>> devices rows with 'ports' (device_ports rows).
     */
    public function agentDevicesWithPorts(int $clientId): array
    {
        $stmt = $this->db->prepare("SELECT id, source, source_id, name, ip_addresses, checks, snmp, snmp_seen_at FROM devices WHERE client_id = :c AND source = 'agent' AND removed_at IS NULL");
        $stmt->execute(['c' => $clientId]);
        $devices = [];
        foreach ($stmt->fetchAll() as $d) {
            $d['ports'] = [];
            $devices[(int) $d['id']] = $d;
        }
        if ($devices !== []) {
            foreach ($this->db->query('SELECT device_id, port, service, web, checks FROM device_ports WHERE device_id IN (' . implode(',', array_keys($devices)) . ')')->fetchAll() as $p) {
                $devices[(int) $p['device_id']]['ports'][] = $p;
            }
        }
        return array_values($devices);
    }

    /**
     * Open ports of one device (agent full scans).
     *
     * @return list<array<string,mixed>>
     */
    public function ports(int $deviceId): array
    {
        $stmt = $this->db->prepare('SELECT * FROM device_ports WHERE device_id = :d ORDER BY port');
        $stmt->execute(['d' => $deviceId]);
        return $stmt->fetchAll();
    }

    /**
     * Distinct catalogue CPEs installed on current devices (for one client or all), for matching.
     *
     * @return list<string>
     */
    public function cpesToMatch(?int $clientId): array
    {
        $sql = "SELECT DISTINCT s.cpe FROM device_software s JOIN devices d ON d.id = s.device_id WHERE s.cpe <> '' AND d.removed_at IS NULL"
            . ($clientId !== null ? ' AND d.client_id = ' . (int) $clientId : '');
        return array_map('strval', $this->db->query($sql)->fetchAll(PDO::FETCH_COLUMN));
    }

    /**
     * Set the CVE matches of every installed copy of one CPE (for one client or all).
     *
     * @param array<string,string> $matches cve_id => confirmed|possible|unverified (1.85.1: no usable range, or a version
     *        too vague to check; never upgraded here)
     * @param array<string,list<string>> $platforms cve_id => OS families it is only vulnerable on (1.49): a device on
     *        another OS doesn't get that CVE; a device whose OS is unknown gets it as possible, never confirmed.
     */
    public function setMatchesForCpe(?int $clientId, string $cpe, array $matches, string $query, array $platforms = []): void
    {
        $scope = $clientId !== null ? ' AND d.client_id = ' . (int) $clientId : '';
        $this->db->beginTransaction();
        try {
            $this->db->prepare("DELETE sv FROM software_vulns sv JOIN device_software s ON s.id = sv.software_id JOIN devices d ON d.id = s.device_id WHERE s.cpe = :cpe{$scope}")
                ->execute(['cpe' => $cpe]);
            $copies = $this->db->prepare("SELECT s.id, d.os_name FROM device_software s JOIN devices d ON d.id = s.device_id WHERE s.cpe = :cpe AND d.removed_at IS NULL{$scope}");
            $copies->execute(['cpe' => $cpe]);
            // Rows are written in batches of 500 (a browser on hundreds of devices with hundreds of CVEs).
            $rows = [];
            $flush = function () use (&$rows, $query): void {
                if ($rows === []) {
                    return;
                }
                $sql = 'INSERT INTO software_vulns (software_id, cve_id, confidence, cpe, first_seen, last_seen) VALUES '
                    . implode(',', array_fill(0, count($rows), '(?, ?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP())'));
                $args = [];
                foreach ($rows as [$sid, $cve, $conf]) {
                    array_push($args, $sid, $cve, $conf, $query);
                }
                $this->db->prepare($sql)->execute($args);
                $rows = [];
            };
            foreach ($copies->fetchAll() as $copy) {
                $family = \Sentinel\Vulns\FeedParser::osFamily((string) $copy['os_name']);
                foreach ($matches as $cve => $conf) {
                    $conf = in_array($conf, ['confirmed', 'unverified'], true) ? $conf : 'possible';
                    if (isset($platforms[$cve])) {
                        if ($family !== '' && !in_array($family, $platforms[$cve], true)) {
                            continue; // only vulnerable on another platform
                        }
                        if ($family === '' && $conf === 'confirmed') {
                            $conf = 'possible';
                        }
                    }
                    $rows[] = [(int) $copy['id'], (string) $cve, $conf];
                    if (count($rows) >= 500) {
                        $flush();
                    }
                }
            }
            $flush();
            // Distribution builds (agent-reported services) may carry backported fixes: never "confirmed".
            $this->db->prepare("UPDATE software_vulns sv JOIN device_software s ON s.id = sv.software_id JOIN devices d ON d.id = s.device_id
                                SET sv.confidence = 'distro' WHERE s.cpe = :cpe AND s.distro = 1 AND sv.confidence = 'confirmed'{$scope}")->execute(['cpe' => $cpe]);
            $this->db->prepare("UPDATE device_software s JOIN devices d ON d.id = s.device_id SET s.match_pending = 0 WHERE s.cpe = :cpe{$scope}")->execute(['cpe' => $cpe]);
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
    }

    /**
     * The client's link to an organisation in a source, or null.
     *
     * @return array<string,mixed>|null
     */
    public function link(int $clientId, string $source): ?array
    {
        return $this->linkWhere($clientId, $source);
    }

    /**
     * The client's link to another registered RMM than $source, or null (1.52: a client is linked to one RMM at a time,
     * so the same machines never come in twice with duplicate findings). Rows of sources no longer registered are
     * ignored (1.52.1), so they can never block a client.
     *
     * @return array<string,mixed>|null
     */
    public function otherLink(int $clientId, string $source): ?array
    {
        foreach ($this->linksFor($clientId) as $l) {
            if ($l['source'] !== $source) {
                return $l;
            }
        }
        return null;
    }

    /**
     * Every link of the client to a registered RMM, on or off (1.52.1), by source name: the Devices page shows each
     * so a link to an RMM that was turned off can still be unlinked.
     *
     * @return array<string,array<string,mixed>>
     */
    public function linksFor(int $clientId): array
    {
        $stmt = $this->db->prepare('SELECT l.*, u.username AS linked_by_username FROM source_links l LEFT JOIN users u ON u.id = l.linked_by WHERE l.client_id = :c ORDER BY l.source');
        $stmt->execute(['c' => $clientId]);
        $out = [];
        foreach ($stmt->fetchAll() as $row) {
            if (Sources::type((string) $row['source']) !== null) {
                $out[(string) $row['source']] = $row;
            }
        }
        return $out;
    }

    /** @return array<string,mixed>|null */
    private function linkWhere(int $clientId, string $source): ?array
    {
        $stmt = $this->db->prepare('SELECT l.*, u.username AS linked_by_username FROM source_links l LEFT JOIN users u ON u.id = l.linked_by WHERE l.client_id = :c AND l.source = :s');
        $stmt->execute(['c' => $clientId, 's' => $source]);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    /**
     * Links due for a sync (not synced for $hours), of active clients.
     *
     * @return list<array<string,mixed>>
     */
    public function linksDue(string $source, int $hours, int $limit): array
    {
        $stmt = $this->db->prepare(
            'SELECT l.* FROM source_links l JOIN clients c ON c.id = l.client_id AND c.is_archived = 0 AND c.is_demo = 0
             WHERE l.source = :s AND (l.last_sync_at IS NULL OR l.last_sync_at < UTC_TIMESTAMP() - INTERVAL :h HOUR) ORDER BY l.last_sync_at IS NOT NULL, l.last_sync_at LIMIT :lim'
        );
        $stmt->bindValue('s', $source);
        $stmt->bindValue('h', $hours, PDO::PARAM_INT);
        $stmt->bindValue('lim', $limit, PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll();
    }

    /**
     * Links due for a patch quick check (1.83): not archived or demo clients, last synced fine but not in the last
     * $resyncMinutes (a pending "Sync now" counts as not synced fine), not checked for $minutes, and with open update or
     * vulnerability findings on this source's devices (nothing a patch could fix otherwise).
     *
     * @return list<array<string,mixed>>
     */
    public function linksForPatchCheck(string $source, int $minutes, int $resyncMinutes, int $limit): array
    {
        $stmt = $this->db->prepare(
            "SELECT l.* FROM source_links l JOIN clients c ON c.id = l.client_id AND c.is_archived = 0 AND c.is_demo = 0
             WHERE l.source = :s AND l.last_sync_status = 'ok' AND l.last_sync_at IS NOT NULL
               AND l.last_sync_at < UTC_TIMESTAMP() - INTERVAL :r MINUTE
               AND (l.patch_checked_at IS NULL OR l.patch_checked_at < UTC_TIMESTAMP() - INTERVAL :m MINUTE)
               AND EXISTS (SELECT 1 FROM findings f JOIN devices d ON d.id = f.device_id
                           WHERE f.client_id = l.client_id AND f.status = 'open' AND f.finding_type IN ('patch', 'vuln') AND d.source = l.source AND d.removed_at IS NULL)
             ORDER BY l.patch_checked_at IS NOT NULL, l.patch_checked_at LIMIT :lim"
        );
        $stmt->bindValue('s', $source);
        $stmt->bindValue('r', $resyncMinutes, PDO::PARAM_INT);
        $stmt->bindValue('m', $minutes, PDO::PARAM_INT);
        $stmt->bindValue('lim', $limit, PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll();
    }

    /** Record when a client's link was last asked for new patch installs (1.83). */
    public function markPatchChecked(int $clientId, string $source, string $at): void
    {
        $this->db->prepare('UPDATE source_links SET patch_checked_at = :at WHERE client_id = :c AND source = :s')
            ->execute(['at' => $at, 'c' => $clientId, 's' => $source]);
    }

    /**
     * Whether any of these source devices (source IDs, untrusted: bound one by one) of the client has open update or
     * vulnerability findings (the ones a patch can fix).
     *
     * @param list<string> $sourceIds
     */
    public function hasOpenDeviceFindings(int $clientId, string $source, array $sourceIds): bool
    {
        $stmt = $this->db->prepare("SELECT 1 FROM findings f JOIN devices d ON d.id = f.device_id
                                    WHERE f.client_id = :c AND f.status = 'open' AND f.finding_type IN ('patch', 'vuln') AND d.source = :s AND d.source_id = :sid AND d.removed_at IS NULL LIMIT 1");
        foreach (array_slice($sourceIds, 0, 5000) as $sid) {
            $stmt->execute(['c' => $clientId, 's' => $source, 'sid' => (string) $sid]);
            if ($stmt->fetchColumn() !== false) {
                return true;
            }
        }
        return false;
    }

    /** Make a client's sync due now (the same as "Sync now"; the worker runs it within a minute). */
    public function requestSync(int $clientId, string $source): void
    {
        $this->db->prepare('UPDATE source_links SET last_sync_at = NULL WHERE client_id = :c AND source = :s')->execute(['c' => $clientId, 's' => $source]);
    }

    /**
     * Link a client to an organisation (replacing an earlier link of that client).
     *
     * @throws \DomainException When the organisation is already linked to another client.
     */
    public function setLink(int $clientId, string $source, string $orgId, string $orgName, int $userId): void
    {
        // The client row is locked while checking (1.52.1), so two admins linking it to two RMMs at once can't both win.
        $own = !$this->db->inTransaction();
        if ($own) {
            $this->db->beginTransaction();
        }
        try {
            $this->db->prepare('SELECT id FROM clients WHERE id = :c FOR UPDATE')->execute(['c' => $clientId]);
            if ($this->otherLink($clientId, $source) !== null) {
                throw new \UnexpectedValueException('This client is already linked to another RMM.');
            }
            if ($this->orgLinkedElsewhere($source, $orgId, $clientId)) {
                throw new \DomainException('This organization is already linked to another client.');
            }
            $this->db->prepare('INSERT INTO source_links (client_id, source, org_id, org_name, linked_by, linked_at) VALUES (:c, :s, :o, :n, :u, UTC_TIMESTAMP())
                                ON DUPLICATE KEY UPDATE org_id = VALUES(org_id), org_name = VALUES(org_name), linked_by = VALUES(linked_by), linked_at = UTC_TIMESTAMP(),
                                   last_sync_at = NULL, last_sync_status = \'\', last_sync_message = \'\'')
                ->execute(['c' => $clientId, 's' => $source, 'o' => self::clean($orgId, 64), 'n' => self::clean($orgName, 200), 'u' => $userId]);
            if ($own) {
                $this->db->commit();
            }
        } catch (\Throwable $ex) {
            if ($own && $this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $ex;
        }
    }

    /** True when this organisation is already linked to another client. */
    public function orgLinkedElsewhere(string $source, string $orgId, int $clientId): bool
    {
        $other = $this->db->prepare('SELECT client_id FROM source_links WHERE source = :s AND org_id = :o AND client_id <> :c');
        $other->execute(['s' => $source, 'o' => $orgId, 'c' => $clientId]);
        return $other->fetchColumn() !== false;
    }

    /** Remove a client's link; its devices are marked removed (their findings resolve on the next refresh). */
    public function unlink(int $clientId, string $source): void
    {
        $this->db->prepare('DELETE FROM source_links WHERE client_id = :c AND source = :s')->execute(['c' => $clientId, 's' => $source]);
        $this->db->prepare('UPDATE devices SET removed_at = UTC_TIMESTAMP() WHERE client_id = :c AND source = :s AND removed_at IS NULL')->execute(['c' => $clientId, 's' => $source]);
        $this->refreshMerges($clientId); // the agent's devices merged into them show again at once (1.39)
    }

    /** Record the outcome of a sync on the link. */
    public function recordSync(int $clientId, string $source, string $status, string $message): void
    {
        $this->db->prepare('UPDATE source_links SET last_sync_at = UTC_TIMESTAMP(), last_sync_status = :st, last_sync_message = :m WHERE client_id = :c AND source = :s')
            ->execute(['st' => $status, 'm' => mb_substr($message, 0, 500), 'c' => $clientId, 's' => $source]);
    }

    /**
     * Text from a source: valid UTF-8 (bad bytes replaced), without control characters (C0, C1) or invisible
     * direction and zero-width characters that could disguise a name on screen, shortened. Non-text values give ''.
     */
    public static function clean(mixed $value, int $max): string
    {
        if (!is_scalar($value)) {
            return '';
        }
        $value = mb_scrub((string) $value, 'UTF-8');
        $value = (string) preg_replace('/[\x{0000}-\x{001F}\x{007F}-\x{009F}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{FEFF}]+/u', ' ', $value);
        return trim(mb_substr(trim($value), 0, $max));
    }
}
