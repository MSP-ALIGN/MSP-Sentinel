<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

use PDO;

/**
 * Distribution security data for signed-in Linux servers (1.78), from OSV.dev's public bulk downloads, and the
 * local match of each server's installed packages against it.
 *
 * Only the releases seen on a listed server are downloaded (Debian, Ubuntu and Alpine per release; AlmaLinux, Rocky
 * Linux and Red Hat as one file each), at most once a day and only when the file changed (ETag). Nothing about any
 * client is sent: each request is a plain GET of a public file; the package lists never leave Sentinel. Each release
 * keeps the fixed versions per package; a server is affected when its installed version is at or after the range's
 * start and before the fixed version (PackageVersion, the package manager's own rules). Ranges without a fixed
 * version (no update to install yet) are not reported.
 *
 * Untrusted: the downloaded data (a zip of JSON records): size-capped download, per-record size cap, strict patterns
 * for every stored field, a row cap per release; a broken download keeps the previous data. The servers' OS fields
 * and packages were validated when they were stored (SshRepository).
 */
final class DistroFeed
{
    /** Largest download accepted (MB), unless the config sets osv.max_mb. Ubuntu releases are about 150 MB. */
    public const MAX_MB = 400;
    /** Most JSON records read from one file, bytes per record, and fixed ranges kept per release. */
    private const MAX_RECORDS = 400000;
    private const MAX_RECORD_BYTES = 4_000_000;
    private const MAX_ROWS = 600000;
    /** Severity ranks (unknown: the data gave none). */
    public const RANK = ['unknown' => 0, 'low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];

    public function __construct(private readonly PDO $db, private readonly FeedHttp $http, private readonly string $base, private readonly string $tmpDir,
                                private readonly int $maxMb = self::MAX_MB)
    {
    }

    /**
     * The release a server runs, as Sentinel names it, with where its data is and how its records name it.
     * null when the distribution isn't covered (the server's packages are kept, but not matched).
     *
     * @return array{key:string, folder:string, eco:string, prefix:bool, manager:string, label:string}|null
     */
    public static function release(string $osId, string $version): ?array
    {
        $major = preg_match('/^(\d{1,3})(?:\.\d+)*$/', $version, $m) === 1 ? $m[1] : '';
        return match (true) {
            $osId === 'debian' && $major !== '' => ['key' => 'Debian:' . $major, 'folder' => 'Debian:' . $major, 'eco' => 'Debian:' . $major, 'prefix' => false, 'manager' => 'dpkg', 'label' => 'Debian ' . $major],
            $osId === 'ubuntu' && preg_match('/^(\d{2})\.(\d{2})$/', $version, $u) === 1
                => (static function (string $v, bool $lts): array {
                    $eco = 'Ubuntu:' . $v . ($lts ? ':LTS' : '');
                    return ['key' => $eco, 'folder' => $eco, 'eco' => $eco, 'prefix' => false, 'manager' => 'dpkg', 'label' => 'Ubuntu ' . $v . ($lts ? ' LTS' : '')];
                })($version, $u[2] === '04' && (int) $u[1] % 2 === 0),
            $osId === 'alpine' && preg_match('/^(\d{1,2}\.\d{1,3})/', $version, $a) === 1
                => ['key' => 'Alpine:v' . $a[1], 'folder' => 'Alpine:v' . $a[1], 'eco' => 'Alpine:v' . $a[1], 'prefix' => false, 'manager' => 'apk', 'label' => 'Alpine ' . $a[1]],
            $osId === 'rhel' && $major !== '' => ['key' => 'RHEL:' . $major, 'folder' => 'Red Hat', 'eco' => 'Red Hat:enterprise_linux:' . $major . '::', 'prefix' => true, 'manager' => 'rpm', 'label' => 'Red Hat Enterprise Linux ' . $major],
            $osId === 'almalinux' && $major !== '' => ['key' => 'AlmaLinux:' . $major, 'folder' => 'AlmaLinux', 'eco' => 'AlmaLinux:' . $major, 'prefix' => false, 'manager' => 'rpm', 'label' => 'AlmaLinux ' . $major],
            $osId === 'rocky' && $major !== '' => ['key' => 'Rocky Linux:' . $major, 'folder' => 'Rocky Linux', 'eco' => 'Rocky Linux:' . $major, 'prefix' => false, 'manager' => 'rpm', 'label' => 'Rocky Linux ' . $major],
            default => null,
        };
    }

    /**
     * The releases seen on listed servers (read at least once).
     *
     * @return array<string, array{key:string, folder:string, eco:string, prefix:bool, manager:string, label:string}>
     */
    public function neededReleases(): array
    {
        $out = [];
        foreach ($this->db->query("SELECT DISTINCT os_id, os_version FROM ssh_targets WHERE os_id <> '' AND read_at IS NOT NULL")->fetchAll() as $r) {
            $rel = self::release((string) $r['os_id'], (string) $r['os_version']);
            if ($rel !== null) {
                $out[$rel['key']] = $rel;
            }
        }
        ksort($out);
        return $out;
    }

    /**
     * Download and import the data of every release seen (unchanged files are skipped), and drop releases no server
     * runs any more. Returns per release what happened; errors don't stop the other releases.
     *
     * @return array{releases:int, updated:int, unchanged:int, errors:list<string>}
     */
    public function refresh(): array
    {
        // A run that died without cleaning up (out of memory, killed) leaves its download behind: remove old ones (our
        // own file names only).
        foreach (glob($this->tmpDir . '/osv-*.zip') ?: [] as $old) {
            if (preg_match('~/osv-[0-9a-f]{12}\.zip$~', $old) === 1 && (int) @filemtime($old) < time() - 6 * 3600) {
                @unlink($old);
            }
        }
        $needed = $this->neededReleases();
        $result = ['releases' => count($needed), 'updated' => 0, 'unchanged' => 0, 'errors' => []];
        // Files shared by several releases (Red Hat, AlmaLinux, Rocky) are downloaded once per run.
        $byFolder = [];
        foreach ($needed as $rel) {
            $byFolder[$rel['folder']][] = $rel;
        }
        foreach ($byFolder as $folder => $releases) {
            $file = $this->tmpDir . '/osv-' . bin2hex(random_bytes(6)) . '.zip';
            try {
                $etags = [];
                foreach ($releases as $rel) {
                    $etags[] = (string) $this->feedRow($rel['key'])['etag'];
                }
                // Only an ETag every release of this file agrees on is sent (a release added later needs the file).
                $etag = count(array_unique($etags)) === 1 ? $etags[0] : '';
                $got = $this->http->download(rtrim($this->base, '/') . '/' . rawurlencode($folder) . '/all.zip', $file, $etag, $this->maxMb * 1048576);
                if ($got['status'] === 304) {
                    foreach ($releases as $rel) {
                        $this->db->prepare('UPDATE distro_feeds SET checked_at = UTC_TIMESTAMP() WHERE eco_key = :k')->execute(['k' => $rel['key']]);
                    }
                    $result['unchanged'] += count($releases);
                    continue;
                }
                $rows = $this->readZip($file, $releases);
                foreach ($releases as $rel) {
                    $this->replace($rel, $rows[$rel['key']] ?? [], $got['etag']);
                    $result['updated']++;
                }
            } catch (\Throwable $ex) {
                $msg = mb_substr($ex->getMessage(), 0, 250);
                foreach ($releases as $rel) {
                    // The previous data stays: a failed download is not evidence that anything was fixed.
                    $this->db->prepare('UPDATE distro_feeds SET ok = 0, message = :m, checked_at = UTC_TIMESTAMP() WHERE eco_key = :k')->execute(['m' => $msg, 'k' => $rel['key']]);
                }
                $result['errors'][] = $folder . ': ' . $msg;
            } finally {
                @unlink($file);
            }
        }
        // Releases no listed server runs any more.
        $keep = array_keys($needed);
        foreach ($this->db->query('SELECT eco_key FROM distro_feeds')->fetchAll(PDO::FETCH_COLUMN) as $k) {
            if (!in_array($k, $keep, true)) {
                $this->db->prepare('DELETE FROM distro_advisories WHERE eco_key = :k')->execute(['k' => $k]);
                $this->db->prepare('DELETE FROM distro_feeds WHERE eco_key = :k')->execute(['k' => $k]);
            }
        }
        return $result;
    }

    /** The release's row in distro_feeds (created when missing). @return array<string,mixed> */
    private function feedRow(string $key): array
    {
        $stmt = $this->db->prepare('SELECT * FROM distro_feeds WHERE eco_key = :k');
        $stmt->execute(['k' => $key]);
        $row = $stmt->fetch();
        return $row === false ? ['etag' => ''] : $row;
    }

    /** Whether the release's data has been downloaded at least once. */
    public function hasData(string $key): bool
    {
        $stmt = $this->db->prepare('SELECT fetched_at IS NOT NULL FROM distro_feeds WHERE eco_key = :k');
        $stmt->execute(['k' => $key]);
        return (int) $stmt->fetchColumn() === 1;
    }

    /**
     * Read the fixed ranges of the given releases from one downloaded file.
     *
     * @param list<array{key:string, folder:string, eco:string, prefix:bool, manager:string, label:string}> $releases
     * @return array<string, list<array{package:string, advisory:string, cves:string, introduced:string, fixed:string, severity:string, score:?float, summary:string}>>
     */
    private function readZip(string $file, array $releases): array
    {
        $zip = new \ZipArchive();
        if ($zip->open($file, \ZipArchive::RDONLY) !== true) {
            throw new \RuntimeException('The download is not a readable zip file.');
        }
        $rows = [];
        $count = 0;
        try {
            if ($zip->numFiles > self::MAX_RECORDS) {
                throw new \RuntimeException('The download has more records than expected.');
            }
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $stat = $zip->statIndex($i);
                if ($stat === false || !str_ends_with((string) $stat['name'], '.json') || (int) $stat['size'] > self::MAX_RECORD_BYTES) {
                    continue; // only JSON records of a sane size (a zip bomb entry is skipped, never inflated)
                }
                $json = $zip->getFromIndex($i, self::MAX_RECORD_BYTES);
                $rec = is_string($json) ? json_decode($json, true, 32) : null;
                if (!is_array($rec)) {
                    continue;
                }
                foreach ($releases as $rel) {
                    foreach (self::parseRecord($rec, $rel) as $row) {
                        // Red Hat lists the same fix once per repository (baseos, appstream, crb): keep it once, so memory
                        // and the row count follow the real number of fixes.
                        $k = $row['package'] . "\0" . $row['introduced'] . "\0" . $row['fixed'] . "\0" . $row['advisory'];
                        if (isset($rows[$rel['key']][$k])) {
                            continue;
                        }
                        if (++$count > self::MAX_ROWS * max(1, count($releases))) {
                            throw new \RuntimeException('The download has more fixed versions than expected.');
                        }
                        $rows[$rel['key']][$k] = $row;
                    }
                }
            }
        } finally {
            $zip->close();
        }
        return array_map('array_values', $rows);
    }

    /**
     * The fixed ranges one OSV record gives for one release (no fixed version: nothing). Withdrawn records count for nothing.
     *
     * @param array<mixed> $rec
     * @param array{key:string, folder:string, eco:string, prefix:bool, manager:string, label:string} $rel
     * @return list<array{package:string, advisory:string, cves:string, introduced:string, fixed:string, severity:string, score:?float, summary:string}>
     */
    public static function parseRecord(array $rec, array $rel): array
    {
        $id = is_string($rec['id'] ?? null) ? $rec['id'] : '';
        if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{0,59}$/', $id) !== 1 || !empty($rec['withdrawn']) || !is_array($rec['affected'] ?? null)) {
            return [];
        }
        $cves = [];
        foreach (['upstream', 'aliases', 'related'] as $f) {
            foreach (is_array($rec[$f] ?? null) ? $rec[$f] : [] as $c) {
                if (is_string($c) && preg_match('/^CVE-\d{4}-\d{4,7}$/', $c) === 1) {
                    $cves[$c] = true;
                }
            }
        }
        if (preg_match('/^CVE-\d{4}-\d{4,7}$/', $id) === 1) {
            $cves[$id] = true;
        }
        [$severity, $score] = self::severity($rec);
        $summary = is_string($rec['summary'] ?? null) ? mb_substr(trim((string) preg_replace('/[\x00-\x1f\x7f]+/u', ' ', $rec['summary'])), 0, 300) : '';
        $out = [];
        foreach ($rec['affected'] as $a) {
            $eco = is_array($a) && is_array($a['package'] ?? null) && is_string($a['package']['ecosystem'] ?? null) ? $a['package']['ecosystem'] : '';
            $name = is_string($a['package']['name'] ?? null) ? $a['package']['name'] : '';
            if (($rel['prefix'] ? !str_starts_with($eco, $rel['eco']) : $eco !== $rel['eco'])
                || preg_match('/^[A-Za-z0-9][A-Za-z0-9+._~-]{0,199}$/', $name) !== 1) {
                continue;
            }
            foreach (is_array($a['ranges'] ?? null) ? $a['ranges'] : [] as $range) {
                if (!is_array($range) || ($range['type'] ?? '') !== 'ECOSYSTEM' || !is_array($range['events'] ?? null)) {
                    continue;
                }
                $introduced = '0';
                foreach ($range['events'] as $ev) {
                    if (!is_array($ev)) {
                        continue;
                    }
                    if (is_string($ev['introduced'] ?? null)) {
                        $introduced = $ev['introduced'];
                    } elseif (is_string($ev['fixed'] ?? null)) {
                        $fixed = $ev['fixed'];
                        if (self::validVersion($fixed) && ($introduced === '0' || self::validVersion($introduced))) {
                            $out[] = ['package' => $name, 'advisory' => $id, 'cves' => implode(',', array_slice(array_keys($cves), 0, 40)), 'introduced' => $introduced,
                                      'fixed' => $fixed, 'severity' => $severity, 'score' => $score, 'summary' => $summary];
                        }
                        $introduced = '0';
                    }
                }
            }
        }
        return $out;
    }

    /**
     * A record's severity and score: the distribution's own rating (Ubuntu priority, or Red Hat's word at the start
     * of the summary) first, else the CVSS v3 vector's base score.
     *
     * @param array<mixed> $rec
     * @return array{0:string, 1:?float}
     */
    public static function severity(array $rec): array
    {
        $score = null;
        $own = null;
        foreach (is_array($rec['severity'] ?? null) ? $rec['severity'] : [] as $s) {
            if (!is_array($s) || !is_string($s['score'] ?? null)) {
                continue;
            }
            if (($s['type'] ?? '') === 'Ubuntu') {
                $own = match (strtolower($s['score'])) { 'critical' => 'critical', 'high' => 'high', 'medium' => 'medium', 'low', 'negligible' => 'low', default => null };
            } elseif (($s['type'] ?? '') === 'CVSS_V3') {
                $b = self::cvss3($s['score']);
                if ($b !== null && ($score === null || $b > $score)) {
                    $score = $b;
                }
            }
        }
        if ($own === null && is_string($rec['summary'] ?? null) && preg_match('/^(Critical|Important|Moderate|Low):/', $rec['summary'], $m) === 1) {
            $own = ['Critical' => 'critical', 'Important' => 'high', 'Moderate' => 'medium', 'Low' => 'low'][$m[1]];
        }
        return [$own ?? self::rating($score), $score];
    }

    /** The CVSS rating of a base score ('unknown' without one). */
    public static function rating(?float $score): string
    {
        return match (true) {
            $score === null => 'unknown',
            $score >= 9.0 => 'critical',
            $score >= 7.0 => 'high',
            $score >= 4.0 => 'medium',
            $score > 0.0 => 'low',
            default => 'unknown',
        };
    }

    /** The CVSS 3.0/3.1 base score of a vector string, or null when it isn't one (the specification's formula). */
    public static function cvss3(string $vector): ?float
    {
        if (preg_match('~^CVSS:3\.[01]/AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/C:([HLN])/I:([HLN])/A:([HLN])(?:/|$)~', $vector, $m) !== 1) {
            return null;
        }
        [, $av, $ac, $pr, $ui, $s, $c, $i, $a] = $m;
        $changed = $s === 'C';
        $cia = ['H' => 0.56, 'L' => 0.22, 'N' => 0.0];
        $iss = 1 - (1 - $cia[$c]) * (1 - $cia[$i]) * (1 - $cia[$a]);
        $impact = $changed ? 7.52 * ($iss - 0.029) - 3.25 * (($iss - 0.02) ** 15) : 6.42 * $iss;
        $prW = ['N' => 0.85, 'L' => $changed ? 0.68 : 0.62, 'H' => $changed ? 0.5 : 0.27][$pr];
        $expl = 8.22 * ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.2][$av] * ['L' => 0.77, 'H' => 0.44][$ac] * $prW * ['N' => 0.85, 'R' => 0.62][$ui];
        if ($impact <= 0) {
            return 0.0;
        }
        $raw = $changed ? min(1.08 * ($impact + $expl), 10) : min($impact + $expl, 10);
        $int = (int) round($raw * 100000);
        return $int % 10000 === 0 ? $int / 100000 : (floor($int / 10000) + 1) / 10;
    }

    /** Package versions as distributions write them. */
    private static function validVersion(string $v): bool
    {
        return preg_match('/^[A-Za-z0-9][A-Za-z0-9.+~:_^-]{0,199}$/', $v) === 1;
    }

    /**
     * Replace one release's fixed ranges (in one transaction; an empty answer for a release that had data keeps the old
     * data: an empty file is more likely broken than "nothing was ever fixed").
     *
     * @param array{key:string, folder:string, eco:string, prefix:bool, manager:string, label:string} $rel
     * @param list<array{package:string, advisory:string, cves:string, introduced:string, fixed:string, severity:string, score:?float, summary:string}> $rows
     */
    private function replace(array $rel, array $rows, string $etag): void
    {
        $had = (int) $this->db->query('SELECT COUNT(*) FROM distro_advisories WHERE eco_key = ' . $this->db->quote($rel['key']))->fetchColumn();
        if ($rows === []) {
            // An empty result is never "nothing to fix": keep a previous copy, and with none, record no ETag and no fetch
            // time, so the release still counts as having no data (servers show "no data yet") and the next run reads the
            // file again.
            $this->db->prepare("INSERT INTO distro_feeds (eco_key, folder, ok, message, checked_at) VALUES (:k, :f, 0, :m, UTC_TIMESTAMP())
                                ON DUPLICATE KEY UPDATE ok = 0, message = VALUES(message), checked_at = UTC_TIMESTAMP()")
                ->execute(['k' => $rel['key'], 'f' => $rel['folder'], 'm' => 'The download had no data for ' . $rel['label']
                    . ($had > 0 ? '; keeping the previous copy.' : '.')]);
            return;
        }
        $this->db->beginTransaction();
        try {
            $this->db->prepare('DELETE FROM distro_advisories WHERE eco_key = :k')->execute(['k' => $rel['key']]);
            foreach (array_chunk($rows, 500) as $chunk) {
                $sql = 'INSERT INTO distro_advisories (eco_key, package, advisory, cves, introduced, fixed, severity, score, summary) VALUES '
                    . implode(',', array_fill(0, count($chunk), '(?, ?, ?, ?, ?, ?, ?, ?, ?)'));
                $params = [];
                foreach ($chunk as $r) {
                    array_push($params, $rel['key'], $r['package'], $r['advisory'], $r['cves'], $r['introduced'], $r['fixed'], $r['severity'], $r['score'], $r['summary']);
                }
                $this->db->prepare($sql)->execute($params);
            }
            $this->db->prepare("INSERT INTO distro_feeds (eco_key, folder, etag, records, ok, message, fetched_at, checked_at) VALUES (:k, :f, :e, :n, 1, :m, UTC_TIMESTAMP(), UTC_TIMESTAMP())
                                ON DUPLICATE KEY UPDATE folder = VALUES(folder), etag = VALUES(etag), records = VALUES(records), ok = 1, message = VALUES(message),
                                fetched_at = UTC_TIMESTAMP(), checked_at = UTC_TIMESTAMP()")
                ->execute(['k' => $rel['key'], 'f' => $rel['folder'], 'e' => $etag, 'n' => count($rows), 'm' => count($rows) . ' fixed versions for ' . $rel['label'] . '.']);
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
    }

    /**
     * Whether a package name (the RPM name, or the source package for dpkg and apk) is a kernel, which is installed in
     * several versions at once. Untrusted: the name (only matched against fixed patterns).
     */
    public static function isKernel(string $manager, string $name): bool
    {
        return match ($manager) {
            'rpm' => preg_match('/^kernel(-[a-z0-9-]+)?$/', $name) === 1,
            'dpkg' => preg_match('/^linux(-[a-z0-9.+-]+)?$/', $name) === 1 && !str_starts_with($name, 'linux-firmware'),
            'apk' => preg_match('/^linux-[a-z0-9-]+$/', $name) === 1,
            default => false,
        };
    }

    /**
     * Match one server's packages against its release's data and keep the result (ssh_vulns). Returns how many
     * vulnerabilities (package and CVE) were found, or null when its distribution or release isn't covered or its data
     * hasn't been downloaded yet (nothing is kept then: no data is not "nothing to fix").
     */
    public function matchTarget(int $targetId): ?int
    {
        $stmt = $this->db->prepare('SELECT id, os_id, os_version, manager FROM ssh_targets WHERE id = :id');
        $stmt->execute(['id' => $targetId]);
        $t = $stmt->fetch();
        $rel = $t === false ? null : self::release((string) $t['os_id'], (string) $t['os_version']);
        if ($rel === null || $rel['manager'] !== (string) $t['manager'] || !$this->hasData($rel['key'])) {
            $this->db->prepare('DELETE FROM ssh_vulns WHERE target_id = :id')->execute(['id' => $targetId]);
            return null;
        }
        // The name the data uses: the source package for dpkg and apk, the RPM name for rpm; and its installed version.
        $installed = [];
        $pk = $this->db->prepare('SELECT name, version, source, source_version FROM ssh_packages WHERE target_id = :id');
        $pk->execute(['id' => $targetId]);
        foreach ($pk->fetchAll() as $p) {
            $key = $rel['manager'] === 'rpm' ? (string) $p['name'] : (string) $p['source'];
            $installed[$key][(string) ($rel['manager'] === 'dpkg' ? $p['source_version'] : $p['version'])] = true;
        }
        // Kernels stay installed side by side (rpm keeps three by default, apt the previous ones until autoremove): only
        // the newest counts, or an updated server would keep its finding until old kernels are removed by hand. Other
        // packages keep every installed version, so a held or lagging one is still reported.
        foreach ($installed as $key => $versions) {
            if (count($versions) > 1 && self::isKernel($rel['manager'], (string) $key)) {
                $newest = null;
                foreach (array_keys($versions) as $v) {
                    $v = (string) $v;
                    if ($newest === null || PackageVersion::compare($rel['manager'], $v, $newest) === 1) {
                        $newest = $v;
                    }
                }
                $installed[$key] = [$newest => true];
            }
        }
        $found = [];
        foreach (array_chunk(array_keys($installed), 500) as $names) {
            $q = $this->db->prepare('SELECT package, advisory, cves, introduced, fixed, severity, score FROM distro_advisories WHERE eco_key = ? AND package IN ('
                . implode(',', array_fill(0, count($names), '?')) . ')');
            $q->execute(array_merge([$rel['key']], array_map('strval', $names)));
            foreach ($q->fetchAll() as $a) {
                foreach (array_keys($installed[(string) $a['package']] ?? []) as $version) {
                    $version = (string) $version;
                    $beforeFix = PackageVersion::compare($rel['manager'], $version, (string) $a['fixed']);
                    $afterStart = $a['introduced'] === '0' ? 1 : PackageVersion::compare($rel['manager'], $version, (string) $a['introduced']);
                    if ($beforeFix !== -1 || $afterStart === null || $afterStart < 0) {
                        continue; // fixed, not affected yet, or a version that can't be compared (no guess)
                    }
                    foreach ($a['cves'] !== '' ? explode(',', (string) $a['cves']) : [(string) $a['advisory']] as $cve) {
                        $k = $a['package'] . "\0" . $cve;
                        $prev = $found[$k] ?? null;
                        $f = ['package' => (string) $a['package'], 'installed' => $version, 'fixed' => (string) $a['fixed'], 'cve' => $cve, 'advisory' => (string) $a['advisory'],
                              'severity' => (string) $a['severity'], 'score' => $a['score'] !== null ? (float) $a['score'] : null];
                        if ($prev !== null) {
                            // Several records name the same CVE (a DSA and its DEBIAN-CVE): the highest fixed version, the worst rating.
                            if (PackageVersion::compare($rel['manager'], $prev['fixed'], $f['fixed']) === 1) {
                                $f['fixed'] = $prev['fixed'];
                            }
                            if ((self::RANK[$prev['severity']] ?? 0) > (self::RANK[$f['severity']] ?? 0)) {
                                $f['severity'] = $prev['severity'];
                            }
                            $f['score'] = max($prev['score'] ?? 0.0, $f['score'] ?? 0.0) ?: null;
                            // Name the distribution's advisory (DSA, USN, RHSA) rather than its per-CVE record when there is one.
                            $cveRecord = static fn (string $x): bool => preg_match('/^(?:[A-Z]+-)?CVE-/', $x) === 1;
                            if ($cveRecord($f['advisory']) && !$cveRecord($prev['advisory'])) {
                                $f['advisory'] = $prev['advisory'];
                            }
                        }
                        $found[$k] = $f;
                    }
                }
            }
        }
        $this->db->beginTransaction();
        try {
            $this->db->prepare('DELETE FROM ssh_vulns WHERE target_id = :id')->execute(['id' => $targetId]);
            $ins = $this->db->prepare('INSERT INTO ssh_vulns (target_id, package, installed, fixed, cve, advisory, severity, score) VALUES (:t, :p, :i, :f, :c, :a, :s, :sc)');
            foreach ($found as $f) {
                $ins->execute(['t' => $targetId, 'p' => $f['package'], 'i' => $f['installed'], 'f' => $f['fixed'], 'c' => mb_substr($f['cve'], 0, 60), 'a' => mb_substr($f['advisory'], 0, 60),
                               's' => isset(self::RANK[$f['severity']]) ? $f['severity'] : 'unknown', 'sc' => $f['score']]);
            }
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        return count($found);
    }

    /** Match every server read at least once (after new data). Returns how many servers were matched. */
    public function matchAll(): int
    {
        $n = 0;
        foreach ($this->db->query('SELECT id FROM ssh_targets WHERE read_at IS NOT NULL')->fetchAll(PDO::FETCH_COLUMN) as $id) {
            if ($this->matchTarget((int) $id) !== null) {
                $n++;
            }
        }
        return $n;
    }
}
