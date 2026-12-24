<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

use PDO;
use Sentinel\Findings\Confidence;
use Sentinel\Findings\FindingsEngine;
use Sentinel\Inventory\InventoryRepository;
use Sentinel\Scanning\ExposureRules;

/**
 * Read-only dry run of the CVE matching against the current data: what would close, stay open or change once every NVD
 * answer is fetched again with Sentinel's own range check (1.85.1), what would OPEN now that lookups are complete
 * (1.85.4), and which known-exploited findings would close. Nothing is written: it only runs SELECTs, and NVD answers are read into memory through the
 * given reader (FeedUpdater::readProduct in bin/cve-recheck.php and tests).
 *
 * Rules, the same as the matcher (VulnMatcher) and the findings (FindingsEngine) after 1.85.1:
 * - a CVE whose own ranges exclude the version is dropped; no usable range, or a version too vague to check, is
 *   unverified; inside a range keeps its confidence (a Debian or Ubuntu package version is a distribution build);
 * - severities from ExposureRules::vulnSeverity; one finding per service CVE, web component CVE, or device program;
 * - a product whose NVD answers can't be read keeps its current matches (never "would close" for lack of data).
 *
 * Untrusted: NVD's JSON (parsed by FeedParser), and names, versions and addresses from scans and inventory sources
 * (only compared and printed by the caller, escaped for CSV there). Security assumptions: CLI or tests only.
 */
final class CveRecheck
{
    /** @var array<string, array<string,array<string,mixed>>|null> query => cve_id => CVE with its range, null when it couldn't be read */
    private array $answers = [];
    /** Products read so far (at most $maxQueries). */
    private int $reads = 0;

    /**
     * @param \Closure(string, list<string>):array<string, array{cves:list<array<string,mixed>>, note:string}> $read product
     *        prefix and its queries => answers (FeedUpdater::readProduct); throws on failure.
     */
    public function __construct(private readonly PDO $db, private readonly \Closure $read, private readonly int $maxQueries = 2000)
    {
    }

    /**
     * Run the dry run for one client or all active clients.
     *
     * @return array{rows:list<array<string,mixed>>, unread:list<string>, queries:int}
     */
    public function run(?int $clientId = null): array
    {
        $issues = [];
        $current = $this->matchRows($clientId);
        $installed = $this->installedRows($clientId);
        $this->readAnswers(array_merge(array_column($current, 'cpe'), array_column($installed, 'cpe')));
        foreach (array_merge($current, $this->missingRows($installed, $current)) as $r) {
            $conf = $r['new'] ?? $this->newConfidence($r);
            if ($conf === null) {
                continue; // dropped: the version is outside every range NVD lists for this CVE
            }
            $sev = ExposureRules::vulnSeverity(['confidence' => $conf, 'in_kev' => $r['in_kev'], 'cvss_score' => $r['cvss_score'], 'cvss_severity' => $r['cvss_severity']]);
            if ($sev === 'info') {
                continue;
            }
            $key = FindingsEngine::storageKey((string) $r['finding_key']);
            $g = &$issues[$key];
            $g ??= ['severity' => 'warn', 'conf' => $conf, 'cves' => [], 'kev' => false, 'client' => $r['client_name'] ?? '', 'target' => $r['target'] ?? '',
                    'title' => ($r['label'] ?? '') . (str_starts_with($key, 'devvuln:') ? '' : ': ' . $r['cve_id'])];
            $g['severity'] = $sev === 'fail' ? 'fail' : $g['severity'];
            $g['conf'] = Confidence::strongest($g['conf'], $conf);
            $g['cves'][(string) $r['cve_id']] = Confidence::mark($conf, $sev, (int) $r['in_kev'] === 1);
            $g['kev'] = $g['kev'] || ((int) $r['in_kev'] === 1 && $conf !== 'unverified');
            unset($g);
        }

        $kevSql = Confidence::kevSql();
        $stmt = $this->db->prepare(
            // f.*: cve_set is missing before migration 0081, and the dry run is meant to be run before updating.
            "SELECT f.*, c.name AS client_name, {$kevSql} AS kev
             FROM findings f JOIN clients c ON c.id = f.client_id AND c.is_archived = 0 LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id
             WHERE f.finding_type = 'vuln' AND f.status IN ('open', 'false_positive', 'accepted')
               AND (f.finding_key LIKE 'vuln:%' OR f.finding_key LIKE 'webvuln:%' OR f.finding_key LIKE 'devvuln:%')"
            . ($clientId !== null ? ' AND f.client_id = :c' : '') . ' ORDER BY c.name, f.id'
        );
        $stmt->execute($clientId !== null ? ['c' => $clientId] : []);
        $rows = [];
        foreach ($stmt->fetchAll() as $f) {
            $key = (string) $f['finding_key'];
            $new = $issues[$key] ?? null;
            $oldConf = Confidence::of((string) $f['evidence']) ?? '';
            $out = ['id' => (int) $f['id'], 'key' => $key, 'client' => (string) $f['client_name'], 'target' => (string) $f['target'], 'title' => (string) $f['title'],
                    'status' => (string) $f['status'], 'severity' => (string) $f['severity'], 'confidence' => $oldConf, 'kev' => (int) $f['kev'] === 1,
                    'new_severity' => $new['severity'] ?? '', 'new_confidence' => $new['conf'] ?? '', 'new_kev' => $new['kev'] ?? false,
                    'cves_now' => $new !== null ? count($new['cves']) : 0];
            if ($new === null) {
                $out['outcome'] = 'close';
            } elseif ($new['severity'] !== $f['severity'] || $new['conf'] !== $oldConf) {
                $out['outcome'] = 'change';
            } else {
                $out['outcome'] = 'stay';
            }
            if ($f['status'] !== 'open' && $new !== null) {
                // Would the decision still hold? The version part of the evidence is kept as it is.
                $evidence = $new['conf'] . strstr((string) $f['evidence'], '|');
                $issue = ['evidence' => $evidence, 'cves' => $new['cves'], 'cve_id' => $f['cve_id']];
                $holds = $f['status'] === 'false_positive' ? FindingsEngine::decisionHolds($key, $f, $issue) : FindingsEngine::newSerious($key, $f, $issue) === [];
                $out['outcome'] = $holds && !($f['severity'] === 'warn' && $new['severity'] === 'fail') ? $out['outcome'] : 'reopen';
            }
            $out['kev_closing'] = $out['kev'] && ($new === null || !$new['kev']);
            $rows[] = $out;
        }
        // What no open or decided finding covers yet: it would open (or come back).
        $known = array_fill_keys(array_column($rows, 'key'), true);
        $names = [];
        foreach ($installed as $s) {
            $names[FindingsEngine::storageKey($s['kind'] . ':' . $s['k'])] = $s;
        }
        foreach ($issues as $key => $new) {
            if (!isset($known[$key])) {
                $rows[] = ['id' => 0, 'key' => $key, 'client' => (string) ($new['client'] ?: ($names[$key]['client_name'] ?? '')), 'target' => (string) ($new['target'] ?: ($names[$key]['target'] ?? '')), 'title' => ltrim((string) ($new['title'] !== '' ? $new['title'] : ($names[$key]['label'] ?? '')), ': '), 'status' => 'new', 'severity' => '', 'confidence' => '', 'kev' => false,
                    'new_severity' => $new['severity'], 'new_confidence' => $new['conf'], 'new_kev' => $new['kev'], 'cves_now' => count($new['cves']), 'outcome' => 'open', 'kev_closing' => false];
            }
        }
        $unread = array_keys(array_filter($this->answers, static fn (?array $a): bool => $a === null));
        return ['rows' => $rows, 'unread' => $unread, 'queries' => count($this->answers)];
    }

    /**
     * The confidence a current match would have after the range check, null when it would be dropped.
     *
     * @param array<string,mixed> $r
     */
    private function newConfidence(array $r): ?string
    {
        $current = (string) $r['confidence'];
        $cpe = Cpe::parse((string) $r['cpe']);
        if ($cpe === null) {
            return $current;
        }
        if (!Cpe::preciseVersion($cpe)) {
            return 'unverified'; // a missing or vague version: only known-exploited CVEs were kept, and they can't be checked
        }
        $best = null;
        $read = false;
        foreach (Cpe::matchStrings($cpe) as $query) {
            $answer = $this->answers[$query] ?? null;
            if ($answer === null) {
                return $current; // one of the product's answers couldn't be read: the matcher keeps its cached copy (review)
            }
            $read = true;
            $range = $answer[(string) $r['cve_id']]['range'] ?? null;
            if ($range === 'in' || ($range === 'unbounded' && $best === null)) {
                $best = $range;
            }
        }
        if (!$read) {
            return $current; // NVD couldn't be read: no change is predicted
        }
        if ($best === null) {
            return null;
        }
        if ($best === 'unbounded') {
            return 'unverified';
        }
        $conf = in_array($current, ['confirmed', 'distro', 'possible'], true) ? $current : 'confirmed';
        return $conf === 'confirmed' && (int) $r['distro'] === 0 && InventoryRepository::isDistroVersion((string) $r['version']) ? 'distro' : $conf;
    }

    /**
     * Read the answers for these CPEs, once per product, within the budget.
     *
     * @param list<string> $cpes
     */
    private function readAnswers(array $cpes): void
    {
        $products = [];
        foreach (array_unique(array_map('strval', $cpes)) as $uri) {
            $cpe = Cpe::parse($uri);
            foreach ($cpe === null ? [] : Cpe::matchStrings($cpe) as $query) {
                $products[Cpe::productPrefix($query)][$query] = $query;
            }
        }
        foreach ($products as $prefix => $queries) {
            $read = null;
            if ($this->reads < $this->maxQueries) {
                $this->reads++;
                try {
                    $read = ($this->read)((string) $prefix, array_values($queries));
                } catch (\RuntimeException) {
                    $read = null; // no change is predicted for this product
                }
            }
            foreach ($queries as $query) {
                $this->answers[$query] = isset($read[$query]) ? array_column($read[$query]['cves'], null, 'cve_id') : null;
            }
        }
    }

    /**
     * What is installed or answering with a known product, matched or not, for the CVEs it has no match for yet.
     *
     * @return list<array<string,mixed>>
     */
    private function installedRows(?int $clientId): array
    {
        $scope = $clientId !== null ? ' AND cl.id = ' . $clientId : '';
        $rows = [];
        foreach ([
            "SELECT 'vuln' AS kind, CONCAT(a.ip, ':', s.port) AS k, s.cpe, s.version, CONCAT_WS(' ', s.product, s.version, s.extra_info) AS banner, '' AS os_name, 0 AS distro, cl.name AS client_name,
                    CONCAT(a.ip, ':', s.port) AS target, TRIM(CONCAT(s.product, ' ', s.version)) AS label
             FROM services s JOIN assets a ON a.id = s.asset_id JOIN clients cl ON cl.id = a.client_id AND cl.is_archived = 0 AND cl.is_demo = 0 WHERE s.is_open = 1 AND s.cpe <> ''{$scope}",
            "SELECT 'webvuln' AS kind, CONCAT(a.ip, ':', w.port, ':', wc.name) AS k, wc.cpe, wc.version, '' AS banner, '' AS os_name, 0 AS distro, cl.name AS client_name,
                    CONCAT(a.ip, ':', w.port) AS target, TRIM(CONCAT(wc.name, ' ', wc.version)) AS label
             FROM web_components wc JOIN web_pages w ON w.id = wc.web_page_id JOIN assets a ON a.id = w.asset_id JOIN clients cl ON cl.id = a.client_id AND cl.is_archived = 0 AND cl.is_demo = 0
             JOIN services s ON s.asset_id = w.asset_id AND s.port = w.port AND s.protocol = 'tcp' AND s.is_open = 1 WHERE wc.cpe <> ''{$scope}",
            "SELECT 'devvuln' AS kind, CONCAT(d.source, ':', d.source_id, ':', s.product) AS k, s.cpe, s.version, '' AS banner, d.os_name, s.distro, cl.name AS client_name,
                    d.name AS target, TRIM(CONCAT(s.product, ' ', s.version)) AS label
             FROM device_software s JOIN devices d ON d.id = s.device_id AND d.removed_at IS NULL JOIN clients cl ON cl.id = d.client_id AND cl.is_archived = 0 AND cl.is_demo = 0
             WHERE s.cpe <> ''{$scope}",
        ] as $sql) {
            foreach ($this->db->query($sql) as $r) {
                $rows[] = $r;
            }
        }
        return $rows;
    }

    /**
     * The matches the complete answers would add, with the confidence VulnMatcher would give them.
     *
     * @param list<array<string,mixed>> $installed installedRows()
     * @param list<array<string,mixed>> $current   matchRows()
     * @return list<array<string,mixed>>
     */
    private function missingRows(array $installed, array $current): array
    {
        $have = [];
        foreach ($current as $r) {
            $have[$r['finding_key'] . '|' . $r['cve_id']] = true;
        }
        $kev = array_fill_keys($this->db->query('SELECT cve_id FROM kev_catalog')->fetchAll(PDO::FETCH_COLUMN), true);
        $out = [];
        foreach ($installed as $s) {
            $cpe = Cpe::parse((string) $s['cpe']);
            if ($cpe === null) {
                continue;
            }
            $cves = [];
            foreach (Cpe::matchStrings($cpe) as $query) {
                foreach ($this->answers[$query] ?? [] as $id => $c) {
                    if (!isset($cves[$id]) || $c['range'] === 'in') {
                        $cves[$id] = $c;
                    }
                }
            }
            $precise = Cpe::preciseVersion($cpe);
            $os = FeedParser::osFamily((string) $s['os_name']);
            foreach ($cves as $id => $c) {
                $id = (string) $id;
                $key = $s['kind'] . ':' . $s['k'] . ($s['kind'] === 'devvuln' ? '' : ':' . $id);
                if (isset($have[$key . '|' . $id]) || (!$precise && !isset($kev[$id])) || ($c['platforms'] !== [] && $os !== '' && !in_array($os, $c['platforms'], true))) {
                    continue; // matched already, too vague to list, or only on another platform
                }
                $conf = !$precise || $c['range'] !== 'in' ? 'unverified' : ($c['platforms'] !== [] && $os === '' ? 'possible' : 'confirmed');
                if ($conf === 'confirmed' && ((int) $s['distro'] === 1 || VulnMatcher::isDistroBuild((string) $s['banner']) || ($s['kind'] === 'devvuln' && InventoryRepository::isDistroVersion((string) $s['version'])))) {
                    $conf = 'distro';
                }
                $out[] = ['finding_key' => $key, 'cve_id' => $id, 'new' => $conf, 'cvss_score' => $c['cvss_score'], 'cvss_severity' => $c['cvss_severity'], 'in_kev' => isset($kev[$id]) ? 1 : 0,
                    'client_name' => $s['client_name'], 'target' => $s['target'], 'label' => $s['label']];
            }
        }
        return $out;
    }

    /**
     * Current matches of open services, web components and installed programs, with the finding key each feeds.
     *
     * @return list<array<string,mixed>>
     */
    private function matchRows(?int $clientId): array
    {
        $scope = $clientId !== null ? ' AND a.client_id = ' . $clientId : '';
        $dscope = $clientId !== null ? ' AND d.client_id = ' . $clientId : '';
        $cols = 'c.cvss_score, c.cvss_severity, (k.cve_id IS NOT NULL) AS in_kev';
        $sql = [
            // Same keys as FindingsEngine::currentIssues.
            "SELECT CONCAT('vuln:', a.ip, ':', s.port, ':', sv.cve_id) AS finding_key, sv.cve_id, sv.confidence, sv.cpe, s.version, 1 AS distro, {$cols}
             FROM service_vulns sv JOIN services s ON s.id = sv.service_id AND s.is_open = 1 JOIN assets a ON a.id = s.asset_id
             JOIN clients cl ON cl.id = a.client_id AND cl.is_archived = 0
             LEFT JOIN cves c ON c.cve_id = sv.cve_id LEFT JOIN kev_catalog k ON k.cve_id = sv.cve_id WHERE 1 = 1{$scope}",
            "SELECT CONCAT('webvuln:', a.ip, ':', w.port, ':', wc.name, ':', cv.cve_id) AS finding_key, cv.cve_id, cv.confidence, cv.cpe, wc.version, 1 AS distro, {$cols}
             FROM component_vulns cv JOIN web_components wc ON wc.id = cv.component_id JOIN web_pages w ON w.id = wc.web_page_id JOIN assets a ON a.id = w.asset_id
             JOIN services s ON s.asset_id = w.asset_id AND s.port = w.port AND s.protocol = 'tcp' AND s.is_open = 1
             JOIN clients cl ON cl.id = a.client_id AND cl.is_archived = 0
             LEFT JOIN cves c ON c.cve_id = cv.cve_id LEFT JOIN kev_catalog k ON k.cve_id = cv.cve_id WHERE 1 = 1{$scope}",
            "SELECT CONCAT('devvuln:', d.source, ':', d.source_id, ':', s.product) AS finding_key, sv.cve_id, sv.confidence, s.cpe, s.version, s.distro, {$cols}
             FROM software_vulns sv JOIN device_software s ON s.id = sv.software_id JOIN devices d ON d.id = s.device_id AND d.removed_at IS NULL
             JOIN clients cl ON cl.id = d.client_id AND cl.is_archived = 0
             JOIN cves c ON c.cve_id = sv.cve_id LEFT JOIN kev_catalog k ON k.cve_id = sv.cve_id WHERE 1 = 1{$dscope}",
        ];
        $rows = [];
        foreach ($sql as $q) {
            foreach ($this->db->query($q) as $r) {
                $rows[] = $r;
            }
        }
        return $rows;
    }
}
