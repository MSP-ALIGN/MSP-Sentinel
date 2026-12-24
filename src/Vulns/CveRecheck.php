<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

use PDO;
use Sentinel\Findings\Confidence;
use Sentinel\Findings\FindingsEngine;
use Sentinel\Inventory\InventoryRepository;
use Sentinel\Scanning\ExposureRules;

/**
 * Read-only dry run of the 1.85.1 CVE range check against the current matches and findings: what would close, stay
 * open or change once every NVD answer is fetched again with Sentinel's own range check, and which known-exploited
 * findings would close. Nothing is written: it only runs SELECTs, and NVD answers are read into memory through the
 * given reader (FeedUpdater::readQuery in bin/cve-recheck.php, a fixture reader in tests).
 *
 * Rules, the same as the matcher (VulnMatcher) and the findings (FindingsEngine) after 1.85.1:
 * - a CVE whose own ranges exclude the version is dropped; no usable range, or a version too vague to check, is
 *   unverified; inside a range keeps its confidence (a Debian or Ubuntu package version is a distribution build);
 * - severities from ExposureRules::vulnSeverity; one finding per service CVE, web component CVE, or device program;
 * - a CVE product whose NVD answers can't be read keeps its current matches (never "would close" for lack of data).
 *
 * Untrusted: NVD's JSON (parsed by FeedParser), and names, versions and addresses from scans and inventory sources
 * (only compared and printed by the caller, escaped for CSV there). Security assumptions: CLI or tests only.
 */
final class CveRecheck
{
    /** @var array<string, array<string,string>|null> query => cve_id => range, null when it couldn't be read */
    private array $answers = [];
    /** NVD queries read so far (at most $maxQueries). */
    private int $reads = 0;

    /**
     * @param \Closure(string):array<string,string> $read NVD query => cve_id => 'in'|'unbounded'; throws on failure.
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
        foreach ($this->matchRows($clientId) as $r) {
            $conf = $this->newConfidence($r);
            if ($conf === null) {
                continue; // dropped: the version is outside every range NVD lists for this CVE
            }
            $sev = ExposureRules::vulnSeverity(['confidence' => $conf, 'in_kev' => $r['in_kev'], 'cvss_score' => $r['cvss_score'], 'cvss_severity' => $r['cvss_severity']]);
            if ($sev === 'info') {
                continue;
            }
            $key = FindingsEngine::storageKey((string) $r['finding_key']);
            $g = &$issues[$key];
            $g ??= ['severity' => 'warn', 'conf' => $conf, 'cves' => [], 'kev' => false, 'dropped' => 0];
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
            $out = ['id' => (int) $f['id'], 'client' => (string) $f['client_name'], 'target' => (string) $f['target'], 'title' => (string) $f['title'],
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
            $answer = $this->answer($query);
            if ($answer === null) {
                return $current; // one of the product's answers couldn't be read: the matcher keeps its cached copy (review)
            }
            $read = true;
            $range = $answer[(string) $r['cve_id']] ?? null;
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

    /** NVD's answer for one query (read once), or null when it couldn't be read or the read budget is spent. */
    private function answer(string $query): ?array
    {
        if (array_key_exists($query, $this->answers)) {
            return $this->answers[$query];
        }
        if ($this->reads >= $this->maxQueries) {
            return $this->answers[$query] = null;
        }
        $this->reads++;
        try {
            return $this->answers[$query] = ($this->read)($query);
        } catch (\RuntimeException) {
            return $this->answers[$query] = null;
        }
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
