<?php

declare(strict_types=1);

namespace Sentinel\Reports;

use DateTimeImmutable;
use DateTimeZone;
use PDO;
use Sentinel\Core\Settings;
use Sentinel\Dashboard\DashboardData;
use Sentinel\Dashboard\ScoreHistory;
use Sentinel\Scope\AuthorisationRepository;
use Sentinel\Scope\ScopeService;

/**
 * Builds a report snapshot: everything a report shows, gathered at one moment,
 * so the stored report never changes afterwards.
 *
 * The rating uses the dashboard's score and level (DashboardData::rate, 1.58.2).
 * Findings, totals and the rating show the status at the moment the report
 * is created (stated in the document); "new" and "fixed" count what changed
 * within the chosen period.
 *
 * Security assumptions:
 * - Every query is filtered by the one client ID, so no data from another
 *   client can appear in the report (tests check this).
 * - All text is scan data or admin input (untrusted). The snapshot keeps it
 *   as plain strings; the renderer escapes it.
 * - The logo is read from a file Sentinel itself wrote (re-encoded PNG).
 */
final class ReportBuilder
{
    public const KINDS = ['executive', 'technical'];

    /** @param string $storageDir Where the branding logo lives (storage/branding). */
    public function __construct(
        private readonly PDO $db,
        private readonly Settings $settings,
        private readonly AuthorisationRepository $authorisations,
        private readonly string $storageDir,
        private readonly string $version,
    ) {
    }

    /**
     * Gather the snapshot.
     *
     * @param array<string,mixed> $client Client row.
     * @param string $kind 'executive' or 'technical'.
     * @param string $start Period start (Y-m-d, UTC).
     * @param string $end   Period end (Y-m-d, UTC, inclusive).
     * @return array<string,mixed>
     */
    public function build(array $client, string $kind, string $start, string $end, string $generatedBy): array
    {
        $cid = (int) $client['id'];
        $periodEnd = $end . ' 23:59:59';
        $all = $this->findings($cid);
        $open = array_values(array_filter($all, static fn (array $f): bool => $f['status'] === 'open'));
        $decided = array_values(array_filter($all, static fn (array $f): bool => in_array($f['status'], ['accepted', 'false_positive'], true)));
        $fixed = array_values(array_filter($all, static fn (array $f): bool => $f['status'] === 'resolved' && $f['resolved_at'] !== null
            && $f['resolved_at'] >= $start && $f['resolved_at'] <= $periodEnd
            // 1.85.3: the same rule as the Metrics page. Not a fix: closed because the device is gone, the RMM was unlinked, two
            // records were merged or it is "not in RMM by design" (resolved_reason), or decided before it disappeared.
            && (string) ($f['resolved_reason'] ?? '') === '' && ($f['resolved_from'] ?? 'open') === 'open'));
        $new = array_filter($all, static fn (array $f): bool => $f['first_seen'] >= $start && $f['first_seen'] <= $periodEnd);
        $fails = array_values(array_filter($open, static fn (array $f): bool => $f['severity'] === 'fail'));
        $warns = array_values(array_filter($open, static fn (array $f): bool => $f['severity'] === 'warn'));
        $certs = array_filter($open, static fn (array $f): bool => $f['finding_type'] === 'tls' && (str_ends_with((string) $f['finding_key'], ':cert_validity') || str_ends_with((string) $f['finding_key'], ':cert_expiring') || str_ends_with((string) $f['finding_key'], ':cert_expired')));

        // 1.82: the open issues in Fix first order (used for Top risks and Fix these first).
        $ranked = self::fixFirstOrder(self::byIssue($open));

        // 1.58.2: the same score and level as the dashboard (DashboardData::rate), so a report never disagrees with it.
        $rate = DashboardData::rate($open);
        $level = $rate['level'];
        $reason = match (true) {
            $level === 'risk' && $rate['external_kev_fail'] > 0 => __('{n} known-exploited weakness(es) reachable from the internet: fix now.', ['n' => $rate['external_kev_fail']]),
            // Many Warnings across several parts can reach a score of 50: name them, not "0 serious problems".
            $level === 'risk' && $fails === [] => __('No serious problems, but {n} item(s) together put the client at risk and should be fixed soon.', ['n' => count($warns)]),
            $level === 'risk' => __('{n} serious problem(s) need fixing now.', ['n' => count($fails)]),
            $level === 'attention' && $fails !== [] => __('{n} serious problem(s) should be fixed soon.', ['n' => count($fails)]),
            $level === 'attention' => __('No serious problems, but {n} item(s) should be fixed soon.', ['n' => count($warns)]),
            $warns !== [] => __('No serious problems. {n} minor item(s) are listed in this report.', ['n' => count($warns)]),
            default => __('No open problems were found in the checks we ran.'),
        };

        $scans = $this->db->prepare("SELECT id, status, started_at, finished_at FROM scan_jobs WHERE client_id = :c AND finished_at IS NOT NULL AND job_type <> 'verify' ORDER BY id DESC LIMIT 10");
        $scans->execute(['c' => $cid]);
        $scanRows = $scans->fetchAll();
        $today = ScopeService::today((string) $client['timezone']);
        $scope = array_map(static fn (array $e): string => (string) $e['value'], $this->authorisations->activeEntries($cid, $today));
        sort($scope);

        return [
            'kind' => $kind,
            'version' => $this->version,
            'generated_at' => gmdate('Y-m-d H:i'),
            'generated_by' => $generatedBy,
            'period' => ['start' => $start, 'end' => $end],
            // The client's time zone (1.48): the report shows its times there, labelled (older snapshots: UTC).
            'client' => ['id' => $cid, 'name' => (string) $client['name'], 'timezone' => (string) $client['timezone']],
            'brand' => $this->brand(),
            'rating' => ['level' => $level, 'reason' => $reason, 'score' => $rate['score']],
            'counts' => [
                'fail' => count($fails), 'warn' => count($warns), 'new' => count($new), 'fixed' => count($fixed),
                'accepted' => count(array_filter($decided, static fn (array $f): bool => $f['status'] === 'accepted')),
                'false_positive' => count(array_filter($decided, static fn (array $f): bool => $f['status'] === 'false_positive')),
                'certs_expiring' => count($certs),
            ],
            // The same issue on several targets is listed once, with all its targets (1.31). The template groups
            // 'open' and 'fixed' itself, so the snapshot holds each finding once; top risks keep only their targets.
            // 1.82: top risks in Fix first order (known exploited, then reachable from the internet, ...), each with why.
            'top' => array_map(static function (array $g): array {
                unset($g['items']);
                return $g;
            }, array_slice($ranked, 0, \Sentinel\Findings\FixFirst::CARD_SIZE)),
            // The issues on the Fix first list only (the technical report lists them before the full findings), with
            // only their targets that are on the list, as the dashboard counts them.
            'fix_first' => array_map(static fn (array $g): array => ['title' => (string) $g['title'], 'severity' => (string) $g['severity'],
                'targets' => $g['fix_targets'], 'fix_reason' => $g['fix_reason']],
                array_slice(array_values(array_filter($ranked, static fn (array $g): bool => $g['fix_tier'] > 0)), 0, \Sentinel\Findings\FixFirst::CARD_SIZE)),
            'open_issue_count' => count($ranked),
            'open' => $open,
            'decided' => $decided,
            'fixed' => $fixed,
            'scope' => $scope,
            // Which kinds of checks found something (1.59), so the report describes its method and limits truthfully:
            // external = Sentinel's scans from the internet; internal = agents and RMM data from inside the network.
            'coverage' => [
                'external' => $scope !== [] || in_array('external', array_column($all, 'source'), true),
                'internal' => array_filter($all, static fn (array $f): bool => (string) $f['source'] !== 'external') !== [],
            ],
            'scans' => $scanRows,
            'last_checked' => $scanRows[0]['finished_at'] ?? null,
            'trend' => $this->trend($cid, count($fails), count($warns)),
            'score_history' => $this->scoreHistory($cid, $start, $rate),
            // 1.73: devices per operating-system family (the technical report shows them).
            'os_families' => $kind === 'technical' ? (new \Sentinel\Inventory\InventoryRepository($this->db))->osFamilies($cid) : [],
            // 1.65: computers on the network the RMM doesn't manage (the technical report lists them).
            'unmanaged' => array_map(static fn (array $d): array => ['name' => (string) ($d['name'] !== '' ? $d['name'] : $d['source_id']), 'os' => (string) $d['os_name'],
                'ip' => (string) $d['ip_addresses'], 'first_seen' => (string) $d['first_seen'], 'last_seen' => (string) $d['last_seen'], 'rmm' => (string) $d['unmanaged']],
                (new \Sentinel\Inventory\InventoryRepository($this->db))->unmanaged($cid)),
        ];
    }

    /**
     * The risk score over the last six months and at the start of the period (1.62), for the executive summary. Today's
     * point is the report's own score, so the chart always ends where the rating does (also for archived clients).
     *
     * @param array{score:int, level:string, fail:int, warn:int} $rate DashboardData::rate() for this report (also calibrates estimates)
     * @return array{points:list<array{day:string, score:int, level:string, estimated:bool}>, from:?array{day:string, score:int, level:string, estimated:bool}, days:int}
     */
    private function scoreHistory(int $clientId, string $start, array $rate): array
    {
        $history = new ScoreHistory($this->db, $this->settings);
        return ['points' => $history->series($clientId, 182, $rate), 'from' => $history->on($clientId, $start, $rate), 'days' => 182];
    }

    /**
     * Findings grouped by issue, with the same rule as the findings list (FindingRepository::groupKey: same type and
     * CVE, or the same title; a report is one client), in the order of their first finding. Each group is its first
     * finding plus 'targets' (every target, in order) and 'items' (every finding); its severity is the worst of them.
     *
     * @param list<array<string,mixed>> $findings
     * @return list<array<string,mixed>>
     */
    public static function byIssue(array $findings): array
    {
        $groups = [];
        foreach ($findings as $f) {
            $cve = (string) ($f['cve_id'] ?? '');
            $key = (string) $f['finding_type'] . '|' . ($cve !== '' ? $cve : (string) $f['title']);
            if (!isset($groups[$key])) {
                $groups[$key] = $f + ['targets' => [], 'items' => []];
            }
            if ($f['severity'] === 'fail') {
                $groups[$key]['severity'] = 'fail';
            }
            $groups[$key]['targets'][] = (string) $f['target'];
            $groups[$key]['items'][] = $f;
        }
        return array_values($groups);
    }

    /**
     * Issues (byIssue()) in Fix first order (1.82), as FixFirst::top() orders them: by their best tier (FixFirst::tier
     * over the issue's findings; issues not on the list after all that are), then overdue first, then the higher EPSS
     * score, then the nearest due date (counting only the issue's findings on the list); otherwise the order they came
     * in. Each gets 'fix_tier' (0 = not on the list), 'fix_reason' ('' when not on the list) and 'fix_targets' (the
     * targets of its findings on the list).
     *
     * @param list<array<string,mixed>> $issues
     * @return list<array<string,mixed>>
     */
    public static function fixFirstOrder(array $issues): array
    {
        $now = gmdate('Y-m-d H:i:s');
        foreach ($issues as $i => &$g) {
            $tier = 0;
            $epss = 0.0;
            $overdue = false;
            $due = null;
            $targets = [];
            // Only the issue's findings on the list count, as in FixFirst::top() (which groups those alone).
            foreach ($g['items'] ?? [$g] as $f) {
                $t = \Sentinel\Findings\FixFirst::tier($f);
                if ($t === 0) {
                    continue;
                }
                $tier = $tier === 0 ? $t : min($tier, $t);
                $epss = max($epss, (float) ($f['epss'] ?? 0));
                $d = ($f['due_at'] ?? null) !== null ? (string) $f['due_at'] : null;
                $overdue = $overdue || ($d !== null && $d < $now);
                $due = $d !== null && ($due === null || $d < $due) ? $d : $due;
                $targets[] = (string) $f['target'];
            }
            $g['fix_tier'] = $tier;
            $g['fix_reason'] = \Sentinel\Findings\FixFirst::reason($tier, $epss);
            $g['fix_targets'] = $targets;
            $g['_sort'] = [$tier === 0 ? 9 : $tier, $overdue ? 0 : 1, -$epss, $due === null ? 1 : 0, (string) $due, $i];
        }
        unset($g);
        usort($issues, static fn (array $a, array $b): int => $a['_sort'] <=> $b['_sort']);
        return array_map(static function (array $g): array {
            unset($g['_sort']);
            return $g;
        }, $issues);
    }

    /** A short title for lists and file names. */
    public static function title(string $kind, string $clientName, string $start, string $end): string
    {
        return ($kind === 'executive' ? __('Executive summary') : __('Technical findings')) . ' – ' . $clientName . ' – ' . $start . ' to ' . $end;
    }

    /**
     * The client's current findings with guidance and vulnerability data, most important first.
     *
     * @return list<array<string,mixed>>
     */
    private function findings(int $clientId): array
    {
        $stmt = $this->db->prepare(
            "SELECT f.id, f.finding_key, f.finding_type, f.severity, f.title, f.detail, f.target, f.evidence, f.cve_id, f.status,
                    f.source, f.due_at, f.triage_note, f.triaged_at, f.resolved_reason, f.resolved_from, u.display_name AS triaged_by_name, f.reappeared, f.first_seen, f.last_seen, f.resolved_at,
                    (k.cve_id IS NOT NULL AND f.evidence NOT LIKE 'unverified|%') AS in_kev, k.required_action AS kev_action, k.due_date AS kev_due, ep.score AS epss, ep.percentile AS epss_percentile
             FROM findings f
             LEFT JOIN users u ON u.id = f.triaged_by
             LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id
             LEFT JOIN epss_scores ep ON ep.cve_id = f.cve_id
             WHERE f.client_id = :c
             ORDER BY f.severity = 'fail' DESC, (k.cve_id IS NOT NULL AND f.evidence NOT LIKE 'unverified|%') DESC, f.finding_type = 'port' DESC, f.target, f.id"
        );
        $stmt->execute(['c' => $clientId]);
        $rows = [];
        foreach ($stmt->fetchAll() as $f) {
            $g = Guidance::for($f, $f);
            $f['meaning'] = $g['meaning'];
            $f['fix'] = $g['fix'];
            $f['asset'] = self::assetOf((string) $f['target']);
            $f['confidence'] = $f['finding_type'] === 'vuln' ? (string) strtok((string) $f['evidence'], '|') : '';
            $rows[] = $f;
        }
        return $rows;
    }

    /** The host part of a target ("203.0.113.5:443 (www)" or "https://203.0.113.5:443" -> "203.0.113.5"). */
    public static function assetOf(string $target): string
    {
        $t = (string) preg_replace('#^[a-z]+://#i', '', $target);
        if (preg_match('/^\[([0-9a-f:]+)\]/i', $t, $m)) {
            return $m[1];
        }
        if (substr_count($t, ':') > 1 && preg_match('/^([0-9a-f:]+):(\d+)/i', $t, $m)) {
            return $m[1];
        }
        return (string) strtok($t, ': ');
    }

    /**
     * Open Fail/Warning counts at the end of each of the last 12 months (where recorded), plus today.
     *
     * @return list<array{label:string, fail:int, warn:int}>
     */
    private function trend(int $clientId, int $failNow, int $warnNow): array
    {
        $stmt = $this->db->prepare(
            "SELECT s.day, s.fail_open, s.warn_open FROM finding_stats s
             JOIN (SELECT MAX(day) AS day FROM finding_stats WHERE client_id = :c1 AND day >= UTC_DATE() - INTERVAL 12 MONTH
                   GROUP BY DATE_FORMAT(day, '%Y-%m')) last ON last.day = s.day
             WHERE s.client_id = :c2 AND DATE_FORMAT(s.day, '%Y-%m') < DATE_FORMAT(UTC_DATE(), '%Y-%m') ORDER BY s.day"
        );
        $stmt->execute(['c1' => $clientId, 'c2' => $clientId]);
        $points = [];
        foreach ($stmt->fetchAll() as $r) {
            $points[] = ['label' => (new DateTimeImmutable((string) $r['day'], new DateTimeZone('UTC')))->format('M Y'), 'fail' => (int) $r['fail_open'], 'warn' => (int) $r['warn_open']];
        }
        $points[] = ['label' => gmdate('j M'), 'fail' => $failNow, 'warn' => $warnNow];
        return $points;
    }

    /**
     * Branding frozen into the report.
     *
     * Untrusted: every text value (admin input); ReportTheme::brand() checks colors, cover and paper again before CSS.
     *
     * @return array{name:string, color:string, footer:string, logo:string, powered_by:bool, paper:string, accent:string, cover:string,
     *               address:string, phone:string, email:string, website:string, prepared_by:string, prepared_title:string, signoff:string, confidential:string, logo_has_name:bool, logo_bg:string}
     */
    public function brand(): array
    {
        $logo = '';
        $hash = $this->settings->get('brand_logo');
        if (preg_match('/^[a-f0-9]{64}$/', $hash)) {
            $file = $this->storageDir . '/logo-' . $hash . '.png';
            if (is_file($file) && hash_file('sha256', $file) === $hash) {
                $logo = 'data:image/png;base64,' . base64_encode((string) file_get_contents($file));
            }
        }
        return [
            'name' => $this->settings->get('brand_name') !== '' ? $this->settings->get('brand_name') : $this->settings->get('product_name'),
            'color' => preg_match('/^#[0-9a-f]{6}$/i', $this->settings->get('brand_color')) ? $this->settings->get('brand_color') : '#1f4e79',
            'footer' => $this->settings->get('brand_footer'),
            'logo' => $logo,
            'powered_by' => $this->settings->get('report_powered_by') === '1',
            'paper' => $this->settings->get('report_paper') === 'Letter' ? 'Letter' : 'A4',
            // Branding suite (1.59): checked again by ReportTheme::brand() before any of it reaches CSS.
            'accent' => preg_match('/^#[0-9a-f]{6}$/i', $this->settings->get('brand_accent')) ? $this->settings->get('brand_accent') : ReportTheme::DEFAULT_ACCENT,
            'cover' => $this->settings->get('report_cover') === 'white' ? 'white' : 'color',
            'address' => $this->settings->get('brand_address'),
            'phone' => $this->settings->get('brand_phone'),
            'email' => $this->settings->get('brand_email'),
            'website' => $this->settings->get('brand_website'),
            'prepared_by' => $this->settings->get('report_prepared_by'),
            'prepared_title' => $this->settings->get('report_prepared_title'),
            'signoff' => $this->settings->get('report_signoff'),
            'confidential' => $this->settings->get('report_confidential'),
            'logo_has_name' => $this->settings->get('brand_logo_has_name') === '1',
            'logo_bg' => in_array($this->settings->get('brand_logo_bg'), ['light', 'dark'], true) ? $this->settings->get('brand_logo_bg') : 'panel',
        ];
    }

    /**
     * A finding's evidence as a client-facing line, or '' (1.34). The stored evidence is an internal fingerprint used to
     * notice changes ("3389|ms-wbt-server", "spf_missing||"); only the parts a reader can use are shown: the product a
     * vulnerability was matched on, and a certificate's name and expiry. Everything else is already in the detail.
     */
    public static function readableEvidence(string $type, string $evidence): string
    {
        $p = explode('|', $evidence);
        if ($type === 'vuln' && isset($p[1]) && trim($p[1]) !== '') {
            $product = str_starts_with($p[1], 'cpe:') ? implode(' ', array_slice(explode(':', $p[1]), 3, 3)) : $p[1];
            return __('Matched on: {p}', ['p' => trim(str_replace('_', ' ', $product))]);
        }
        if ($type === 'pentest' && trim($p[1] ?? '') !== '') {
            return __('Evidence: {e}', ['e' => mb_substr(trim($p[1]), 0, 300)]);
        }
        if ($type === 'tls' && (trim($p[1] ?? '') !== '' || trim($p[2] ?? '') !== '')) {
            return trim(__('Certificate: {cn}', ['cn' => trim($p[1] ?? '') ?: '?']) . (trim($p[2] ?? '') !== '' ? ' · ' . __('valid until {d}', ['d' => substr(trim($p[2]), 0, 10)]) : ''));
        }
        return '';
    }
}
