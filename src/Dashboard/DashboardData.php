<?php

declare(strict_types=1);

namespace Sentinel\Dashboard;

use DateTimeImmutable;
use DateTimeZone;
use PDO;
use Sentinel\Core\Settings;
use Sentinel\Scanning\PortProfile;
use Sentinel\Scanning\ScanWindow;

/**
 * Numbers for the main dashboard and each client's overview.
 *
 * Risk score (0-100, higher is worse; 1.74), explained in Help. Open Fail and
 * Warning findings fall into four parts, each with a ceiling (rate(), PARTS):
 *   - internet exposure (source 'external'): up to 42;
 *   - known exploited inside the network (an internal finding whose CVE is on
 *     CISA's KEV list): up to 24;
 *   - risky configuration inside the network (protocols, Active Directory,
 *     antivirus, encryption, end-of-life systems, unmanaged computers): up to 17;
 *   - routine patching inside the network (missing updates and software CVEs
 *     not known to be exploited): up to 17.
 *   Each problem counts once per client, not once per computer: findings are
 *   grouped (the same CVE, or the same check, on several machines), and a group
 *   counts its worst finding (Fail 10 points, Warning 2, an external
 *   known-exploited Fail 20, an internal known-exploited one 20) times a small
 *   spread factor, 1 + 0.25 x log2(machines). A part's score is
 *   ceiling x (1 - e^(-points / scale)), and the score is the sum of the parts
 *   (the ceilings add up to 100). So routine patching alone never passes 17, and the score is
 *   high only with internet exposure or known-exploited problems. Accepted
 *   risks and false positives don't count.
 * Level: At risk at score 50+, with any external known-exploited Fail, or with
 *   internet exposure of 25+ (of 42, 1.74.1); Needs attention at 15+ or with
 *   any open Fail; Good otherwise.
 *
 * Ranking puts the level first (At risk before Needs attention before Good),
 * then the score.
 *
 * Certificates and TLS counts only include services that are still open.
 *
 * Security assumptions: read-only queries; every value placed in SQL is an
 * integer cast or a constant. Archived clients are left out. Every value returned is scan
 * data or admin input (untrusted) and is escaped by the views. Callers
 * pass a client ID only after the route has authorised the user. Every query
 * is limited to the client list given (1.41: the signed-in user's clients; null
 * means every client).
 */
final class DashboardData
{
    /** Uses the database and settings (for the kill switch and worker heartbeat). */
    /** @param list<int>|null $clientIds the clients to include (null: every client; 1.41) */
    public function __construct(private readonly PDO $db, private readonly Settings $settings, private readonly ?array $clientIds = null)
    {
    }

    /** The client-list condition for a client ID column (fixed names only), with a leading AND, or ''. */
    private function only(string $column): string
    {
        return \Sentinel\Auth\ClientAccess::sql($column, $this->clientIds);
    }

    /**
     * The four parts of the score (1.74): ceiling (the most the part can add) and scale (the points at which it reaches
     * 63% of its ceiling). Agreed with the owner: routine patching alone stays low ("Needs attention" at most, never
     * "At risk"); only internet exposure and known-exploited problems weigh heavily. 1.74.1: the ceilings add up to 100
     * (the 1.74.0 ones, 60/35/25/25, added up to 145, so moderate problems everywhere still read close to 100).
     */
    public const PARTS = [
        'external' => ['cap' => 42, 'scale' => 40],
        'exploited' => ['cap' => 24, 'scale' => 40],
        'config' => ['cap' => 17, 'scale' => 30],
        'patching' => ['cap' => 17, 'scale' => 40],
    ];

    /** Count-based estimate only (1.58 rule, used for days recorded without a score; see ScoreHistory): internal weight. */
    public const INTERNAL_WEIGHT = 0.4;
    /** Count-based estimate only: the curve's scale. */
    public const CURVE = 60;

    /** Count-based estimate points: 20 per known-exploited Fail, 10 per other Fail, 2 per Warning. */
    public static function points(int $kevFail, int $fail, int $warn): float
    {
        return 20 * $kevFail + 10 * max(0, $fail - $kevFail) + 2 * $warn;
    }

    /**
     * Count-based estimate (the 1.58 rule): external points in full, internal ones at INTERNAL_WEIGHT, on a curve that
     * approaches 100. Counts are [kevFail, fail, warn]; fail includes kevFail. Since 1.74 only ScoreHistory uses it, to
     * estimate days that have counts but no recorded score (calibrated to today's real score); the live score is rate().
     *
     * @param array{0:int,1:int,2:int} $external
     * @param array{0:int,1:int,2:int} $internal
     */
    public static function score(array $external, array $internal = [0, 0, 0]): int
    {
        $points = self::points(...$external) + self::INTERNAL_WEIGHT * self::points(...$internal);
        return (int) round(100 * (1 - exp(-$points / self::CURVE)));
    }

    /**
     * Internet exposure (of its 42) at which a client is At risk on its own (1.74.1, agreed with the owner): about four
     * serious internet-facing problems, such as Remote Desktop or Telnet open to the internet.
     */
    public const EXPOSURE_RISK = 25;

    /**
     * Level (1.58): risk at 50+, with an external known-exploited Fail, or (1.74.1) with internet exposure of
     * EXPOSURE_RISK or more; attention at 15+ or with any Fail; else good.
     */
    public static function level(int $score, int $externalKevFail, int $fail, int $exposure = 0): string
    {
        if ($score >= 50 || $externalKevFail > 0 || $exposure >= self::EXPOSURE_RISK) {
            return 'risk';
        }
        return $score >= 15 || $fail > 0 ? 'attention' : 'good';
    }

    /**
     * Which part of the score a finding belongs to (1.74, see class notes): 'external', 'exploited', 'config' or
     * 'patching'. Internal vulnerability and patch findings are routine patching unless their CVE is known exploited.
     *
     * Untrusted: the row is scan data; only compared with fixed strings.
     *
     * @param array<string,mixed> $f
     */
    public static function part(array $f): string
    {
        if ((string) ($f['source'] ?? 'external') === 'external') {
            return 'external';
        }
        if ((bool) ($f['in_kev'] ?? false)) {
            return 'exploited';
        }
        return in_array((string) ($f['finding_type'] ?? ''), ['vuln', 'patch'], true) ? 'patching' : 'config';
    }

    /**
     * The problem a finding is part of, for counting once per client (1.74): the same CVE (or the same check) on several
     * machines is one problem. External vulnerabilities group by the service they were found on (one exposed service
     * with twenty CVEs is one problem); other external findings by check, like those inside (1.74.1: a self-signed
     * certificate on four addresses is one problem, not four). Inside the network: installed software by
     * product (Chrome on six PCs is one problem, whatever versions they run), pen-test findings by check (their key is
     * pentest:<check>:<origin>:<target>), other findings with a CVE by CVE, and the rest by check: the code at the end
     * of the finding key. A key too long to store whole ends with "#<sha256>" and has lost its code, so those group by
     * title (the check's wording).
     *
     * @param array<string,mixed> $f
     */
    private static function problem(string $part, array $f): string
    {
        $type = (string) ($f['finding_type'] ?? '');
        $key = (string) ($f['finding_key'] ?? '');
        if ($part === 'external' && $type === 'vuln') {
            return 'v|' . (string) ($f['target'] ?? '');
        }
        if (preg_match('/#[0-9a-f]{64}$/', $key) === 1) {
            return 't|' . $type . '|' . (string) ($f['title'] ?? $key);
        }
        $seg = explode(':', $key, 4);
        if ($seg[0] === 'devvuln' && isset($seg[3])) {
            return 'p|' . mb_strtolower($seg[3]); // devvuln:<source>:<source id>:<product>
        }
        if ($seg[0] === 'pentest' && isset($seg[1])) {
            return 'k|pentest|' . $seg[1];
        }
        $cve = (string) ($f['cve_id'] ?? '');
        if ($cve !== '') {
            return 'c|' . $cve;
        }
        // "dev:ninjaone:123:av_missing" -> "av_missing"; "proto:agent:9:smb1" -> "smb1".
        return 'k|' . $type . '|' . substr($key, (int) strrpos($key, ':') + (str_contains($key, ':') ? 1 : 0));
    }

    /**
     * Score and level from one client's open findings (1.74 rule, see class notes). The dashboard, client pages, reports
     * and the API's client summary all use this, so they always agree. Each row needs severity, source and in_kev (truthy
     * when its CVE is known exploited), and for grouping finding_type, finding_key, target, cve_id and title (missing ones count
     * each finding on its own). Rows that are not Fail or Warning are skipped; the caller passes open findings only.
     *
     * Untrusted: the rows are scan data, but only compared with fixed strings, grouped and counted.
     *
     * @param iterable<array<string,mixed>> $open
     * @return array{score:int, level:string, fail:int, warn:int, external_kev_fail:int, parts:array<string,int>}
     */
    public static function rate(iterable $open): array
    {
        $fail = $warn = $externalKev = $rows = 0;
        $groups = []; // part => problem => ['points' => worst points, 'targets' => [target => true]]
        foreach ($open as $f) {
            $sev = (string) ($f['severity'] ?? '');
            if ($sev !== 'fail' && $sev !== 'warn') {
                continue;
            }
            $sev === 'fail' ? $fail++ : $warn++;
            $rows++;
            $part = self::part($f);
            $kev = (bool) ($f['in_kev'] ?? false);
            if ($part === 'external' && $kev && $sev === 'fail') {
                $externalKev++;
            }
            $points = $sev === 'warn' ? 2 : ($kev ? 20 : 10);
            $g = &$groups[$part][self::problem($part, $f)];
            $g ??= ['points' => 0, 'targets' => []];
            $g['points'] = max($g['points'], $points);
            // The machines (or services) with this problem; a finding without a target counts as its own.
            $target = (string) ($f['target'] ?? '');
            $g['targets'][$target !== '' ? $target : '#' . (string) ($f['finding_key'] ?? ('row' . $rows))] = true;
            unset($g);
        }
        $parts = [];
        foreach (self::PARTS as $part => $p) {
            $points = 0.0;
            foreach ($groups[$part] ?? [] as $g) {
                // Spread: more machines with the same problem add a little, not one problem each (4 machines: x1.5).
                $points += $g['points'] * (1 + 0.25 * log(count($g['targets']), 2));
            }
            $parts[$part] = (int) round($p['cap'] * (1 - exp(-$points / $p['scale'])));
        }
        // The sum of the parts as shown (so the Overview's parts always add up to the gauge), at most 100.
        $score = min(100, array_sum($parts));
        return ['score' => $score, 'level' => self::level($score, $externalKev, $fail, $parts['external']), 'fail' => $fail, 'warn' => $warn,
                'external_kev_fail' => $externalKev, 'parts' => $parts];
    }

    /**
     * Every active client with its counts, score and level, worst first.
     *
     * @return list<array{id:int, name:string, fail:int, warn:int, kev:int, score:int, level:string, parts:array<string,int>, paused:bool, last_scan:?string}>
     */
    public function clients(?int $onlyId = null): array
    {
        $sql = "SELECT c.id, c.name, c.scanning_paused,
                       COALESCE(SUM(f.status = 'open' AND f.severity = 'fail'), 0) AS fail,
                       COALESCE(SUM(f.status = 'open' AND f.severity = 'warn'), 0) AS warn,
                       COALESCE(SUM(f.status = 'open' AND f.severity = 'fail' AND k.cve_id IS NOT NULL), 0) AS kev,
                       GREATEST(COALESCE((SELECT MAX(j.finished_at) FROM scan_jobs j WHERE j.client_id = c.id AND j.finished_at IS NOT NULL AND j.job_type <> 'verify'), '1000-01-01'),
                                COALESCE((SELECT MAX(aj.finished_at) FROM agent_jobs aj WHERE aj.client_id = c.id AND aj.status IN ('done', 'partial')), '1000-01-01')) AS last_scan
                FROM clients c
                LEFT JOIN findings f ON f.client_id = c.id AND f.status = 'open'
                LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id
                WHERE c.is_archived = 0" . ($onlyId !== null ? ' AND c.id = ' . (int) $onlyId : '') . $this->only('c.id') . '
                GROUP BY c.id, c.name, c.scanning_paused';
        $rows = [];
        $clients = $this->db->query($sql)->fetchAll();
        // 1.74: the score groups findings (once per problem per client), so it needs the open findings, not only counts.
        // Read a few clients at a time and keep only their ratings, so memory stays small however many clients there are.
        $rates = [];
        foreach (array_chunk(array_map(static fn (array $r): int => (int) $r['id'], $clients), 25) as $chunk) {
            $open = [];
            $stmt = $this->db->query("SELECT f.client_id, f.severity, f.source, f.finding_type, f.finding_key, f.target, f.cve_id, f.title, (k.cve_id IS NOT NULL) AS in_kev
                                      FROM findings f LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id
                                      WHERE f.status = 'open' AND f.severity IN ('fail', 'warn') AND f.client_id IN (" . implode(',', $chunk) . ')'); // integers only
            foreach ($stmt as $f) {
                $open[(int) $f['client_id']][] = $f;
            }
            foreach ($chunk as $id) {
                $rates[$id] = self::rate($open[$id] ?? []);
            }
        }
        foreach ($clients as $r) {
            $fail = (int) $r['fail'];
            $warn = (int) $r['warn'];
            $kev = (int) $r['kev'];
            $rate = $rates[(int) $r['id']];
            $score = $rate['score'];
            $rows[] = ['id' => (int) $r['id'], 'name' => (string) $r['name'], 'fail' => $fail, 'warn' => $warn, 'kev' => $kev,
                       'score' => $score, 'level' => $rate['level'], 'parts' => $rate['parts'],
                       'paused' => (int) $r['scanning_paused'] === 1, 'last_scan' => str_starts_with((string) $r['last_scan'], '1000-01-01') ? null : $r['last_scan']];  // '1000-01-01': never scanned (the GREATEST above)
        }
        $rank = ['risk' => 2, 'attention' => 1, 'good' => 0];
        usort($rows, static fn (array $a, array $b): int => [$rank[$b['level']], $b['score'], $b['fail'], $b['warn'], $a['name']] <=> [$rank[$a['level']], $a['score'], $a['fail'], $a['warn'], $b['name']]);
        return $rows;
    }

    /**
     * Open Fail/Warning per day for the last $days days (recorded daily counts), ending with today's live counts.
     *
     * @return list<array{day:string, fail:int, warn:int}>
     */
    public function trend(int $days = 90, ?int $clientId = null, int $failNow = 0, int $warnNow = 0): array
    {
        $stmt = $this->db->prepare(
            'SELECT s.day, SUM(s.fail_open) AS fail, SUM(s.warn_open) AS warn FROM finding_stats s JOIN clients c ON c.id = s.client_id AND c.is_archived = 0
             WHERE s.day >= UTC_DATE() - INTERVAL ' . max(1, min(366, $days)) . ' DAY AND s.day < UTC_DATE()'
            . ($clientId !== null ? ' AND s.client_id = ' . (int) $clientId : '') . $this->only('s.client_id') . ' GROUP BY s.day ORDER BY s.day'
        );
        $stmt->execute();
        $out = [];
        foreach ($stmt->fetchAll() as $r) {
            $out[] = ['day' => (string) $r['day'], 'fail' => (int) $r['fail'], 'warn' => (int) $r['warn']];
        }
        $out[] = ['day' => gmdate('Y-m-d'), 'fail' => $failNow, 'warn' => $warnNow];
        return $out;
    }

    /**
     * Recent events: findings opened, reopened, resolved or triaged, and finished scans.
     *
     * @return list<array{at:string, kind:string, severity:?string, title:string, client:string, client_id:int, link:string}>
     */
    public function activity(int $limit = 12, ?int $clientId = null): array
    {
        $limit = max(1, min(50, $limit));
        $clientSql = ($clientId !== null ? ' AND c.id = ' . (int) $clientId : '') . $this->only('c.id');
        // For one client, look only at that client's findings (uses the client index) instead of walking all events.
        $eventScope = $clientId !== null ? ' AND e.finding_id IN (SELECT id FROM findings WHERE client_id = ' . (int) $clientId . ')' : '';
        $events = $this->db->query(
            "SELECT e.created_at AS at, e.event AS kind, f.severity, f.title, c.name AS client, c.id AS client_id, f.id AS ref
             FROM finding_events e JOIN findings f ON f.id = e.finding_id JOIN clients c ON c.id = f.client_id AND c.is_archived = 0
             WHERE e.event IN ('opened','reopened','resolved','triaged_accepted','triaged_false_positive','triaged_open'){$eventScope}{$clientSql}
             ORDER BY e.id DESC LIMIT {$limit}"
        )->fetchAll();
        $scans = $this->db->query(
            "SELECT j.finished_at AS at, CONCAT('scan_', j.status) AS kind, NULL AS severity, j.job_type AS title, c.name AS client, c.id AS client_id, j.id AS ref
             FROM scan_jobs j JOIN clients c ON c.id = j.client_id AND c.is_archived = 0
             WHERE j.finished_at IS NOT NULL{$clientSql} ORDER BY j.id DESC LIMIT {$limit}"
        )->fetchAll();
        $all = array_merge($events, $scans);
        usort($all, static fn (array $a, array $b): int => strcmp((string) $b['at'], (string) $a['at']));
        return array_map(static fn (array $r): array => [
            'at' => (string) $r['at'], 'kind' => (string) $r['kind'], 'severity' => $r['severity'], 'title' => (string) $r['title'],
            'client' => (string) $r['client'], 'client_id' => (int) $r['client_id'],
            'link' => str_starts_with((string) $r['kind'], 'scan_') ? '/clients/' . (int) $r['client_id'] . '/scans' : '/findings/' . (int) $r['ref'],
        ], array_slice($all, 0, $limit));
    }

    /**
     * Attack surface: hosts, open services and how many fall in each category.
     *
     * @return array{hosts:int, services:int, tls:int, web:int, categories:list<array{label:string, count:int, risk:bool}>}
     */
    public function surface(?int $clientId = null): array
    {
        $clientSql = ($clientId !== null ? ' AND a.client_id = ' . (int) $clientId : '') . $this->only('a.client_id');
        $join = ' JOIN clients c ON c.id = a.client_id AND c.is_archived = 0';
        $hosts = (int) $this->db->query("SELECT COUNT(*) FROM assets a{$join} WHERE 1=1{$clientSql}")->fetchColumn();
        $ports = $this->db->query("SELECT s.port FROM services s JOIN assets a ON a.id = s.asset_id{$join} WHERE s.is_open = 1{$clientSql}")->fetchAll(PDO::FETCH_COLUMN);
        $tls = (int) $this->db->query("SELECT COUNT(*) FROM tls_endpoints t JOIN assets a ON a.id = t.asset_id{$join}
            JOIN services s ON s.asset_id = t.asset_id AND s.port = t.port AND s.protocol = 'tcp' AND s.is_open = 1 WHERE 1=1{$clientSql}")->fetchColumn();
        $web = (int) $this->db->query("SELECT COUNT(*) FROM web_pages w JOIN assets a ON a.id = w.asset_id{$join} WHERE 1=1{$clientSql}")->fetchColumn();
        $groups = [
            'remote' => [__('Remote access'), [22, 23, 3389, 5900, 5985, 5986], true],
            'data' => [__('Databases'), [1433, 1521, 3306, 5432, 6379, 9200, 27017], true],
            'windows' => [__('Windows sharing'), [135, 139, 445], true],
            'web' => [__('Web'), [80, 443, 8000, 8080, 8081, 8443, 8888, 9000, 9443, 10000, 10443, 4433, 4443], false],
            'mail' => [__('Mail'), [25, 110, 143, 465, 587, 993, 995], false],
            'other' => [__('Other'), [], false],
        ];
        $counts = array_fill_keys(array_keys($groups), 0);
        foreach ($ports as $p) {
            $p = (int) $p;
            $hit = 'other';
            foreach ($groups as $k => [, $list]) {
                if (in_array($p, $list, true)) {
                    $hit = $k;
                    break;
                }
            }
            if ($hit === 'other' && isset(PortProfile::HIGH_RISK[$p])) {
                $hit = 'remote';
            }
            $counts[$hit]++;
        }
        $cats = [];
        foreach ($groups as $k => [$label, , $risk]) {
            $cats[] = ['label' => $label, 'count' => $counts[$k], 'risk' => $risk];
        }
        return ['hosts' => $hosts, 'services' => count($ports), 'tls' => $tls, 'web' => $web, 'categories' => $cats];
    }

    /**
     * The worst open findings (Fail first, known-exploited first).
     *
     * @return list<array<string,mixed>>
     */
    public function topExposures(int $limit = 6, ?int $clientId = null): array
    {
        return $this->db->query(
            "SELECT f.id, f.severity, f.title, f.target, c.name AS client, c.id AS client_id, (k.cve_id IS NOT NULL) AS kev
             FROM findings f JOIN clients c ON c.id = f.client_id AND c.is_archived = 0 LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id
             WHERE f.status = 'open'" . ($clientId !== null ? ' AND c.id = ' . (int) $clientId : '') . $this->only('c.id') . "
             ORDER BY f.severity = 'fail' DESC, (k.cve_id IS NOT NULL) DESC, f.finding_type = 'port' DESC, f.first_seen DESC
             LIMIT " . max(1, min(20, $limit))
        )->fetchAll();
    }

    /**
     * Certificates expired or expiring within $days days.
     *
     * @return list<array{endpoint:string, name:string, client:string, client_id:int, days:int}>
     */
    public function certificates(int $days = 30, ?int $clientId = null): array
    {
        $rows = $this->db->query(
            "SELECT a.ip, t.port, t.sni, t.subject_cn, t.not_after, c.name AS client, c.id AS client_id
             FROM tls_endpoints t JOIN assets a ON a.id = t.asset_id JOIN clients c ON c.id = a.client_id AND c.is_archived = 0
             JOIN services s ON s.asset_id = t.asset_id AND s.port = t.port AND s.protocol = 'tcp' AND s.is_open = 1
             WHERE t.not_after IS NOT NULL AND t.not_after < UTC_TIMESTAMP() + INTERVAL " . max(1, min(365, $days)) . ' DAY'
            . ($clientId !== null ? ' AND c.id = ' . (int) $clientId : '') . $this->only('c.id') . ' ORDER BY t.not_after LIMIT 12'
        )->fetchAll();
        return array_map(static fn (array $r): array => [
            'endpoint' => $r['ip'] . ':' . $r['port'], 'name' => (string) ($r['sni'] ?: $r['subject_cn'] ?: '?'), 'client' => (string) $r['client'],
            'client_id' => (int) $r['client_id'], 'days' => (int) floor((strtotime($r['not_after'] . ' UTC') - time()) / 86400),
        ], $rows);
    }

    /** How many certificates on open services expire within $days days (or already have): the full count, not limited. */
    public function certificateCount(int $days): int
    {
        return (int) $this->db->query(
            "SELECT COUNT(*) FROM tls_endpoints t JOIN assets a ON a.id = t.asset_id JOIN clients c ON c.id = a.client_id AND c.is_archived = 0
             JOIN services s ON s.asset_id = t.asset_id AND s.port = t.port AND s.protocol = 'tcp' AND s.is_open = 1
             WHERE t.not_after IS NOT NULL AND t.not_after < UTC_TIMESTAMP() + INTERVAL " . max(0, min(365, $days)) . ' DAY' . $this->only('c.id')
        )->fetchColumn();
    }

    /**
     * Operations status: kill switch, worker heartbeat, feeds, scans running or queued, next window opening.
     *
     * @return array<string,mixed>
     */
    public function ops(): array
    {
        $tick = $this->settings->fresh('worker_last_tick');
        $feeds = $this->db->query('SELECT name, last_success FROM feed_status')->fetchAll(PDO::FETCH_KEY_PAIR);
        $running = (int) $this->db->query("SELECT COUNT(*) FROM scan_jobs WHERE status = 'running'" . $this->only('client_id'))->fetchColumn();
        $queued = (int) $this->db->query("SELECT COUNT(*) FROM scan_jobs WHERE status = 'queued'" . $this->only('client_id'))->fetchColumn();
        $next = null;
        $openNow = 0;
        $paused = $this->settings->fresh('scanning_paused') === '1';
        // Demo clients are never scanned, so they have no scan window here.
        foreach ($this->db->query('SELECT id, name, timezone, scan_window_start, scan_window_end, scanning_paused FROM clients WHERE is_archived = 0 AND is_demo = 0' . $this->only('id'))->fetchAll() as $c) {
            $w = ScanWindow::nextChange($c);
            if ($w === null || (int) $c['scanning_paused'] === 1) {
                continue;
            }
            if ($w['open']) {
                $openNow++;
            } elseif ($next === null || $w['at'] < $next['at']) {
                $next = ['at' => $w['at'], 'client' => (string) $c['name']];
            }
        }
        $age = static fn (?string $t): ?int => $t === null || $t === '' ? null : time() - (int) strtotime($t . ' UTC');
        return [
            'paused' => $paused,
            'worker_age' => $age($tick),
            'feed_age' => ['kev' => $age($feeds['kev'] ?? null), 'nvd' => $age($feeds['nvd'] ?? null), 'epss' => $age($feeds['epss'] ?? null)],
            'running' => $running,
            'queued' => $queued,
            'windows_open' => $paused ? 0 : $openNow,
            'next_window' => $paused || $next === null ? null : ['client' => $next['client'], 'in' => max(0, $next['at']->getTimestamp() - time())],
        ];
    }

    /**
     * One client's window state for its overview.
     *
     * @param array<string,mixed> $client
     * @return array{open:bool, in:int}|null
     */
    public static function window(array $client): ?array
    {
        $w = ScanWindow::nextChange($client);
        return $w === null ? null : ['open' => $w['open'], 'in' => max(0, $w['at']->getTimestamp() - (new DateTimeImmutable('now', new DateTimeZone('UTC')))->getTimestamp())];
    }
}
