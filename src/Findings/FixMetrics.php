<?php

declare(strict_types=1);

namespace Sentinel\Findings;

use PDO;
use Sentinel\Auth\ClientAccess;

/**
 * Time-to-fix metrics (1.85): how fast problems get fixed, per client and grade, per technician, and how the number of
 * overdue findings moved over the period.
 *
 * A "fix" is an open finding resolved because Sentinel's own checks no longer see it (resolved_reason '', and it was
 * open, not accepted or a false positive, when it went: resolved_from), inside the period: not one closed because its
 * device left the RMM, was marked not-in-RMM by design or the client was unlinked (those are not fixes). Days to fix run from when the finding was opened (or last reopened: opened_at, falling back to
 * first_seen) to when it was resolved. "On time" means resolved on or before its due date (no due date counts as on
 * time). A technician's fixes are the ones assigned to them when fixed.
 *
 * The overdue trend is rebuilt from the findings' own dates (opened, due, resolved, decided), one point a week, so it
 * is an estimate: a finding decided and reopened inside the period counts by its latest decision only. The page says so.
 *
 * Untrusted input: the period (whitelisted: PERIODS). Client IDs come from ClientAccess and reach SQL only as integers.
 *
 * Security assumptions: every query is limited to the caller's clients (ClientAccess::sql) and to clients not archived
 * or demo. Per-technician numbers are only computed for callers with the metrics.team permission (the controller checks).
 */
final class FixMetrics
{
    /** Periods offered, in days. */
    public const PERIODS = [30, 90, 180, 365];

    /** Works on the given connection. */
    public function __construct(private readonly PDO $db)
    {
    }

    /**
     * Per client and grade: fixes, average and median days, % on time; plus open and overdue now. Clients with nothing
     * to show are left out. Sorted by client name.
     *
     * @param list<int>|null $clientIds
     * @return list<array{client_id:int, client_name:string, fail:array{n:int, avg:?float, median:?float, on_time:?int}, warn:array{n:int, avg:?float, median:?float, on_time:?int}, all:array{n:int, avg:?float, median:?float, on_time:?int}, open:int, overdue:int}>
     */
    public function perClient(?array $clientIds, int $days): array
    {
        $out = [];
        foreach ($this->fixes($clientIds, $days) as $f) {
            $cid = (int) $f['client_id'];
            $out[$cid] ??= ['client_id' => $cid, 'client_name' => (string) $f['client_name'], 'fail' => [], 'warn' => [], 'open' => 0, 'overdue' => 0];
            $out[$cid][$f['severity'] === 'fail' ? 'fail' : 'warn'][] = $f;
        }
        $open = $this->db->query("SELECT f.client_id, c.name AS client_name, COUNT(*) AS open_n, SUM(f.due_at IS NOT NULL AND f.due_at < UTC_TIMESTAMP()) AS overdue
            FROM findings f JOIN clients c ON c.id = f.client_id
            WHERE f.status = 'open' AND " . $this->clientWhere($clientIds) . ' GROUP BY f.client_id, c.name')->fetchAll();
        foreach ($open as $o) {
            $cid = (int) $o['client_id'];
            $out[$cid] ??= ['client_id' => $cid, 'client_name' => (string) $o['client_name'], 'fail' => [], 'warn' => [], 'open' => 0, 'overdue' => 0];
            $out[$cid]['open'] = (int) $o['open_n'];
            $out[$cid]['overdue'] = (int) $o['overdue'];
        }
        foreach ($out as &$row) {
            $row['all'] = self::summary(array_merge($row['fail'], $row['warn'])); // both grades together (on time)
            $row['fail'] = self::summary($row['fail']);
            $row['warn'] = self::summary($row['warn']);
        }
        unset($row);
        usort($out, static fn (array $a, array $b): int => strcasecmp($a['client_name'], $b['client_name']));
        return array_values($out);
    }

    /**
     * All of the caller's clients together: fixes, average and median days, % on time, and open and overdue now.
     *
     * @param list<int>|null $clientIds
     * @return array{n:int, avg:?float, median:?float, on_time:?int, open:int, overdue:int}
     */
    public function totals(?array $clientIds, int $days): array
    {
        $now = $this->db->query("SELECT COUNT(*) AS open_n, SUM(f.due_at IS NOT NULL AND f.due_at < UTC_TIMESTAMP()) AS overdue FROM findings f JOIN clients c ON c.id = f.client_id
            WHERE f.status = 'open' AND " . $this->clientWhere($clientIds))->fetch() ?: [];
        return self::summary($this->fixes($clientIds, $days)) + ['open' => (int) ($now['open_n'] ?? 0), 'overdue' => (int) ($now['overdue'] ?? 0)];
    }

    /**
     * Per technician (owner when fixed): fixes, median days, % on time, and what they own now (open, overdue). Only the
     * caller's clients count. People with nothing in either are left out.
     *
     * @param list<int>|null $clientIds
     * @return list<array{user_id:int, name:string, n:int, median:?float, on_time:?int, open:int, overdue:int}>
     */
    public function perTechnician(?array $clientIds, int $days): array
    {
        $by = [];
        foreach ($this->fixes($clientIds, $days) as $f) {
            if ($f['assigned_to'] !== null) {
                $by[(int) $f['assigned_to']][] = $f;
            }
        }
        $open = $this->db->query("SELECT f.assigned_to, COUNT(*) AS open_n, SUM(f.due_at IS NOT NULL AND f.due_at < UTC_TIMESTAMP()) AS overdue
            FROM findings f JOIN clients c ON c.id = f.client_id
            WHERE f.status = 'open' AND f.assigned_to IS NOT NULL AND " . $this->clientWhere($clientIds) . ' GROUP BY f.assigned_to')->fetchAll(PDO::FETCH_UNIQUE);
        $ids = array_unique(array_merge(array_keys($by), array_map('intval', array_keys($open))));
        if ($ids === []) {
            return [];
        }
        $names = $this->db->query("SELECT id, COALESCE(NULLIF(display_name, ''), username) FROM users WHERE id IN (" . implode(',', array_map('intval', $ids)) . ')')->fetchAll(PDO::FETCH_KEY_PAIR);
        $out = [];
        foreach ($ids as $uid) {
            $s = self::summary($by[$uid] ?? []);
            $out[] = ['user_id' => (int) $uid, 'name' => (string) ($names[$uid] ?? '?'), 'n' => $s['n'], 'median' => $s['median'], 'on_time' => $s['on_time'],
                'open' => (int) ($open[$uid]['open_n'] ?? 0), 'overdue' => (int) ($open[$uid]['overdue'] ?? 0)];
        }
        usort($out, static fn (array $a, array $b): int => [$b['n'], $a['name']] <=> [$a['n'], $b['name']]);
        return $out;
    }

    /**
     * Overdue findings at the end of each week of the period (an estimate from the findings' dates), oldest first.
     *
     * @param list<int>|null $clientIds
     * @return list<array{day:string, overdue:int}>
     */
    public function overdueTrend(?array $clientIds, int $days): array
    {
        $weeks = max(2, min(53, (int) ceil($days / 7)));
        $stmt = $this->db->prepare("SELECT COUNT(*) FROM findings f JOIN clients c ON c.id = f.client_id
            WHERE " . $this->clientWhere($clientIds) . "
              AND COALESCE(f.opened_at, f.first_seen) <= :t1 AND f.due_at IS NOT NULL AND f.due_at < :t2
              AND NOT (f.status = 'resolved' AND f.resolved_at IS NOT NULL AND f.resolved_at <= :t4)
              AND NOT (f.status IN ('accepted', 'false_positive') AND f.triaged_at IS NOT NULL AND f.triaged_at <= :t5)");
        $out = [];
        for ($i = $weeks - 1; $i >= 0; $i--) {
            // The newest point is now (as "Overdue now"); earlier ones the end of that day.
            $t = $i === 0 ? gmdate('Y-m-d H:i:s') : gmdate('Y-m-d 23:59:59', time() - $i * 7 * 86400);
            $stmt->execute(['t1' => $t, 't2' => $t, 't4' => $t, 't5' => $t]);
            $out[] = ['day' => substr($t, 0, 10), 'overdue' => (int) $stmt->fetchColumn()];
        }
        return $out;
    }

    /**
     * The fixes in the period: client, grade, owner, days to fix and whether on time.
     *
     * @param list<int>|null $clientIds
     * @return list<array<string,mixed>>
     */
    private function fixes(?array $clientIds, int $days): array
    {
        $days = in_array($days, self::PERIODS, true) ? $days : 90;
        return $this->db->query("SELECT f.client_id, c.name AS client_name, f.severity, f.assigned_to,
                TIMESTAMPDIFF(MINUTE, COALESCE(f.opened_at, f.first_seen), f.resolved_at) / 1440 AS days,
                (f.due_at IS NULL OR f.resolved_at <= f.due_at) AS on_time
            FROM findings f JOIN clients c ON c.id = f.client_id
            WHERE f.status = 'resolved' AND f.resolved_reason = '' AND COALESCE(f.resolved_from, 'open') = 'open' AND f.resolved_at >= UTC_TIMESTAMP() - INTERVAL {$days} DAY
              AND " . $this->clientWhere($clientIds))->fetchAll();
    }

    /** Clients not archived or demo, limited to the caller's (alias c and f). */
    private function clientWhere(?array $clientIds): string
    {
        return 'c.is_archived = 0 AND c.is_demo = 0' . ClientAccess::sql('f.client_id', $clientIds);
    }

    /**
     * Count, average and median days (one decimal) and % on time of some fixes (null values when there are none).
     *
     * @param list<array<string,mixed>> $fixes
     * @return array{n:int, avg:?float, median:?float, on_time:?int}
     */
    public static function summary(array $fixes): array
    {
        $n = count($fixes);
        if ($n === 0) {
            return ['n' => 0, 'avg' => null, 'median' => null, 'on_time' => null];
        }
        $d = array_map(static fn (array $f): float => max(0.0, (float) $f['days']), $fixes);
        sort($d);
        $median = $n % 2 === 1 ? $d[intdiv($n, 2)] : ($d[$n / 2 - 1] + $d[$n / 2]) / 2;
        return ['n' => $n, 'avg' => round(array_sum($d) / $n, 1), 'median' => round($median, 1),
            'on_time' => (int) round(100 * count(array_filter($fixes, static fn (array $f): bool => (int) $f['on_time'] === 1)) / $n)];
    }
}
