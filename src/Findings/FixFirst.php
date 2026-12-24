<?php

declare(strict_types=1);

namespace Sentinel\Findings;

use PDO;
use Sentinel\Auth\ClientAccess;

/**
 * "Fix first" (1.82): the few open findings that matter most, in simple tiers anyone can explain.
 *
 *   1. Known to be exploited (the CVE is in CISA's KEV catalog), any grade, inside or outside.
 *   2. A Fail reachable from the internet (source 'external') whose CVE has an EPSS score of at least EPSS_HIGH.
 *   3. Any other Fail reachable from the internet.
 *   4. A Fail inside the network (agents, RMM data) whose CVE has an EPSS score of at least EPSS_HIGH.
 *
 * Everything else (Warnings, internal Fails without a likely exploit) is tier 0: not on the list. Within a tier,
 * overdue findings come first, then the higher EPSS score, then the nearest due date. Lists are grouped by issue (the
 * same rule as the findings list and tickets: FindingRepository::GROUP_KEY_SQL), so one CVE on 30 hosts is one item.
 * Findings someone is already working on stay in place, with their owner and open ticket shown.
 *
 * Untrusted input: none here. Titles, targets and names come from scans and outside systems and are returned as data;
 * views escape them. Client IDs come from ClientAccess (the signed-in user's clients) or the router, and only ever reach
 * SQL as integers or bound values.
 *
 * Security assumptions: every query is limited to the caller's clients (ClientAccess::sql) and to clients that are not
 * archived, exactly like the findings list, so this never shows a finding the user couldn't open.
 */
final class FixFirst
{
    /** An EPSS score (probability of exploitation in the next 30 days) at or above this counts as "likely exploited". */
    public const EPSS_HIGH = 0.10;
    /** Items in the dashboard and client overview cards, and in reports. */
    public const CARD_SIZE = 5;

    /**
     * The tier of one finding row in SQL (alias f), 0 = not on the list. Subqueries, not joins, so it can be used in any
     * findings query's WHERE and ORDER BY (FindingRepository's filters). The CVE values are table columns and EPSS_HIGH
     * is a constant, never input.
     */
    public static function tierSql(): string
    {
        $high = sprintf('%.5F', self::EPSS_HIGH);
        return "(CASE WHEN f.status <> 'open' THEN 0
            WHEN f.cve_id IS NOT NULL AND f.cve_id <> '' AND f.evidence NOT LIKE 'unverified|%' AND EXISTS (SELECT 1 FROM kev_catalog kx WHERE kx.cve_id = f.cve_id) THEN 1
            WHEN f.severity = 'fail' AND f.source = 'external' AND " . self::EPSS_SQL . " >= {$high} THEN 2
            WHEN f.severity = 'fail' AND f.source = 'external' THEN 3
            WHEN f.severity = 'fail' AND " . self::EPSS_SQL . " >= {$high} THEN 4
            ELSE 0 END)";
    }

    /** The EPSS score of a finding row in SQL (alias f), 0 without one. */
    public const EPSS_SQL = "COALESCE((SELECT ex.score FROM epss_scores ex WHERE ex.cve_id = f.cve_id), 0)";

    /** Works on the given connection. */
    public function __construct(private readonly PDO $db)
    {
    }

    /**
     * The same tier in PHP, for rows that already carry in_kev, epss, severity, source and status (reports).
     *
     * @param array<string,mixed> $f
     */
    public static function tier(array $f): int
    {
        if (($f['status'] ?? 'open') !== 'open') {
            return 0;
        }
        $epss = (float) ($f['epss'] ?? 0);
        $fail = ($f['severity'] ?? '') === 'fail';
        $external = ($f['source'] ?? 'external') === 'external';
        return match (true) {
            (int) ($f['in_kev'] ?? 0) === 1 => 1,
            $fail && $external && $epss >= self::EPSS_HIGH => 2,
            $fail && $external => 3,
            $fail && $epss >= self::EPSS_HIGH => 4,
            default => 0,
        };
    }

    /** Why a tier is on the list, in a few words ($epss 0-1, shown as a percentage for tiers 2 and 4). */
    public static function reason(int $tier, float $epss = 0.0): string
    {
        $pct = (string) max(1, min(99, (int) round($epss * 100))); // never "100%" or "0%"
        return match ($tier) {
            1 => __('Known to be exploited'),
            2 => __('Reachable from the internet, {p}% likely to be exploited', ['p' => $pct]),
            3 => __('Reachable from the internet'),
            4 => __('Inside the network, {p}% likely to be exploited', ['p' => $pct]),
            default => '',
        };
    }

    /**
     * The top issues to fix, grouped by issue per client, in Fix first order.
     *
     * @param list<int>|null $clientIds the user's clients (ClientAccess; null: every client)
     * @param int|null $clientId one client only (its Overview page)
     * @return list<array{group_key:string, client_id:int, client_name:string, title:string, finding_type:string, cve_id:string,
     *         tier:int, reason:string, epss:float, targets:int, target:string, finding_id:int, overdue:bool, due_at:?string,
     *         owner:string, owners:int, unassigned:int, ticket:string}>
     */
    public function top(?array $clientIds, ?int $clientId = null, int $limit = self::CARD_SIZE): array
    {
        [$where, $params] = $this->where($clientIds, $clientId);
        $key = FindingRepository::GROUP_KEY_SQL;
        $stmt = $this->db->prepare(
            "SELECT x.group_key, x.client_id, MIN(x.client_name) AS client_name, MIN(x.title) AS title, x.finding_type,
                    COALESCE(MIN(NULLIF(x.cve_id, '')), '') AS cve_id, MIN(x.tier) AS tier, MAX(x.epss) AS epss, COUNT(*) AS targets,
                    MIN(x.target) AS target, MIN(x.id) AS finding_id, MAX(x.overdue) AS overdue, MIN(x.due_at) AS due_at,
                    COUNT(DISTINCT x.assigned_to) AS owners, MAX(x.assigned_to) AS owner_id, SUM(x.assigned_to IS NULL) AS unassigned
             FROM (SELECT f.id, f.client_id, c.name AS client_name, f.title, f.finding_type, f.cve_id, f.target, f.due_at, f.assigned_to,
                          {$key} AS group_key, " . self::tierSql() . ' AS tier, ' . self::EPSS_SQL . " AS epss,
                          (f.due_at IS NOT NULL AND f.due_at < UTC_TIMESTAMP()) AS overdue
                   FROM findings f JOIN clients c ON c.id = f.client_id
                   WHERE {$where}) x
             WHERE x.tier > 0
             GROUP BY x.group_key, x.client_id, x.finding_type
             ORDER BY MIN(x.tier), MAX(x.overdue) DESC, MAX(x.epss) DESC, MIN(x.due_at) IS NULL, MIN(x.due_at), MIN(x.id)
             LIMIT :lim"
        );
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v);
        }
        $stmt->bindValue('lim', max(1, min(50, $limit)), PDO::PARAM_INT);
        $stmt->execute();
        $out = [];
        foreach ($stmt->fetchAll() as $r) {
            $out[] = [
                'group_key' => (string) $r['group_key'], 'client_id' => (int) $r['client_id'], 'client_name' => (string) $r['client_name'],
                'title' => (string) $r['title'], 'finding_type' => (string) $r['finding_type'], 'cve_id' => (string) $r['cve_id'],
                'tier' => (int) $r['tier'], 'reason' => self::reason((int) $r['tier'], (float) $r['epss']), 'epss' => (float) $r['epss'],
                'targets' => (int) $r['targets'], 'target' => (string) $r['target'], 'finding_id' => (int) $r['finding_id'],
                'overdue' => (int) $r['overdue'] === 1, 'due_at' => $r['due_at'] !== null ? (string) $r['due_at'] : null,
                // Someone is working on it: one owner's name, or the number of owners (the view says "2 owners"), and
                // whether some of the issue's targets have no owner yet.
                'owner' => (int) $r['owners'] === 1 ? $this->ownerName((int) $r['owner_id']) : '',
                'owners' => (int) $r['owners'],
                'unassigned' => (int) $r['unassigned'],
                'ticket' => $this->openTicket((int) $r['client_id'], (string) $r['group_key']),
            ];
        }
        return $out;
    }

    /**
     * How many issues are on the Fix first list (grouped as top()), for "See all (n)".
     *
     * @param list<int>|null $clientIds
     */
    public function count(?array $clientIds, ?int $clientId = null): int
    {
        [$where, $params] = $this->where($clientIds, $clientId);
        $stmt = $this->db->prepare('SELECT COUNT(DISTINCT ' . FindingRepository::GROUP_KEY_SQL . ") FROM findings f JOIN clients c ON c.id = f.client_id
                                    WHERE {$where} AND " . self::tierSql() . ' > 0');
        $stmt->execute($params);
        return (int) $stmt->fetchColumn();
    }

    /**
     * The shared WHERE: open findings of clients the user can see, not archived, optionally one client.
     *
     * @param list<int>|null $clientIds
     * @return array{0:string, 1:array<string,int>}
     */
    private function where(?array $clientIds, ?int $clientId): array
    {
        $where = "f.status = 'open' AND c.is_archived = 0" . ClientAccess::sql('f.client_id', $clientIds);
        $params = [];
        if ($clientId !== null) {
            $where .= ' AND f.client_id = :client';
            $params['client'] = $clientId;
        }
        return [$where, $params];
    }

    /** A user's display name (or username), '' when gone. */
    private function ownerName(int $userId): string
    {
        $stmt = $this->db->prepare("SELECT COALESCE(NULLIF(display_name, ''), username) FROM users WHERE id = :id");
        $stmt->execute(['id' => $userId]);
        return (string) ($stmt->fetchColumn() ?: '');
    }

    /**
     * The reference of an open ticket for one issue of one client ('' if none): looked up by the issue's group key,
     * not by a list of IDs, so a large group can never be cut short. A member row (the same issue on another target)
     * carries its leading ticket's reference. Only tickets open in ITFlow count ('open'): one closed there and waiting
     * for Sentinel's recheck is not work in progress.
     *
     * @param string $groupKey a group key from top()'s own query (40 hex characters), bound
     */
    private function openTicket(int $clientId, string $groupKey): string
    {
        $stmt = $this->db->prepare("SELECT CASE WHEN t.reference <> '' THEN t.reference ELSE CONCAT('#', t.itflow_ticket_id) END
                                    FROM itflow_tickets t JOIN findings f ON f.id = t.finding_id
                                    WHERE f.client_id = :c AND " . FindingRepository::GROUP_KEY_SQL . " = :k AND f.status = 'open'
                                      AND t.kind IN ('finding', 'member') AND t.state = 'open' AND t.itflow_ticket_id > 0
                                    ORDER BY t.kind = 'finding' DESC, t.id LIMIT 1");
        $stmt->execute(['c' => $clientId, 'k' => $groupKey]);
        $ref = $stmt->fetchColumn();
        return is_string($ref) ? $ref : '';
    }
}
