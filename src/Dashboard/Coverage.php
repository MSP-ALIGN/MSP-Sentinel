<?php

declare(strict_types=1);

namespace Sentinel\Dashboard;

use PDO;
use Sentinel\Auth\ClientAccess;

/**
 * Coverage gaps (1.85): where Sentinel is not watching a client as it should, so they can be closed before something is
 * missed. Per client (not archived, not demo):
 * - no_auth: no authorization to scan from the internet covers today;
 * - stale_scan: authorized, but no scan that finished (done or partial; failed and canceled ones don't count) in
 *   STALE_SCAN_DAYS days, or never;
 * - site_no_agent: a site with a current internal-scanning authorization but no active agent;
 * - agent_offline: an active agent not heard from in AGENT_OFFLINE_HOURS hours;
 * - unscanned_devices: computers the RMM reports inside the range of a site with an active agent that the agent's
 *   network scans never found (not merged with any agent-found device), so the inside isn't fully covered;
 * - no_rmm: an RMM is set up in Sentinel, but the client isn't linked to it.
 *
 * Untrusted input: none here. Client, site and agent names come from the database and are escaped by the views. Client
 * IDs come from ClientAccess (the user's clients) or the router, and reach SQL only as integers.
 *
 * Security assumptions: every query is limited to the caller's clients (ClientAccess::sql), so a user limited to some
 * clients never sees another client's gaps or counts.
 */
final class Coverage
{
    public const STALE_SCAN_DAYS = 14;
    public const AGENT_OFFLINE_HOURS = 24;

    /** @param bool $rmmConfigured whether an RMM source (NinjaOne) is set up, so "not linked" is a gap */
    public function __construct(private readonly PDO $db, private readonly bool $rmmConfigured)
    {
    }

    /**
     * Gaps per client, clients with gaps only, most gaps first.
     *
     * @param list<int>|null $clientIds the user's clients (null: every client)
     * @param int|null $clientId one client only (its Overview)
     * @return list<array{client_id:int, client_name:string, gaps:list<array{code:string, text:string, link:string}>}>
     */
    public function gaps(?array $clientIds, ?int $clientId = null): array
    {
        $where = 'c.is_archived = 0 AND c.is_demo = 0' . ClientAccess::sql('c.id', $clientIds) . ($clientId !== null ? ' AND c.id = ' . (int) $clientId : '');
        $clients = $this->db->query("SELECT c.id, c.name,
                (SELECT COUNT(*) FROM scan_authorisations a WHERE a.client_id = c.id AND a.revoked_at IS NULL AND a.valid_from <= UTC_DATE() AND a.valid_until >= UTC_DATE()) AS auth_now,
                (SELECT MAX(j.finished_at) FROM scan_jobs j WHERE j.client_id = c.id AND j.finished_at IS NOT NULL AND j.job_type <> 'verify' AND j.status IN ('done', 'partial')) AS last_scan,
                (SELECT COUNT(*) FROM source_links l WHERE l.client_id = c.id) AS rmm_links
            FROM clients c WHERE {$where} ORDER BY c.name")->fetchAll();
        $out = [];
        foreach ($clients as $c) {
            $id = (int) $c['id'];
            $g = [];
            if ((int) $c['auth_now'] === 0) {
                $g[] = ['code' => 'no_auth', 'text' => __('No authorization to scan from the internet covers today'), 'link' => '/clients/' . $id . '/authorisations'];
            } elseif ($c['last_scan'] === null || strtotime($c['last_scan'] . ' UTC') < time() - self::STALE_SCAN_DAYS * 86400) {
                $g[] = ['code' => 'stale_scan', 'text' => $c['last_scan'] === null ? __('Authorized but never scanned')
                    : __('No scan in {n} days (last: {date})', ['n' => (int) floor((time() - strtotime($c['last_scan'] . ' UTC')) / 86400), 'date' => substr((string) $c['last_scan'], 0, 10)]),
                    'link' => '/clients/' . $id . '/scans'];
            }
            foreach ($this->sitesWithoutAgent($id) as $site) {
                $g[] = ['code' => 'site_no_agent', 'text' => __('Site {site}: internal scanning is authorized but no agent is installed', ['site' => $site]), 'link' => '/clients/' . $id . '/agents'];
            }
            foreach ($this->offlineAgents($id) as $a) {
                $g[] = ['code' => 'agent_offline', 'text' => $a['last_seen_at'] === null ? __('Agent {name} ({site}) has never checked in', ['name' => $a['name'], 'site' => $a['site']])
                    : __('Agent {name} ({site}) not heard from since {date}', ['name' => $a['name'], 'site' => $a['site'], 'date' => substr((string) $a['last_seen_at'], 0, 16)]),
                    'link' => '/clients/' . $id . '/agents'];
            }
            $unscanned = $this->unscannedDevices($id);
            if ($unscanned > 0) {
                $g[] = ['code' => 'unscanned_devices', 'text' => __('{n} computer(s) in the RMM that the agents\' network scans have never found', ['n' => $unscanned]), 'link' => '/clients/' . $id . '/devices'];
            }
            if ($this->rmmConfigured && (int) $c['rmm_links'] === 0) {
                $g[] = ['code' => 'no_rmm', 'text' => __('Not linked to the RMM, so its computers aren\'t checked'), 'link' => '/clients/' . $id . '/devices'];
            }
            if ($g !== []) {
                $out[] = ['client_id' => $id, 'client_name' => (string) $c['name'], 'gaps' => $g];
            }
        }
        usort($out, static fn (array $a, array $b): int => [count($b['gaps']), $a['client_name']] <=> [count($a['gaps']), $b['client_name']]);
        return $out;
    }

    /**
     * Names of the client's sites with a current internal authorization and no active agent.
     *
     * @return list<string>
     */
    private function sitesWithoutAgent(int $clientId): array
    {
        $stmt = $this->db->prepare("SELECT s.name FROM sites s
            WHERE s.client_id = :c
              AND EXISTS (SELECT 1 FROM internal_authorisations ia WHERE ia.site_id = s.id AND ia.revoked_at IS NULL AND ia.valid_from <= UTC_DATE() AND ia.valid_until >= UTC_DATE())
              AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.site_id = s.id AND a.status = 'active')
            ORDER BY s.name");
        $stmt->execute(['c' => $clientId]);
        return array_map('strval', $stmt->fetchAll(PDO::FETCH_COLUMN));
    }

    /**
     * Active agents not heard from in AGENT_OFFLINE_HOURS hours.
     *
     * @return list<array{name:string, site:string, last_seen_at:?string}>
     */
    private function offlineAgents(int $clientId): array
    {
        $stmt = $this->db->prepare('SELECT a.name, s.name AS site, a.last_seen_at FROM agents a JOIN sites s ON s.id = a.site_id
            WHERE a.client_id = :c AND a.status = \'active\' AND (a.last_seen_at IS NULL OR a.last_seen_at < UTC_TIMESTAMP() - INTERVAL ' . self::AGENT_OFFLINE_HOURS . ' HOUR)
            ORDER BY a.name');
        $stmt->execute(['c' => $clientId]);
        return $stmt->fetchAll();
    }

    /**
     * Computers the RMM reports inside the internal range of a site that has an active agent (its current internal
     * authorization's ranges) that no agent-found device was ever merged into: the agent's network scans never found
     * them. RMM devices carry no site, so the site is found by address.
     */
    private function unscannedDevices(int $clientId): int
    {
        $ranges = [];
        $stmt = $this->db->prepare("SELECT ia.ranges FROM internal_authorisations ia
            WHERE ia.client_id = :c AND ia.revoked_at IS NULL AND ia.valid_from <= UTC_DATE() AND ia.valid_until >= UTC_DATE()
              AND EXISTS (SELECT 1 FROM agents a WHERE a.site_id = ia.site_id AND a.status = 'active')");
        $stmt->execute(['c' => $clientId]);
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $r) {
            foreach (preg_split('/[\s,]+/', (string) $r) ?: [] as $cidr) {
                if ($cidr !== '') {
                    $ranges[] = $cidr;
                }
            }
        }
        if ($ranges === []) {
            return 0;
        }
        $dev = $this->db->prepare("SELECT d.ip_addresses FROM devices d
            WHERE d.client_id = :c AND d.source <> 'agent' AND d.removed_at IS NULL AND d.device_class IN ('workstation', 'server')
              AND NOT EXISTS (SELECT 1 FROM devices m WHERE m.merged_into = d.id AND m.client_id = d.client_id AND m.source = 'agent' AND m.removed_at IS NULL)");
        $dev->execute(['c' => $clientId]);
        $n = 0;
        foreach ($dev->fetchAll(PDO::FETCH_COLUMN) as $ips) {
            foreach (array_filter(array_map('trim', explode(',', (string) $ips))) as $ip) {
                foreach ($ranges as $cidr) {
                    if (\Sentinel\Agent\InternalRanges::within($ip, $cidr)) {
                        $n++;
                        continue 3;
                    }
                }
            }
        }
        return $n;
    }
}
