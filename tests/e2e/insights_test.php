<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.85.0 "coverage and metrics": scope suggestions from the RMM's public addresses (NinjaOne mock),
 * the Coverage page and client card, and the Metrics page (time to fix per client and per technician). Records are
 * inserted directly or come from the mock NinjaOne API; nothing is scanned and no outside service is contacted. Made-up
 * names and documentation addresses only.
 */

use Sentinel\Core\App;
use Sentinel\Discovery\DiscoveryService;
use Sentinel\Findings\FixMetrics;
use Sentinel\Inventory\InventorySync;
use Sentinel\Inventory\NinjaOneSource;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

$client = static function (TestContext $ctx, string $name): int {
    $id = (int) $ctx->db->query('SELECT id FROM clients WHERE name = ' . $ctx->db->quote($name))->fetchColumn();
    if ($id === 0) {
        $ctx->db->prepare("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES (:n, 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())")->execute(['n' => $name]);
        $id = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO sites (client_id, name, is_default, created_at, updated_at) VALUES ({$id}, 'Main', 1, UTC_TIMESTAMP(), UTC_TIMESTAMP())");
    }
    return $id;
};
$adminId = static fn (TestContext $ctx): int => (int) $ctx->db->query("SELECT id FROM users WHERE username = 'admin'")->fetchColumn();
$gapsOf = static function (int $cid): array {
    return array_column(App::coverage()->gaps(null, $cid)[0]['gaps'] ?? [], 'code');
};

return [
    'scope suggestions (1.85): SPF addresses parse strictly; NinjaOne public addresses become suggestions, private and in-scope ones never' => function (TestContext $ctx) use ($client, $adminId): void {
        Assert::same(['203.0.113.5', '2001:db8::5'], DiscoveryService::spfAddresses('v=spf1 ip4:203.0.113.5 +ip4:203.0.113.5/32 ip6:2001:db8::5/128 ip4:198.51.100.0/24 ip4:999.1.1.1 a mx include:x.example ~all'));
        Assert::same([], DiscoveryService::spfAddresses('v=spf1 -all'));
        $cid = $client($ctx, 'Insights Suggest Example');
        $ctx->db->exec("DELETE FROM source_links WHERE client_id = {$cid}");
        $ctx->db->exec("INSERT INTO source_links (client_id, source, org_id, org_name, linked_at) VALUES ({$cid}, 'ninjasuggest', '901', 'Harbour Example Ltd', UTC_TIMESTAMP())");
        $base = (string) (require $ctx->configPath)['testing']['ninjaone_base_url'];
        $sync = new InventorySync($ctx->db, App::inventory(), ['ninjasuggest' => new NinjaOneSource('app.ninjarmm.com', 'test-client', 'test-secret-value', $base, 50)], null, null, null);
        $r = $sync->syncClient($cid, 'ninjasuggest');
        Assert::same('ok', $r['status'], $r['message']);
        $rows = $ctx->db->query("SELECT value, source, detail FROM target_suggestions WHERE client_id = {$cid}")->fetchAll();
        Assert::same(['203.0.113.77'], array_column($rows, 'value'), 'the public address only (not the private one)');
        Assert::same('rmm', $rows[0]['source']);
        Assert::contains('2 computers in NinjaOne', $rows[0]['detail']);
        Assert::contains('203.0.113.77', $ctx->clientPages($ctx->login('admin', 'Admin-Pass-0001!'), $cid, 'discovery'), 'shown on Discovery');
        // Once it is in an authorization, it is no longer suggested; dismissed stays dismissed.
        $ctx->db->exec("DELETE FROM target_suggestions WHERE client_id = {$cid}");
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $admin->submit('/clients/' . $cid . '/authorisations/new', '/clients/' . $cid . '/authorisations', [
            'approved_by_name' => 'Jo Example', 'approved_by_role' => 'Owner', 'approved_on' => gmdate('Y-m-d'),
            'valid_from' => gmdate('Y-m-d', time() - 86400), 'valid_until' => gmdate('Y-m-d', time() + 86400 * 100),
            'document_ref' => '', 'notes' => '', 'scope' => '203.0.113.77', 'confirm' => '1']);
        $sync->syncClient($cid, 'ninjasuggest');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM target_suggestions WHERE client_id = {$cid}")->fetchColumn(), 'in scope: not suggested');
        $ctx->db->exec("UPDATE scan_authorisations SET revoked_at = UTC_TIMESTAMP() WHERE client_id = {$cid}");
        $sync->syncClient($cid, 'ninjasuggest');
        $ctx->db->exec("UPDATE target_suggestions SET status = 'dismissed' WHERE client_id = {$cid}");
        $sync->syncClient($cid, 'ninjasuggest');
        Assert::same('dismissed', (string) $ctx->db->query("SELECT status FROM target_suggestions WHERE client_id = {$cid}")->fetchColumn());
        // Demo clients get none.
        $ctx->db->exec("DELETE FROM target_suggestions WHERE client_id = {$cid}");
        $ctx->db->exec("UPDATE clients SET is_demo = 1 WHERE id = {$cid}");
        $sync->syncClient($cid, 'ninjasuggest');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM target_suggestions WHERE client_id = {$cid}")->fetchColumn());
        $ctx->db->exec("UPDATE clients SET is_demo = 0, is_archived = 1 WHERE id = {$cid}"); // out of the way of later tests
    },
    'coverage (1.85): authorization, scans, sites without agents, offline agents and computers the agents never found' => function (TestContext $ctx) use ($client, $adminId, $gapsOf): void {
        $a = $client($ctx, 'Insights Coverage Example');
        $uid = $adminId($ctx);
        Assert::true(in_array('no_auth', $gapsOf($a), true), 'no authorization');
        $ctx->db->exec("INSERT INTO scan_authorisations (client_id, approved_by_name, approved_by_role, approved_on, valid_from, valid_until, recorded_by, created_at)
                        VALUES ({$a}, 'Jo Example', 'Owner', UTC_DATE(), UTC_DATE() - INTERVAL 1 DAY, UTC_DATE() + INTERVAL 200 DAY, {$uid}, UTC_TIMESTAMP())");
        Assert::same(['stale_scan'], array_values(array_intersect($gapsOf($a), ['no_auth', 'stale_scan'])), 'authorized, never scanned');
        $ctx->db->exec("INSERT INTO scan_jobs (client_id, trigger_type, payload, job_type, status, created_at, started_at, finished_at) VALUES ({$a}, 'manual', '{}', 'ports', 'done', UTC_TIMESTAMP(), UTC_TIMESTAMP() - INTERVAL 3 DAY, UTC_TIMESTAMP() - INTERVAL 3 DAY)");
        Assert::true(!in_array('stale_scan', $gapsOf($a), true), 'scanned 3 days ago');
        // A failed scan is not a scan.
        $ctx->db->exec("UPDATE scan_jobs SET status = 'failed' WHERE client_id = {$a}");
        Assert::true(in_array('stale_scan', $gapsOf($a), true), 'only failed scans: still a gap');
        $ctx->db->exec("UPDATE scan_jobs SET status = 'done' WHERE client_id = {$a}");
        // A site authorized for internal scanning with no agent.
        $site = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$a} LIMIT 1")->fetchColumn();
        $ctx->db->exec("INSERT INTO internal_authorisations (client_id, site_id, approved_by_name, approved_by_role, approved_on, valid_from, valid_until, ranges, signed_payload, signature, recorded_by, created_at)
                        VALUES ({$a}, {$site}, 'Jo Example', 'Owner', UTC_DATE(), UTC_DATE() - INTERVAL 1 DAY, UTC_DATE() + INTERVAL 200 DAY, '10.60.0.0/24', '{}', 'x', {$uid}, UTC_TIMESTAMP())");
        Assert::true(in_array('site_no_agent', $gapsOf($a), true), 'site without an agent');
        // An agent that stopped checking in two days ago.
        $ctx->db->exec("INSERT INTO agents (client_id, site_id, name, token_prefix, token_hash, status, enrolled_at, last_seen_at)
                        VALUES ({$a}, {$site}, 'insights-agent', 'insg00000001', REPEAT('0', 64), 'active', UTC_TIMESTAMP(), UTC_TIMESTAMP() - INTERVAL 2 DAY)");
        $agent = (int) $ctx->db->lastInsertId();
        $g = $gapsOf($a);
        Assert::true(!in_array('site_no_agent', $g, true) && in_array('agent_offline', $g, true), 'agent installed but offline');
        $ctx->db->exec("UPDATE agents SET last_seen_at = UTC_TIMESTAMP() WHERE id = {$agent}");
        Assert::true(!in_array('agent_offline', $gapsOf($a), true), 'back online');
        // A computer the RMM reports inside the site's range that the agent's scans never found; then found (merged).
        $ctx->db->exec("INSERT INTO devices (client_id, source, source_id, name, device_class, ip_addresses, first_seen, last_seen)
                        VALUES ({$a}, 'ninjaone', 'ins-1', 'INS-PC-1', 'workstation', '10.60.0.21', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $pc = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO devices (client_id, source, source_id, name, device_class, ip_addresses, first_seen, last_seen)
                        VALUES ({$a}, 'ninjaone', 'ins-2', 'INS-PC-2', 'workstation', '172.31.9.9', UTC_TIMESTAMP(), UTC_TIMESTAMP())"); // outside every site range
        Assert::true(in_array('unscanned_devices', $gapsOf($a), true), 'a computer the agents never found');
        Assert::contains('1 computer in the RMM', implode(' ', array_column(App::coverage()->gaps(null, $a)[0]['gaps'], 'text')));
        $ctx->db->exec("INSERT INTO devices (client_id, site_id, source, source_id, name, device_class, ip_addresses, merged_into, first_seen, last_seen)
                        VALUES ({$a}, {$site}, 'agent', 'ins-agent-1', 'INS-PC-1', 'workstation', '10.60.0.21', {$pc}, UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        Assert::true(!in_array('unscanned_devices', $gapsOf($a), true), 'found by the agent');

        // The page, the client card, and a user limited to another client.
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $ctx->db->exec("DELETE FROM scan_jobs WHERE client_id = {$a}");
        Assert::contains('Insights Coverage Example', $admin->get('/coverage')->body);
        Assert::contains('data-testid="client-coverage"', $admin->get('/clients/' . $a)->body);
        $b = $client($ctx, 'Insights Other Example');
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'insviewer'")->fetchColumn() === 0) {
            $u = $ctx->createUser('insviewer', 'viewer', 'Insviewer-Pass-0001!');
            App::users()->setClients($u, [$b]);
        }
        $v = $ctx->login('insviewer', 'Insviewer-Pass-0001!');
        $page = $v->get('/coverage')->body;
        Assert::contains('Insights Other Example', $page, 'their client');
        Assert::notContains('Insights Coverage Example', $page, 'never another client');
        Assert::notContains('Insights Coverage Example', $v->get('/metrics')->body);
    },
    'metrics (1.85): time to fix per client and grade, on time, overdue now and trend; per technician only with the permission' => function (TestContext $ctx) use ($client, $adminId): void {
        $c = $client($ctx, 'Insights Metrics Example');
        $uid = $adminId($ctx);
        $ctx->db->exec("DELETE FROM findings WHERE client_id = {$c}");
        $add = static function (string $key, string $sev, int $openedDaysAgo, ?int $resolvedDaysAgo, ?int $dueDaysAgo, string $reason = '', ?int $owner = null) use ($ctx, $c): void {
            $ctx->db->prepare("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, status, first_seen, last_seen, opened_at, resolved_at, due_at, resolved_reason, assigned_to)
                               VALUES (:c, :k, 'port', :s, 'Metrics test finding', 'Made-up.', '203.0.113.240:1', '', :st, UTC_TIMESTAMP() - INTERVAL :o DAY, UTC_TIMESTAMP(), UTC_TIMESTAMP() - INTERVAL :o2 DAY,
                                       IF(:r IS NULL, NULL, UTC_TIMESTAMP() - INTERVAL :r2 DAY), IF(:d IS NULL, NULL, UTC_TIMESTAMP() - INTERVAL :d2 DAY), :why, :u)")
                ->execute(['c' => $c, 'k' => $key, 's' => $sev, 'st' => $resolvedDaysAgo === null ? 'open' : 'resolved', 'o' => $openedDaysAgo, 'o2' => $openedDaysAgo,
                    'r' => $resolvedDaysAgo, 'r2' => $resolvedDaysAgo ?? 0, 'd' => $dueDaysAgo, 'd2' => $dueDaysAgo ?? 0, 'why' => $reason, 'u' => $owner]);
        };
        // Fails fixed in 2, 4 and 10 days (the last one late); a Warning fixed in 6; one closed because its device left (not a fix);
        // one fixed 200 days ago (outside 90 days); one open and overdue.
        $add('m:1', 'fail', 12, 10, 5, '', $uid);
        $add('m:2', 'fail', 20, 16, 1, '', $uid);
        $add('m:3', 'fail', 30, 20, 25, '', null);
        $add('m:4', 'warn', 40, 34, null, '', null);
        $add('m:5', 'fail', 15, 5, 1, 'gone', null);
        $add('m:6', 'fail', 260, 200, 250, '', null);
        $add('m:7', 'fail', 30, null, 10, '', $uid);
        // An accepted risk that went away later: not a fix.
        $add('m:8', 'fail', 50, 3, 40, '', null);
        $ctx->db->exec("UPDATE findings SET resolved_from = 'accepted' WHERE client_id = {$c} AND finding_key = 'm:8'");
        $m = App::fixMetrics();
        $row = array_values(array_filter($m->perClient(null, 90), static fn (array $r): bool => $r['client_id'] === $c))[0];
        Assert::same(3, $row['fail']['n'], 'three Fail fixes in 90 days (not the device that left, not the old one)');
        Assert::same(4.0, $row['fail']['median'], 'median of 2, 4 and 10 days');
        Assert::same(5.3, $row['fail']['avg']);
        Assert::same(67, $row['fail']['on_time'], 'two of three on time');
        Assert::same([1, 6.0], [$row['warn']['n'], $row['warn']['median']]);
        Assert::same([1, 1], [$row['open'], $row['overdue']]);
        Assert::same(4, array_values(array_filter($m->perClient(null, 365), static fn (array $r): bool => $r['client_id'] === $c))[0]['fail']['n'], 'a year includes the old fix');
        $trend = $m->overdueTrend([$c], 90);
        Assert::same(1, end($trend)['overdue'], 'overdue now');
        Assert::same(13, count($trend), 'one point a week (90 days: 13 weeks)');
        $team = array_values(array_filter($m->perTechnician([$c], 90), static fn (array $t): bool => $t['user_id'] === $uid))[0];
        Assert::same([2, 3.0, 100, 1, 1], [$team['n'], $team['median'], $team['on_time'], $team['open'], $team['overdue']]);

        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $admin->get('/metrics?days=90')->body;
        Assert::contains('data-testid="metrics-clients"', $page);
        Assert::contains('Insights Metrics Example', $page);
        Assert::contains('data-testid="metrics-team"', $page, 'admins see per technician');
        Assert::contains('aria-current="page">Last 90 days', $page);
        Assert::contains('aria-current="page">Last 90 days', $admin->get('/metrics?days=13')->body, 'other periods: 90');
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'instech'")->fetchColumn() === 0) {
            $ctx->createUser('instech', 'technician', 'Instech-Pass-0001!');
        }
        $tech = $ctx->login('instech', 'Instech-Pass-0001!');
        $tpage = $tech->get('/metrics')->body;
        Assert::contains('Insights Metrics Example', $tpage, 'technicians see per client');
        Assert::notContains('data-testid="metrics-team"', $tpage, 'but not per technician');
        Assert::true(FixMetrics::summary([])['median'] === null, 'no fixes: no numbers');
        // A user limited to another client sees none of this one's numbers, nor its overdue finding in the totals.
        $mpage = $ctx->login('insviewer', 'Insviewer-Pass-0001!')->get('/metrics')->body;
        Assert::notContains('Insights Metrics Example', $mpage);
        $other = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Insights Other Example'")->fetchColumn();
        Assert::same(0, $m->totals([$other], 90)['overdue'], 'their totals count their clients only');
        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$c}"); // out of the way of later tests
    },
];
