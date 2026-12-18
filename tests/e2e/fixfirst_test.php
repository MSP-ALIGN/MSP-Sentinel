<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.82.0 "Fix first": the tiers (known exploited; internet Fail with a likely exploit; other
 * internet Fails; internal Fail with a likely exploit), their order (overdue first, then EPSS), grouping by issue,
 * owners and open tickets shown, client access, the dashboard and client Overview cards, the findings filter and the
 * reports. Findings, KEV entries and EPSS scores are inserted directly: nothing is scanned and no outside service is
 * contacted. Made-up names, documentation addresses (203.0.113.0/24, 192.0.2.0/24) and made-up CVE numbers only.
 */

use Sentinel\Core\App;
use Sentinel\Findings\FixFirst;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

/** Two clients with a known mix of findings (created once); returns [client, other client, finding IDs by letter]. */
$setup = static function (TestContext $ctx): array {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Fixfirst Example Co'")->fetchColumn();
    if ($cid === 0) {
        foreach (['Fixfirst Example Co', 'Fixfirst Other Example'] as $name) {
            $ctx->db->prepare("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES (:n, 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())")->execute(['n' => $name]);
        }
        $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Fixfirst Example Co'")->fetchColumn();
        $ctx->db->exec("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, required_action) VALUES
                        ('CVE-2098-1001', 'Example', 'Example', 'Example', '2026-11-01', '2026-11-22', 'Apply the vendor update.'),
                        ('CVE-2098-1009', 'Example', 'Example', 'Example', '2026-11-01', '2026-11-22', 'Apply the vendor update.')");
        $ctx->db->exec("REPLACE INTO epss_scores (cve_id, score, percentile, score_date) VALUES
                        ('CVE-2098-1002', 0.52000, 0.99000, '2026-12-01'), ('CVE-2098-1005', 0.31000, 0.98000, '2026-12-01'),
                        ('CVE-2098-1006', 0.01000, 0.50000, '2026-12-01'), ('CVE-2098-1010', 0.09999, 0.90000, '2026-12-01')");
    }
    $other = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Fixfirst Other Example'")->fetchColumn();
    $add = static function (int $c, string $key, string $sev, string $source, string $title, string $target, ?string $cve, int $dueDays = 14, string $status = 'open') use ($ctx): int {
        $id = (int) $ctx->db->query('SELECT id FROM findings WHERE finding_key = ' . $ctx->db->quote($key) . " AND client_id = {$c}")->fetchColumn();
        if ($id > 0) {
            return $id;
        }
        $ctx->db->prepare("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, cve_id, source, status, first_seen, last_seen, opened_at, due_at)
                           VALUES (:c, :k, 'vuln', :s, :t, 'Made-up test finding.', :tg, '', :cve, :src, :st, UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP() + INTERVAL :d DAY)")
            ->execute(['c' => $c, 'k' => $key, 's' => $sev, 't' => $title, 'tg' => $target, 'cve' => $cve, 'src' => $source, 'st' => $status, 'd' => $dueDays]);
        return (int) $ctx->db->lastInsertId();
    };
    $ids = [
        // A: a known-exploited Warning inside the network still comes first.
        'A' => $add($cid, 'ff:a', 'warn', 'ninjaone', 'Exploited library on a file server', '192.0.2.10', 'CVE-2098-1001'),
        'B' => $add($cid, 'ff:b', 'fail', 'external', 'VPN appliance flaw with a public exploit', '203.0.113.20:443', 'CVE-2098-1002'),
        // C and D are both tier 3; C is overdue so it comes first.
        'C' => $add($cid, 'ff:c', 'fail', 'external', 'Remote Desktop open to the internet', '203.0.113.30:3389', null, -2),
        'D' => $add($cid, 'ff:d', 'fail', 'external', 'Telnet open to the internet', '203.0.113.40:23', null),
        'H' => $add($cid, 'ff:h', 'fail', 'external', 'Telnet open to the internet', '203.0.113.41:23', null), // same issue as D
        'E' => $add($cid, 'ff:e', 'fail', 'ninjaone', 'Printer firmware flaw likely to be exploited', '192.0.2.50', 'CVE-2098-1005'),
        // Not on the list: an internal Fail with an unlikely exploit, a Warning outside, a resolved known-exploited one,
        // and an internal Fail just under the EPSS line.
        'F' => $add($cid, 'ff:f', 'fail', 'ninjaone', 'Old browser on a laptop', '192.0.2.60', 'CVE-2098-1006'),
        'G' => $add($cid, 'ff:g', 'warn', 'external', 'Weak TLS settings', '203.0.113.70:443', null),
        'I' => $add($cid, 'ff:i', 'fail', 'external', 'Fixed exploited thing', '203.0.113.90:80', 'CVE-2098-1009', 14, 'resolved'),
        'J' => $add($cid, 'ff:j', 'fail', 'ninjaone', 'Just under the line', '192.0.2.95', 'CVE-2098-1010'),
        // The other client: known exploited too (only users who see that client may see it).
        'X' => $add($other, 'ff:x', 'fail', 'external', 'Other client exploited flaw', '203.0.113.200:443', 'CVE-2098-1001'),
    ];
    return [$cid, $other, $ids];
};

return [
    'Fix first (1.82): tiers, order (overdue, then EPSS), grouping by issue; the SQL and PHP tiers agree' => function (TestContext $ctx) use ($setup): void {
        [$cid, , $ids] = $setup($ctx);
        $top = App::fixFirst()->top(null, $cid, 10);
        Assert::same(['Exploited library on a file server', 'VPN appliance flaw with a public exploit', 'Remote Desktop open to the internet',
            'Telnet open to the internet', 'Printer firmware flaw likely to be exploited'], array_column($top, 'title'), 'tier order, overdue first');
        Assert::same([1, 2, 3, 3, 4], array_column($top, 'tier'));
        Assert::same(2, $top[3]['targets'], 'the same issue on two targets is one item');
        Assert::same(5, App::fixFirst()->count(null, $cid));
        Assert::true($top[2]['overdue'] && !$top[3]['overdue'], 'overdue flagged');
        Assert::same('Known to be exploited', $top[0]['reason']);
        Assert::same('Reachable from the internet, 52% likely to be exploited', $top[1]['reason']);
        Assert::same('Reachable from the internet', $top[2]['reason']);
        Assert::same('Inside the network, 31% likely to be exploited', $top[4]['reason']);
        Assert::same(5, count(App::fixFirst()->top(null, $cid)), 'cards hold five');
        // The PHP tier (reports) matches the SQL tier for every finding.
        $rows = $ctx->db->query('SELECT f.*, ' . FixFirst::tierSql() . ' AS sql_tier, (k.cve_id IS NOT NULL) AS in_kev, ep.score AS epss FROM findings f
                                 LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id LEFT JOIN epss_scores ep ON ep.cve_id = f.cve_id
                                 WHERE f.id IN (' . implode(',', $ids) . ')')->fetchAll();
        foreach ($rows as $r) {
            Assert::same((int) $r['sql_tier'], FixFirst::tier($r), 'tier of ' . $r['finding_key']);
        }
        Assert::same(['J' => 0, 'F' => 0, 'G' => 0, 'I' => 0], array_map(static fn (int $id): int => (int) $ctx->db->query('SELECT ' . FixFirst::tierSql() . " FROM findings f WHERE f.id = {$id}")->fetchColumn(),
            ['J' => $ids['J'], 'F' => $ids['F'], 'G' => $ids['G'], 'I' => $ids['I']]), 'not on the list');
    },
    'Fix first: work in progress stays in place with its owner and open ticket; decided findings drop out' => function (TestContext $ctx) use ($setup): void {
        [$cid, , $ids] = $setup($ctx);
        $adminId = (int) $ctx->db->query("SELECT id FROM users WHERE username = 'admin'")->fetchColumn();
        $ctx->db->exec("UPDATE findings SET assigned_to = {$adminId} WHERE id IN ({$ids['D']}, {$ids['H']})");
        $ctx->db->exec("INSERT INTO itflow_tickets (client_id, kind, finding_id, provider, itflow_ticket_id, reference, severity_at_open, state, created_at)
                        VALUES ({$cid}, 'finding', {$ids['C']}, 'itflow', 7701, 'TCK-7701', 'fail', 'open', UTC_TIMESTAMP())");
        $top = App::fixFirst()->top(null, $cid);
        Assert::same('TCK-7701', $top[2]['ticket'], 'open ticket shown');
        Assert::same('Telnet open to the internet', $top[3]['title'], 'still in its place while someone works on it');
        Assert::true($top[3]['owner'] !== '', 'owner shown');
        // A decision (accepted risk) takes it off the list.
        $ctx->db->exec("UPDATE findings SET status = 'accepted' WHERE id = {$ids['E']}");
        Assert::same(4, App::fixFirst()->count(null, $cid));
        $ctx->db->exec("UPDATE findings SET status = 'open' WHERE id = {$ids['E']}");
        // Archived clients are not on the list.
        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$cid}");
        Assert::same(0, App::fixFirst()->count(null, $cid));
        $ctx->db->exec("UPDATE clients SET is_archived = 0 WHERE id = {$cid}");
    },
    'Fix first: mixed tiers in one issue, member tickets, closed tickets, the card link and the EPSS wording' => function (TestContext $ctx) use ($setup): void {
        [$cid, , $ids] = $setup($ctx);
        // The same CVE as an internet Fail and an internal Warning: one issue, tier 2, counting only the target on the list.
        $ctx->db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, cve_id, source, status, first_seen, last_seen, opened_at, due_at)
                        SELECT client_id, 'ff:b2', finding_type, 'warn', title, detail, '192.0.2.21', '', cve_id, 'ninjaone', 'open', first_seen, last_seen, opened_at, due_at
                        FROM findings WHERE id = {$ids['B']} AND NOT EXISTS (SELECT 1 FROM findings WHERE finding_key = 'ff:b2')");
        $top = App::fixFirst()->top(null, $cid);
        Assert::same([2, 1], [$top[1]['tier'], $top[1]['targets']], 'only the target on the list counts');
        // The card's link for a multi-target issue lists exactly its targets on the list.
        $telnet = $top[3];
        Assert::same(2, $telnet['targets']);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $group = $admin->get('/findings?group=' . $telnet['group_key'] . '&status=open&fix=first')->body;
        Assert::same(2, substr_count($group, '203.0.113.4'), 'both Telnet targets, nothing else');
        // A member row (the same issue riding on another finding's ticket) shows that ticket; a ticket closed in ITFlow
        // and waiting for Sentinel's recheck does not count as work in progress.
        $ctx->db->exec("INSERT INTO itflow_tickets (client_id, kind, finding_id, provider, itflow_ticket_id, reference, severity_at_open, state, created_at)
                        VALUES ({$cid}, 'member', {$ids['H']}, 'itflow', 7702, 'TCK-7702', 'fail', 'open', UTC_TIMESTAMP())");
        Assert::same('TCK-7702', App::fixFirst()->top(null, $cid)[3]['ticket'], 'member ticket');
        $ctx->db->exec("UPDATE itflow_tickets SET state = 'awaiting_check' WHERE itflow_ticket_id = 7702");
        Assert::same('', App::fixFirst()->top(null, $cid)[3]['ticket'], 'closed in ITFlow: not shown as open');
        $ctx->db->exec("UPDATE itflow_tickets SET state = 'open' WHERE itflow_ticket_id = 7702");
        // EPSS wording stays between 1% and 99%.
        Assert::same('Reachable from the internet, 99% likely to be exploited', FixFirst::reason(2, 0.998));
        Assert::same('Inside the network, 1% likely to be exploited', FixFirst::reason(4, 0.001));
    },
    'Fix first: dashboard and client Overview cards; a user limited to some clients never sees the others' => function (TestContext $ctx) use ($setup): void {
        [$cid, $other] = $setup($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $dash = $admin->get('/')->body;
        Assert::contains('data-testid="fix-first"', $dash);
        Assert::contains('Known to be exploited', $dash);
        Assert::notContains('Top exposures', $dash, 'replaced');
        Assert::contains('/findings?fix=first', $dash, 'See all');
        Assert::contains('data-testid="fix-first"', $admin->get('/dashboard/live')->body, 'also in the 60-second refresh');
        $ov = $admin->get('/clients/' . $cid)->body;
        Assert::contains('data-testid="fix-first"', $ov);
        Assert::contains('Ticket TCK-7701', $ov);
        Assert::contains('on 2 targets', $ov);
        Assert::contains('/findings?fix=first&amp;client=' . $cid, $ov, 'See all for this client');
        Assert::notContains('Other client exploited flaw', $ov, 'only this client');

        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'fftech'")->fetchColumn() === 0) {
            $uid = $ctx->createUser('fftech', 'technician', 'Fftech-Pass-0001!');
            App::users()->setClients($uid, [$cid]);
        }
        $tech = $ctx->login('fftech', 'Fftech-Pass-0001!');
        $tdash = $tech->get('/')->body;
        Assert::contains('Exploited library on a file server', $tdash);
        Assert::notContains('Other client exploited flaw', $tdash, 'other clients never shown');
        $tfind = $tech->get('/findings?fix=first')->body;
        Assert::notContains('Other client exploited flaw', $tfind);
        // The quick link's count is this user's clients only (the other client is counted for those who see it).
        $mine = App::fixFirst()->count([$cid]);
        Assert::true(App::fixFirst()->count(null) > $mine, 'the other client adds to the full count');
        Assert::true(preg_match('/Fix first <span class="badge text-bg-dark ms-1"[^>]*>' . $mine . '</', $tfind) === 1, 'count: own clients only');
        Assert::status(404, $tech->get('/clients/' . $other), 'the other client stays closed (and unnamed)');
    },
    'Fix first: findings filter (grouped and flat) lists only the list, in order, with why; other values are ignored' => function (TestContext $ctx) use ($setup): void {
        [$cid] = $setup($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $admin->get('/findings?fix=first&client=' . $cid)->body;
        $pos = array_map(static fn (string $t): int|false => strpos($page, $t), ['Exploited library on a file server', 'VPN appliance flaw', 'Remote Desktop open', 'Telnet open', 'Printer firmware flaw']);
        $sorted = $pos;
        sort($sorted);
        Assert::true(!in_array(false, $pos, true) && $pos === $sorted, 'all there, in Fix first order');
        foreach (['Old browser on a laptop', 'Weak TLS settings', 'Fixed exploited thing', 'Just under the line'] as $t) {
            Assert::notContains($t, $page, 'not on the list: ' . $t);
        }
        Assert::contains('Reachable from the internet, 52% likely to be exploited', $page, 'why');
        Assert::contains('aria-current="page"><i class="bi bi-lightning-charge', $page, 'the Fix first chip is active');
        Assert::contains('name="fix" value="first"', $page, 'kept by the filter form');
        $flat = $admin->get('/findings?fix=first&view=flat&client=' . $cid)->body;
        Assert::true(strpos($flat, 'Exploited library') < strpos($flat, 'Printer firmware flaw'), 'flat list in order too');
        Assert::contains('Inside the network, 31% likely to be exploited', $flat);
        // Anything else is ignored (the normal list).
        Assert::contains('Old browser on a laptop', $admin->get('/findings?fix=%27%20OR%201%3D1&client=' . $cid)->body, 'unknown value: normal list');
    },
    'Fix first: the executive report ranks top risks by it with why; the technical report lists Fix these first' => function (TestContext $ctx) use ($setup): void {
        [$cid] = $setup($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/reports', ['kind' => 'both', 'period' => '30']);
        $exec = (int) $ctx->db->query("SELECT MAX(id) FROM reports WHERE client_id = {$cid} AND kind = 'executive'")->fetchColumn();
        $tech = (int) $ctx->db->query("SELECT MAX(id) FROM reports WHERE client_id = {$cid} AND kind = 'technical'")->fetchColumn();
        $body = $admin->get('/reports/' . $exec . '/view')->body;
        Assert::contains('Top risks', $body);
        Assert::true(strpos($body, 'Exploited library on a file server') < strpos($body, 'VPN appliance flaw'), 'known exploited first');
        Assert::contains('Why first:', $body);
        Assert::contains('Known to be exploited', $body);
        Assert::true(substr_count($body, 'class="risk ') <= 5, 'at most 5 top risks');
        $tbody = $admin->get('/reports/' . $tech . '/view')->body;
        Assert::contains('Fix these first', $tbody);
        Assert::true(strpos($tbody, 'Fix these first') < strpos($tbody, 'Open findings'), 'before the full list');
        Assert::contains('on 2 targets', $tbody);
        // Reports made before 1.82 (no fix_first in the snapshot) still render.
        $snap = json_decode((string) $ctx->db->query("SELECT snapshot FROM reports WHERE id = {$tech}")->fetchColumn(), true);
        Assert::true(is_array($snap) && isset($snap['fix_first']), 'kept in the snapshot');
        unset($snap['fix_first']);
        $html = App::reportRenderer()->render($snap);
        Assert::notContains('Fix these first', $html, 'older snapshot: no section, no error');
        $esnap = json_decode((string) $ctx->db->query("SELECT snapshot FROM reports WHERE id = {$exec}")->fetchColumn(), true);
        foreach ($esnap['top'] as &$t) {
            unset($t['fix_reason'], $t['fix_tier'], $t['fix_targets']);
        }
        unset($t);
        Assert::notContains('Why first:', App::reportRenderer()->render($esnap), 'older executive snapshot renders without it');
    },
];
