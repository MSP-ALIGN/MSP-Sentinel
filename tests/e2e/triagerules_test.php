<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.83.0 "Faster triage": triage rules (decide one issue once for many clients) and the NinjaOne
 * patch quick check. Findings come from the findings engine over inserted open services (nothing is scanned) or are
 * inserted directly; the patch check talks to the mock NinjaOne API (tests/mocks/ninjaone_mock.php on 127.0.0.1).
 * Never contacts a real NinjaOne or scans a real host. Made-up names, documentation addresses and made-up CVEs only.
 */

use Sentinel\Core\App;
use Sentinel\Inventory\InventorySync;
use Sentinel\Inventory\NinjaOneSource;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

/** Three clients, each with Telnet (a Fail) open on one address through the engine; [ids by name, finding by client]. */
$setup = static function (TestContext $ctx): array {
    $ids = [];
    foreach (['Rules Alpha Example', 'Rules Beta Example', 'Rules Gamma Example'] as $i => $name) {
        $cid = (int) $ctx->db->query('SELECT id FROM clients WHERE name = ' . $ctx->db->quote($name))->fetchColumn();
        if ($cid === 0) {
            $ctx->db->prepare("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES (:n, 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())")->execute(['n' => $name]);
            $cid = (int) $ctx->db->lastInsertId();
            $ip = '203.0.113.' . (150 + $i);
            $ctx->db->prepare('INSERT INTO assets (client_id, ip, first_seen, last_seen) VALUES (:c, :ip, UTC_TIMESTAMP(), UTC_TIMESTAMP())')->execute(['c' => $cid, 'ip' => $ip]);
            $aid = (int) $ctx->db->lastInsertId();
            $ctx->db->prepare("INSERT INTO services (asset_id, port, protocol, service_name, product, version, is_open, first_seen, last_seen) VALUES (:a, 23, 'tcp', 'telnet', '', '', 1, UTC_TIMESTAMP(), UTC_TIMESTAMP())")->execute(['a' => $aid]);
            App::findingsEngine()->refreshClient($cid);
        }
        $ids[$name] = $cid;
    }
    $f = static fn (int $cid): array => $ctx->db->query("SELECT * FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'port:%:23'")->fetch() ?: [];
    return [$ids, $f];
};

return [
    'triage rules (1.83): only with the permission; a rule for this client decides its finding now, with history and audit' => function (TestContext $ctx) use ($setup): void {
        [$ids, $f] = $setup($ctx);
        $a = $ids['Rules Alpha Example'];
        $fa = $f($a);
        Assert::same('open', $fa['status']);
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'trtech'")->fetchColumn() === 0) {
            $ctx->createUser('trtech', 'technician', 'Trtech-Pass-0001!');
        }
        $tech = $ctx->login('trtech', 'Trtech-Pass-0001!');
        Assert::status(403, $tech->get('/findings/rules'), 'technicians: no rules page');
        Assert::notContains('data-testid="rule-form"', $tech->get('/findings/' . (int) $fa['id'])->body, 'no form without the permission');
        Assert::status(403, $tech->post('/findings/' . (int) $fa['id'] . '/rule', ['_csrf' => $tech->get('/')->csrf(), 'decision' => 'accepted', 'note' => 'x', 'scope' => 'this']));

        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $admin->get('/findings/' . (int) $fa['id'])->body;
        Assert::contains('data-testid="rule-form"', $page);
        Assert::contains('3 open findings of this issue across 3 clients you can see.', $page);
        Assert::status(400, $admin->post('/findings/' . (int) $fa['id'] . '/rule', ['decision' => 'accepted', 'note' => 'No CSRF', 'scope' => 'this']), 'CSRF checked');
        // Refused: no note, an unknown decision.
        $admin->submit('/findings/' . (int) $fa['id'], '/findings/' . (int) $fa['id'] . '/rule', ['decision' => 'accepted', 'note' => '', 'scope' => 'this']);
        $admin->submit('/findings/' . (int) $fa['id'], '/findings/' . (int) $fa['id'] . '/rule', ['decision' => 'resolved', 'note' => 'x', 'scope' => 'this']);
        Assert::same(0, (int) $ctx->db->query('SELECT COUNT(*) FROM triage_rules')->fetchColumn(), 'nothing made');

        $res = $admin->submit('/findings/' . (int) $fa['id'], '/findings/' . (int) $fa['id'] . '/rule', ['decision' => 'accepted', 'note' => 'Telnet is the lab console behind the client\'s firewall rule.', 'scope' => 'this']);
        Assert::redirect('/findings/' . (int) $fa['id'], $res);
        Assert::contains('1 finding decided now', $admin->get('/findings/' . (int) $fa['id'])->body);
        $fa = $f($a);
        Assert::same('accepted', $fa['status']);
        $rule = (int) $ctx->db->query('SELECT MAX(id) FROM triage_rules')->fetchColumn();
        Assert::same($rule, (int) $fa['triage_rule_id']);
        Assert::contains('Decided by triage rule #' . $rule, (string) $fa['triage_note']);
        Assert::contains('Triage rule #' . $rule, $admin->get('/findings/' . (int) $fa['id'])->body, 'the finding names its rule');
        Assert::same('open', $f($ids['Rules Beta Example'])['status'], 'other clients untouched');
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'triage_rule.created' AND target_id = {$rule}")->fetchColumn() === 1, 'audited');
        Assert::contains('data-testid="triage-rules"', $admin->get('/findings/rules')->body);
        Assert::contains('Triage rules', $admin->get('/findings')->body, 'linked from Findings');
    },
    'triage rules: new and returning findings are decided without alerts; grade and known-exploited guards; expiry reopens accepted risks' => function (TestContext $ctx) use ($setup): void {
        [$ids, $f] = $setup($ctx);
        $b = $ids['Rules Beta Example'];
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        // A rule for every client (this admin sees them all): Beta and Gamma's Telnet decided now.
        $fb = $f($b);
        $admin->submit('/findings/' . (int) $fb['id'], '/findings/' . (int) $fb['id'] . '/rule', ['decision' => 'false_positive', 'note' => 'Port 23 is a honeypot run by the client\'s SOC.', 'scope' => 'all']);
        $rule = (int) $ctx->db->query('SELECT MAX(id) FROM triage_rules')->fetchColumn();
        Assert::same(1, (int) $ctx->db->query("SELECT all_clients FROM triage_rules WHERE id = {$rule}")->fetchColumn());
        Assert::same(['false_positive', 'false_positive'], [$f($b)['status'], $f($ids['Rules Gamma Example'])['status']]);
        Assert::same('accepted', $f($ids['Rules Alpha Example'])['status'], 'an earlier decision is not changed');

        // The problem goes away and comes back: the engine reopens it and the rule decides it again, with no alert.
        $svc = "SELECT s.id FROM services s JOIN assets a ON a.id = s.asset_id WHERE a.client_id = {$b} AND s.port = 23";
        $ctx->db->exec("UPDATE services SET is_open = 0 WHERE id = ({$svc})");
        App::findingsEngine()->refreshClient($b);
        Assert::same('resolved', $f($b)['status']);
        $ctx->db->exec("UPDATE findings SET resolved_from = 'open' WHERE id = " . (int) $fb['id']); // as if it had been open: the engine reopens it
        $ctx->db->exec("UPDATE services SET is_open = 1 WHERE id = ({$svc})");
        $result = App::findingsEngine()->refreshClient($b);
        Assert::same('false_positive', $f($b)['status'], 'decided again by the rule');
        Assert::same([], $result['reopened_ids'], 'no alert or ticket for it');
        Assert::same(1, $result['rule_decided'] ?? 0);

        // A brand-new finding of the same issue on a new address of Beta: decided on arrival.
        $ctx->db->exec("INSERT INTO assets (client_id, ip, first_seen, last_seen) VALUES ({$b}, '203.0.113.160', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $aid = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO services (asset_id, port, protocol, service_name, product, version, is_open, first_seen, last_seen) VALUES ({$aid}, 23, 'tcp', 'telnet', '', '', 1, UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $result = App::findingsEngine()->refreshClient($b);
        Assert::same([], $result['opened_ids'], 'the new finding raises no alert');
        Assert::same('false_positive', (string) $ctx->db->query("SELECT status FROM findings WHERE client_id = {$b} AND finding_key = 'port:203.0.113.160:23'")->fetchColumn());

        // Guards: another grade, or known exploited, is never decided by a rule.
        $repo = App::triageRules();
        $ctx->db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, status, first_seen, last_seen, opened_at)
                        VALUES ({$b}, 'rules:warn', 'port', 'warn', 'Telnet open to the internet', 'Made-up.', '203.0.113.161:23', '', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $warn = (int) $ctx->db->lastInsertId();
        Assert::same([], $repo->applyToNew($b, [$warn]), 'a Fail rule never decides a Warning');
        $ctx->db->exec("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, required_action) VALUES ('CVE-2098-2001', 'Example', 'Example', 'Example', '2026-11-01', '2026-11-22', 'Update.')");
        $ctx->db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, cve_id, status, first_seen, last_seen, opened_at)
                        VALUES ({$b}, 'rules:kev', 'vuln', 'fail', 'Exploited thing', 'Made-up.', '203.0.113.162:443', '', 'CVE-2098-2001', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $kev = (int) $ctx->db->lastInsertId();
        $kevPage = $admin->get('/findings/' . $kev)->body;
        Assert::contains('never decided by a rule', $kevPage, 'the form says so');
        $admin->submit('/findings/' . $kev, '/findings/' . $kev . '/rule', ['decision' => 'accepted', 'note' => 'Try anyway', 'scope' => 'this']);
        Assert::same('open', (string) $ctx->db->query("SELECT status FROM findings WHERE id = {$kev}")->fetchColumn(), 'known exploited: refused');

        // Expiry: an accepted-risk rule's findings reopen; a false-positive rule's stay.
        $alphaRule = (int) $f($ids['Rules Alpha Example'])['triage_rule_id'];
        $ctx->db->exec("UPDATE triage_rules SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 MINUTE WHERE id IN ({$alphaRule}, {$rule})");
        Assert::same(1, $repo->expire(), 'one accepted risk reopened');
        Assert::same(0, $repo->expire(), 'handled once');
        $fa = $f($ids['Rules Alpha Example']);
        Assert::same('open', $fa['status']);
        Assert::contains('expired', (string) $fa['triage_note']);
        Assert::same('false_positive', $f($b)['status'], 'false positives stay');
        // An expired rule no longer decides new findings; renewing brings it back.
        Assert::same([], $repo->applyToNew($ids['Rules Alpha Example'], [(int) $fa['id']]));
        $admin->submit('/findings/rules', '/findings/rules/' . $alphaRule . '/renew', []);
        Assert::true((string) $ctx->db->query("SELECT expires_at FROM triage_rules WHERE id = {$alphaRule}")->fetchColumn() > gmdate('Y-m-d', time() + 300 * 86400), 'renewed for a year');
        Assert::same('accepted', $f($ids['Rules Alpha Example'])['status'], 'renewing an expired rule decides what it reopened again');
    },
    'triage rules: a user limited to some clients can only cover their clients and manage their own rules' => function (TestContext $ctx) use ($setup): void {
        [$ids, $f] = $setup($ctx);
        $a = $ids['Rules Alpha Example'];
        $g = $ids['Rules Gamma Example'];
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM roles WHERE name = 'Rule maker'")->fetchColumn() === 0) {
            $admin->submit('/admin/roles/new', '/admin/roles', ['name' => 'Rule maker', 'my_password' => 'Admin-Pass-0001!', 'permissions[0]' => 'findings.rules', 'permissions[1]' => 'findings.triage']);
            $uid = $ctx->createUser('rulemaker', 'Rule maker', 'Rulemaker-Pass-0001!');
            App::users()->setClients($uid, [$a]);
        }
        $u = $ctx->login('rulemaker', 'Rulemaker-Pass-0001!');
        $fa = $f($a);
        App::findings()->triage((int) $fa['id'], 'open', 'Reopened for this test.', null); // the earlier test left it decided
        $page = $u->get('/findings/' . (int) $fa['id'])->body;
        Assert::contains('data-testid="rule-form"', $page);
        Assert::notContains('Every client, also clients added later', $page, 'no "every client" for a limited user');
        Assert::notContains('Rules Gamma Example', $page, 'other clients are not offered');
        Assert::contains('1 open finding of this issue across 1 client you can see.', $page, 'counts only their clients');
        $before = (int) $ctx->db->query('SELECT COUNT(*) FROM triage_rules')->fetchColumn();
        $u->submit('/findings/' . (int) $fa['id'], '/findings/' . (int) $fa['id'] . '/rule', ['decision' => 'accepted', 'note' => 'x', 'scope' => 'chosen', 'client_ids[0]' => (string) $a, 'client_ids[1]' => (string) $g]);
        $u->submit('/findings/' . (int) $fa['id'], '/findings/' . (int) $fa['id'] . '/rule', ['decision' => 'accepted', 'note' => 'x', 'scope' => 'all']);
        Assert::same($before, (int) $ctx->db->query('SELECT COUNT(*) FROM triage_rules')->fetchColumn(), 'another client or every client: refused');
        $u->submit('/findings/' . (int) $fa['id'], '/findings/' . (int) $fa['id'] . '/rule', ['decision' => 'accepted', 'note' => 'Lab console, agreed with the client.', 'scope' => 'chosen', 'client_ids[0]' => (string) $a]);
        $mine = (int) $ctx->db->query('SELECT MAX(id) FROM triage_rules')->fetchColumn();
        Assert::same($before + 1, (int) $ctx->db->query('SELECT COUNT(*) FROM triage_rules')->fetchColumn());
        $list = $u->get('/findings/rules')->body;
        Assert::contains('#' . $mine . ' ', $list, 'their own rule is listed');
        Assert::notContains('honeypot', $list, 'the every-client rule is not shown to them');
        $every = (int) $ctx->db->query('SELECT id FROM triage_rules WHERE all_clients = 1 ORDER BY id LIMIT 1')->fetchColumn();
        $csrf = $u->get('/findings/rules')->csrf();
        Assert::status(404, $u->post('/findings/rules/' . $every . '/delete', ['_csrf' => $csrf]), 'not theirs: 404');
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM triage_rules WHERE id = {$every}")->fetchColumn() === 1, 'still there');
        // Deleting their own: findings keep their decision.
        Assert::redirect('/findings/rules', $u->post('/findings/rules/' . $mine . '/delete', ['_csrf' => $csrf]));
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM triage_rules WHERE id = {$mine}")->fetchColumn());
        Assert::same('accepted', $f($a)['status'], 'what it decided stays decided');
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'triage_rule.deleted' AND target_id = {$mine}")->fetchColumn() === 1, 'audited');
    },
    'triage rules: bundles, evidence changes, late KEV, resolved at expiry, renewing an expired rule, long titles, events' => function (TestContext $ctx) use ($setup): void {
        [$ids, $f] = $setup($ctx);
        $g = $ids['Rules Gamma Example'];
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $repo = App::triageRules();
        $add = static function (string $key, string $type, string $title, ?string $cve, string $evidence = '') use ($ctx, $g): int {
            $ctx->db->prepare("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, cve_id, status, first_seen, last_seen, opened_at)
                               VALUES (:c, :k, :t, 'fail', :ti, 'Made-up.', '192.0.2.77', :ev, :cve, 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP())")
                ->execute(['c' => $g, 'k' => $key, 't' => $type, 'ti' => $title, 'ev' => $evidence, 'cve' => $cve]);
            return (int) $ctx->db->lastInsertId();
        };
        App::settings()->set('event_webhook_enabled', '1');
        $events = static fn (): int => (int) $ctx->db->query("SELECT COUNT(*) FROM deliveries WHERE channel = 'event' AND subject = 'finding.triaged'")->fetchColumn();
        // A bundle (missing updates on a server) is never decided by a rule, nor reached by a CVE rule of another kind.
        $bundle = $add('linux:9:linux_updates', 'vuln', 'Security updates missing: 40 packages', 'CVE-2098-3001');
        $single = $add('vuln:192.0.2.77:443:CVE-2098-3001', 'vuln', 'Example server flaw', 'CVE-2098-3001');
        Assert::contains('bundles several vulnerabilities', $admin->get('/findings/' . $bundle)->body);
        $before = (int) $ctx->db->query('SELECT COUNT(*) FROM triage_rules')->fetchColumn();
        $admin->submit('/findings/' . $bundle, '/findings/' . $bundle . '/rule', ['decision' => 'accepted', 'note' => 'x', 'scope' => 'this']);
        Assert::same($before, (int) $ctx->db->query('SELECT COUNT(*) FROM triage_rules')->fetchColumn(), 'no rule from a bundle');
        $e0 = $events();
        $admin->submit('/findings/' . $single, '/findings/' . $single . '/rule', ['decision' => 'accepted', 'note' => 'Isolated test server.', 'scope' => 'this']);
        $cveRule = (int) $ctx->db->query('SELECT MAX(id) FROM triage_rules')->fetchColumn();
        Assert::same('accepted', (string) $ctx->db->query("SELECT status FROM findings WHERE id = {$single}")->fetchColumn());
        Assert::same('open', (string) $ctx->db->query("SELECT status FROM findings WHERE id = {$bundle}")->fetchColumn(), 'the bundle naming the same CVE stays open');
        Assert::same($e0 + 1, $events(), 'a rule decision publishes finding.triaged');
        // A rule-made false positive whose evidence changed stays open (that safety wins over the rule).
        $fp = $add('web:192.0.2.77:8443:admin', 'web', 'Admin page exposed', null, 'v1');
        $admin->submit('/findings/' . $fp, '/findings/' . $fp . '/rule', ['decision' => 'false_positive', 'note' => 'Internal-only page behind a VPN.', 'scope' => 'this']);
        Assert::same('false_positive', (string) $ctx->db->query("SELECT status FROM findings WHERE id = {$fp}")->fetchColumn());
        $ctx->db->exec("UPDATE findings SET status = 'open', evidence = 'v2' WHERE id = {$fp}"); // as the engine does on an evidence change
        Assert::same([], $repo->applyToNew($g, [$fp], [$fp]), 'not decided again');
        // Known exploited later: the rule's decision is undone.
        $ctx->db->exec("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, required_action) VALUES ('CVE-2098-3001', 'Example', 'Example', 'Example', '2026-12-01', '2026-12-22', 'Update.')");
        Assert::true($repo->reviewKnownExploited() >= 1, 'reviewed');
        Assert::same('open', (string) $ctx->db->query("SELECT status FROM findings WHERE id = {$single}")->fetchColumn(), 'reopened when it became known exploited');
        $ctx->db->exec("DELETE FROM kev_catalog WHERE cve_id = 'CVE-2098-3001'");
        // Expiry: an accepted risk resolved at that moment comes back open, not accepted.
        $repo->applyToNew($g, [$single]);
        $ctx->db->exec("UPDATE findings SET resolved_from = status, status = 'resolved' WHERE id = {$single}");
        $ctx->db->exec("UPDATE triage_rules SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 MINUTE WHERE id = {$cveRule}");
        $repo->expire();
        Assert::same(['open', null], array_values($ctx->db->query("SELECT resolved_from, triage_rule_id FROM findings WHERE id = {$single}")->fetch(PDO::FETCH_NUM)), 'it will come back open');
        $ctx->db->exec("UPDATE findings SET status = 'open', resolved_from = NULL WHERE id = {$single}");
        // Renewing an expired rule decides its open findings again.
        $admin->submit('/findings/rules', '/findings/rules/' . $cveRule . '/renew', []);
        Assert::same('accepted', (string) $ctx->db->query("SELECT status FROM findings WHERE id = {$single}")->fetchColumn(), 'decided again on renewal');
        // A 300-character title (the most a finding holds) makes a rule without an error.
        $long = $add('dns:longtitle', 'dns', str_repeat('Long title ', 26) . 'end.', null);
        $res = $admin->submit('/findings/' . $long, '/findings/' . $long . '/rule', ['decision' => 'accepted', 'note' => 'Long.', 'scope' => 'this']);
        Assert::redirect('/findings/' . $long, $res);
        Assert::same('accepted', (string) $ctx->db->query("SELECT status FROM findings WHERE id = {$long}")->fetchColumn());
        App::settings()->set('event_webhook_enabled', '0');
    },
    'patch quick check (1.83): a device with open findings that installed a patch makes its client due for a sync; others do not' => function (TestContext $ctx): void {
        $base = (string) (require $ctx->configPath)['testing']['ninjaone_base_url'];
        $installs = dirname($ctx->feedsLog) . '/ninja-installs.json';
        $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Patchcheck Example'")->fetchColumn();
        if ($cid === 0) {
            $ctx->db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES ('Patchcheck Example', 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
            $cid = (int) $ctx->db->lastInsertId();
            // A separate source name, so this link never collides with the NinjaOne tests' links (one org per source).
            $ctx->db->exec("INSERT INTO source_links (client_id, source, org_id, org_name, linked_at, last_sync_at, last_sync_status) VALUES ({$cid}, 'ninjatest', '901', 'Harbour Example Ltd', UTC_TIMESTAMP(), UTC_TIMESTAMP() - INTERVAL 3 HOUR, 'ok')");
            foreach (['13', '12'] as $sid) {
                $ctx->db->exec("INSERT INTO devices (client_id, source, source_id, name, first_seen, last_seen) VALUES ({$cid}, 'ninjatest', '{$sid}', 'HARBOUR-{$sid}', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
            }
            $dev13 = (int) $ctx->db->query("SELECT id FROM devices WHERE client_id = {$cid} AND source_id = '13'")->fetchColumn();
            $ctx->db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, status, first_seen, last_seen, opened_at, source, device_id)
                            VALUES ({$cid}, 'patch:13:x', 'patch', 'fail', 'Missing security updates', 'Made-up.', 'HARBOUR-13', '', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP(), 'ninjatest', {$dev13})");
        }
        $sync = new InventorySync($ctx->db, App::inventory(), ['ninjatest' => new NinjaOneSource('app.ninjarmm.com', 'test-client', 'test-secret-value', $base, 50)], null, null, null);
        $link = static fn (): array => $ctx->db->query("SELECT * FROM source_links WHERE client_id = {$cid} AND source = 'ninjatest'")->fetch();
        $requests = static fn (): int => substr_count((string) @file_get_contents($ctx->feedsLog), 'patch-installs');

        // Nothing new installed (only an install 3 days ago in the mock, before the last sync): checked, not made due.
        @unlink($installs);
        $ctx->db->exec("UPDATE source_links SET patch_checked_at = NULL WHERE client_id = {$cid}");
        Assert::same(0, $sync->patchCheck());
        Assert::true($link()['patch_checked_at'] !== null && $link()['last_sync_at'] !== null, 'checked, sync not requested');
        // Not again within 30 minutes.
        $n = $requests();
        Assert::same(0, $sync->patchCheck());
        Assert::same($n, $requests(), 'no request within 30 minutes');
        // A device without open findings installed something: nothing to recheck.
        file_put_contents($installs, json_encode([['deviceId' => 12, 'status' => 'INSTALLED', 'ago' => 60, 'kind' => 'os']]));
        $ctx->db->exec("UPDATE source_links SET patch_checked_at = UTC_TIMESTAMP() - INTERVAL 31 MINUTE WHERE client_id = {$cid}");
        Assert::same(0, $sync->patchCheck());
        // The device with an open finding installed a software patch: the client is due for a sync now.
        file_put_contents($installs, json_encode([['deviceId' => 13, 'status' => 'INSTALLED', 'ago' => 60, 'kind' => 'software'], ['deviceId' => 13, 'status' => 'FAILED', 'ago' => 30, 'kind' => 'os']]));
        $ctx->db->exec("UPDATE source_links SET patch_checked_at = UTC_TIMESTAMP() - INTERVAL 31 MINUTE WHERE client_id = {$cid}");
        Assert::same(1, $sync->patchCheck());
        Assert::same(null, $link()['last_sync_at'], 'made due (the same as Sync now)');
        // A NinjaOne without the software report still checks OS patches.
        touch(dirname($ctx->feedsLog) . '/ninja-no-software-patches');
        $ctx->db->exec("UPDATE source_links SET last_sync_at = UTC_TIMESTAMP() - INTERVAL 3 HOUR, patch_checked_at = UTC_TIMESTAMP() - INTERVAL 31 MINUTE WHERE client_id = {$cid}");
        file_put_contents($installs, json_encode([['deviceId' => 13, 'status' => 'INSTALLED', 'ago' => 60, 'kind' => 'os']]));
        Assert::same(1, $sync->patchCheck(), 'OS patches alone');
        @unlink(dirname($ctx->feedsLog) . '/ninja-no-software-patches');
        @unlink($installs);
        // Synced less than 2 hours ago: no check (the patch check never makes the sync half-hourly).
        $ctx->db->exec("UPDATE source_links SET last_sync_at = UTC_TIMESTAMP() - INTERVAL 30 MINUTE, patch_checked_at = NULL WHERE client_id = {$cid}");
        Assert::same(0, $sync->patchCheck());
        Assert::same(null, $link()['patch_checked_at'], 'recently synced: not asked');
        $ctx->db->exec("UPDATE source_links SET last_sync_at = UTC_TIMESTAMP() - INTERVAL 3 HOUR WHERE client_id = {$cid}");
        // Archived clients are never checked.
        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$cid}");
        $ctx->db->exec("UPDATE source_links SET patch_checked_at = NULL WHERE client_id = {$cid}");
        Assert::same(0, $sync->patchCheck());
        Assert::same(null, $link()['patch_checked_at'], 'not even asked');
    },
];
