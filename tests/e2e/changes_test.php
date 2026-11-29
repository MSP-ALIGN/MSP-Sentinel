<?php

declare(strict_types=1);

/**
 * End-to-end tests for configuration change tracking (1.70): a quiet baseline, ports opened and closed between two
 * real scans (the suite's fake nmap, never a real host), email records and Domain Admins, risky changes alerting,
 * "mark expected", the pages and who may use them. Made-up clients and *.example names only.
 */

use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

return [
    'changes (1.70): the first scan is a quiet baseline; a later scan records ports opened (risky, alerted) and closed' => function (TestContext $ctx): void {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $now = (int) gmdate('G');
        $res = $admin->submit('/clients/new', '/clients', ['name' => 'Change Example Co', 'itflow_client_id' => '', 'timezone' => 'UTC',
            'scan_window_start' => sprintf('%02d:00', ($now + 23) % 24), 'scan_window_end' => sprintf('%02d:00', ($now + 1) % 24), 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
        $cid = (int) basename((string) $res->location());
        $admin->submit('/clients/' . $cid . '/authorisations/new', '/clients/' . $cid . '/authorisations', [
            'approved_by_name' => 'Sam Example', 'approved_by_role' => 'Owner', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400),
            'valid_until' => gmdate('Y-m-d', time() + 86400 * 200), 'document_ref' => '', 'notes' => '', 'scope' => '203.0.113.161', 'confirm' => '1']);
        $scan = static function () use ($admin, $ctx, $cid): void {
            $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/scan', []);
            $job = (int) $ctx->db->query("SELECT MAX(id) FROM scan_jobs WHERE client_id = {$cid}")->fetchColumn();
            $ctx->cli('bin/worker.php', ['--no-schedule', '--job=' . $job]);
        };
        $scan();
        $state = json_decode((string) $ctx->db->query("SELECT state FROM change_state WHERE client_id = {$cid} AND kind = 'ports' AND subject = '203.0.113.161'")->fetchColumn(), true);
        Assert::true(is_array($state) && $state !== [], 'the starting state is recorded');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM changes WHERE client_id = {$cid}")->fetchColumn(), 'quietly: no changes, no alerts');

        // A day later: one port was not open last time, and another was open then and is gone now.
        $open = array_keys($state);
        $gone = $open[0];
        unset($state[$gone]);
        $state['9999'] = '9999/tcp made-up service';
        $ctx->db->prepare("UPDATE change_state SET state = :s WHERE client_id = :c AND kind = 'ports' AND subject = '203.0.113.161'")->execute(['s' => json_encode($state), 'c' => $cid]);
        $ctx->db->exec("UPDATE change_state SET created_at = UTC_TIMESTAMP() - INTERVAL 2 DAY WHERE client_id = {$cid} AND subject = '*'");
        $notesBefore = (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'change'")->fetchColumn();
        $scan();
        $rows = $ctx->db->query("SELECT change_type, item, risky FROM changes WHERE client_id = {$cid} ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
        Assert::same([['change_type' => 'added', 'item' => (string) $gone, 'risky' => 1], ['change_type' => 'removed', 'item' => '9999', 'risky' => 0]], $rows);
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'change'")->fetchColumn() > $notesBefore, 'the opened port alerts');
        Assert::contains('risky change(s) at Change Example Co', (string) $ctx->db->query("SELECT title FROM notifications WHERE kind = 'change' ORDER BY id DESC LIMIT 1")->fetchColumn());

        // The client's Changes page, in its menu with a count; the page across clients.
        $page = $admin->get('/clients/' . $cid . '/changes')->body;
        Assert::contains('Port ' . $gone . ' opened on 203.0.113.161', $page);
        Assert::contains('Port 9999 closed on 203.0.113.161', $page);
        Assert::contains('Mark expected', $page);
        Assert::notContains(' style="', $page, 'no inline styles (strict CSP)');
        Assert::contains('href="/clients/' . $cid . '/changes"', $page, 'in the client menu');
        Assert::contains('Change Example Co', $admin->get('/changes')->body);
        Assert::notContains('Port 9999 closed', $admin->get('/clients/' . $cid . '/changes?show=risky')->body, 'risky only');

        // Mark the risky one expected: note required, audited, once.
        $chId = (int) $ctx->db->query("SELECT id FROM changes WHERE client_id = {$cid} AND risky = 1")->fetchColumn();
        $admin->submit('/clients/' . $cid . '/changes', '/clients/' . $cid . '/changes/expected', ['change_id' => (string) $chId, 'note' => '']);
        Assert::same(null, $ctx->db->query("SELECT expected_at FROM changes WHERE id = {$chId}")->fetchColumn() ?: null, 'a note is required');
        $admin->submit('/clients/' . $cid . '/changes', '/clients/' . $cid . '/changes/expected', ['change_id' => (string) $chId, 'note' => 'New web server, ticket 42']);
        Assert::contains('New web server, ticket 42', $admin->get('/clients/' . $cid . '/changes')->body);
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'change.expected' AND target_id = {$chId}")->fetchColumn());
        Assert::status(400, $admin->post('/clients/' . $cid . '/changes/expected', ['change_id' => (string) $chId, 'note' => 'x']), 'CSRF-checked');
        // A change of another client can't be marked through this client's path.
        Assert::status(404, $admin->submit('/clients/' . $cid . '/changes', '/clients/' . $cid . '/changes/expected', ['change_id' => '999999', 'note' => 'x']));
    },
    'changes (1.70): email records and Domain Admins; what is risky; partial observations only add; kept a year' => function (TestContext $ctx): void {
        $ctx->db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, notes, created_at, updated_at) VALUES ('Change Records Co', 'UTC', '22:00', '06:00', '', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        $t = App::changes();
        // Baseline (quiet), then tracking is older than a day.
        Assert::same([], $t->observe($cid, 'email', 'records.example', ['SPF record' => 'v=spf1 -all', 'DMARC record' => 'v=DMARC1; p=reject', 'DMARC policy' => 'reject']));
        Assert::same([], $t->observe($cid, 'domain_admins', 'site:1', ['administrator' => 'Administrator', 'jo.example' => 'jo.example']));
        $ctx->db->exec("UPDATE change_state SET created_at = UTC_TIMESTAMP() - INTERVAL 2 DAY WHERE client_id = {$cid} AND subject = '*'");
        // DMARC weakened to none: risky; a new DKIM selector: not risky.
        $c = $t->observe($cid, 'email', 'records.example', ['SPF record' => 'v=spf1 -all', 'DMARC record' => 'v=DMARC1; p=none', 'DMARC policy' => 'none', 'DKIM selectors' => 'selector1']);
        $by = array_column($c, null, 'item');
        Assert::true($by['DMARC policy']['risky'] && $by['DMARC policy']['change_type'] === 'changed', 'weakened DMARC is risky');
        Assert::same(false, $by['DKIM selectors']['risky']);
        // SPF removed: risky. SPF that allows everyone: risky.
        $c = $t->observe($cid, 'email', 'records.example', ['DMARC record' => 'v=DMARC1; p=none', 'DMARC policy' => 'none', 'DKIM selectors' => 'selector1']);
        Assert::true($c[0]['item'] === 'SPF record' && $c[0]['change_type'] === 'removed' && $c[0]['risky'], 'SPF removed');
        $c = $t->observe($cid, 'email', 'records.example', ['SPF record' => 'v=spf1 include:mail.example +all', 'DMARC record' => 'v=DMARC1; p=none', 'DMARC policy' => 'none', 'DKIM selectors' => 'selector1']);
        Assert::true($c[0]['risky'], 'SPF +all');
        // Domain Admins: someone added is risky, someone removed is not.
        $c = $t->observe($cid, 'domain_admins', 'site:1', ['administrator' => 'Administrator', 'pat.example' => 'pat.example']);
        $types = array_column($c, 'risky', 'change_type');
        Assert::same(['added' => true, 'removed' => false], $types);
        // A partial observation only adds: nothing is reported removed.
        $c = $t->observe($cid, 'ports', '203.0.113.240', ['22' => '22/tcp ssh'], false);
        Assert::same([], $c, 'a first sighting is its starting point');
        $c = $t->observe($cid, 'ports', '203.0.113.240', ['443' => '443/tcp https'], false);
        Assert::same([['added', '443']], array_map(static fn (array $x): array => [$x['change_type'], $x['item']], $c));
        Assert::same(['22', '443'], array_map('strval', array_keys(json_decode((string) $ctx->db->query("SELECT state FROM change_state WHERE client_id = {$cid} AND kind = 'ports' AND subject = '203.0.113.240'")->fetchColumn(), true))), 'kept 22');
        // Untrusted labels are escaped on the page.
        $t->observe($cid, 'domain_admins', 'site:1', ['administrator' => 'Administrator', 'pat.example' => 'pat.example', '<b>x</b>' => '<b>x</b>']);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $admin->get('/clients/' . $cid . '/changes')->body;
        Assert::contains('&lt;b&gt;x&lt;/b&gt; added to Domain Admins', $page);
        Assert::contains('DMARC policy changed for records.example', $page);
        // A viewer sees changes but can't mark them; old changes are removed after a year.
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'changeviewer'")->fetchColumn() === 0) {
            $ctx->createUser('changeviewer', 'viewer', 'Changeviewer-Pass-01!');
        }
        $viewer = $ctx->login('changeviewer', 'Changeviewer-Pass-01!');
        $vp = $viewer->get('/clients/' . $cid . '/changes');
        Assert::status(200, $vp);
        Assert::notContains('Mark expected', $vp->body);
        $id = (int) $ctx->db->query("SELECT MIN(id) FROM changes WHERE client_id = {$cid}")->fetchColumn();
        Assert::status(403, $viewer->submit('/clients/' . $cid . '/changes', '/clients/' . $cid . '/changes/expected', ['change_id' => (string) $id, 'note' => 'no']));
        $ctx->db->exec("UPDATE changes SET created_at = UTC_TIMESTAMP() - INTERVAL 366 DAY WHERE id = {$id}");
        App::retention()->run(true);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM changes WHERE id = {$id}")->fetchColumn(), 'purged after a year');
    },
    'changes (1.70 review): quiet first sightings; profile growth and moved addresses never alert; one alert per scan; no flapping; no false email removals' => function (TestContext $ctx): void {
        $ctx->db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, notes, created_at, updated_at) VALUES ('Change Noise Co', 'UTC', '22:00', '06:00', '', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        $t = App::changes();
        // First complete scan covered 22 and 443; 22 is open.
        Assert::same([], $t->observe($cid, 'ports', '203.0.113.241', ['22' => '22/tcp ssh'], true, ['22', '443']));
        // The profile grows to include 8443, already open for years: not "opened". 443 opening now is.
        $c = $t->observe($cid, 'ports', '203.0.113.241', ['22' => '22/tcp ssh', '443' => '443/tcp https', '8443' => '8443/tcp https-alt'], true, ['22', '443', '8443']);
        Assert::same([['added', '443']], array_map(static fn (array $x): array => [$x['change_type'], $x['item']], $c), 'only a port covered before can open');
        Assert::true($c[0]['alert'], 'alerted');
        // A moved address (a new subject) is its own starting point.
        Assert::same([], $t->observe($cid, 'ports', '203.0.113.242', ['443' => '443/tcp https', '3389' => '3389/tcp rdp'], true, ['443', '3389']));
        // Flapping: closed, then open again within a day: recorded, not alerted twice.
        $t->observe($cid, 'ports', '203.0.113.241', ['22' => '22/tcp ssh', '8443' => '8443/tcp https-alt'], true, ['22', '443', '8443']);
        $c = $t->observe($cid, 'ports', '203.0.113.241', ['22' => '22/tcp ssh', '443' => '443/tcp https', '8443' => '8443/tcp https-alt'], true, ['22', '443', '8443']);
        Assert::true($c[0]['risky'] && !$c[0]['alert'], 'recorded as risky but not alerted again within a day');
        // One alert per scan: changes of several addresses gathered, one notification.
        $before = (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'change'")->fetchColumn();
        $a = $t->observe($cid, 'ports', '203.0.113.242', ['443' => '443/tcp https', '3389' => '3389/tcp rdp', '22' => '22/tcp ssh'], true, ['443', '3389', '22']);
        $t->observe($cid, 'ports', '203.0.113.241', ['22' => '22/tcp ssh', '443' => '443/tcp https', '8443' => '8443/tcp https-alt'], true, ['22', '443', '8443', '21']); // 21 covered, closed
        $b = $t->observe($cid, 'ports', '203.0.113.241', ['22' => '22/tcp ssh', '443' => '443/tcp https', '8443' => '8443/tcp https-alt', '21' => '21/tcp ftp'], true, ['22', '443', '8443', '21']);
        Assert::same([], $a, '22 was not covered on .242 before');
        $t->observe($cid, 'ports', '203.0.113.242', ['443' => '443/tcp https', '3389' => '3389/tcp rdp'], true, ['443', '3389', '22']);
        $a = $t->observe($cid, 'ports', '203.0.113.242', ['443' => '443/tcp https', '3389' => '3389/tcp rdp', '22' => '22/tcp ssh'], true, ['443', '3389', '22']);
        $t->alert($cid, array_merge($a, $b));
        $users = (int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE is_active = 1 AND all_clients = 1")->fetchColumn();
        Assert::same($before + $users, (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'change'")->fetchColumn(), 'one notification per user for the whole scan');
        Assert::contains('2 risky change(s) at Change Noise Co', (string) $ctx->db->query("SELECT title FROM notifications WHERE kind = 'change' ORDER BY id DESC LIMIT 1")->fetchColumn());

        // Email: a domain whose MX lookup came back empty, or a failed lookup, is not observed (no false "removed").
        $worker = App::scanWorker(static function (string $l): void {
        });
        $track = new ReflectionMethod($worker, 'trackEmail');
        $track->invoke($worker, $cid, [['domain' => 'noise.example', 'error' => '', 'has_mx' => true, 'spf' => 'v=spf1 -all', 'dmarc' => 'v=DMARC1; p=reject', 'dmarc_policy' => 'reject', 'dkim' => [], 'issues' => []]]);
        $track->invoke($worker, $cid, [['domain' => 'noise.example', 'error' => '', 'has_mx' => false, 'spf' => '', 'dmarc' => '', 'dmarc_policy' => '', 'dkim' => [], 'issues' => []]]);
        $track->invoke($worker, $cid, [['domain' => 'noise.example', 'error' => 'timeout', 'has_mx' => false, 'spf' => '', 'dmarc' => '', 'dmarc_policy' => '', 'dkim' => [], 'issues' => []]]);
        // DMARC borrowed from the parent domain only adds (it comes and goes with the parent's scope).
        $track->invoke($worker, $cid, [['domain' => 'noise.example', 'error' => '', 'has_mx' => true, 'spf' => 'v=spf1 -all', 'dmarc' => '', 'dmarc_policy' => '', 'dkim' => [], 'issues' => ['dmarc_missing'], 'dmarc_from' => 'parent.example']]);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM changes WHERE client_id = {$cid} AND kind = 'email'")->fetchColumn(), 'no email changes');
        // Invalid UTF-8 from DNS is scrubbed, so it doesn't look changed every time.
        $bad = "v=spf1 \xff -all";
        $track->invoke($worker, $cid, [['domain' => 'utf.example', 'error' => '', 'has_mx' => true, 'spf' => $bad, 'dmarc' => '', 'dmarc_policy' => '', 'dkim' => [], 'issues' => []]]);
        $track->invoke($worker, $cid, [['domain' => 'utf.example', 'error' => '', 'has_mx' => true, 'spf' => $bad, 'dmarc' => '', 'dmarc_policy' => '', 'dkim' => [], 'issues' => []]]);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM changes WHERE client_id = {$cid} AND subject = 'utf.example'")->fetchColumn());

        // A user limited to other clients sees none of these changes.
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'changelimited'")->fetchColumn() === 0) {
            $uid = $ctx->createUser('changelimited', 'technician', 'Changelimited-Pass-01!');
            $ctx->db->exec("UPDATE users SET all_clients = 0 WHERE id = {$uid}");
        }
        $limited = $ctx->login('changelimited', 'Changelimited-Pass-01!');
        Assert::notContains('Change Noise Co', $limited->get('/changes')->body);
        Assert::status(404, $limited->get('/clients/' . $cid . '/changes'), 'a hidden client is not found');
    },
];
