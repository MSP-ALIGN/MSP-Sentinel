<?php

declare(strict_types=1);

/**
 * End-to-end tests for prospect scans (1.69). Made-up domains only (*.example), answered by the suite's DNS mock, its
 * certificate-log mock and its local website mocks (203.0.113.190 badly configured, 203.0.113.192 well configured).
 * Never contacts a real host.
 */

use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

return [
    'prospects (1.69): a scan grades the domain from DNS, certificate logs and one website visit; report; kept apart from clients' => function (TestContext $ctx): void {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $ctx->db->exec('DELETE FROM prospect_scans');
        $clientsBefore = (int) $ctx->db->query('SELECT COUNT(*) FROM clients')->fetchColumn();
        $findingsBefore = (int) $ctx->db->query('SELECT COUNT(*) FROM findings')->fetchColumn();
        $page = $admin->get('/prospects')->body;
        Assert::contains('Scan a prospect', $page);
        Assert::contains('href="/prospects"', $admin->get('/')->body, 'in the menu');
        Assert::notContains(' style="', $page, 'no inline styles (strict CSP)');

        // A badly configured prospect: SPF "+all", no DMARC, plain-HTTP sign-in page, a certificate for another name.
        $res = $admin->submit('/prospects', '/prospects', ['company' => 'Badly Configured Co', 'domain' => 'https://www.Prospect-Bad.example/contact']);
        Assert::status(303, $res);
        $id = (int) $ctx->db->query("SELECT MAX(id) FROM prospect_scans WHERE domain = 'prospect-bad.example'")->fetchColumn();
        Assert::true($id > 0, 'stored with the clean domain');
        $row = $ctx->db->query("SELECT * FROM prospect_scans WHERE id = {$id}")->fetch();
        $result = json_decode((string) $row['result'], true);
        $keys = array_column($result['checks'], 'key');
        foreach (['spf_pass_all', 'dmarc_missing', 'login_over_http', 'cert_name', 'names'] as $want) {
            Assert::true(in_array($want, $keys, true), 'check ' . $want . ' in ' . implode(',', $keys));
        }
        Assert::same('F', $row['grade']);
        Assert::same(4, (int) $result['names']['count'], 'names from the certificate logs: the domain itself and invalid names left out');
        Assert::same(90, (int) $ctx->db->query("SELECT DATEDIFF(expires_at, created_at) FROM prospect_scans WHERE id = {$id}")->fetchColumn(), 'kept 90 days');
        $show = $admin->get('/prospects/' . $id)->body;
        // The session was released during the scan and opened again afterwards: the message still arrives, and the
        // user is still signed in.
        Assert::contains('Scan finished: prospect-bad.example gets a F.', $show);
        Assert::contains('Badly Configured Co', $show);
        Assert::contains('SPF allows every sender', $show);
        Assert::notContains('<b>x</b>', $show, 'names from the logs are escaped');
        Assert::notContains(' style="', $show);
        Assert::contains('/clients/new?prospect=' . $id, $show);
        // The one-page report: branded, strict CSP, no scripts, top issues and the invitation.
        $rep = $admin->get('/prospects/' . $id . '/report');
        Assert::status(200, $rep);
        Assert::contains('sandbox', (string) $rep->header('content-security-policy'));
        Assert::contains('External security snapshot', $rep->body);
        Assert::contains('Book a full assessment', $rep->body);
        Assert::contains('Sign-in page without encryption', $rep->body);
        Assert::notContains('<script', $rep->body);
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'prospect.scanned' AND target_id = {$id}")->fetchColumn(), 'audited');

        // A well configured prospect (site only on www): DMARC reject, SPF -all, DKIM, HTTPS redirect, valid certificate.
        $admin->submit('/prospects', '/prospects', ['company' => 'Well Run Ltd', 'domain' => 'prospect-good.example']);
        $good = $ctx->db->query("SELECT * FROM prospect_scans WHERE domain = 'prospect-good.example' ORDER BY id DESC LIMIT 1")->fetch();
        $gr = json_decode((string) $good['result'], true);
        Assert::same('A', $good['grade'], 'graded A: ' . implode(',', array_column($gr['checks'], 'key')));
        Assert::same('Microsoft 365', $gr['mail']['provider']);
        Assert::same('www.prospect-good.example', $gr['web']['host']);
        foreach (['spf_ok', 'dmarc_ok', 'dkim_ok', 'https_redirect', 'cert_ok'] as $want) {
            Assert::true(in_array($want, array_column($gr['checks'], 'key'), true), 'check ' . $want);
        }

        // A domain pointing at a private address: never visited (only DNS is read).
        $admin->submit('/prospects', '/prospects', ['company' => 'Inside Co', 'domain' => 'prospect-inside.example']);
        $in = json_decode((string) $ctx->db->query("SELECT result FROM prospect_scans WHERE domain = 'prospect-inside.example'")->fetchColumn(), true);
        Assert::same(false, $in['web']['checked'], 'a private address is not visited');
        Assert::true(in_array('no_site', array_column($in['checks'], 'key'), true), 'no site');
        Assert::true(in_array('dmarc_weak', array_column($in['checks'], 'key'), true), 'dmarc none');

        // A subdomain uses its organization's DMARC policy (reject), as mail servers do.
        $admin->submit('/prospects', '/prospects', ['company' => '<b>Tag Co</b>', 'domain' => 'shop.prospect-good.example']);
        $shop = $ctx->db->query("SELECT * FROM prospect_scans WHERE domain = 'shop.prospect-good.example'")->fetch();
        $sr = json_decode((string) $shop['result'], true);
        Assert::true(in_array('dmarc_ok', array_column($sr['checks'], 'key'), true), 'organization DMARC: ' . implode(',', array_column($sr['checks'], 'key')));
        Assert::contains('&lt;b&gt;Tag Co&lt;/b&gt;', $admin->get('/prospects/' . (int) $shop['id'])->body, 'company escaped on the page');
        $shopReport = $admin->get('/prospects/' . (int) $shop['id'] . '/report')->body;
        Assert::contains('&lt;b&gt;Tag Co&lt;/b&gt;', $shopReport, 'and in the report');
        Assert::notContains('<b>Tag Co</b>', $shopReport);

        // Loopback and link-local addresses are never visited; with no email either, there is no grade (not an "A").
        $admin->submit('/prospects', '/prospects', ['company' => 'Loop Co', 'domain' => 'prospect-loop.example']);
        $loop = $ctx->db->query("SELECT * FROM prospect_scans WHERE domain = 'prospect-loop.example'")->fetch();
        $lr = json_decode((string) $loop['result'], true);
        Assert::same(false, $lr['web']['checked'], 'loopback and link-local not visited');
        Assert::same('-', $loop['grade'], 'too little to grade');
        Assert::contains('Too little could be checked', $admin->get('/prospects/' . (int) $loop['id'] . '/report')->body);
        $admin->submit('/prospects', '/prospects', ['company' => 'Typo Co', 'domain' => 'prospect-unknown.example']);
        Assert::same('-', (string) $ctx->db->query("SELECT grade FROM prospect_scans WHERE domain = 'prospect-unknown.example'")->fetchColumn(), 'an unknown domain gets no grade');
        // International names become punycode.
        $admin->submit('/prospects', '/prospects', ['company' => 'Bücher GmbH', 'domain' => 'bücher.example']);
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM prospect_scans WHERE domain = 'xn--bcher-kva.example'")->fetchColumn(), 'punycode');

        // Bad input is refused before anything is looked up.
        Assert::status(422, $admin->submit('/prospects', '/prospects', ['company' => "Bad \xff\xfe Co", 'domain' => 'prospect-good.example']), 'invalid UTF-8 refused');
        foreach (['10.0.0.1', '*.prospect-bad.example', 'co.uk', 'localhost', 'not a domain', 'user@prospect-good.example', 'prospect-good.example:8080'] as $bad) {
            $r = $admin->submit('/prospects', '/prospects', ['company' => 'Refused Co', 'domain' => $bad]);
            Assert::status(422, $r, 'refused: ' . $bad);
        }
        Assert::status(422, $admin->submit('/prospects', '/prospects', ['company' => '', 'domain' => 'prospect-bad.example']), 'company required');
        Assert::status(400, $admin->post('/prospects', ['company' => 'X', 'domain' => 'prospect-bad.example']), 'CSRF-checked');

        // Kept apart from clients: no client and no finding was made.
        Assert::same($clientsBefore, (int) $ctx->db->query('SELECT COUNT(*) FROM clients')->fetchColumn());
        Assert::same($findingsBefore, (int) $ctx->db->query('SELECT COUNT(*) FROM findings')->fetchColumn());

        // Make a client: the form is filled in with the company and a note; nothing is in scope.
        $form = $admin->get('/clients/new?prospect=' . $id)->body;
        Assert::contains('value="Badly Configured Co"', $form);
        Assert::contains('From the prospect scan of prospect-bad.example', $form);

        // Expired scans disappear and are removed by retention.
        $ctx->db->exec("UPDATE prospect_scans SET expires_at = UTC_TIMESTAMP() - INTERVAL 1 MINUTE WHERE id = {$id}");
        Assert::status(404, $admin->get('/prospects/' . $id));
        App::retention()->run(true);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM prospect_scans WHERE id = {$id}")->fetchColumn(), 'purged');

        // Delete: confirmed, audited.
        $gid = (int) $good['id'];
        $admin->submit('/prospects/' . $gid, '/prospects/' . $gid . '/delete', []);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM prospect_scans WHERE id = {$gid}")->fetchColumn());
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'prospect.deleted' AND target_id = {$gid}")->fetchColumn());
    },
    'prospects (1.69): only with the prospects.scan permission; a limit per hour' => function (TestContext $ctx): void {
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'prospecttech'")->fetchColumn() === 0) {
            $ctx->createUser('prospecttech', 'technician', 'Prospecttech-Pass-01!');
        }
        $tech = $ctx->login('prospecttech', 'Prospecttech-Pass-01!');
        Assert::status(403, $tech->get('/prospects'), 'technicians do not have it by default');
        Assert::notContains('href="/prospects"', $tech->get('/')->body, 'not in their menu');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $uid = (int) $ctx->db->query("SELECT id FROM users WHERE username = 'admin'")->fetchColumn();
        // One scan at a time per person: a scan still running holds its lock.
        $tag = substr(hash('sha256', (string) $ctx->db->query('SELECT DATABASE()')->fetchColumn()), 0, 12);
        $lock = $ctx->db->quote('msp_sentinel_prospect_user_' . $uid . '_' . $tag);
        $ctx->db->query("SELECT GET_LOCK({$lock}, 0)");
        $busy = $admin->submit('/prospects', '/prospects', ['company' => 'Busy Co', 'domain' => 'prospect-good.example']);
        $ctx->db->query("SELECT RELEASE_LOCK({$lock})");
        Assert::status(429, $busy);
        Assert::contains('still running', $busy->body);
        // The hourly limit counts scans started (the audit log), so deleting scans doesn't reset it.
        $ctx->db->exec("DELETE FROM audit_log WHERE action = 'prospect.started'");
        $stmt = $ctx->db->prepare("INSERT INTO audit_log (created_at, user_id, username, action, target_type, target_id, ip, details) VALUES (UTC_TIMESTAMP(), :u, 'admin', 'prospect.started', 'prospect', NULL, '127.0.0.1', '{}')");
        for ($i = 0; $i < \Sentinel\Prospects\ProspectRepository::PER_HOUR; $i++) {
            $stmt->execute(['u' => $uid]);
        }
        $ctx->db->exec('DELETE FROM prospect_scans');
        $r = $admin->submit('/prospects', '/prospects', ['company' => 'One Too Many', 'domain' => 'prospect-good.example']);
        Assert::status(422, $r);
        Assert::contains('in the last hour', $r->body);
        $ctx->db->exec("DELETE FROM audit_log WHERE action = 'prospect.started'");
    },
];
