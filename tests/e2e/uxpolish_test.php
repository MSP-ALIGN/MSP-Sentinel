<?php

declare(strict_types=1);

/**
 * End-to-end tests for the 1.80 polish release: plural wording, page actions in the header, the dashboard's work queue,
 * the client's "Get started" card, the first authorization leading back to the client, "Finish setup" on the
 * Administration overview, emailing a report (success through the SMTP mock, demo clients, email off, bad recipients,
 * masked breach addresses, the hourly limit, permissions and CSRF), the Microsoft sign-in requirement button, exact
 * menu highlighting, dismissible messages, readable audit actions, numbered help steps and the API page's event buttons.
 * Made-up names and *.example addresses only; nothing is scanned (no scan is started) and email goes to the local mock.
 */

use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

/** A fresh unscanned client named $name (created through the form), its id. */
$client = static function (TestContext $ctx, string $name): int {
    $id = (int) $ctx->db->query('SELECT id FROM clients WHERE name = ' . $ctx->db->quote($name))->fetchColumn();
    if ($id > 0) {
        return $id;
    }
    $admin = $ctx->login('admin', 'Admin-Pass-0001!');
    $res = $admin->submit('/clients/new', '/clients', ['name' => $name, 'itflow_client_id' => '', 'timezone' => 'UTC',
        'scan_window_start' => '22:00', 'scan_window_end' => '06:00', 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
    return (int) basename((string) $res->location());
};

return [
    'plural wording: "(s)" follows the nearby count, and text without a count is left alone' => function (TestContext $ctx): void {
        Assert::same('1 day overdue', __('{n} day(s) overdue', ['n' => 1]));
        Assert::same('3 days overdue', __('{n} day(s) overdue', ['n' => 3]));
        Assert::same('0 problems need attention.', __('{n} problem(s) need attention.', ['n' => 0]));
        Assert::same('1 problem needs attention.', __('{n} problem(s) need attention.', ['n' => 1]));
        Assert::same('1,250 clients', __('{n} client(s)', ['n' => '1,250']));
        Assert::same('Use http(s) addresses.', __('Use http(s) addresses.'), 'no count nearby: unchanged');
    },

    'a new client shows "Get started"; the first authorization leads back to it, with Scan now next' => function (TestContext $ctx) use ($client): void {
        $cid = $client($ctx, 'Polish Start Example');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $admin->get('/clients/' . $cid)->body;
        Assert::contains('data-testid="client-get-started"', $page);
        Assert::contains('Record authorization', $page);
        $res = $admin->submit('/clients/' . $cid . '/authorisations/new', '/clients/' . $cid . '/authorisations', [
            'approved_by_name' => 'Jo Example', 'approved_by_role' => 'Owner', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400),
            'valid_until' => gmdate('Y-m-d', time() + 86400 * 100), 'document_ref' => '', 'notes' => '', 'scope' => '203.0.113.201', 'confirm' => '1']);
        Assert::redirect('/clients/' . $cid, $res, 'first authorization: back to the client');
        Assert::contains('Next: choose Scan now', $admin->get('/clients/' . $cid)->body);
        Assert::contains('Record authorization', $admin->get('/clients/' . $cid . '/authorisations/new')->body, 'heading matches the button');
    },

    'an authorization that starts later says so, and "Get started" counts it as recorded' => function (TestContext $ctx) use ($client): void {
        $cid = $client($ctx, 'Polish Later Example');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $from = gmdate('Y-m-d', time() + 10 * 86400);
        $res = $admin->submit('/clients/' . $cid . '/authorisations/new', '/clients/' . $cid . '/authorisations', [
            'approved_by_name' => 'Jo Example', 'approved_by_role' => 'Owner', 'approved_on' => gmdate('Y-m-d', time() - 86400), 'valid_from' => $from,
            'valid_until' => gmdate('Y-m-d', time() + 86400 * 100), 'document_ref' => '', 'notes' => '', 'scope' => '203.0.113.202', 'confirm' => '1']);
        Assert::redirect('/clients/' . $cid . '/authorisations', $res, 'not straight to Scan now: it can\'t scan yet');
        Assert::contains('It starts on ' . $from, $admin->get('/clients/' . $cid . '/authorisations')->body);
        $page = $admin->get('/clients/' . $cid)->body;
        Assert::contains('Recorded: it starts on ' . $from, $page);
    },

    'page actions sit in the header; the dashboard has a work queue; admins see "Finish setup"' => function (TestContext $ctx): void {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $clients = $admin->get('/clients')->body;
        Assert::true(preg_match('/page-actions">.*?Add client/s', $clients) === 1, 'Add client in the page actions');
        Assert::contains('data-testid="my-work"', $admin->get('/')->body);
        Assert::contains('Assigned to me', $admin->get('/')->body);
        $over = $admin->get('/admin')->body;
        // The test server has no cron worker or backups, so setup is never finished here.
        Assert::contains('data-testid="finish-setup"', $over);
        Assert::contains('The scan worker runs every minute', $over);
        Assert::true(preg_match('/page-actions">.*?Add role/s', $admin->get('/admin/roles')->body) === 1, 'Add role in the page actions');
    },

    'email a report: sent through the mock with the report attached, audited, recipients prefilled' => function (TestContext $ctx) use ($client): void {
        $cid = $client($ctx, 'Polish Email Example');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/report-schedule', ['report_monthly' => '0', 'report_recipients' => 'owner@client.example']);
        $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/reports', ['kind' => 'executive', 'period' => '30']);
        $rid = (int) $ctx->db->query("SELECT MAX(id) FROM reports WHERE client_id = {$cid}")->fetchColumn();
        $s = App::settings();
        foreach (['email_enabled' => '1', 'smtp_host' => '127.0.0.1', 'smtp_port' => (string) $ctx->smtpPlainPort, 'smtp_security' => 'none', 'smtp_from' => 'sentinel@msp.example'] as $k => $v) {
            $s->set($k, $v);
        }
        $page = $admin->get('/reports/' . $rid)->body;
        Assert::contains('id="email-report"', $page);
        Assert::contains('value="owner@client.example"', $page, 'prefilled from the client\'s report recipients');
        $before = count($ctx->mails());
        $res = $admin->submit('/reports/' . $rid, '/reports/' . $rid . '/email', ['recipients' => 'owner@client.example, it@client.example']);
        Assert::redirect('/reports/' . $rid, $res);
        Assert::contains('on its way to owner@client.example, it@client.example', $admin->get('/reports/' . $rid)->body);
        App::outbox()->flush(50);
        $mails = array_values(array_filter(array_slice($ctx->mails(), $before), static fn (array $m): bool => in_array('it@client.example', $m['to'], true)));
        Assert::same(1, count($mails), 'one email per recipient');
        Assert::contains('[Polish Email Example]', $mails[0]['subject']);
        Assert::contains('Content-Disposition: attachment; filename="report-', $mails[0]['raw']);
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'report.emailed' AND target_id = {$rid}")->fetchColumn(), 'audited');
    },

    'email a report: refused for demo clients, with email off, for bad recipients, without permission or CSRF' => function (TestContext $ctx) use ($client): void {
        $cid = $client($ctx, 'Polish Email Example');
        $rid = (int) $ctx->db->query("SELECT MAX(id) FROM reports WHERE client_id = {$cid}")->fetchColumn();
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $count = static fn (): int => (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'report.emailed' AND target_id = {$rid}")->fetchColumn();
        $start = $count();
        foreach (['not-an-address', 'a@x.example, bad', "ok@client.example\r\nBcc: x@evil.example", '', 'a@c.example b@c.example c@c.example d@c.example e@c.example f@c.example'] as $bad) {
            $admin->submit('/reports/' . $rid, '/reports/' . $rid . '/email', ['recipients' => $bad]);
        }
        Assert::contains('one to five valid email addresses', $admin->get('/reports/' . $rid)->body);
        Assert::same($start, $count(), 'nothing sent for bad recipients');

        $ctx->db->exec("UPDATE clients SET is_demo = 1 WHERE id = {$cid}");
        $admin->submit('/reports/' . $rid, '/reports/' . $rid . '/email', ['recipients' => 'owner@client.example']);
        $ctx->db->exec("UPDATE clients SET is_demo = 0 WHERE id = {$cid}");
        Assert::same($start, $count(), 'demo clients never email reports');

        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$cid}");
        $admin->submit('/reports/' . $rid, '/reports/' . $rid . '/email', ['recipients' => 'owner@client.example']);
        Assert::contains('restore it to email its reports', $admin->get('/reports/' . $rid)->body);
        $ctx->db->exec("UPDATE clients SET is_archived = 0 WHERE id = {$cid}");
        Assert::same($start, $count(), 'archived clients never email reports');

        App::settings()->set('email_enabled', '0');
        $admin->submit('/reports/' . $rid, '/reports/' . $rid . '/email', ['recipients' => 'owner@client.example']);
        Assert::contains('Email is turned off', $admin->get('/reports/' . $rid)->body);
        App::settings()->set('email_enabled', '1');
        Assert::same($start, $count(), 'nothing sent with email off');

        Assert::status(400, $admin->post('/reports/' . $rid . '/email', ['recipients' => 'owner@client.example']), 'no CSRF token');
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'pview'")->fetchColumn() === 0) {
            $ctx->createUser('pview', 'viewer', 'Pview-Pass-0001!');
        }
        $view = $ctx->login('pview', 'Pview-Pass-0001!');
        Assert::status(403, $view->post('/reports/' . $rid . '/email', ['_csrf' => $view->get('/')->csrf(), 'recipients' => 'owner@client.example']));
        Assert::notContains('id="email-report"', $view->get('/reports/' . $rid)->body, 'no form without "Create reports"');
        Assert::same($start, $count());
    },

    'email a report: masked breach addresses can\'t be sent, and each user may send 10 an hour' => function (TestContext $ctx) use ($client): void {
        $cid = $client($ctx, 'Polish Email Example');
        $rid = (int) $ctx->db->query("SELECT MAX(id) FROM reports WHERE client_id = {$cid}")->fetchColumn();
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM roles WHERE name = 'Report writer'")->fetchColumn() === 0) {
            $admin->submit('/admin/roles/new', '/admin/roles', ['name' => 'Report writer', 'description' => 'Reports only', 'my_password' => 'Admin-Pass-0001!', 'permissions[0]' => 'reports.create']);
        }
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'pwriter'")->fetchColumn() === 0) {
            $ctx->createUser('pwriter', 'Report writer', 'Pwriter-Pass-0001!');
        }
        $writer = $ctx->login('pwriter', 'Pwriter-Pass-0001!');
        $count = static fn (): int => (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'report.emailed' AND target_id = {$rid}")->fetchColumn();
        $start = $count();
        // A report whose findings name a breached address: this role sees it masked, and the attachment would not be.
        // The MSP's own address in the branding (footer, contact) never blocks a send.
        $snap = (string) $ctx->db->query("SELECT snapshot FROM reports WHERE id = {$rid}")->fetchColumn();
        $data = json_decode($snap, true);
        $data['brand']['footer'] = 'Example MSP · support@msp.example';
        $ctx->db->prepare('UPDATE reports SET snapshot = :s WHERE id = :id')->execute(['s' => json_encode($data), 'id' => $rid]);
        $writer->submit('/reports/' . $rid, '/reports/' . $rid . '/email', ['recipients' => 'owner@client.example']);
        Assert::same($start + 1, $count(), 'branding addresses don\'t block');
        $start++;
        $data['open'][] = ['title' => 'Breached address', 'target' => 'leaked.person@client.example'];
        $ctx->db->prepare('UPDATE reports SET snapshot = :s WHERE id = :id')->execute(['s' => json_encode($data), 'id' => $rid]);
        $writer->submit('/reports/' . $rid, '/reports/' . $rid . '/email', ['recipients' => 'owner@client.example']);
        Assert::contains('your role sees masked', $writer->get('/reports/' . $rid)->body);
        Assert::same($start, $count(), 'refused');
        $ctx->db->prepare('UPDATE reports SET snapshot = :s WHERE id = :id')->execute(['s' => $snap, 'id' => $rid]);

        $uid = (int) $ctx->db->query("SELECT id FROM users WHERE username = 'pwriter'")->fetchColumn();
        $ctx->db->exec("DELETE FROM auth_throttle WHERE bucket = " . $ctx->db->quote(hash('sha256', 'report-email-user:' . $uid)));
        for ($i = 0; $i < 11; $i++) {
            $writer->submit('/reports/' . $rid, '/reports/' . $rid . '/email', ['recipients' => 'owner@client.example']);
        }
        Assert::same($start + 10, $count(), 'ten an hour');
        Assert::contains('in the last hour', $writer->get('/reports/' . $rid)->body);
        $ctx->db->exec("DELETE FROM auth_throttle WHERE bucket = " . $ctx->db->quote(hash('sha256', 'report-email-user:' . $uid)));
        App::outbox()->flush(50);
    },

    'Require Microsoft sign-in is disabled with a reason until sign-in works and a break-glass admin exists' => function (TestContext $ctx): void {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        if (App::settings()->get('sso_entra_enabled') !== '1') {
            Assert::contains('data-testid="sso-required-not-ready"', $admin->get('/admin/integrations/sso')->body);
        }
        Assert::contains('data-show-when="itflow-tickets"', $admin->get('/admin/integrations/itflow')->body, 'ticket options follow the checkbox');
    },

    'menus, messages, audit names, help steps and the API page read clearly' => function (TestContext $ctx) use ($client): void {
        $cid = $client($ctx, 'Polish Start Example');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        // Inside a client, "All findings" is highlighted only on /findings itself.
        Assert::notContains('href="/findings" class="nav-link active"', $admin->get('/clients/' . $cid . '/findings')->body);
        Assert::contains('href="/findings" class="nav-link active"', $admin->get('/findings')->body);
        // Messages can be closed, and carry an icon.
        $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/report-schedule', ['report_monthly' => '0', 'report_recipients' => '']);
        $page = $admin->get('/clients/' . $cid . '/reports')->body;
        Assert::contains('alert-dismissible', $page);
        Assert::contains('data-bs-dismiss="alert"', $page);
        // Sign-ins read as words; the key stays visible for searching.
        $audit = $admin->get('/admin/audit?q=auth.login')->body;
        Assert::contains('Signed in', $audit);
        Assert::contains('<code class="small text-body-secondary">auth.login</code>', $audit);
        // Numbered help steps are a list; each topic links back to the contents; search comes first.
        $help = $admin->get('/help')->body;
        Assert::contains('<ol', $help);
        Assert::contains('Back to contents', $help);
        Assert::true(strpos($help, 'id="help-filter"') < strpos($help, 'id="help-contents"'), 'search above the contents');
        // Test event and new secret only once events are on.
        if (App::settings()->get('event_webhook_enabled') !== '1') {
            Assert::notContains('data-testid="event-actions"', $admin->get('/admin/api')->body);
        }
        Assert::contains('API reference', $admin->get('/admin/api')->body);
    },
];
