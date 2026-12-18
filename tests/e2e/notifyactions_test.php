<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.84.0 "alerts you can act on": Teams/Slack/JSON alerts carry link buttons (Open in Sentinel,
 * Assign to me, Accept the risk; the digest adds Fix first) that open Sentinel with the action ready, and reminders 30
 * and 7 days before a client's authorization to scan ends. Alerts are only queued (deliveries table) and inspected:
 * nothing is sent anywhere. Made-up names and documentation addresses only.
 */

use Sentinel\Alerts\AlertService;
use Sentinel\Alerts\WebhookSender;
use Sentinel\Core\App;
use Sentinel\Scope\AuthorisationReminders;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

$client = static function (TestContext $ctx, string $name): int {
    $id = (int) $ctx->db->query('SELECT id FROM clients WHERE name = ' . $ctx->db->quote($name))->fetchColumn();
    if ($id === 0) {
        $ctx->db->prepare("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES (:n, 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())")->execute(['n' => $name]);
        $id = (int) $ctx->db->lastInsertId();
    }
    return $id;
};
$alerts = static fn (): AlertService => new AlertService(App::db(), App::settings(), 'https://sentinel.msp.example', App::events());

return [
    'alert buttons (1.84): Teams, Slack and JSON carry link buttons; only http(s) links, at most three' => function (TestContext $ctx): void {
        $alert = ['title' => 'Fail: Telnet open', 'text' => 'Example: 203.0.113.9:23', 'severity' => 'fail', 'client' => 'Example', 'items' => [],
            'link' => 'https://sentinel.msp.example/findings/5',
            'actions' => [['title' => 'Assign to me', 'url' => 'https://sentinel.msp.example/findings/5?act=assign'],
                          ['title' => 'Bad', 'url' => 'javascript:alert(1)'],
                          ['title' => 'Accept the risk', 'url' => 'https://sentinel.msp.example/findings/5?act=accept'],
                          ['title' => 'Fourth', 'url' => 'https://sentinel.msp.example/x']]];
        $teams = WebhookSender::format('teams', $alert)['attachments'][0]['content']['actions'];
        Assert::same(['Open in Sentinel', 'Assign to me', 'Accept the risk'], array_column($teams, 'title'), 'three buttons, the bad link dropped');
        Assert::same(['Action.OpenUrl'], array_values(array_unique(array_column($teams, 'type'))), 'links only: nothing acts from the chat');
        $slack = WebhookSender::format('slack', $alert)['blocks'];
        $actions = array_values(array_filter($slack, static fn (array $b): bool => $b['type'] === 'actions'))[0]['elements'];
        Assert::same(['https://sentinel.msp.example/findings/5', 'https://sentinel.msp.example/findings/5?act=assign', 'https://sentinel.msp.example/findings/5?act=accept'], array_column($actions, 'url'));
        Assert::same('primary', $actions[0]['style']);
        Assert::notContains('javascript:', json_encode(WebhookSender::format('json', $alert)));
        Assert::same(3, count(WebhookSender::format('json', $alert)['actions']));
        // Without a public address there are no links, so no buttons.
        Assert::same([], WebhookSender::format('teams', ['link' => '', 'actions' => [['title' => 'x', 'url' => '']]] + $alert)['attachments'][0]['content']['actions']);
    },
    'alert buttons: a new Fail queues a webhook with Assign to me and Accept the risk; the email has the same links' => function (TestContext $ctx) use ($client, $alerts): void {
        $cid = $client($ctx, 'Alertactions Example');
        $ctx->db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, status, first_seen, last_seen, opened_at)
                        VALUES ({$cid}, 'port:203.0.113.190:2323', 'port', 'fail', 'Alert-test console open to the internet', 'Made-up.', '203.0.113.190:2323', '', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $fid = (int) $ctx->db->lastInsertId();
        foreach (['webhook_enabled' => '1', 'webhook_format' => 'teams', 'email_enabled' => '1', 'team_addresses' => 'soc@msp.example'] as $k => $v) {
            App::settings()->set($k, $v);
        }
        $alerts()->findingsChanged($cid, ['opened_ids' => [$fid], 'reopened_ids' => [], 'resolved_ids' => [], 'escalated_ids' => []], true);
        $hook = (string) $ctx->db->query("SELECT body FROM deliveries WHERE channel = 'webhook' AND subject LIKE '%Alert-test console%' ORDER BY id DESC LIMIT 1")->fetchColumn();
        Assert::contains('https://sentinel.msp.example/findings/' . $fid . '?act=assign', $hook);
        Assert::contains('https://sentinel.msp.example/findings/' . $fid . '?act=accept', $hook);
        $digest = (string) $ctx->db->query("SELECT body FROM deliveries WHERE channel = 'webhook' AND subject LIKE 'Alertactions Example:%' ORDER BY id DESC LIMIT 1")->fetchColumn();
        Assert::contains('findings?fix=first&client=' . $cid, $digest, 'the digest has Fix first');
        $mail = (string) $ctx->db->query("SELECT body FROM deliveries WHERE channel = 'email' AND recipient = 'soc@msp.example' AND subject LIKE '%Alert-test console%' ORDER BY id DESC LIMIT 1")->fetchColumn();
        Assert::contains('Assign to me: https://sentinel.msp.example/findings/' . $fid . '?act=assign', $mail);
        foreach (['webhook_enabled' => '0', 'email_enabled' => '0', 'team_addresses' => ''] as $k => $v) {
            App::settings()->set($k, $v);
        }
    },
    'alert buttons: the finding page opens with the action ready, changes nothing, and only for those allowed' => function (TestContext $ctx) use ($client): void {
        $cid = $client($ctx, 'Alertactions Example');
        $fid = (int) $ctx->db->query("SELECT id FROM findings WHERE client_id = {$cid} AND finding_key = 'port:203.0.113.190:2323'")->fetchColumn();
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $accept = $admin->get('/findings/' . $fid . '?act=accept')->body;
        Assert::contains('data-testid="act-hint"', $accept);
        Assert::true(preg_match('/id="st-accepted" value="accepted"\s+checked/', $accept) === 1, 'Accept the risk chosen');
        Assert::contains('required autofocus', $accept, 'the note is focused');
        Assert::same('open', (string) $ctx->db->query("SELECT status FROM findings WHERE id = {$fid}")->fetchColumn(), 'a GET changes nothing');
        $assign = $admin->get('/findings/' . $fid . '?act=assign')->body;
        Assert::contains('From the alert: click Assign to me', $assign);
        Assert::contains('btn-primary" autofocus', $assign);
        Assert::notContains('data-testid="act-hint"', $admin->get('/findings/' . $fid . '?act=delete')->body, 'unknown actions ignored');
        // Viewers can't triage or assign: no hint.
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'aaviewer'")->fetchColumn() === 0) {
            $ctx->createUser('aaviewer', 'viewer', 'Aaviewer-Pass-0001!');
        }
        Assert::notContains('data-testid="act-hint"', $ctx->login('aaviewer', 'Aaviewer-Pass-0001!')->get('/findings/' . $fid . '?act=accept')->body);
        // An archived client's finding: nothing can be changed, so no hint.
        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$cid}");
        Assert::notContains('data-testid="act-hint"', $admin->get('/findings/' . $fid . '?act=accept')->body, 'archived: no hint');
        $ctx->db->exec("UPDATE clients SET is_archived = 0 WHERE id = {$cid}");
        // Signed out: the button's page opens again after signing in (password and code), with the action ready.
        $ctx->login('admin', 'Admin-Pass-0001!'); // makes sure the admin's second factor is set up
        $c = $ctx->client();
        Assert::redirect('/login', $c->get('/findings/' . $fid . '?act=accept'));
        Assert::redirect('/login/2fa', $c->submit('/login', '/login', ['username' => 'admin', 'password' => 'Admin-Pass-0001!']));
        $ctx->allowFreshCode('admin');
        Assert::redirect('/findings/' . $fid . '?act=accept', $c->submit('/login/2fa', '/login/2fa', ['code' => $ctx->totp('admin')]), 'back to the button\'s page');
        Assert::contains('data-testid="act-hint"', $c->get('/findings/' . $fid . '?act=accept')->body);
        // Only this site's own paths are ever used.
        foreach (['//evil.example/x', '/\\evil.example', '/findings/1?x=<script>', 'https://evil.example', '/login', "/findings/1\r\nX: y"] as $bad) {
            Assert::same(null, \Sentinel\Auth\Auth::safeReturnPath($bad), 'refused: ' . $bad);
        }
        Assert::same('/findings/12?act=assign', \Sentinel\Auth\Auth::safeReturnPath('/findings/12?act=assign'));
        // A finding no longer open: no action offered.
        $ctx->db->exec("UPDATE findings SET status = 'accepted' WHERE id = {$fid}");
        Assert::notContains('data-testid="act-hint"', $admin->get('/findings/' . $fid . '?act=accept')->body);
        $ctx->db->exec("UPDATE findings SET status = 'open' WHERE id = {$fid}");
    },
    'authorization reminders (1.84): 30 and 7 days before the end, once each, to those who manage authorizations and see the client' => function (TestContext $ctx) use ($client, $alerts): void {
        $cid = $client($ctx, 'Reminder Example');
        $other = $client($ctx, 'Reminder Other Example');
        $adminId = (int) $ctx->db->query("SELECT id FROM users WHERE username = 'admin'")->fetchColumn();
        $ctx->db->exec("DELETE FROM scan_authorisations WHERE client_id IN ({$cid}, {$other})");
        $ctx->db->exec("UPDATE clients SET timezone = 'UTC', is_archived = 0, is_demo = 0 WHERE id IN ({$cid}, {$other})");
        $auth = static function (int $c, int $days) use ($ctx, $adminId): int {
            $ctx->db->exec("INSERT INTO scan_authorisations (client_id, approved_by_name, approved_by_role, approved_on, valid_from, valid_until, recorded_by, created_at)
                            VALUES ({$c}, 'Jo Example', 'Owner', UTC_DATE(), UTC_DATE() - INTERVAL 300 DAY, UTC_DATE() + INTERVAL {$days} DAY, {$adminId}, UTC_TIMESTAMP())");
            return (int) $ctx->db->lastInsertId();
        };
        $a1 = $auth($cid, 20);
        $auth($other, 90);
        // A technician limited to the other client: never told about this one (and technicians can't manage authorizations anyway).
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'remadmin'")->fetchColumn() === 0) {
            $u = $ctx->createUser('remadmin', 'admin', 'Remadmin-Pass-0001!');
            App::users()->setClients($u, [$other]);
            $ctx->db->exec("UPDATE users SET email = 'remadmin@msp.example' WHERE id = {$u}");
        }
        $ctx->db->exec("UPDATE users SET email = 'admin@msp.example', alert_email = 'immediate' WHERE id = {$adminId}");
        App::settings()->set('email_enabled', '1');
        $notes = static fn (string $user): int => (int) $ctx->db->query("SELECT COUNT(*) FROM notifications n JOIN users u ON u.id = n.user_id WHERE u.username = " . $ctx->db->quote($user) . " AND n.kind = 'authorisation_ending' AND n.title LIKE '%Reminder Example %'")->fetchColumn();
        $r = new AuthorisationReminders($ctx->db, $alerts());
        Assert::true($r->run() >= 1, 'a reminder sent');
        Assert::same(1, $notes('admin'), 'the admin is told');
        Assert::same(0, $notes('remadmin'), 'an admin who does not see this client is not');
        Assert::contains('ends in 20 days', (string) $ctx->db->query("SELECT title FROM notifications WHERE kind = 'authorisation_ending' AND title LIKE '%Reminder Example %' ORDER BY id DESC LIMIT 1")->fetchColumn());
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM deliveries WHERE channel = 'email' AND recipient = 'admin@msp.example' AND subject LIKE '%Reminder Example ends%'")->fetchColumn() === 1, 'emailed');
        $r->run();
        Assert::same(1, $notes('admin'), 'once per stage');
        // Seven days before: one more.
        $ctx->db->exec("UPDATE scan_authorisations SET valid_until = UTC_DATE() + INTERVAL 5 DAY WHERE id = {$a1}");
        $r->run();
        Assert::same(2, $notes('admin'), 'the 7-day reminder');
        $r->run();
        Assert::same(2, $notes('admin'));
        // A "renewal" that starts only after a gap: still reminded, and the gap is named.
        $ctx->db->exec("DELETE FROM authorisation_reminders WHERE authorisation_id = {$a1}");
        $ctx->db->exec("INSERT INTO scan_authorisations (client_id, approved_by_name, approved_by_role, approved_on, valid_from, valid_until, recorded_by, created_at)
                        VALUES ({$cid}, 'Jo Example', 'Owner', UTC_DATE(), UTC_DATE() + INTERVAL 20 DAY, UTC_DATE() + INTERVAL 400 DAY, {$adminId}, UTC_TIMESTAMP())");
        $gapAuth = (int) $ctx->db->lastInsertId();
        $r->run();
        Assert::same(3, $notes('admin'), 'reminded despite the later authorization');
        Assert::contains('only starts on', (string) $ctx->db->query("SELECT body FROM notifications WHERE kind = 'authorisation_ending' ORDER BY id DESC LIMIT 1")->fetchColumn());
        $ctx->db->exec("DELETE FROM scan_authorisations WHERE id = {$gapAuth}");
        // A renewal recorded that follows on: the chain goes on, no reminder.
        $auth($cid, 365);
        $r->run();
        Assert::same(3, $notes('admin'), 'renewed: quiet');
        // Archived clients get none.
        $ctx->db->exec("DELETE FROM scan_authorisations WHERE client_id = {$cid} AND valid_until > UTC_DATE() + INTERVAL 100 DAY");
        $ctx->db->exec("DELETE FROM authorisation_reminders");
        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$cid}");
        $r->run();
        Assert::same(3, $notes('admin'), 'archived: none');
        $ctx->db->exec("UPDATE clients SET is_archived = 0 WHERE id = {$cid}");
        // Internal scanning (a site's authorization through the agents): its own reminder, naming the site.
        $ctx->db->exec("INSERT INTO sites (client_id, name, is_default, created_at, updated_at) VALUES ({$cid}, 'Reminder HQ', 0, UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $site = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO internal_authorisations (client_id, site_id, approved_by_name, approved_by_role, approved_on, valid_from, valid_until, ranges, signed_payload, signature, recorded_by, created_at)
                        VALUES ({$cid}, {$site}, 'Jo Example', 'Owner', UTC_DATE(), UTC_DATE() - INTERVAL 30 DAY, UTC_DATE() + INTERVAL 10 DAY, '10.0.0.0/24', '{}', 'x', {$adminId}, UTC_TIMESTAMP())");
        $r->run();
        $last = $ctx->db->query("SELECT title, link FROM notifications WHERE kind = 'authorisation_ending' ORDER BY id DESC LIMIT 1")->fetch();
        Assert::contains('Internal scanning authorization for Reminder Example (Reminder HQ) ends in 10 days', (string) $last['title']);
        Assert::same('/clients/' . $cid . '/agents', (string) $last['link'], 'internal ones are renewed on the Agents page');
        // Once a day from the worker.
        App::settings()->set('auth_reminders_last_run', '');
        Assert::true($r->claimDaily(App::settings()), 'first claim today');
        Assert::true(!$r->claimDaily(App::settings()), 'not twice a day');
        App::settings()->set('email_enabled', '0');
    },
];
