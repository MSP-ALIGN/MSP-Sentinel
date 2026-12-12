<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.81.0: the weekly Warnings ticket can be turned off (Administration → Integrations → ITFlow,
 * setting tickets_weekly_enabled). Against the mock ITFlow API (tests/mocks/itflow_mock.php on 127.0.0.1; clients in
 * itflow-clients.json, tickets sent in itflow-tickets.json). Never contacts a real ITFlow or scans a real host. Made-up
 * data only.
 */

use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

$base = static fn (TestContext $ctx): string => str_replace('/ninja', '/itflow', (string) (require $ctx->configPath)['testing']['ninjaone_base_url']);
$key = 'itflow-test-key-0123456789abcdef';
$sent = static fn (TestContext $ctx): array => json_decode((string) @file_get_contents(dirname($ctx->feedsLog) . '/itflow-tickets.json'), true) ?: ['tickets' => [], 'replies' => []];
/** The fields the ITFlow form posts, tickets on; $weekly null leaves the 1.81 fields out (an older page). */
$form = static fn (TestContext $ctx, ?bool $weekly): array => ['url' => $base($ctx), 'api_key' => $key, 'enabled' => '1', 'tickets' => '1']
    + ($weekly === null ? [] : ['weekly_form' => '1'] + ($weekly ? ['weekly' => '1'] : []));
/** One linked client (ITFlow 830), created once by the sync. */
$client = static function (TestContext $ctx) use ($form): int {
    file_put_contents(dirname($ctx->feedsLog) . '/itflow-clients.json', json_encode([
        ['client_id' => 830, 'client_name' => 'Weekly Example Co', 'client_archived_at' => null, 'client_updated_at' => '2026-12-01 10:00:00'],
    ]));
    App::settings()->set('itflow_tag_filter', '0');
    App::itflowSync()->sync();
    $id = (int) $ctx->db->query('SELECT id FROM clients WHERE itflow_client_id = 830')->fetchColumn();
    Assert::true($id > 0, 'client synced');
    return $id;
};
$finding = static function (TestContext $ctx, int $cid, string $key, string $sev, string $title, int $daysAgo = 0): int {
    $ctx->db->prepare("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, status, first_seen, last_seen, opened_at, due_at)
                       VALUES (:c, :k, 'email', :s, :ti, 'Made-up test finding.', 'weekly.example', '', 'open',
                               UTC_TIMESTAMP() - INTERVAL :d DAY, UTC_TIMESTAMP(), UTC_TIMESTAMP() - INTERVAL :d2 DAY, UTC_TIMESTAMP() + INTERVAL 14 DAY)")
        ->execute(['c' => $cid, 'k' => $key, 's' => $sev, 'ti' => $title, 'd' => $daysAgo, 'd2' => $daysAgo]);
    return (int) $ctx->db->lastInsertId();
};

return [
    'weekly Warnings ticket (1.81): on by default; only admins change it, with CSRF; audited; an older form keeps it' => function (TestContext $ctx) use ($form): void {
        $ctx->db->exec("DELETE FROM settings WHERE name = 'tickets_weekly_enabled'");
        Assert::same('1', App::settings()->fresh('tickets_weekly_enabled'), 'on by default (upgrades change nothing)');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, true));
        $page = $admin->get('/admin/integrations/itflow')->body;
        Assert::true(preg_match('/id="itflow-weekly" name="weekly" value="1"\s+checked/', $page) === 1, 'tickbox shown, ticked');
        Assert::contains('Weekly Warnings ticket', $page);
        Assert::contains('name="weekly_form" value="1"', $page);

        // Without CSRF: refused, nothing changes.
        Assert::status(400, $admin->post('/admin/integrations/itflow', $form($ctx, false)), 'no CSRF token');
        Assert::same('1', App::settings()->fresh('tickets_weekly_enabled'));
        // Technicians can't change integrations.
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'wkltech'")->fetchColumn() === 0) {
            $ctx->createUser('wkltech', 'technician', 'Wkltech-Pass-001!');
        }
        $tech = $ctx->login('wkltech', 'Wkltech-Pass-001!');
        Assert::status(403, $tech->post('/admin/integrations/itflow', ['_csrf' => $tech->get('/')->csrf()] + $form($ctx, false)), 'technician refused');
        Assert::same('1', App::settings()->fresh('tickets_weekly_enabled'));

        // Unticked: off, and audited.
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, false));
        Assert::same('0', App::settings()->fresh('tickets_weekly_enabled'), 'off');
        Assert::true(preg_match('/id="itflow-weekly" name="weekly" value="1"\s+checked/', $admin->get('/admin/integrations/itflow')->body) === 0, 'shown unticked');
        $details = (string) $ctx->db->query("SELECT details FROM audit_log WHERE action = 'settings.itflow_updated' ORDER BY id DESC LIMIT 1")->fetchColumn();
        Assert::contains('"tickets_weekly_enabled":false', $details, 'audited');
        // An older page without the field (no marker) keeps the saved value, off or on.
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, null));
        Assert::same('0', App::settings()->fresh('tickets_weekly_enabled'), 'older form keeps it off');
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, true));
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, null));
        Assert::same('1', App::settings()->fresh('tickets_weekly_enabled'), 'older form keeps it on');
        App::settings()->set('tickets_enabled', '0');
        App::settings()->set('itflow_enabled', '0');
    },
    'weekly Warnings ticket off: Fails still get tickets, Warnings none; back on, only Warnings found from then are new' => function (TestContext $ctx) use ($form, $client, $finding, $sent): void {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        @unlink(dirname($ctx->feedsLog) . '/itflow-tickets.json');
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, true));
        $cid = $client($ctx);
        $ofClient = static fn (): array => array_values(array_filter($sent($ctx)['tickets'], static fn (array $t): bool => (int) $t['client_id'] === 830));
        $weekly = static fn (): array => array_values(array_filter($ofClient(), static fn (array $t): bool => str_contains($t['ticket_subject'], 'security warning')));

        // Off: a new Fail gets its ticket; a new Warning gets none, on any number of runs.
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, false));
        $finding($ctx, $cid, 'email:weekly.example:dkim_missing', 'fail', 'No DKIM signing for this domain');
        $finding($ctx, $cid, 'email:weekly.example:dmarc_none', 'warn', 'DMARC policy is none');
        App::itflowTickets()->run();
        App::itflowTickets()->run();
        Assert::same(1, count($ofClient()), 'the Fail ticket only');
        Assert::contains('[Sentinel] Fail: No DKIM signing', $ofClient()[0]['ticket_subject']);
        Assert::same([], $weekly(), 'no weekly ticket while off');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM itflow_tickets WHERE kind = 'weekly' AND client_id = {$cid}")->fetchColumn(), 'no weekly row either');
        // The Warning is still in Sentinel.
        Assert::contains('DMARC policy is none', $admin->get('/clients/' . $cid . '/findings')->body);

        // An old weekly ticket (30 days ago) and the Warning above (from while it was off): turning it back on doesn't
        // mark that Warning new, so no ticket.
        $ctx->db->exec("INSERT INTO itflow_tickets (client_id, kind, finding_id, provider, severity_at_open, state, itflow_ticket_id, reference, created_at)
                        VALUES ({$cid}, 'weekly', NULL, 'itflow', 'warn', 'open', 9830, 'TCK-9830', UTC_TIMESTAMP() - INTERVAL 30 DAY)");
        $ctx->db->exec("UPDATE findings SET opened_at = UTC_TIMESTAMP() - INTERVAL 10 DAY, first_seen = UTC_TIMESTAMP() - INTERVAL 10 DAY WHERE client_id = {$cid} AND severity = 'warn'");
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, true));
        Assert::true(App::settings()->fresh('tickets_weekly_resumed') >= gmdate('Y-m-d H:i:s', time() - 60), 'resumed now');
        App::itflowTickets()->run();
        Assert::same([], $weekly(), 'no burst of old Warnings after turning it back on');

        // A Warning found after turning it back on: one weekly ticket, only that one marked new, the old one listed.
        $finding($ctx, $cid, 'email:weekly.example:spf_soft', 'warn', 'SPF ends in softfail');
        App::itflowTickets()->run();
        $w = $weekly();
        Assert::same(1, count($w), 'one weekly ticket');
        Assert::contains('1 new security warning(s) this week', $w[0]['ticket_subject']);
        Assert::contains('<strong>NEW</strong> SPF ends in softfail', $w[0]['ticket_details']);
        Assert::contains('DMARC policy is none', $w[0]['ticket_details'], 'older open Warnings still listed');
        Assert::notContains('<strong>NEW</strong> DMARC', $w[0]['ticket_details'], 'but not marked new');

        // Turning ITFlow tickets off and on (the weekly switch untouched) keeps the pre-1.81 behavior: a Warning found
        // since the client's last weekly ticket is still new a week later.
        $ctx->db->exec("UPDATE itflow_tickets SET created_at = UTC_TIMESTAMP() - INTERVAL 8 DAY WHERE kind = 'weekly' AND client_id = {$cid}");
        $ctx->db->exec("UPDATE findings SET opened_at = UTC_TIMESTAMP() - INTERVAL 9 DAY, first_seen = UTC_TIMESTAMP() - INTERVAL 9 DAY WHERE client_id = {$cid} AND severity = 'warn'");
        $ctx->db->exec("UPDATE settings SET value = '2001-01-01 00:00:00' WHERE name IN ('tickets_weekly_resumed', 'tickets_weekly_since')");
        $finding($ctx, $cid, 'email:weekly.example:mta_sts', 'warn', 'No MTA-STS policy', 2);
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', ['tickets' => '0'] + $form($ctx, true));
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, true));
        Assert::same('2001-01-01 00:00:00', App::settings()->fresh('tickets_weekly_resumed'), 'tickets off and on: not a weekly resume');
        App::itflowTickets()->run();
        Assert::same(2, count($weekly()), 'the Warning from 2 days ago still gets its weekly ticket');
        Assert::contains('<strong>NEW</strong> No MTA-STS policy', $weekly()[1]['ticket_details']);

        // Tickets and the weekly switch turned on in one save from both off: no burst either.
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', ['tickets' => '0'] + $form($ctx, false));
        $ctx->db->exec("UPDATE itflow_tickets SET created_at = UTC_TIMESTAMP() - INTERVAL 8 DAY WHERE kind = 'weekly' AND client_id = {$cid}");
        $finding($ctx, $cid, 'email:weekly.example:bimi', 'warn', 'No BIMI record', 1);
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', $form($ctx, true));
        App::itflowTickets()->run();
        Assert::same(2, count($weekly()), 'Warnings from before both were turned on: not new');

        // Off for later tests.
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', ['enabled' => '0'] + $form($ctx, true));
        App::settings()->set('tickets_enabled', '0');
        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$cid}");
    },
];
