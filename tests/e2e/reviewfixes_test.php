<?php

declare(strict_types=1);

/**
 * End-to-end tests for the 1.79.1 whole-application review fixes: atomic sign-in throttling, client-limited admins
 * (roles, users, integration links, scope overlaps), safer check templates, address masking in breach results, the
 * global pause for prospect scans, demo clients in the worker, the agent's authorization size check and the agent
 * audit-log limit. Made-up clients, names and documentation addresses only; nothing outside 127.0.0.1 is contacted.
 */

use Sentinel\Agent\Signer;
use Sentinel\Breach\BreachMonitor;
use Sentinel\Checks\Template;
use Sentinel\Checks\UnsupportedTemplate;
use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

/** Two clients and an admin limited to the first ("Seen Example"); returns [seen id, unseen id]. */
$setup = static function (TestContext $ctx): array {
    $id = static fn (string $n): int => (int) $ctx->db->query('SELECT id FROM clients WHERE name = ' . $ctx->db->quote($n))->fetchColumn();
    if ($id('Seen Example') === 0) {
        foreach (['Seen Example', 'Unseen Example'] as $name) {
            $ctx->db->prepare("INSERT INTO clients (name, timezone, created_at, updated_at) VALUES (:n, 'UTC', UTC_TIMESTAMP(), UTC_TIMESTAMP())")->execute(['n' => $name]);
        }
        $uid = $ctx->createUser('reviewlimitedadmin', 'admin', 'Reviewlimitedadmin-Pass-0001!');
        App::users()->setClients($uid, [$id('Seen Example')]);
    }
    return [$id('Seen Example'), $id('Unseen Example')];
};

return [
    'review fixes: a sign-in attempt is reserved before it is counted, and released when it succeeds' => function (TestContext $ctx): void {
        $limiter = App::limiter();
        $bucket = 'review-test:' . bin2hex(random_bytes(4));
        $ids = [];
        for ($i = 0; $i < 3; $i++) {
            $ids[] = $limiter->reserve($bucket, 3, 600);
        }
        Assert::true(!in_array(null, $ids, true), 'three reservations within the limit');
        Assert::same(null, $limiter->reserve($bucket, 3, 600), 'the fourth is refused');
        Assert::same(3, (int) $ctx->db->query('SELECT COUNT(*) FROM auth_throttle WHERE bucket = ' . $ctx->db->quote(hash('sha256', $bucket)))->fetchColumn(), 'a refused reservation leaves no row');
        $limiter->release((int) $ids[0]);
        Assert::true($limiter->reserve($bucket, 3, 600) !== null, 'a released attempt frees its place');
        $limiter->clear($bucket);

        // Through the sign-in form: wrong passwords count, a right one doesn't.
        $ctx->clearThrottle();
        $ctx->createUser('throttleuser', 'viewer', 'Throttleuser-Pass-0001!');
        $c = $ctx->client();
        $c->submit('/login', '/login', ['username' => 'throttleuser', 'password' => 'wrong-password']);
        $before = (int) $ctx->db->query('SELECT COUNT(*) FROM auth_throttle')->fetchColumn();
        Assert::true($before >= 2, 'a failed sign-in is recorded (per address and per user)');
        $ctx->login('throttleuser', 'Throttleuser-Pass-0001!');
        $ctx->clearThrottle();
    },

    'review fixes: a client-limited admin can\'t change a role held by someone who sees more' => function (TestContext $ctx) use ($setup): void {
        $setup($ctx);
        $rid = App::roles()->create('Review example role', 'Made-up role for the test.', ['findings.view'], 1);
        $holder = $ctx->createUser('roleholder', 'Review example role', 'Roleholder-Pass-0001!');
        App::users()->setClients($holder, null);
        $u = $ctx->login('reviewlimitedadmin', 'Reviewlimitedadmin-Pass-0001!');
        $page = $u->get('/admin/roles/' . $rid);
        Assert::contains('see clients you don', $page->body, 'the edit page says why it is locked');
        $res = $u->post('/admin/roles/' . $rid . '/delete', ['_csrf' => $page->csrf()]);
        Assert::status(403, $res, 'delete refused');
        Assert::same(1, (int) $ctx->db->query('SELECT COUNT(*) FROM roles WHERE id = ' . $rid)->fetchColumn(), 'the role is still there');
    },

    'review fixes: a client-limited admin sees only users within their clients' => function (TestContext $ctx) use ($setup): void {
        [$seen, $unseen] = $setup($ctx);
        $other = $ctx->createUser('otherclientuser', 'viewer', 'Otherclientuser-Pass-0001!');
        App::users()->setClients($other, [$unseen]);
        $same = $ctx->createUser('sameclientuser', 'viewer', 'Sameclientuser-Pass-0001!');
        App::users()->setClients($same, [$seen]);
        $u = $ctx->login('reviewlimitedadmin', 'Reviewlimitedadmin-Pass-0001!');
        $list = $u->get('/users')->body;
        Assert::contains('sameclientuser', $list);
        Assert::notContains('otherclientuser', $list, 'a user of another client is left out');
        Assert::notContains('>admin<', $list, 'an all-clients admin is left out');
        Assert::status(404, $u->get('/users/' . $other), 'their page answers 404');
        Assert::status(200, $u->get('/users/' . $same));
    },

    'review fixes: only admins who see every client link integrations; limited admins can\'t claim another client\'s scope' => function (TestContext $ctx) use ($setup): void {
        [$seen, $unseen] = $setup($ctx);
        $u = $ctx->login('reviewlimitedadmin', 'Reviewlimitedadmin-Pass-0001!');
        $csrf = $u->get('/clients/' . $seen)->csrf();
        Assert::status(403, $u->get('/clients/' . $seen . '/inventory/link'), 'inventory link form');
        Assert::status(403, $u->post('/clients/' . $seen . '/inventory/link', ['_csrf' => $csrf]), 'inventory link');
        Assert::status(403, $u->post('/clients/' . $seen . '/compliance/link', ['_csrf' => $csrf]), 'compliance link');

        $fields = ['approved_by_name' => 'Lee Example', 'approved_by_role' => 'Owner', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400),
            'valid_until' => gmdate('Y-m-d', time() + 86400 * 100), 'document_ref' => '', 'notes' => '', 'confirm' => '1'];
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        Assert::status(303, $admin->submit('/clients/' . $unseen . '/authorisations/new', '/clients/' . $unseen . '/authorisations', $fields + ['scope' => 'unseen-review.example']));
        $res = $u->submit('/clients/' . $seen . '/authorisations/new', '/clients/' . $seen . '/authorisations', $fields + ['scope' => 'unseen-review.example']);
        Assert::status(422, $res, 'refused');
        Assert::contains('Already in scope for another client: unseen-review.example', $res->body);
        Assert::notContains('Unseen Example', $res->body, 'the other client is not named');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM scan_authorisations WHERE client_id = {$seen}")->fetchColumn(), 'nothing saved');
    },

    'review fixes: check templates with side effects are refused, however they are written' => function (TestContext $ctx): void {
        $tpl = static fn (array $over = [], array $req = []): array => $over + [
            'id' => 'example-check', 'info' => ['name' => 'Example check', 'severity' => 'medium', 'tags' => 'exposure'],
            'http' => [$req + ['method' => 'GET', 'path' => ['{{BaseURL}}/status'], 'matchers' => [['type' => 'word', 'words' => ['ok']]]]],
        ];
        $refused = static function (array $t, string $why): void {
            try {
                Template::compile($t);
            } catch (UnsupportedTemplate) {
                return;
            }
            throw new \Sentinel\Tests\AssertionFailed('should be refused: ' . $why);
        };
        Template::compile($tpl());
        $refused($tpl([], ['path' => ['{{BaseURL}}/admin.php?action=reset']]), 'a reset in the query');
        $refused($tpl([], ['path' => ['{{BaseURL}}/index.php?do=wipe_all']]), 'a wipe in the query');
        $refused($tpl([], ['path' => ['{{BaseURL}}/api?cmd=deactivate']]), 'a deactivation');
        $refused($tpl([], ['path' => ['{{BaseURL}}/index.php?step=launch.php']]), 'an installer launch in the query');
        $refused($tpl(['info' => ['name' => 'Example App - Unauthenticated Database Reset', 'severity' => 'high', 'tags' => 'cve']]), 'a database reset by name');
        $refused($tpl(['info' => ['name' => 'Example Plugin - Disconnect Plugin', 'severity' => 'medium', 'tags' => 'cve']]), 'a disconnect by name');
        $refused($tpl(['id' => 'CVE-2024-7714']), 'a reviewed unsafe template');
        $refused($tpl(['variables' => ['a' => 'do_reset_site']], ['path' => ['{{BaseURL}}/?{{a}}=1']]), 'an action in a variable');
        $refused($tpl([], ['path' => ['{{BaseURL}}/?do_%72eset=1']]), 'a percent-encoded action');
        // The shipped pack loads without any of them.
        $meta = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/src/Checks/pack/meta.json'), true);
        Assert::same(3970, (int) $meta['count'], 'pack count');
        Assert::true(!str_contains((string) file_get_contents(dirname(__DIR__, 2) . '/src/Checks/pack/pack-1.json'), '"CVE-2024-7714"'), 'not in the pack');
    },

    'review fixes: breach results mask whole addresses, whatever characters they hold' => function (TestContext $ctx): void {
        $m = BreachMonitor::maskAll('Seen: jörg@breach.example, o\'brien@breach.example and o&apos;brien@breach.example.');
        Assert::notContains('örg@', $m);
        Assert::notContains('brien@', $m);
        Assert::contains('j***', $m);
        Assert::contains('o***', $m);
        Assert::notContains('bob@', BreachMonitor::maskAll('bob@exämple.example'), 'an internationalized domain');
        Assert::notContains('john doe', BreachMonitor::maskAll('"john doe"@breach.example'), 'a quoted local part');
        Assert::same('plain text, no address', BreachMonitor::maskAll('plain text, no address'));
    },

    'review fixes: prospect scans stop while all scanning is paused' => function (TestContext $ctx): void {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        App::settings()->set('scanning_paused', '1');
        try {
            $before = (int) $ctx->db->query('SELECT COUNT(*) FROM prospect_scans')->fetchColumn();
            $res = $admin->submit('/prospects', '/prospects', ['company' => 'Paused Example', 'domain' => 'paused-prospect.example']);
            Assert::contains('All scanning is paused', $res->body);
            Assert::same($before, (int) $ctx->db->query('SELECT COUNT(*) FROM prospect_scans')->fetchColumn(), 'no scan saved');
        } finally {
            App::settings()->set('scanning_paused', '0');
        }
    },

    'review fixes: the worker cancels a job for a demo client' => function (TestContext $ctx): void {
        $ctx->db->exec("INSERT INTO clients (name, timezone, is_demo, created_at, updated_at) VALUES ('Demo Review Example', 'UTC', 1, UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO scan_jobs (client_id, job_type, trigger_type, status, outside_window, payload, created_at) VALUES ({$cid}, 'ports', 'manual', 'queued', 1, '{}', UTC_TIMESTAMP())");
        $job = (int) $ctx->db->lastInsertId();
        $ctx->cli('bin/worker.php', ['--no-schedule', '--job=' . $job]);
        Assert::same('cancelled', (string) $ctx->db->query("SELECT status FROM scan_jobs WHERE id = {$job}")->fetchColumn());
    },

    'review fixes: the agent refuses an authorization larger than it allows' => function (TestContext $ctx): void {
        $s = Signer::fromAppKey(str_repeat("\x05", 32));
        $ranges = array_map(static fn (int $i): string => '10.' . $i . '.0.0/16', range(1, 5));
        $auth = $s->sign(['v' => 1, 'type' => 'internal_authorisation', 'site_id' => 1, 'client_id' => 1, 'timezone' => 'UTC',
            'valid_from' => gmdate('Y-m-d', time() - 86400), 'valid_until' => gmdate('Y-m-d', time() + 86400), 'ranges' => $ranges]);
        $job = $s->sign(['v' => 1, 'type' => 'agent_job', 'job_id' => 9, 'agent_id' => 1, 'site_id' => 1, 'client_id' => 1,
            'kind' => 'full', 'ports' => [22], 'targets' => ['10.1.0.0/24'], 'udp_ports' => [], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600), 'authorisation' => $auth]);
        $v = new \Sentinel\AgentClient\JobVerifier($s->publicKey(), 1, 1, 1);
        Assert::same('authorization is larger than allowed', $v->verify($job['payload'], $job['signature'], []));
    },

    'review fixes: agent reports are audited at most a set number of times an hour' => function (TestContext $ctx): void {
        $limited = new \ReflectionMethod(\Sentinel\Agent\AgentKernel::class, 'auditLimited');
        $agent = ['id' => 990001, 'client_id' => 0, 'site_id' => 0];
        App::limiter()->clear('agent-audit:990001:agent.move_reported');
        for ($i = 0; $i < \Sentinel\Agent\AgentKernel::AUDIT_PER_HOUR + 5; $i++) {
            $limited->invoke(null, $agent, 'agent.move_reported', ['client_id' => 0, 'ok' => false]);
        }
        Assert::same(\Sentinel\Agent\AgentKernel::AUDIT_PER_HOUR, (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'agent.move_reported' AND target_id = 990001")->fetchColumn());
        $url = new \ReflectionMethod(\Sentinel\Agent\AgentKernel::class, 'isServerUrl');
        Assert::true($url->invoke(null, 'https://sentinel.example/'), 'an https address');
        foreach (['javascript:alert(1)', 'ftp://sentinel.example/', 'https://user:pw@sentinel.example/', 'not a url'] as $bad) {
            Assert::true(!$url->invoke(null, $bad), 'refused: ' . $bad);
        }
    },
];
