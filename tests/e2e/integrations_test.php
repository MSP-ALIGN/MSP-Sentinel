<?php

declare(strict_types=1);

/**
 * End-to-end tests for the Integrations overview (1.67): one card per integration with its status, each opening its
 * own settings page; only users who manage integrations see them. Made-up data only.
 */

use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

return [
    'integrations (1.67): cards with status open each integration\'s own settings page' => function (TestContext $ctx): void {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $admin->get('/admin/integrations')->body;
        foreach (['itflow', 'ninjaone', 'mspalign', 'breach', 'sso'] as $key) {
            Assert::contains('href="/admin/integrations/' . $key . '"', $page, 'card for ' . $key);
        }
        Assert::contains('class="card h-100 integration-card"', $page);
        Assert::notContains('id="itflow"', $page, 'the overview shows cards, not the settings forms');
        Assert::notContains(' style="', $page, 'no inline styles (strict CSP)');
        // A settings page shows its own settings only, with the way back.
        $it = $admin->get('/admin/integrations/itflow');
        Assert::status(200, $it);
        Assert::contains('id="itflow"', $it->body);
        Assert::notContains('id="breach"', $it->body);
        Assert::contains('All integrations', $it->body);
        foreach (['ninjaone', 'mspalign', 'breach', 'sso'] as $key) {
            $res = $admin->get('/admin/integrations/' . $key);
            Assert::status(200, $res);
            Assert::contains('id="' . $key . '"', $res->body);
        }
        Assert::status(404, $admin->get('/admin/integrations/nonesuch'));
        // The status follows the settings: Sign in with Microsoft set up but off shows "Off".
        $s = App::settings();
        $before = [$s->get('sso_entra_tenant'), $s->getSecret('sso_entra_secret'), $s->get('sso_entra_enabled')];
        $s->set('sso_entra_tenant', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');
        $s->setSecret('sso_entra_secret', 'made-up-secret-value');
        $s->set('sso_entra_enabled', '0');
        try {
            $html = $admin->get('/admin/integrations')->body;
            Assert::true(preg_match('#href="/admin/integrations/sso".*?</a>#s', $html, $m) === 1, 'Microsoft card found');
            Assert::contains('</i>Off</span>', $m[0], 'Microsoft card says Off');
        } finally {
            $s->set('sso_entra_tenant', $before[0]);
            $s->setSecret('sso_entra_secret', $before[1]);
            $s->set('sso_entra_enabled', $before[2]);
        }
        // ITFlow: client sync and tickets are switched on separately; only a part that is on can need attention.
        $keys = ['itflow_url', 'itflow_enabled', 'itflow_last_ok', 'tickets_enabled', 'tickets_last_ok'];
        $saved = array_combine($keys, array_map(static fn (string $k): string => $s->get($k), $keys));
        $savedKey = $s->getSecret('itflow_api_key');
        $itCard = static function () use ($admin): string {
            $html = $admin->get('/admin/integrations')->body;
            Assert::true(preg_match('#href="/admin/integrations/itflow".*?</a>#s', $html, $m) === 1, 'ITFlow card found');
            return $m[0];
        };
        try {
            $s->set('itflow_url', 'https://itflow.example');
            $s->setSecret('itflow_api_key', 'made-up-key');
            $s->set('itflow_enabled', '0');
            $s->set('itflow_last_ok', '1');
            $s->set('tickets_enabled', '1');
            $s->set('tickets_last_ok', '1');
            Assert::contains('</i>On</span>', $itCard(), 'tickets on, sync off: On');
            $s->set('tickets_last_ok', '0');
            Assert::contains('</i>Needs attention</span>', $itCard(), 'the last ticket run failed');
            $s->set('tickets_enabled', '0');
            Assert::contains('</i>Off</span>', $itCard(), 'a failed run of a part that is off does not count');
            $s->set('itflow_enabled', '1');
            Assert::contains('</i>On</span>', $itCard(), 'sync on, tickets off and stale');
        } finally {
            foreach ($saved as $k => $v) {
                $s->set($k, $v);
            }
            $s->setSecret('itflow_api_key', $savedKey);
        }
        // Only for people who manage integrations, for every client.
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'integrationstech'")->fetchColumn() === 0) {
            $ctx->createUser('integrationstech', 'technician', 'Integrationstech-Pass1!');
        }
        $tech = $ctx->login('integrationstech', 'Integrationstech-Pass1!');
        Assert::status(403, $tech->get('/admin/integrations'));
        Assert::status(403, $tech->get('/admin/integrations/itflow'));
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'integrationsscoped'")->fetchColumn() === 0) {
            $sid = $ctx->createUser('integrationsscoped', 'admin', 'Integrationsscoped-Pass1!');
            $ctx->db->exec("UPDATE users SET all_clients = 0 WHERE id = {$sid}");
        }
        $scoped = $ctx->login('integrationsscoped', 'Integrationsscoped-Pass1!');
        Assert::status(403, $scoped->get('/admin/integrations/itflow'), 'integrations.manage without every client');
    },
];
