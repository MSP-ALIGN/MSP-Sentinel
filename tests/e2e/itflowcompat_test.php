<?php

declare(strict_types=1);

/**
 * End-to-end tests for ITFlow 26.12 compatibility (1.79.2): ITFlow now checks the key's user's role on every API call
 * and says what is missing, reopening an open ticket answers 400, and endpoints missing from its permission table
 * (such as a board build's) are refused. Against the mock ITFlow API (tests/mocks/itflow_mock.php on 127.0.0.1);
 * never a real ITFlow. Made-up data only.
 */

use Sentinel\Core\App;
use Sentinel\Itflow\ItflowClient;
use Sentinel\Itflow\ItflowException;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

$base = static fn (TestContext $ctx): string => str_replace('/ninja', '/itflow', (string) (require $ctx->configPath)['testing']['ninjaone_base_url']);
$key = 'itflow-test-key-0123456789abcdef';
/** Run $fn with itflow-fail.json set to $fail, then remove it. */
$withFail = static function (TestContext $ctx, array $fail, callable $fn): void {
    $file = dirname($ctx->feedsLog) . '/itflow-fail.json';
    file_put_contents($file, json_encode($fail));
    try {
        $fn();
    } finally {
        @unlink($file);
    }
};
/** The exception $fn throws (fails the test when it throws none). */
$thrown = static function (callable $fn): ItflowException {
    try {
        $fn();
    } catch (ItflowException $ex) {
        return $ex;
    }
    throw new \Sentinel\Tests\AssertionFailed('expected ITFlow to refuse');
};

return [
    'ITFlow 26.12: a ticket already resolved or reopened by someone else counts as done; a closed one is still refused' => function (TestContext $ctx) use ($base, $key, $thrown): void {
        @unlink(dirname($ctx->feedsLog) . '/itflow-fail.json');
        // The mock opens tickets only for clients in its list: add a made-up one (kept for other tests).
        $clientsFile = dirname($ctx->feedsLog) . '/itflow-clients.json';
        $list = json_decode((string) @file_get_contents($clientsFile), true) ?: [];
        if (!in_array(9301, array_map('intval', array_column($list, 'client_id')), true)) {
            $list[] = ['client_id' => 9301, 'client_name' => 'Compat Example', 'client_archived_at' => null, 'client_updated_at' => '2026-12-07 10:00:00'];
            file_put_contents($clientsFile, json_encode($list));
        }
        $c = new ItflowClient($base($ctx), $key, true);
        $t = $c->createTicket(9301, 'Compatibility example', '<p>Made-up ticket.</p>', 'Low');
        $c->resolveTicket(9301, $t['id']);
        Assert::same('resolved', $c->ticketStatus($t['id']));
        $c->resolveTicket(9301, $t['id']); // ITFlow: success False, the ticket already resolved
        $c->reopenTicket(9301, $t['id']);
        Assert::same('open', $c->ticketStatus($t['id']));
        $c->reopenTicket(9301, $t['id']); // ITFlow 26.12: 400 "is open already"
        Assert::same('open', $c->ticketStatus($t['id']));
        // Closed in ITFlow: reopening is refused, and the refusal is passed on (Sentinel replaces the ticket then).
        $store = dirname($ctx->feedsLog) . '/itflow-tickets.json';
        $state = json_decode((string) file_get_contents($store), true);
        foreach ($state['tickets'] as $i => $row) {
            if ((int) $row['id'] === $t['id']) {
                $state['tickets'][$i]['status'] = 'closed';
            }
        }
        file_put_contents($store, json_encode($state));
        $ex = $thrown(static fn () => $c->reopenTicket(9301, $t['id']));
        Assert::same(ItflowException::KIND_REFUSED, $ex->kind);
        Assert::contains('closed', $ex->getMessage());
    },

    'ITFlow 26.12: refusals show what ITFlow says is missing; a refused board endpoint means no boards' => function (TestContext $ctx) use ($base, $key, $withFail, $thrown): void {
        $c = new ItflowClient($base($ctx), $key, true);
        Assert::true($c->boards() !== null, 'boards listed normally');
        $withFail($ctx, ['boards_403' => true], static function () use ($c): void {
            Assert::same(null, $c->boards(), 'an endpoint ITFlow does not map: no boards, not a key problem');
        });
        $withFail($ctx, ['boards_role_403' => true], static function () use ($c, $thrown): void {
            $ex = $thrown(static fn () => $c->boards());
            Assert::same(ItflowException::KIND_REFUSED, $ex->kind, 'any other refusal is an error for this call, so the last good list is kept');
            Assert::contains('This needs Read on Support', $ex->getMessage());
        });
        $withFail($ctx, ['tickets_403' => true], static function () use ($c, $thrown): void {
            $ex = $thrown(static fn () => $c->checkTickets());
            Assert::same(ItflowException::KIND_AUTH, $ex->kind, 'a role without Support stops the run');
            Assert::contains('This needs Read on Support', $ex->getMessage(), 'ITFlow\'s own reason');
            Assert::notContains('write level', $ex->getMessage());
        });
        $withFail($ctx, ['user_inactive' => true], static function () use ($c, $thrown): void {
            Assert::contains('inactive, archived', $thrown(static fn () => $c->clients())->getMessage());
        });
        $c->checkTickets(); // allowed again
    },

    'ITFlow 26.12: Test connection also reads one ticket and says when tickets are refused' => function (TestContext $ctx) use ($base, $key, $withFail): void {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow', ['url' => $base($ctx), 'api_key' => $key, 'enabled' => '0']);
        $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow/test', []);
        Assert::contains('It can read tickets; to open and update them its user needs Support at Modify.', $admin->get('/admin/integrations/itflow')->body);
        $withFail($ctx, ['tickets_403' => true], static function () use ($admin): void {
            $before = App::settings()->get('tickets_enabled');
            App::settings()->set('tickets_enabled', '1');
            try {
                $admin->submit('/admin/integrations/itflow', '/admin/integrations/itflow/test', []);
                $page = $admin->get('/admin/integrations/itflow')->body;
                Assert::contains('Tickets: ITFlow refused the API key', $page);
                Assert::contains('This needs Read on Support', $page);
                Assert::contains('Tickets:', (string) App::settings()->get('itflow_test_result'));
            } finally {
                App::settings()->set('tickets_enabled', (string) $before);
            }
        });
    },
];
