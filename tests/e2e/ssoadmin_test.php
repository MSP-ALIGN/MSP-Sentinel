<?php

declare(strict_types=1);

/**
 * End-to-end tests for admin-side Microsoft sign-in (1.75), against the mock sign-in service and mock Microsoft Graph
 * (tests/mocks/entra_mock.php, graph_mock.php), never Microsoft: admins link users from the Microsoft 365 directory;
 * "Require Microsoft sign-in" stops Sentinel passwords except on emergency accounts, with its safety checks; and the
 * 15-minute directory check blocks (and later unblocks) users whose Microsoft 365 account is disabled or deleted,
 * ending their sessions and refusing sign-in and API tokens. Made-up tenant, app and accounts only.
 */

use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\HttpClient;
use Sentinel\Tests\TestContext;

const ADM_TENANT = 'abababab-abab-4bab-8bab-abababababab';
const ADM_CLIENT = 'cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd';
const OID_TECH = '11111111-aaaa-4aaa-8aaa-111111111111';
const OID_ADMIN = '22222222-aaaa-4aaa-8aaa-222222222222';
const OID_BG = '33333333-aaaa-4aaa-8aaa-333333333333';
const OID_GUEST = '44444444-aaaa-4aaa-8aaa-444444444444';
const OID_OFF = '55555555-aaaa-4aaa-8aaa-555555555555';
const OID_THIRD = '66666666-aaaa-4aaa-8aaa-666666666666';

/** The made-up directory (overrides per test) and the claims the next Microsoft sign-in returns. */
$directory = static function (TestContext $ctx, array $overrides = [], array $claims = [], array $extra = []): void {
    $people = [
        OID_TECH => ['id' => OID_TECH, 'displayName' => 'Dana Example', 'userPrincipalName' => 'dana@msp.example', 'mail' => 'dana@msp.example', 'accountEnabled' => true, 'userType' => 'Member'],
        OID_ADMIN => ['id' => OID_ADMIN, 'displayName' => 'Alex Example', 'userPrincipalName' => 'alex@msp.example', 'mail' => 'alex@msp.example', 'accountEnabled' => true, 'userType' => 'Member'],
        OID_BG => ['id' => OID_BG, 'displayName' => 'Blair Example', 'userPrincipalName' => 'blair@msp.example', 'mail' => '', 'accountEnabled' => true, 'userType' => 'Member'],
        OID_GUEST => ['id' => OID_GUEST, 'displayName' => 'Dani Guest', 'userPrincipalName' => 'dani_partner.example#EXT#@msp.example', 'mail' => '', 'accountEnabled' => true, 'userType' => 'Guest'],
        OID_OFF => ['id' => OID_OFF, 'displayName' => 'Dale Example', 'userPrincipalName' => 'dale@msp.example', 'mail' => '', 'accountEnabled' => false, 'userType' => 'Member'],
        OID_THIRD => ['id' => OID_THIRD, 'displayName' => 'Drew Example', 'userPrincipalName' => 'drew@msp.example', 'mail' => '', 'accountEnabled' => true, 'userType' => 'Member'],
    ];
    foreach ($overrides as $oid => $o) {
        if ($o === null) {
            unset($people[$oid]); // deleted in Microsoft 365
        } else {
            $people[$oid] = array_merge($people[$oid], $o);
        }
    }
    $dir = dirname($ctx->configPath) . '/entra';
    @mkdir($dir, 0700, true);
    file_put_contents($dir . '/scenario.json', json_encode(['directory' => array_values($people), 'claims' => (object) $claims, 'tamper' => []] + $extra));
};
/** Sign-in with Microsoft set up for the made-up tenant, and the made-up users. */
$setup = static function (TestContext $ctx): array {
    $s = App::settings();
    $s->set('sso_entra_tenant', ADM_TENANT);
    $s->set('sso_entra_client', ADM_CLIENT);
    $s->setSecret('sso_entra_secret', 'mock-client-secret-value');
    $s->set('sso_entra_enabled', '1');
    $s->set('sso_required', '0');
    $s->set('sso_dir_checked_at', '');
    $s->set('sso_dir_status', '');
    $ids = [];
    foreach (['dirtech' => 'technician', 'dirtwo' => 'technician', 'dirbg' => 'admin'] as $name => $role) {
        $id = (int) $ctx->db->query('SELECT id FROM users WHERE username = ' . $ctx->db->quote($name))->fetchColumn();
        $ids[$name] = $id > 0 ? $id : $ctx->createUser($name, $role, ucfirst($name) . '-Pass-0001!');
    }
    $ids['admin'] = (int) $ctx->db->query("SELECT id FROM users WHERE username = 'admin'")->fetchColumn();
    $ctx->db->exec("UPDATE users SET sso_subject = NULL, sso_name = '', sso_blocked_at = NULL, sso_blocked_reason = '', break_glass = 0, password_login = 1 WHERE username IN ('dirtech', 'dirtwo', 'dirbg', 'admin')");
    $ctx->clearThrottle();
    return $ids;
};
/** Through the mock's authorize, back to the callback: a Microsoft sign-in in this browser. */
$msSignIn = static function (HttpClient $c): \Sentinel\Tests\HttpResult {
    $authorize = (string) $c->get('/login/sso')->location();
    $ch = curl_init($authorize);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_FOLLOWLOCATION => false]);
    $raw = (string) curl_exec($ch);
    curl_close($ch);
    preg_match('/^Location: (.+)$/mi', $raw, $m);
    $q = [];
    parse_str((string) parse_url(trim($m[1] ?? ''), PHP_URL_QUERY), $q);
    return $c->get('/login/sso/callback?' . http_build_query(['code' => $q['code'] ?? '', 'state' => $q['state'] ?? '']));
};
/** A user links their own Microsoft account under My profile (Microsoft proves it), as the mock's claims say. */
$selfLink = static function (HttpClient $u, string $password): void {
    $start = $u->post('/profile/sso-link', ['_csrf' => $u->get('/profile')->csrf(), 'my_password' => $password]);
    $ch = curl_init((string) $start->location());
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_FOLLOWLOCATION => false]);
    $raw = (string) curl_exec($ch);
    curl_close($ch);
    preg_match('/^Location: (.+)$/mi', $raw, $m);
    $q = [];
    parse_str((string) parse_url(trim($m[1] ?? ''), PHP_URL_QUERY), $q);
    $u->get('/login/sso/callback?' . http_build_query(['code' => $q['code'] ?? '', 'state' => $q['state'] ?? '']));
};
/** An admin links a user to a directory account (with their own password). */
$link = static function (HttpClient $admin, int $uid, string $oid, string $password = 'Admin-Pass-0001!'): void {
    $admin->submit('/users/' . $uid, '/users/' . $uid . '/sso-directory-link', ['oid' => $oid, 'my_password' => $password]);
};
/** The user edit form, as an admin saves it (emergency account on or off). */
$saveUser = static function (TestContext $ctx, HttpClient $admin, int $uid, bool $breakGlass, string $role = 'admin'): void {
    $rid = (int) $ctx->db->query('SELECT id FROM roles WHERE role_key = ' . $ctx->db->quote($role))->fetchColumn();
    $u = $ctx->db->query('SELECT display_name, email FROM users WHERE id = ' . $uid)->fetch();
    $admin->submit('/users/' . $uid, '/users/' . $uid, ['display_name' => $u['display_name'], 'email' => $u['email'], 'role_id' => (string) $rid, 'is_active' => '1',
        'all_clients' => '1', 'password_field' => '1', 'password_login' => '1', 'break_glass_field' => '1', 'break_glass' => $breakGlass ? '1' : '0', 'my_password' => 'Admin-Pass-0001!']);
};
$col = static fn (TestContext $ctx, string $user, string $column): mixed => $ctx->db->query("SELECT {$column} FROM users WHERE username = " . $ctx->db->quote($user))->fetchColumn();

return [
    'sso admin (1.75): admins link users from the Microsoft 365 directory; guests, disabled and taken accounts are refused' => function (TestContext $ctx) use ($setup, $directory, $link, $msSignIn, $col): void {
        $ids = $setup($ctx);
        $directory($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $admin->get('/users/' . $ids['dirtech'] . '?dir=Da')->body;
        Assert::contains('Dana Example', $page);
        Assert::contains('Dale Example', $page, 'disabled accounts are listed, but can\'t be picked');
        Assert::notContains('Dani Guest', $page, 'guests are never offered');
        Assert::notContains(' style="', $page, 'no inline styles');
        // Needs the admin's own password; a technician can't link anyone.
        $link($admin, $ids['dirtech'], OID_TECH, 'Wrong-Pass-0001!');
        Assert::same(null, $col($ctx, 'dirtech', 'sso_subject'), 'wrong password: not linked');
        $ctx->clearThrottle();
        $tech = $ctx->login('dirtwo', 'Dirtwo-Pass-0001!');
        Assert::status(403, $tech->post('/users/' . $ids['dirtech'] . '/sso-directory-link', ['_csrf' => $tech->get('/')->csrf(), 'oid' => OID_TECH, 'my_password' => 'Dirtwo-Pass-0001!']));
        $link($admin, $ids['dirtech'], OID_TECH);
        Assert::same(ADM_TENANT . ':' . OID_TECH, $col($ctx, 'dirtech', 'sso_subject'));
        Assert::contains('dana@msp.example', (string) $col($ctx, 'dirtech', 'sso_name'));
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'user.sso_linked' AND target_id = {$ids['dirtech']} AND details LIKE '%directory%'")->fetchColumn() === 1, 'audited');
        Assert::contains('An admin linked a Microsoft account', (string) $ctx->db->query("SELECT title FROM notifications WHERE user_id = {$ids['dirtech']} ORDER BY id DESC LIMIT 1")->fetchColumn(), 'the user is told');
        // A guest, a disabled account, an account linked to someone else, and a made-up ID are refused.
        foreach ([OID_GUEST, OID_OFF, OID_TECH, '77777777-aaaa-4aaa-8aaa-777777777777'] as $bad) {
            $link($admin, $ids['dirtwo'], $bad);
            Assert::same(null, $col($ctx, 'dirtwo', 'sso_subject'), 'refused: ' . $bad);
        }
        // The linked user signs in with Microsoft (the mock says MFA was done).
        $directory($ctx, [], ['oid' => OID_TECH, 'amr' => ['pwd', 'mfa']]);
        $c = $ctx->client();
        Assert::redirect('/', $msSignIn($c), 'Microsoft sign-in for a user an admin linked');
        // Without the read-users permission, the page says how to grant it.
        $directory($ctx, [], [], ['directory_forbidden' => true]);
        Assert::contains('Connect to Microsoft 365', $admin->get('/users/' . $ids['dirtwo'] . '?dir=Da')->body);
    },

    'sso admin (1.75): Require Microsoft sign-in stops passwords except on emergency accounts, with safety checks' => function (TestContext $ctx) use ($setup, $directory, $link, $selfLink, $saveUser, $col): void {
        $ids = $setup($ctx);
        $directory($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $link($admin, $ids['dirtech'], OID_TECH);
        $turn = static fn (HttpClient $a, bool $on): mixed => $a->submit('/admin/integrations/sso', '/admin/integrations/sso/required', ['required' => $on ? '1' : '0', 'my_password' => 'Admin-Pass-0001!']);
        // No emergency account yet: refused.
        $turn($admin, true);
        Assert::same('0', App::settings()->fresh('sso_required'), 'needs an emergency account');
        // An emergency account must be an Admin who sees every client; at most two.
        $saveUser($ctx, $admin, $ids['dirtwo'], true, 'technician');
        Assert::same('0', (string) $col($ctx, 'dirtwo', 'break_glass'), 'a technician can\'t be one');
        $saveUser($ctx, $admin, $ids['dirbg'], true);
        Assert::same('1', (string) $col($ctx, 'dirbg', 'break_glass'));
        // The admin turning it on must be able to sign in afterwards (linked, or an emergency account).
        $turn($admin, true);
        Assert::same('0', App::settings()->fresh('sso_required'), 'the admin isn\'t linked yet');
        // Not from the directory for yourself (1.75 review): under My profile, where Microsoft proves it.
        $link($admin, $ids['admin'], OID_ADMIN);
        Assert::same(null, $col($ctx, 'admin', 'sso_subject'), 'no directory shortcut for your own account');
        $directory($ctx, [], ['oid' => OID_ADMIN, 'amr' => ['pwd', 'mfa']]);
        $selfLink($admin, 'Admin-Pass-0001!');
        Assert::same(ADM_TENANT . ':' . OID_ADMIN, $col($ctx, 'admin', 'sso_subject'));
        // Emergency accounts aren't linked from the directory.
        $link($admin, $ids['dirbg'], OID_BG);
        Assert::same(null, $col($ctx, 'dirbg', 'sso_subject'), 'no directory link on an emergency account');
        $techSession = $ctx->login('dirtech', 'Dirtech-Pass-0001!');
        $turn($admin, true);
        Assert::same('1', App::settings()->fresh('sso_required'));
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'settings.sso_required'")->fetchColumn() >= 1, 'audited');
        Assert::redirect('/login', $techSession->get('/'), 'other users\' password sessions end');
        Assert::same(200, $admin->get('/')->status, 'the admin who turned it on stays signed in');
        // Passwords stop working, even for someone who has one, except on the emergency account.
        $ctx->clearThrottle();
        $c = $ctx->client();
        $res = $c->submit('/login', '/login', ['username' => 'dirtech', 'password' => 'Dirtech-Pass-0001!']);
        Assert::contains('Password sign-in is turned off for this account', $res->body);
        Assert::same(200, $ctx->login('dirbg', 'Dirbg-Pass-0001!')->get('/')->status, 'the emergency account signs in with its password and code');
        // While required: the last working emergency account stays, and Sign in with Microsoft can't be turned off.
        $saveUser($ctx, $admin, $ids['dirbg'], false);
        Assert::same('1', (string) $col($ctx, 'dirbg', 'break_glass'), 'the last emergency account can\'t be unmarked');
        $admin->submit('/admin/integrations/sso', '/admin/integrations/sso', ['tenant_id' => ADM_TENANT, 'client_id' => ADM_CLIENT, 'client_secret' => '', 'my_password' => 'Admin-Pass-0001!']);
        Assert::same('1', App::settings()->fresh('sso_entra_enabled'), 'sign-in stays on while required');
        $page = $admin->get('/admin/integrations/sso')->body;
        Assert::contains('Require Microsoft sign-in', $page);
        Assert::contains('>dirtwo<', $page, 'unlinked users are listed');
        // Turned off: passwords work again.
        $turn($admin, false);
        Assert::same('0', App::settings()->fresh('sso_required'));
        $ctx->clearThrottle();
        Assert::same(200, $ctx->login('dirtech', 'Dirtech-Pass-0001!')->get('/')->status, 'password sign-in again');
        $saveUser($ctx, $admin, $ids['dirbg'], false);
        Assert::same('0', (string) $col($ctx, 'dirbg', 'break_glass'), 'unmarked once no longer required');
        $ctx->db->exec("UPDATE users SET sso_subject = NULL, sso_name = '' WHERE username IN ('dirtech', 'admin')");
        App::settings()->set('sso_entra_enabled', '0');
    },

    'sso admin (1.75): the 15-minute check blocks disabled and deleted Microsoft 365 accounts, and unblocks them' => function (TestContext $ctx) use ($setup, $directory, $link, $msSignIn, $col): void {
        $ids = $setup($ctx);
        $directory($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $link($admin, $ids['dirtech'], OID_TECH);
        $link($admin, $ids['dirbg'], OID_BG);
        [, $token] = App::apiTokens()->create('SSO watch token', true, [], false, false, [], 30, $ids['dirbg']);
        Assert::same(200, $ctx->api('GET', '/api/v1/clients', $token)->status, 'the token works before');
        $techSession = $ctx->login('dirtech', 'Dirtech-Pass-0001!');
        // Disabled and deleted in Microsoft 365.
        $directory($ctx, [OID_TECH => ['accountEnabled' => false], OID_BG => null]);
        $summary = App::ssoAccountWatch()->run();
        Assert::same('disabled', $col($ctx, 'dirtech', 'sso_blocked_reason'), $summary . ' ' . App::settings()->fresh('sso_dir_status'));
        Assert::same('deleted', $col($ctx, 'dirbg', 'sso_blocked_reason'));
        Assert::redirect('/login', $techSession->get('/'), 'signed out');
        $ctx->clearThrottle();
        Assert::contains('blocked because its Microsoft 365 account is disabled', $ctx->client()->submit('/login', '/login', ['username' => 'dirtech', 'password' => 'Dirtech-Pass-0001!'])->body);
        Assert::same(401, $ctx->api('GET', '/api/v1/clients', $token)->status, 'API tokens refused while blocked');
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'user.sso_blocked'")->fetchColumn() >= 2, 'audited');
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE user_id = {$ids['admin']} AND kind = 'sso_blocked' AND title LIKE 'dirtech was blocked%'")->fetchColumn(), 'admins are told');
        Assert::contains('data-testid="sso-blocked"', $admin->get('/users/' . $ids['dirtech'])->body, 'shown on the user\'s page');
        // Not due again within 15 minutes.
        Assert::same(null, App::ssoAccountWatch()->runIfDue());
        // Enabled again: access comes back by itself.
        $directory($ctx);
        App::ssoAccountWatch()->run();
        Assert::same(null, $col($ctx, 'dirtech', 'sso_blocked_at'));
        Assert::same(null, $col($ctx, 'dirbg', 'sso_blocked_at'));
        Assert::same(200, $ctx->api('GET', '/api/v1/clients', $token)->status, 'the token works again');
        $ctx->clearThrottle();
        Assert::same(200, $ctx->login('dirtech', 'Dirtech-Pass-0001!')->get('/')->status, 'password sign-in again');
        // A Microsoft sign-in proves the account is enabled: it unblocks at once.
        $ctx->db->exec("UPDATE users SET sso_blocked_at = UTC_TIMESTAMP(), sso_blocked_reason = 'disabled' WHERE id = {$ids['dirtech']}");
        $directory($ctx, [], ['oid' => OID_TECH, 'amr' => ['pwd', 'mfa']]);
        Assert::redirect('/', $msSignIn($ctx->client()));
        Assert::same(null, $col($ctx, 'dirtech', 'sso_blocked_at'));
        // Microsoft can't be asked: nobody is blocked or unblocked; admins are told after three failed runs.
        $directory($ctx, [OID_TECH => ['accountEnabled' => false]], [], ['directory_error' => true]);
        foreach ([1, 2, 3] as $run) {
            App::ssoAccountWatch()->run();
        }
        Assert::same(null, $col($ctx, 'dirtech', 'sso_blocked_at'), 'no block on an error');
        $status = (array) json_decode(App::settings()->fresh('sso_dir_status'), true);
        Assert::same([false, 3], [$status['ok'] ?? null, $status['fails'] ?? null]);
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE user_id = {$ids['admin']} AND kind = 'sso_directory'")->fetchColumn(), 'told once');
        // An answer with none of three or more linked accounts blocks nobody (a wrong tenant must not lock everyone out).
        $directory($ctx);
        $link($admin, $ids['dirtwo'], OID_THIRD);
        Assert::same(ADM_TENANT . ':' . OID_THIRD, $col($ctx, 'dirtwo', 'sso_subject'));
        $directory($ctx, [OID_TECH => null, OID_BG => null, OID_THIRD => null]);
        App::ssoAccountWatch()->run();
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE sso_blocked_at IS NOT NULL")->fetchColumn(), 'nobody blocked');
        Assert::contains('none of the 3 linked accounts', App::settings()->fresh('sso_dir_status'));
        // A Graph glitch (the batch answer empty) blocks nobody: "deleted" needs Microsoft's own 404 per account.
        $ctx->db->exec("UPDATE users SET sso_subject = NULL, sso_name = '' WHERE username IN ('dirbg', 'dirtwo')");
        $directory($ctx, [], [], ['filter_empty' => true]);
        App::ssoAccountWatch()->run();
        Assert::same(null, $col($ctx, 'dirtech', 'sso_blocked_at'), 'one linked user, empty batch answer: not blocked');
        // An emergency account is never blocked, even if its Microsoft account is disabled.
        $ctx->db->exec("UPDATE users SET break_glass = 1, sso_subject = '" . ADM_TENANT . ':' . OID_BG . "' WHERE username = 'dirbg'");
        $directory($ctx, [OID_BG => ['accountEnabled' => false]]);
        App::ssoAccountWatch()->run();
        Assert::same(null, $col($ctx, 'dirbg', 'sso_blocked_at'), 'emergency accounts stay usable');
        $ctx->db->exec("UPDATE users SET break_glass = 0 WHERE username = 'dirbg'");
        // Unlinking a blocked user clears the block (1.75 review): otherwise nothing would ever unblock them.
        $directory($ctx, [OID_TECH => ['accountEnabled' => false]]);
        App::ssoAccountWatch()->run();
        Assert::same('disabled', $col($ctx, 'dirtech', 'sso_blocked_reason'));
        $admin->submit('/users/' . $ids['dirtech'], '/users/' . $ids['dirtech'] . '/sso-unlink', ['my_password' => 'Admin-Pass-0001!']);
        Assert::same([null, null], [$col($ctx, 'dirtech', 'sso_subject'), $col($ctx, 'dirtech', 'sso_blocked_at')], 'unlinked and unblocked');
        // Clean up for later tests.
        $ctx->db->exec("UPDATE users SET sso_subject = NULL, sso_name = '', sso_blocked_at = NULL, sso_blocked_reason = '', break_glass = 0 WHERE username IN ('dirtech', 'dirtwo', 'dirbg', 'admin')");
        App::settings()->set('sso_entra_enabled', '0');
    },
];
