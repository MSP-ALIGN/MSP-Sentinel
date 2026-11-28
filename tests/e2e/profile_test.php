<?php

declare(strict_types=1);

/**
 * End-to-end tests for My profile (1.67): the header and side tabs, and Preferences saved in one go (email alerts,
 * appearance, time zone), all-or-nothing, audited. Made-up users only.
 */

use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

return [
    'profile (1.67): header, three tabs, setting rows; no inline styles' => function (TestContext $ctx): void {
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'profiletech'")->fetchColumn() === 0) {
            $uid = $ctx->createUser('profiletech', 'technician', 'Profiletech-Pass-01!');
            $ctx->db->exec("UPDATE users SET display_name = 'Pat Example', email = 'pat@msp.example' WHERE id = {$uid}");
        }
        $c = $ctx->login('profiletech', 'Profiletech-Pass-01!');
        $page = $c->get('/profile')->body;
        Assert::contains('class="profile-avatar"', $page);
        Assert::contains('<span class="profile-avatar" aria-hidden="true">PE</span>', $page, 'initials from the name');
        Assert::contains('pat@msp.example', $page);
        foreach (['id="account-tab"', 'id="security-tab"', 'id="preferences-tab"', 'data-hash-tabs', 'Two-factor on', 'Change password', 'New recovery codes', 'Save changes'] as $want) {
            Assert::contains($want, $page);
        }
        Assert::notContains(' style="', (string) preg_replace('/<svg\b.*?<\/svg>/s', '', $page), 'no inline styles (strict CSP)');
        // Without JavaScript every tab shows (nojs.css), so nothing is out of reach.
        Assert::contains('<noscript><link rel="stylesheet" href="', $page);
        Assert::contains('.tab-content > .tab-pane { display: block', (string) file_get_contents(SENTINEL_ROOT . '/public/assets/css/nojs.css'));
    },
    'profile (1.67): preferences save together, only what changed, all-or-nothing; audited' => function (TestContext $ctx): void {
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'profiletech'")->fetchColumn() === 0) {
            $ctx->createUser('profiletech', 'technician', 'Profiletech-Pass-01!'); // when run on its own
        }
        $c = $ctx->login('profiletech', 'Profiletech-Pass-01!');
        $row = static fn (): array => $ctx->db->query("SELECT alert_email, ui_theme, timezone FROM users WHERE username = 'profiletech'")->fetch(PDO::FETCH_ASSOC);
        $res = $c->submit('/profile', '/profile/preferences', ['alert_email' => 'digest', 'ui_theme' => 'light', 'timezone' => 'America/New_York']);
        Assert::redirect('/profile#preferences', $res);
        Assert::same(['alert_email' => 'digest', 'ui_theme' => 'light', 'timezone' => 'America/New_York'], $row());
        Assert::contains('Saved: Email alerts, Appearance, Time zone.', $c->get('/profile')->body);
        Assert::contains('"ui_theme":"light"', (string) $ctx->db->query("SELECT details FROM audit_log WHERE action = 'user.preferences' AND username = 'profiletech' ORDER BY id DESC LIMIT 1")->fetchColumn(), 'audited with what changed');
        // Only the time zone changes this time.
        $c->submit('/profile', '/profile/preferences', ['alert_email' => 'digest', 'ui_theme' => 'light', 'timezone' => '']);
        Assert::contains('Saved: Time zone.', $c->get('/profile')->body);
        // A bad value: nothing is saved, not even the valid ones.
        $c->submit('/profile', '/profile/preferences', ['alert_email' => 'none', 'ui_theme' => 'dark', 'timezone' => 'Nowhere/Land']);
        Assert::same(['alert_email' => 'digest', 'ui_theme' => 'light', 'timezone' => ''], $row(), 'all-or-nothing');
        Assert::contains('Choose a time zone from the list', $c->get('/profile')->body);
        $c->submit('/profile', '/profile/preferences', ['alert_email' => 'everything', 'ui_theme' => '"><script>', 'timezone' => '']);
        Assert::same('digest', $row()['alert_email']);
        Assert::contains('Choose dark or light.', $c->get('/profile')->body, 'the bad theme is explained');
        // Nothing changed: nothing written, nothing audited.
        $audits = static fn (): int => (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'user.preferences' AND username = 'profiletech'")->fetchColumn();
        $before = $audits();
        $c->submit('/profile', '/profile/preferences', ['alert_email' => 'digest', 'ui_theme' => 'light', 'timezone' => '']);
        Assert::contains('Nothing changed.', $c->get('/profile')->body);
        Assert::same($before, $audits(), 'no audit entry when nothing changed');
        Assert::status(400, $c->post('/profile/preferences', ['alert_email' => 'none', 'ui_theme' => 'dark', 'timezone' => '']), 'CSRF-checked');
        $c->submit('/profile', '/profile/preferences', ['alert_email' => 'immediate', 'ui_theme' => 'dark', 'timezone' => '']);
    },
];
