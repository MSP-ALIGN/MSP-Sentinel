<?php

declare(strict_types=1);

namespace Sentinel\Auth;

use PDO;
use Sentinel\Core\Settings;

/**
 * Admin-side Microsoft sign-in rules (1.75), in one place for the sign-in code, the user pages and the Integrations
 * page.
 *
 * - "Require Microsoft sign-in" (setting sso_required): everyone signs in with their linked Microsoft 365 account, and
 *   Sentinel passwords stop working, except on emergency ("break-glass") accounts: active Admins who see every client,
 *   at most MAX_BREAK_GLASS of them, marked by an admin. At least one must exist before the switch goes on, so a
 *   Microsoft outage or a misconfigured tenant can't lock everyone out.
 * - A user whose Microsoft 365 account is disabled or deleted (SsoAccountWatch) is blocked: no sign-in of any kind, no
 *   API tokens, until Microsoft shows it enabled again.
 *
 * Untrusted: none; rows come from the database, the setting from Settings.
 * Security assumptions: the callers have authorized the request; this class only answers questions and counts.
 */
final class SsoPolicy
{
    /** Emergency accounts allowed at once (agreed with the owner: "one or two"). */
    public const MAX_BREAK_GLASS = 2;

    /** Whether Microsoft sign-in is required for everyone but emergency accounts (read fresh: it changes access). */
    public static function required(Settings $settings): bool
    {
        return $settings->fresh('sso_required') === '1';
    }

    /**
     * Whether this user may sign in with their Sentinel password now: their own switch is on, and Microsoft sign-in is
     * not required, or they are an emergency account. Never while blocked.
     *
     * @param array<string,mixed> $user
     */
    public static function passwordAllowed(array $user, Settings $settings): bool
    {
        if (self::blocked($user) || (int) ($user['password_login'] ?? 1) !== 1) {
            return false;
        }
        return !self::required($settings) || (int) ($user['break_glass'] ?? 0) === 1;
    }

    /** @param array<string,mixed> $user */
    public static function blocked(array $user): bool
    {
        return ($user['sso_blocked_at'] ?? null) !== null;
    }

    /**
     * Emergency accounts that would work now: active, Admin role, every client, password sign-in on, not blocked.
     * $override replaces one user's values (for "after this change" checks).
     *
     * @param array<string,mixed>|null $override user row values for the user being changed (with 'id')
     */
    public static function workingBreakGlass(PDO $db, ?array $override = null): int
    {
        $admin = (int) $db->query("SELECT id FROM roles WHERE role_key = 'admin'")->fetchColumn();
        $n = 0;
        foreach ($db->query('SELECT id, role_id, is_active, all_clients, password_login, break_glass, sso_blocked_at FROM users')->fetchAll() as $u) {
            if ($override !== null && (int) $u['id'] === (int) $override['id']) {
                $u = array_merge($u, $override);
            }
            if ((int) $u['break_glass'] === 1 && (int) $u['role_id'] === $admin && (int) $u['is_active'] === 1 && (int) $u['all_clients'] === 1
                && (int) $u['password_login'] === 1 && $u['sso_blocked_at'] === null) {
                $n++;
            }
        }
        return $n;
    }

    /** How many users are marked as emergency accounts (whether or not they would work). */
    public static function breakGlassCount(PDO $db, ?int $except = null): int
    {
        $stmt = $db->prepare('SELECT COUNT(*) FROM users WHERE break_glass = 1 AND id <> :id');
        $stmt->execute(['id' => $except ?? 0]);
        return (int) $stmt->fetchColumn();
    }

    /** Active users who are neither linked to Microsoft nor emergency accounts: they can't sign in while it's required. */
    public static function unlinkedUsers(PDO $db): array
    {
        return $db->query("SELECT id, username, display_name FROM users WHERE is_active = 1 AND sso_subject IS NULL AND break_glass = 0 ORDER BY username")->fetchAll();
    }
}
