<?php

declare(strict_types=1);

namespace Sentinel\Auth;

use PDO;
use Sentinel\Alerts\AlertService;
use Sentinel\Core\Settings;
use Sentinel\Core\Audit;

/**
 * Every 15 minutes (1.75), asks Microsoft whether each user's linked Microsoft 365 account is still enabled. A disabled
 * or deleted account blocks the Sentinel user: their sessions end (session_version moves), and sign-in and API tokens
 * are refused (Auth, SsoController, TokenService) until Microsoft shows the account enabled again, which unblocks it
 * automatically. Admins are told in-app and every change is in the audit log.
 *
 * Fails safe for availability: when Microsoft can't be asked (outage, permission not granted, expired secret), nobody is
 * blocked or unblocked; the result is shown on the Integrations page, and admins are told after three failed runs in a
 * row. An answer that contains none of three or more linked accounts is treated as a failure too (a wrong tenant or a
 * filter problem must not block everyone).
 *
 * Untrusted: Microsoft's answers (EntraDirectory checks their shape). Only links to the configured tenant are checked.
 * Security assumptions: runs from the worker only; no request input.
 */
final class SsoAccountWatch
{
    public const EVERY_MINUTES = 15;
    private const ALERT_AFTER_FAILS = 3;

    public function __construct(private readonly PDO $db, private readonly Settings $settings, private readonly ?EntraDirectory $directory,
        private readonly Audit $audit, private readonly AlertService $alerts)
    {
    }

    /** Run when due (every 15 minutes); a one-line summary, or null when nothing ran. */
    public function runIfDue(): ?string
    {
        if ($this->directory === null) {
            return null;
        }
        $last = $this->settings->get('sso_dir_checked_at');
        if ($last !== '' && strtotime($last . ' UTC') > time() - self::EVERY_MINUTES * 60 + 30) {
            return null;
        }
        return $this->run();
    }

    /** Check every linked active user now. */
    public function run(): string
    {
        $this->settings->set('sso_dir_checked_at', gmdate('Y-m-d H:i:s'));
        $tenant = strtolower($this->settings->get('sso_entra_tenant'));
        $users = [];
        $stmt = $this->db->prepare('SELECT id, username, sso_subject, sso_blocked_at FROM users WHERE is_active = 1 AND sso_subject LIKE :t');
        $stmt->execute(['t' => $tenant . ':%']);
        foreach ($stmt->fetchAll() as $u) {
            $oid = strtolower(substr((string) $u['sso_subject'], strlen($tenant) + 1));
            if (EntraSso::validGuid($oid)) {
                $users[$oid][] = $u;
            }
        }
        if ($users === [] || $this->directory === null) {
            $this->status(true, __('No linked accounts to check.'), 0);
            return 'no linked accounts';
        }
        try {
            $enabled = $this->directory->enabled(array_keys($users));
            if ($enabled === [] && count($users) >= 3) {
                throw new SsoException(__('Microsoft returned none of the {n} linked accounts; nobody was blocked. Check the tenant and the app\'s permissions.', ['n' => count($users)]));
            }
        } catch (SsoException $ex) {
            $fails = (int) ($this->previous()['fails'] ?? 0) + 1;
            $this->status(false, $ex->getMessage(), $fails);
            if ($fails === self::ALERT_AFTER_FAILS) {
                $this->alerts->notifyUsers('sso_directory', 'warn', __('Sentinel can\'t check Microsoft 365 accounts'),
                    __('For 45 minutes Sentinel could not ask Microsoft whether linked accounts are still enabled, so disabled accounts are not being blocked. {why}', ['why' => $ex->getMessage()]),
                    '/admin/integrations/sso', 'users.manage');
            }
            return 'failed: ' . $ex->getMessage();
        }
        [$blocked, $unblocked] = [0, 0];
        foreach ($users as $oid => $rows) {
            $on = $enabled[$oid] ?? null; // null: Microsoft no longer has it
            foreach ($rows as $u) {
                if ($on === true && $u['sso_blocked_at'] !== null) {
                    $this->unblock((int) $u['id'], (string) $u['username']);
                    $unblocked++;
                } elseif ($on !== true && $u['sso_blocked_at'] === null) {
                    $this->block((int) $u['id'], (string) $u['username'], $on === null ? 'deleted' : 'disabled');
                    $blocked++;
                }
            }
        }
        $this->status(true, __('{n} linked account(s) checked; {b} blocked, {u} unblocked.', ['n' => count($users), 'b' => $blocked, 'u' => $unblocked]), 0);
        return "checked " . count($users) . ", blocked {$blocked}, unblocked {$unblocked}";
    }

    /** Block a user whose Microsoft account is disabled or gone: sign out everywhere, refuse sign-in and API tokens. */
    private function block(int $id, string $username, string $reason): void
    {
        $stmt = $this->db->prepare('UPDATE users SET sso_blocked_at = UTC_TIMESTAMP(), sso_blocked_reason = :r, session_version = session_version + 1, updated_at = UTC_TIMESTAMP()
                                    WHERE id = :id AND sso_blocked_at IS NULL');
        $stmt->execute(['r' => $reason, 'id' => $id]);
        if ($stmt->rowCount() !== 1) {
            return;
        }
        $this->audit->log('user.sso_blocked', null, 'microsoft-365-check', 'user', $id, ['username' => $username, 'reason' => $reason]);
        $this->alerts->notifyUsers('sso_blocked', 'warn', __('{user} was blocked: their Microsoft 365 account is {why}', ['user' => $username, 'why' => $reason === 'deleted' ? __('deleted') : __('disabled')]),
            __('Sentinel signed them out and refuses their sign-in and API tokens until Microsoft shows the account enabled again.'), '/users/' . $id, 'users.manage');
    }

    /** Microsoft shows the account enabled again: access comes back by itself. */
    private function unblock(int $id, string $username): void
    {
        $stmt = $this->db->prepare("UPDATE users SET sso_blocked_at = NULL, sso_blocked_reason = '', updated_at = UTC_TIMESTAMP() WHERE id = :id AND sso_blocked_at IS NOT NULL");
        $stmt->execute(['id' => $id]);
        if ($stmt->rowCount() !== 1) {
            return;
        }
        $this->audit->log('user.sso_unblocked', null, 'microsoft-365-check', 'user', $id, ['username' => $username]);
        $this->alerts->notifyUsers('sso_blocked', 'info', __('{user} was unblocked: their Microsoft 365 account is enabled again', ['user' => $username]),
            __('They can sign in again.'), '/users/' . $id, 'users.manage');
    }

    /** @return array<string,mixed> */
    private function previous(): array
    {
        $p = json_decode($this->settings->get('sso_dir_status'), true);
        return is_array($p) ? $p : [];
    }

    private function status(bool $ok, string $message, int $fails): void
    {
        $this->settings->set('sso_dir_status', (string) json_encode(['ok' => $ok, 'message' => mb_substr($message, 0, 300), 'at' => gmdate('Y-m-d H:i:s'), 'fails' => $fails]));
    }
}
