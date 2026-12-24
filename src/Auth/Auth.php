<?php

declare(strict_types=1);

namespace Sentinel\Auth;

use Sentinel\Core\Audit;
use Sentinel\Core\Csrf;
use Sentinel\Core\RateLimiter;
use Sentinel\Core\Request;
use Sentinel\Core\Session;

/**
 * Sign-in state machine: password, then a second factor, then signed in.
 *
 *   anonymous --password ok--> pending (5 min) --TOTP or recovery code--> signed in
 *                                  |
 *                                  +--no 2FA yet--> forced 2FA enrolment --> signed in
 *
 * Security assumptions:
 * - 2FA is mandatory for every account. A user who passed only the password
 *   step can reach nothing except the 2FA pages (Router 'pending' level).
 * - The session ID is regenerated, and the CSRF token rotated, at each step.
 * - On every request the user row is reloaded. The session is dropped if the
 *   user was disabled, or if session_version changed (password change, role
 *   change, 2FA reset), or if the idle (30 min) or absolute (12 h) timeout passed.
 * - Login is throttled per account (5 failures in 15 minutes, keyed on the
 *   user ID so look-alike spellings share one allowance) and per IP (30
 *   failures in 15 minutes; IPv6 by /64). The second factor is throttled per user.
 *   Error messages and timing never reveal whether the username exists.
 * - Known trade-off: anyone can lock an account out of sign-in for 15
 *   minutes with 5 wrong passwords. Being locked out for a while is
 *   preferable to unlimited guessing. Admins can see it in the audit log.
 * - The throttle check and the failure record are separate queries, so a
 *   burst of parallel requests can slightly exceed a limit. With 2FA
 *   mandatory, the effect on security is negligible.
 */
final class Auth
{
    public const IDLE_TIMEOUT = 1800;
    public const ABSOLUTE_TIMEOUT = 43200;
    public const PENDING_TIMEOUT = 300;

    private const USER_MAX_FAILS = 5;
    private const IP_MAX_FAILS = 30;
    private const SECOND_FACTOR_MAX_FAILS = 5;
    private const WINDOW = 900;

    /** @var array<string,mixed>|null|false Cached user for this request (false = not looked up yet). */
    private array|null|false $current = false;

    /** True for background requests (dashboard refresh) that must not count as user activity. */
    private bool $passive = false;

    /** Wire up the services the sign-in flow needs. */
    public function __construct(
        private readonly UserRepository $users,
        private readonly RateLimiter $limiter,
        private readonly Audit $audit,
    ) {
    }

    /**
     * Step 1: check username and password.
     *
     * @param string $username Untrusted.
     * @param string $password Untrusted.
     * @return array<string,mixed>|string The user row on success, or an error message safe to show.
     */
    public function attemptPassword(Request $request, string $username, string $password): array|string
    {
        $ipBucket = 'login-ip:' . self::ipBucketKey($request->ip());
        $generic = __('Incorrect username or password.');
        $tooMany = __('Too many failed attempts. Please wait 15 minutes and try again.');

        // Only usernames that could exist (same pattern as account creation) reach the
        // database. This stops look-alike spellings (accents, full-width letters, invisible
        // characters) that the database collation would match to a real account from each
        // getting their own throttling allowance.
        $wellFormed = self::isValidUsername($username) && $password !== '' && strlen($password) <= 1024;
        // The audit log stores the typed username only when it is well formed. Anything else
        // might be a password typed into the wrong field.
        $auditName = self::isValidUsername($username) ? $username : '(invalid username)';

        // Each attempt is taken from the buckets before the (slow) password check and given back only when the password
        // is right, so parallel requests can't all pass the limit before any failure is written (1.79.1).
        $ipAttempt = $this->limiter->reserve($ipBucket, self::IP_MAX_FAILS, self::WINDOW);
        if ($ipAttempt === null) {
            $this->audit->log('auth.login_throttled', null, $auditName, null, null, ['scope' => 'ip'], $request->ip());
            return $tooMany;
        }
        $user = $wellFormed ? $this->users->findByUsername($username) : null;
        // Throttle per account ID when the account exists, so every spelling counts against one allowance.
        $userBucket = $user !== null ? 'login-uid:' . (int) $user['id'] : 'login-user:' . strtolower($username);
        $userAttempt = $wellFormed ? $this->limiter->reserve($userBucket, self::USER_MAX_FAILS, self::WINDOW) : null;
        if ($wellFormed && $userAttempt === null) {
            $this->limiter->release($ipAttempt);
            $this->audit->log('auth.login_throttled', $user !== null ? (int) $user['id'] : null, $auditName, null, null, ['scope' => 'user'], $request->ip());
            return $tooMany;
        }

        if ($user === null) {
            // Same cost as a real check, so timing doesn't reveal whether the username exists.
            Passwords::verifyDummy($password);
        }
        $ok = $user !== null && Passwords::verify($password, (string) $user['password_hash']);
        if (!$ok || (int) $user['is_active'] !== 1) {
            // The reserved attempts stay: they are the recorded failures.
            $this->audit->log('auth.login_failed', $user !== null ? (int) $user['id'] : null, $auditName, null, null,
                $user !== null && $ok ? ['reason' => 'disabled'] : [], $request->ip());
            return $generic;
        }

        // The password was right: the attempts are given back (nothing below counts as a failed guess).
        $this->limiter->release($ipAttempt);
        if ($userAttempt !== null) {
            $this->limiter->release($userAttempt);
        }
        // Said only after a correct password, so these reveal nothing to someone guessing.
        // 1.75: blocked while the linked Microsoft 365 account is disabled or deleted (SsoAccountWatch).
        if (SsoPolicy::blocked($user)) {
            $this->audit->log('auth.login_failed', (int) $user['id'], $auditName, null, null, ['reason' => 'sso_blocked'], $request->ip());
            return __('This account is blocked because its Microsoft 365 account is disabled. Ask an admin.');
        }
        // Password sign-in turned off for this user (1.43), or (1.75) Microsoft sign-in required for everyone but
        // emergency accounts: Sign in with Microsoft only.
        if (!SsoPolicy::passwordAllowed($user, \Sentinel\Core\App::settings())) {
            $this->audit->log('auth.login_failed', (int) $user['id'], $auditName, null, null, ['reason' => (int) ($user['password_login'] ?? 1) === 0 ? 'password_off' : 'sso_required'], $request->ip());
            return __('Password sign-in is turned off for this account: use "Sign in with Microsoft".');
        }
        if (Passwords::needsRehash((string) $user['password_hash'])) {
            $this->users->rehashPassword((int) $user['id'], Passwords::hash($password));
        }
        $this->limiter->clear($userBucket);
        return $user;
    }

    /** True if the username matches the account-creation pattern (ASCII letters, digits, . _ -; 3 to 50). */
    public static function isValidUsername(string $username): bool
    {
        return preg_match('/^[A-Za-z0-9._-]{3,50}$/D', $username) === 1;
    }

    /**
     * Throttling key for an IP: IPv4 as is, IPv6 by its /64 network. One
     * IPv6 customer usually controls a whole /64, so per-address buckets
     * would be trivial to rotate around.
     */
    public static function ipBucketKey(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $packed = inet_pton($ip);
            if ($packed !== false) {
                return bin2hex(substr($packed, 0, 8)) . '::/64';
            }
        }
        return $ip;
    }

    /**
     * Move to the "pending second factor" state after a correct password.
     *
     * @param array<string,mixed> $user
     */
    public function beginPending(array $user): void
    {
        $returnTo = Session::get('return_to'); // 1.84: kept for after the second factor (checked again when used)
        Session::reset();
        if (is_string($returnTo) && self::safeReturnPath($returnTo) !== null) {
            Session::set('return_to', $returnTo);
        }
        Csrf::rotate();
        Session::set('pending_uid', (int) $user['id']);
        Session::set('pending_sv', (int) $user['session_version']);
        Session::set('pending_at', time());
    }

    /**
     * The user who passed the password step and hasn't finished 2FA.
     *
     * @return array<string,mixed>|null
     */
    public function pendingUser(): ?array
    {
        $id = Session::get('pending_uid');
        $at = Session::get('pending_at');
        if (!is_int($id) || !is_int($at) || time() - $at > self::PENDING_TIMEOUT) {
            return null;
        }
        $user = $this->users->find($id);
        if ($user === null || (int) $user['is_active'] !== 1 || SsoPolicy::blocked($user) || (int) $user['session_version'] !== Session::get('pending_sv')) {
            return null;
        }
        return $user;
    }

    /**
     * Take one second-factor attempt for this user before the code is checked (1.79.1). Returns the attempt to give back
     * with secondFactorPassed() when the code is right, or null when the user already has too many failures. Taking it
     * first is what keeps parallel requests (from several half-signed-in sessions of the same user) inside the limit:
     * the count is per user, across sessions.
     */
    public function secondFactorAttempt(int $userId): ?int
    {
        return $this->limiter->reserve('2fa-user:' . $userId, self::SECOND_FACTOR_MAX_FAILS, self::WINDOW);
    }

    /** The code was right: give the attempt back. */
    public function secondFactorPassed(int $attemptId): void
    {
        $this->limiter->release($attemptId);
    }

    /** Audit a failed second-factor attempt (the attempt itself was recorded by secondFactorAttempt()). */
    public function secondFactorFailed(int $userId, string $username, Request $request): void
    {
        $this->audit->log('auth.2fa_failed', $userId, $username, null, null, [], $request->ip());
    }

    /**
     * Step 2 done: the user is fully signed in.
     *
     * @param array<string,mixed> $user
     */
    public function completeLogin(array $user, Request $request, string $method): void
    {
        $id = (int) $user['id'];
        $fresh = $this->users->find($id) ?? $user;
        $returnTo = Session::get('return_to'); // 1.84: kept across the new session (checked again when used)
        Session::reset();
        if (is_string($returnTo) && self::safeReturnPath($returnTo) !== null) {
            Session::set('return_to', $returnTo);
        }
        Csrf::rotate();
        Session::set('uid', $id);
        Session::set('sv', (int) $fresh['session_version']);
        Session::set('auth_at', time());
        Session::set('seen_at', time());
        $this->limiter->clear('2fa-user:' . $id);
        $this->users->touchLastLogin($id);
        $this->audit->log('auth.login', $id, (string) $user['username'], null, null, ['method' => $method], $request->ip());
        $this->current = false;
    }

    /**
     * 1.84: where to go after signing in, for a GET page that sent a signed-out user to the sign-in page (a button in an
     * alert, a link in an email). Only this site's own relative paths: see safeReturnPath(). Null for anything else.
     */
    public static function returnTarget(Request $request): ?string
    {
        if ($request->method !== 'GET') {
            return null;
        }
        $query = $request->queryStrings();
        return self::safeReturnPath($request->path . ($query !== [] ? '?' . http_build_query($query) : ''));
    }

    /**
     * The path itself when it is safe to redirect to after sign-in, else null. Untrusted input: only a relative path on
     * this site: it starts with one "/" (never "//" or "/\", which browsers read as another host), its path part holds
     * only letters, digits and "/_-.", the query (if any) only URL-safe characters, no control characters, at most 500
     * characters, and never the sign-in pages themselves.
     */
    public static function safeReturnPath(string $path): ?string
    {
        if (strlen($path) > 500 || preg_match('#^/(?![/\\\\])[A-Za-z0-9/_.\-]*(\?[A-Za-z0-9=&%_.\-+]*)?$#D', $path) !== 1) {
            return null;
        }
        $bare = (string) strtok($path, '?');
        if (in_array($bare, ['/login', '/logout', '/2fa', '/2fa/setup', '/recovery-codes'], true) || str_starts_with($bare, '/sso')) {
            return null;
        }
        return $path;
    }

    /** The saved return path, once ('/' when none or no longer safe). */
    public static function takeReturnTo(): string
    {
        $path = Session::get('return_to');
        Session::remove('return_to');
        return is_string($path) ? (self::safeReturnPath($path) ?? '/') : '/';
    }

    /**
     * Mark this request as background (e.g. the dashboard's 60-second refresh): the
     * idle and absolute timeouts are still checked, but the request doesn't reset the
     * idle timer, so an unattended screen still signs out after 30 minutes.
     */
    public function markPassive(): void
    {
        $this->passive = true;
    }

    /**
     * The signed-in user, or null. Checks timeouts and revocation on every call
     * (once per request, then cached).
     *
     * @return array<string,mixed>|null Full row. Never pass it to a view unfiltered.
     */
    public function user(): ?array
    {
        if ($this->current !== false) {
            return $this->current;
        }
        $this->current = null;
        $id = Session::get('uid');
        if (!is_int($id)) {
            return null;
        }
        $now = time();
        $authAt = (int) Session::get('auth_at', 0);
        $seenAt = (int) Session::get('seen_at', 0);
        if ($now - $seenAt > self::IDLE_TIMEOUT || $now - $authAt > self::ABSOLUTE_TIMEOUT) {
            Session::reset();
            Session::flash('warning', __('Your session expired. Please sign in again.'));
            return null;
        }
        $user = $this->users->find($id);
        // A block (1.75) also moves session_version; checked here too so no request slips through in between.
        if ($user === null || (int) $user['is_active'] !== 1 || SsoPolicy::blocked($user) || (int) $user['session_version'] !== Session::get('sv')) {
            Session::reset();
            return null;
        }
        if (!$this->passive) {
            Session::set('seen_at', $now);
        }
        // What the user may do (1.40): read fresh with the role on every request, like the role itself, so a change
        // to the user or their role applies at once (it also ends their sessions).
        $user['permissions'] = $this->users->permissions($user);
        // Which clients they see (1.41): null for every client. Read fresh like the permissions.
        $user['client_ids'] = $this->users->clientIds($user);
        return $this->current = $user;
    }

    /**
     * Call after the signed-in user changes their own password: their
     * session_version moved, so keep this session valid while other sessions end.
     */
    /** True when the signed-in user holds a permission (Sentinel\Auth\Permissions). Nobody signed in holds nothing. */
    public function can(string $permission): bool
    {
        $user = $this->user();
        return $user !== null && in_array($permission, (array) ($user['permissions'] ?? []), true);
    }

    /** True when the signed-in user sees this client (1.41). Nobody signed in sees nothing. */
    public function canSeeClient(int $clientId): bool
    {
        $user = $this->user();
        return $user !== null && ClientAccess::allows($user['client_ids'] ?? null, $clientId);
    }

    /**
     * The signed-in user's client list for filtering lists: null for every client, else the IDs. Nobody signed in
     * sees no client (1.42.1: fails closed; background work doesn't use this).
     *
     * @return list<int>|null
     */
    public function clientIds(): ?array
    {
        $user = $this->user();
        return $user === null ? [] : ($user['client_ids'] ?? null);
    }

    /** Keep this session after a change that signs out the user's other sessions: a new session ID and CSRF token, and the new version. */
    public function refreshSessionVersion(): void
    {
        $id = Session::get('uid');
        if (is_int($id) && ($user = $this->users->find($id)) !== null) {
            Session::regenerate();
            Csrf::rotate();
            Session::set('sv', (int) $user['session_version']);
            $this->current = false;
        }
    }

    /** Sign out: audit, wipe the session, new session ID and CSRF token. */
    public function logout(Request $request): void
    {
        $user = $this->user();
        if ($user !== null) {
            $this->audit->log('auth.logout', (int) $user['id'], (string) $user['username'], null, null, [], $request->ip());
        }
        Session::reset();
        Csrf::rotate();
        $this->current = false;
    }
}
