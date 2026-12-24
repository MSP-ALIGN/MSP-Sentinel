<?php

declare(strict_types=1);

namespace Sentinel\Controllers;

use Sentinel\Auth\Auth;
use Sentinel\Auth\Passwords;
use Sentinel\Auth\Permissions;
use Sentinel\Auth\UserRepository;
use Sentinel\Core\App;
use Sentinel\Core\HttpException;
use Sentinel\Core\Request;
use Sentinel\Core\Response;
use Sentinel\Core\Session;

/**
 * User management (the 'users.manage' permission: enforced by the routes).
 *
 * Untrusted: all form fields and the {id} path parameter (digits only,
 * but the user may not exist).
 *
 * Security assumptions:
 * - New users and password resets set a temporary password that must be
 *   changed at next sign-in. Every user must enrol 2FA at first sign-in.
 * - Never more than you hold (1.40): you can only give a role whose permissions you all hold yourself, and only edit,
 *   reset or disable a user whose role you could give. So someone allowed to manage users can't make anyone, or
 *   take over anyone, more powerful than themselves.
 * - Clients too (1.41): you can only give clients you see yourself ("all clients" only if you see all), and only
 *   manage a user whose clients you all see.
 * - Nobody changes their own role or clients or disables themselves, and at least one active user always has the
 *   built-in Admin
 *   role with every client (which holds every permission, now and in later releases; checked with the rows locked, so two people can't
 *   race it), so nobody gets locked out.
 * - Who may manage whom, and which role may be given, is checked again with the rows locked (1.40.1), so a role
 *   changed meanwhile by someone more powerful can't slip through.
 * - Every change is written to the audit log, without passwords.
 */
final class UserController extends Controller
{
    /** GET /users: someone limited to some clients sees only the users within those clients, and themselves (1.79.1). */
    public function index(Request $request): Response
    {
        return $this->page('users/index', __('Users'), ['users' => array_values(array_filter(App::users()->all(), fn (array $u): bool => $this->maySee($u)))]);
    }

    /**
     * Whether the signed-in user may see this user at all: always themselves, otherwise only a user whose clients are
     * all among theirs (a user limited to some clients learns nothing about colleagues who see other clients).
     * Untrusted: nothing (the row comes from the database). Security assumption: every route that takes a user ID goes
     * through findOr404(), which calls this; a username clash on create and role holder counts still reveal that
     * hidden users exist, but nothing about them.
     *
     * @param array<string,mixed> $target a users row (id, all_clients)
     */
    private function maySee(array $target): bool
    {
        return (int) $target['id'] === (int) $this->user()['id']
            || \Sentinel\Auth\ClientAccess::within(App::users()->clientIds($target), $this->myClients());
    }

    /** GET /users/new */
    public function create(Request $request): Response
    {
        return $this->page('users/form', __('Add user'), [
            'mode' => 'create',
            // A new user sees what you see by default: every client, or your own list (1.41).
            'values' => ['username' => '', 'display_name' => '', 'email' => '', 'role_id' => (int) App::roles()->idForKey('viewer'), 'is_active' => 1,
                         'client_ids' => $this->myClients()],
            'errors' => [],
            'roles' => $this->roleChoices(),
            'clients' => $this->clientChoices(),
        ]);
    }

    /** POST /users */
    public function store(Request $request): Response
    {
        $values = [
            'username' => $request->input('username'),
            'display_name' => $request->input('display_name'),
            'email' => $request->input('email'),
            'role_id' => $this->roleIdFrom($request),
            'is_active' => 1,
            'client_ids' => $this->clientsFrom($request, $this->myClients()),
        ];
        $password = $request->raw('password');
        $errors = $this->validateAccount($values);
        if (!Auth::isValidUsername($values['username'])) {
            $errors['username'] = __('Use 3 to 50 letters, digits, dots, dashes or underscores.');
        } elseif (App::users()->findByUsername($values['username']) !== null) {
            $errors['username'] = __('That username is already taken.');
        }
        if (($policy = Passwords::policyError($password, $values['username'])) !== null) {
            $errors['password'] = $policy;
        }
        // A new account is as powerful as its role: your own password confirms it (1.34 audit: a stolen session must
        // not be able to make itself a permanent account). Checked last, so a typo elsewhere doesn't count as a failure.
        if ($errors === [] && ($why = $this->confirmWithOwnPassword($request)) !== null) {
            $errors['my_password'] = $why;
        }
        if ($errors !== []) {
            return $this->page('users/form', __('Add user'), ['mode' => 'create', 'values' => $values, 'errors' => $errors, 'roles' => $this->roleChoices(), 'clients' => $this->clientChoices()], 422);
        }

        // The role is checked again with the role rows locked (1.40.1): it may have been changed or deleted meanwhile.
        $db = App::db();
        $db->beginTransaction();
        try {
            App::roles()->lockForUpdate();
            if (($again = $this->validateAccount($values)) !== []) {
                $db->rollBack();
                return $this->page('users/form', __('Add user'), ['mode' => 'create', 'values' => $values, 'errors' => $again, 'roles' => $this->roleChoices(), 'clients' => $this->clientChoices()], 422);
            }
            $id = App::users()->create($values['username'], $values['display_name'], $values['email'], (int) $values['role_id'], Passwords::hash($password), true);
            App::users()->setClients($id, $values['client_ids']);
            $db->commit();
        } catch (\Throwable $ex) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            throw $ex;
        }
        $this->audit($request, 'user.created', 'user', $id, ['username' => $values['username'], 'role' => $this->roleName((int) $values['role_id']),
            'clients' => $values['client_ids'] ?? 'all']);
        Session::flash('success', __('User {name} created. They must change the temporary password and set up two-factor authentication at first sign-in.', ['name' => $values['username']]));
        return Response::redirect('/users');
    }

    /** GET /users/{id} */
    public function edit(Request $request, array $params): Response
    {
        $target = $this->findOr404($params);
        return $this->page('users/form', __('Edit user'), [
            'directory' => $this->directorySearch($request, $target),
            'mode' => 'edit',
            'target' => UserRepository::publicFields($target),
            'values' => UserRepository::publicFields($target) + ['client_ids' => App::users()->clientIds($target)],
            'errors' => [],
            'isSelf' => (int) $target['id'] === (int) $this->user()['id'],
            'roles' => $this->roleChoices(),
            'clients' => $this->clientChoices(),
            'outranks' => !$this->mayManage($target),
        ]);
    }

    /** POST /users/{id} */
    public function update(Request $request, array $params): Response
    {
        $target = $this->findOr404($params);
        $id = (int) $target['id'];
        $isSelf = $id === (int) $this->user()['id'];
        // Someone more powerful than you can't be edited by you at all (not even their name).
        if (!$isSelf && !$this->mayManage($target)) {
            throw new HttpException(403, __('This user\'s role has permissions you don\'t hold, so you can\'t change their account.'));
        }
        $values = [
            'username' => $target['username'],
            'display_name' => $request->input('display_name'),
            'email' => $request->input('email'),
            // Nobody changes their own role or active flag.
            'role_id' => $isSelf ? (int) $target['role_id'] : $this->roleIdFrom($request),
            'is_active' => $isSelf ? 1 : ($request->input('is_active') === '1' ? 1 : 0),
            // Nor their own clients (1.41).
            'client_ids' => $isSelf ? App::users()->clientIds($target) : $this->clientsFrom($request, App::users()->clientIds($target)),
            // Password sign-in (1.43): on unless turned off; never your own (an SSO problem would lock you out).
            'password_login' => $isSelf || $request->input('password_field') !== '1' ? (int) ($target['password_login'] ?? 1) : ($request->input('password_login') === '1' ? 1 : 0),
            // Emergency account (1.75): keeps password sign-in while Microsoft sign-in is required; never your own.
            'break_glass' => $isSelf || $request->input('break_glass_field') !== '1' ? (int) ($target['break_glass'] ?? 0) : ($request->input('break_glass') === '1' ? 1 : 0),
        ];
        $roleChanged = (int) $values['role_id'] !== (int) $target['role_id'];
        $oldClients = App::users()->clientIds($target);
        $clientsChanged = $values['client_ids'] !== $oldClients;
        $passwordChanged = $values['password_login'] !== (int) ($target['password_login'] ?? 1);
        $breakGlassChanged = $values['break_glass'] !== (int) ($target['break_glass'] ?? 0);
        $accessChanged = $roleChanged || $clientsChanged || $passwordChanged || $breakGlassChanged || $values['is_active'] !== (int) $target['is_active'];
        $errors = $this->validateAccount($values, $roleChanged, $clientsChanged);
        // 1.75: an emergency account must be an active Admin who sees every client; at most two of them.
        if ($values['break_glass'] === 1) {
            $roleKey = (string) App::db()->query('SELECT role_key FROM roles WHERE id = ' . (int) $values['role_id'])->fetchColumn();
            if ($roleKey !== 'admin' || $values['client_ids'] !== null || $values['is_active'] !== 1) {
                $errors['break_glass'] = __('An emergency account must be an active Admin who sees every client.');
            } elseif ($breakGlassChanged && \Sentinel\Auth\SsoPolicy::breakGlassCount(App::db(), $id) >= \Sentinel\Auth\SsoPolicy::MAX_BREAK_GLASS) {
                $errors['break_glass'] = __('There are already {n} emergency accounts. Unmark one first.', ['n' => \Sentinel\Auth\SsoPolicy::MAX_BREAK_GLASS]);
            }
        }
        // 1.63.1: password sign-in can't be turned off while Sign in with Microsoft is off: they couldn't sign in at all.
        if ($passwordChanged && $values['password_login'] === 0 && App::entraSso() === null) {
            $errors['password_login'] = __('Turn on Sign in with Microsoft under Integrations first: without it, this user could not sign in at all.');
        }
        // Changing someone's role or access is confirmed with your own password.
        if ($errors === [] && $accessChanged && ($why = $this->confirmWithOwnPassword($request)) !== null) {
            $errors['my_password'] = $why;
        }
        $renderErrors = fn (array $errs): Response => $this->page('users/form', __('Edit user'), [
            'directory' => $this->directorySearch($request, $target),
            'mode' => 'edit', 'target' => UserRepository::publicFields($target), 'values' => $values, 'errors' => $errs, 'isSelf' => $isSelf,
            'roles' => $this->roleChoices(), 'clients' => $this->clientChoices(), 'outranks' => false,
        ], 422);
        if ($errors !== []) {
            return $renderErrors($errors);
        }

        // The "one active Admin always stays" check and the update run in one transaction with the role and
        // user rows locked, so two people demoting each other at once can't leave nobody able to do everything.
        $db = App::db();
        $db->beginTransaction();
        try {
            App::roles()->lockForUpdate();
            $fresh = App::users()->find($id) ?? throw new HttpException(404);
            if (!$isSelf && !$this->mayManage($fresh)) {
                $db->rollBack();
                throw new HttpException(403, __('This user\'s role has permissions you don\'t hold, so you can\'t change their account.'));
            }
            if (($roleChanged || $clientsChanged) && ($again = $this->validateAccount($values, $roleChanged, $clientsChanged)) !== []) {
                $db->rollBack();
                return $renderErrors($again);
            }
            if ($accessChanged && App::roles()->completeHoldersAfter($id, (int) $values['role_id'], $values['is_active'] === 1, $values['client_ids'] === null) < 1) {
                $db->rollBack();
                return $renderErrors(['role_id' => __('This is the last active Admin who sees every client. Make another user such an Admin first.')]);
            }
            // Break-glass (1.43): an active Admin who sees every client always keeps password sign-in.
            if ($accessChanged && App::roles()->passwordAdminsAfter($id, (int) $values['role_id'], $values['is_active'] === 1, $values['client_ids'] === null, $values['password_login'] === 1) < 1) {
                $db->rollBack();
                return $renderErrors(['role_id' => __('At least one active Admin who sees every client must keep password sign-in (in case Microsoft sign-in is unavailable).')]);
            }
            // 1.75: while Microsoft sign-in is required, at least one emergency account must keep working.
            if ($accessChanged && \Sentinel\Auth\SsoPolicy::required(App::settings()) && \Sentinel\Auth\SsoPolicy::workingBreakGlass($db, ['id' => $id, 'role_id' => (int) $values['role_id'],
                'is_active' => $values['is_active'], 'all_clients' => $values['client_ids'] === null ? 1 : 0, 'password_login' => $values['password_login'], 'break_glass' => $values['break_glass']]) < 1) {
                $db->rollBack();
                return $renderErrors(['break_glass' => __('Microsoft sign-in is required, so at least one working emergency account must stay (an active Admin who sees every client, with password sign-in on).')]);
            }
            App::users()->updateAccount($id, $values['display_name'], $values['email'], (int) $values['role_id'], $values['is_active'] === 1, $accessChanged);
            if ($passwordChanged) {
                $db->prepare('UPDATE users SET password_login = :p WHERE id = :id')->execute(['p' => $values['password_login'], 'id' => $id]);
            }
            if ($breakGlassChanged) {
                // At most two, checked again under the lock taken above (two admins marking at once).
                if ($values['break_glass'] === 1 && \Sentinel\Auth\SsoPolicy::breakGlassCount($db, $id) >= \Sentinel\Auth\SsoPolicy::MAX_BREAK_GLASS) {
                    $db->rollBack();
                    return $renderErrors(['break_glass' => __('There are already {n} emergency accounts. Unmark one first.', ['n' => \Sentinel\Auth\SsoPolicy::MAX_BREAK_GLASS])]);
                }
                // An emergency account is never blocked (it is the way in when Microsoft misbehaves): clear any block.
                $db->prepare("UPDATE users SET break_glass = :b, sso_blocked_at = IF(:b2 = 1, NULL, sso_blocked_at), sso_blocked_reason = IF(:b3 = 1, '', sso_blocked_reason) WHERE id = :id")
                    ->execute(['b' => $values['break_glass'], 'b2' => $values['break_glass'], 'b3' => $values['break_glass'], 'id' => $id]);
            }
            if ($clientsChanged) {
                App::users()->setClients($id, $values['client_ids']);
            }
            $db->commit();
        } catch (\Throwable $ex) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            throw $ex;
        }
        $changes = [];
        foreach (['display_name', 'email', 'is_active'] as $field) {
            if ((string) $target[$field] !== (string) $values[$field]) {
                $changes[$field] = ['from' => $target[$field], 'to' => $values[$field]];
            }
        }
        if ($roleChanged) {
            $changes['role'] = ['from' => (string) ($target['role_name'] ?? ''), 'to' => $this->roleName((int) $values['role_id'])];
        }
        if ($clientsChanged) {
            $changes['clients'] = ['from' => $oldClients ?? 'all', 'to' => $values['client_ids'] ?? 'all'];
        }
        if ($passwordChanged) {
            $changes['password_login'] = ['from' => (int) ($target['password_login'] ?? 1), 'to' => $values['password_login']];
        }
        if ($breakGlassChanged) {
            $changes['break_glass'] = ['from' => (int) ($target['break_glass'] ?? 0), 'to' => $values['break_glass']];
        }
        $this->audit($request, 'user.updated', 'user', $id, ['changes' => $changes]);
        if ($isSelf && $accessChanged) {
            // Not reachable today (nobody can change their own access), but keep this session valid if it ever is.
            App::auth()->refreshSessionVersion();
        }
        Session::flash('success', __('User {name} updated.', ['name' => $target['username']]));
        return Response::redirect('/users');
    }

    /**
     * POST /users/{id}/sso-unlink: forget the Microsoft account linked to this user (1.43); they link again from My
     * profile. For users you may manage; signs them out.
     */
    public function unlinkSso(Request $request, array $params): Response
    {
        $target = $this->findOr404($params);
        $id = (int) $target['id'];
        if ($id !== (int) $this->user()['id'] && !$this->mayManage($target)) {
            throw new HttpException(403, __('This user\'s role has permissions you don\'t hold, so you can\'t change their account.'));
        }
        // Your own link can't go while it is your only way in (1.75 review: Microsoft sign-in required, not an emergency account).
        if ($id === (int) $this->user()['id'] && !\Sentinel\Auth\SsoPolicy::passwordAllowed($target, App::settings())) {
            Session::flash('warning', __('Microsoft sign-in is required, so your own Microsoft link must stay. Ask another admin.'));
            return Response::redirect('/users/' . $id);
        }
        // It turns password sign-in on and lifts a "Microsoft 365 account disabled" block, so it needs the admin's own password
        // like every other change of someone's access (1.85.3).
        if ($id !== (int) $this->user()['id'] && ($why = $this->confirmWithOwnPassword($request)) !== null) {
            Session::flash('danger', $why);
            return Response::redirect('/users/' . $id);
        }
        // Unlinking an SSO-only user turns password sign-in back on, so they aren't locked out (1.43.2).
        App::db()->prepare("UPDATE users SET sso_subject = NULL, sso_name = '', sso_blocked_at = NULL, sso_blocked_reason = '', password_login = 1, session_version = session_version + 1, updated_at = UTC_TIMESTAMP() WHERE id = :id")->execute(['id' => $id]);
        $this->audit($request, 'user.sso_unlinked', 'user', $id, ['password_login_restored' => (int) ($target['password_login'] ?? 1) === 0]);
        if ($id === (int) $this->user()['id']) {
            App::auth()->refreshSessionVersion();
        }
        Session::flash('success', __('Microsoft account unlinked from {name}.', ['name' => $target['username']]));
        return Response::redirect('/users/' . $id);
    }

    /**
     * POST /users/{id}/sso-directory-link (1.75): link this user to a Microsoft 365 account an admin picked from the
     * directory (EntraDirectory). Needs the admin's own password, a user they may manage, and no existing link. The
     * account must exist in the configured tenant, be enabled, not be a guest, and not be linked to anyone else. The user
     * is told in-app (as when they link it themselves), and it is audited.
     * Untrusted: the object ID (a GUID, looked up at Microsoft before anything is saved) and the password.
     * Security assumption (1.79.1 review): whoever holds that Microsoft account can then sign in as this user, so this
     * is as strong as resetting their password. That is why it needs the admin's password, mayManage (no user whose
     * role holds permissions the admin lacks) and maySee (client-limited admins only reach users within their clients),
     * and why it is audited and shown to the user; an admin who controls the tenant could otherwise take over accounts.
     */
    public function linkFromDirectory(Request $request, array $params): Response
    {
        $target = $this->findOr404($params);
        $id = (int) $target['id'];
        $back = Response::redirect('/users/' . $id . '#microsoft');
        // Your own account is linked under My profile, where Microsoft proves it is yours (1.75 review: no shortcut here).
        if ($id === (int) $this->user()['id']) {
            Session::flash('warning', __('Link your own Microsoft account under My profile.'));
            return $back;
        }
        if (!$this->mayManage($target)) {
            throw new HttpException(403, __('This user\'s role has permissions you don\'t hold, so you can\'t change their account.'));
        }
        // Emergency accounts sign in with their password; a directory link would let whoever owns that account in.
        if ((int) ($target['break_glass'] ?? 0) === 1) {
            Session::flash('warning', __('Emergency accounts sign in with their password and aren\'t linked from the directory.'));
            return $back;
        }
        if (($target['sso_subject'] ?? null) !== null) {
            Session::flash('warning', __('A Microsoft account is already linked. Unlink it first.'));
            return $back;
        }
        if (($why = $this->confirmWithOwnPassword($request)) !== null) {
            Session::flash('danger', $why);
            return $back;
        }
        $oid = strtolower(trim($request->input('oid')));
        $dir = App::entraDirectory();
        if ($dir === null || !\Sentinel\Auth\EntraSso::validGuid($oid)) {
            Session::flash('danger', __('Pick an account from the directory search.'));
            return $back;
        }
        try {
            $acct = $dir->find($oid);
        } catch (\Sentinel\Auth\SsoException $ex) {
            Session::flash('danger', $ex->getMessage());
            return $back;
        }
        if ($acct === null || $acct['guest']) {
            Session::flash('danger', __('That account isn\'t in your Microsoft 365 directory (guests can\'t be linked).'));
            return $back;
        }
        if (!$acct['enabled']) {
            Session::flash('danger', __('That Microsoft 365 account is disabled.'));
            return $back;
        }
        $label = mb_substr(trim($acct['name'] . ($acct['upn'] !== '' ? ' <' . $acct['upn'] . '>' : '')), 0, 300);
        $subject = strtolower(App::settings()->get('sso_entra_tenant')) . ':' . $oid;
        $set = App::db()->prepare("UPDATE users SET sso_subject = :s, sso_name = :n, sso_blocked_at = NULL, sso_blocked_reason = '', updated_at = UTC_TIMESTAMP() WHERE id = :id AND sso_subject IS NULL");
        try {
            $set->execute(['s' => $subject, 'n' => $label, 'id' => $id]);
        } catch (\PDOException $ex) {
            if ((string) $ex->getCode() !== '23000') {
                throw $ex; // only the unique key means "taken"
            }
            Session::flash('danger', __('This Microsoft account is already linked to another Sentinel user.'));
            return $back;
        }
        if ($set->rowCount() !== 1) {
            Session::flash('warning', __('A Microsoft account is already linked. Unlink it first.'));
            return $back;
        }
        $this->audit($request, 'user.sso_linked', 'user', $id, ['via' => 'directory', 'account' => $acct['upn']]);
        App::db()->prepare("INSERT INTO notifications (user_id, kind, severity, title, body, link, created_at) VALUES (:u, 'security', 'warn', :t, :b, '/profile#security', UTC_TIMESTAMP())")
            ->execute(['u' => $id, 't' => mb_substr(__('An admin linked a Microsoft account to your Sentinel user'), 0, 300),
                       'b' => mb_substr(__('{who} can now sign in as you with "Sign in with Microsoft". If this isn\'t your account, tell an admin.', ['who' => $label]), 0, 2000)]);
        Session::flash('success', __('Linked {name} to {who}.', ['name' => $target['username'], 'who' => $label]));
        return $back;
    }

    /**
     * The Microsoft 365 directory search on the user's page (1.75): available when the app is set up and the user has no
     * link yet; results for ?dir=... (GET, read-only). Errors are shown, never thrown.
     *
     * @param array<string,mixed> $target
     * @return array{available:bool, query:string, results:list<array<string,mixed>>, error:string}
     */
    private function directorySearch(Request $request, array $target): array
    {
        // Only where a link could be made: not yourself, not an emergency account, not someone who outranks you.
        $may = ($target['sso_subject'] ?? null) === null && (int) $target['id'] !== (int) $this->user()['id'] && (int) ($target['break_glass'] ?? 0) !== 1 && $this->mayManage($target);
        $dir = $may ? App::entraDirectory() : null;
        $q = mb_substr(trim($request->query('dir')), 0, 60);
        $out = ['available' => $dir !== null, 'query' => $q, 'results' => [], 'error' => ''];
        if ($dir !== null && mb_strlen($q) >= 2) {
            try {
                $out['results'] = $dir->search($q);
            } catch (\Sentinel\Auth\SsoException $ex) {
                $out['error'] = $ex->getMessage();
            }
        }
        return $out;
    }

    /**
     * What to add to a reset's message (1.85.3): a reset removes the Microsoft link and turns password sign-in back on (else
     * the user could sign in neither way), but while Microsoft sign-in is required the password alone doesn't let them in.
     *
     * @param array<string,mixed> $target the user before the reset
     */
    private function relinkHint(array $target): string
    {
        if (($target['sso_subject'] ?? null) === null || !\Sentinel\Auth\SsoPolicy::required(App::settings()) || (int) ($target['break_glass'] ?? 0) === 1) {
            return '';
        }
        return ' ' . __('Their Microsoft account was unlinked, and Microsoft sign-in is required: link it again below, or they can\'t sign in.');
    }

    /** POST /users/{id}/password: set a temporary password. */
    public function resetPassword(Request $request, array $params): Response
    {
        $target = $this->findOr404($params);
        $id = (int) $target['id'];
        if ($id === (int) $this->user()['id']) {
            Session::flash('warning', __('Change your own password from your profile.'));
            return Response::redirect('/users/' . $id);
        }
        if (!$this->mayManage($target)) {
            throw new HttpException(403, __('This user\'s role has permissions you don\'t hold, so you can\'t reset their password.'));
        }
        if (($why = $this->confirmWithOwnPassword($request)) !== null) {
            Session::flash('danger', $why);
            return Response::redirect('/users/' . $id);
        }
        $password = $request->raw('password');
        if (($policy = Passwords::policyError($password, (string) $target['username'])) !== null) {
            Session::flash('danger', $policy);
            return Response::redirect('/users/' . $id);
        }
        App::users()->setPassword($id, Passwords::hash($password), true);
        // An admin reset means the account may be compromised: a Microsoft link goes too (1.43.2); the user links again.
        App::db()->prepare("UPDATE users SET sso_subject = NULL, sso_name = '', sso_blocked_at = NULL, sso_blocked_reason = '', password_login = 1 WHERE id = :id")->execute(['id' => $id]);
        $this->audit($request, 'user.password_reset', 'user', $id, ['password_login_restored' => (int) ($target['password_login'] ?? 1) === 0]);
        Session::flash('success', __('Temporary password set for {name}. They must change it at next sign-in.', ['name' => $target['username']]) . $this->relinkHint($target));
        return Response::redirect('/users/' . $id);
    }

    /** POST /users/{id}/2fa-reset: needs a new temporary password; the user must enrol again at next sign-in. */
    public function resetTwoFactor(Request $request, array $params): Response
    {
        $target = $this->findOr404($params);
        $id = (int) $target['id'];
        if ($id === (int) $this->user()['id']) {
            Session::flash('warning', __('You cannot reset your own two-factor authentication. Ask another admin.'));
            return Response::redirect('/users/' . $id);
        }
        if (!$this->mayManage($target)) {
            throw new HttpException(403, __('This user\'s role has permissions you don\'t hold, so you can\'t reset their two-factor authentication.'));
        }
        if (($why = $this->confirmWithOwnPassword($request)) !== null) {
            Session::flash('danger', $why);
            return Response::redirect('/users/' . $id);
        }
        $password = $request->raw('password');
        if (($policy = Passwords::policyError($password, (string) $target['username'])) !== null) {
            Session::flash('danger', __('A new temporary password is required when resetting two-factor authentication.') . ' ' . $policy);
            return Response::redirect('/users/' . $id);
        }
        App::users()->resetTotp($id, Passwords::hash($password));
        $this->audit($request, 'user.2fa_reset', 'user', $id, ['password_reset' => true]);
        Session::flash('success', __('Two-factor authentication reset for {name}. Give them the new temporary password directly. They will change it and set up two-factor authentication again at next sign-in.', ['name' => $target['username']]) . $this->relinkHint($target));
        return Response::redirect('/users/' . $id);
    }

    /**
     * Validate the editable account fields. The role must exist and be one you may give (all its permissions held by
     * you), unless $checkRole is false (an unchanged role on an edit: you may already be unable to give it, e.g. a
     * name fix on a peer).
     *
     * @param array<string,mixed> $values Untrusted form values.
     * @return array<string,string> field => error message
     */
    private function validateAccount(array $values, bool $checkRole = true, bool $checkClients = true): array
    {
        $errors = [];
        $name = (string) $values['display_name'];
        if ($name === '' || mb_strlen($name) > 100 || preg_match('/[\x00-\x1F\x7F]/u', $name)) {
            $errors['display_name'] = __('Enter a name of up to 100 characters.');
        }
        $email = (string) $values['email'];
        if ($email !== '' && (mb_strlen($email) > 190 || filter_var($email, FILTER_VALIDATE_EMAIL) === false)) {
            $errors['email'] = __('Enter a valid email address, or leave it empty.');
        }
        // Clients (1.41): a list of existing clients, at least one, within your own.
        if ($checkClients && array_key_exists('client_ids', $values)) {
            if ($values['client_ids'] === []) {
                $errors['clients'] = __('Choose at least one client, or all clients.');
            } elseif (!\Sentinel\Auth\ClientAccess::within($values['client_ids'], $this->myClients())) {
                $errors['clients'] = __('You can only give clients you see yourself.');
            }
        }
        if ($checkRole) {
            $role = $values['role_id'] > 0 ? App::roles()->find((int) $values['role_id']) : null;
            if ($role === null) {
                $errors['role_id'] = __('Choose a role.');
            } elseif (!$this->holdsAll($role['permissions'])) {
                $errors['role_id'] = __('You can only give a role whose permissions you hold yourself.');
            }
        }
        return $errors;
    }

    /** The role field: a role ID, or a built-in role's key (viewer, technician, admin). 0 when neither. */
    private function roleIdFrom(Request $request): int
    {
        $raw = $request->input('role_id') !== '' ? $request->input('role_id') : $request->input('role');
        if (ctype_digit($raw) && strlen($raw) < 10) {
            return (int) $raw;
        }
        return in_array($raw, Permissions::BUILTIN, true) ? (int) App::roles()->idForKey($raw) : 0;
    }

    /** @param list<string> $permissions True when the signed-in user holds every one of them. */
    private function holdsAll(array $permissions): bool
    {
        return array_diff($permissions, (array) ($this->user()['permissions'] ?? [])) === [];
    }

    /**
     * True when the signed-in user may manage this user: they hold every permission of the user's role and see every
     * client the user sees (1.41).
     */
    private function mayManage(array $target): bool
    {
        return $this->holdsAll(App::users()->permissions($target))
            && \Sentinel\Auth\ClientAccess::within(App::users()->clientIds($target), $this->myClients());
    }

    /** @return list<int>|null the signed-in user's clients (null: every client) */
    private function myClients(): ?array
    {
        return $this->user()['client_ids'] ?? null;
    }

    /**
     * The clients field: null for "all clients", else the chosen IDs of existing clients (unknown IDs dropped). A form
     * without the client fields (marked by clients_field) keeps $unchanged.
     *
     * @param list<int>|null $unchanged
     * @return list<int>|null
     */
    private function clientsFrom(Request $request, ?array $unchanged): ?array
    {
        if ($request->input('clients_field') !== '1') {
            return $unchanged;
        }
        if ($request->input('all_clients') === '1') {
            return null;
        }
        $picked = array_values(array_unique(array_map('intval', array_filter($request->postList('clients'), static fn ($v): bool => is_string($v) && ctype_digit($v) && strlen($v) < 10))));
        $known = array_map(static fn (array $c): int => (int) $c['id'], App::clients()->all(true));
        $ids = array_values(array_intersect($picked, $known));
        sort($ids);
        return $ids;
    }

    /**
     * The clients you may give (yours), for the picker.
     *
     * @return list<array<string,mixed>>
     */
    private function clientChoices(): array
    {
        return App::clients()->all(true, $this->myClients());
    }

    /**
     * Every role for the role picker, marking those you may give.
     *
     * @return list<array{id:int, name:string, description:string, allowed:bool, builtin:bool}>
     */
    private function roleChoices(): array
    {
        return array_map(fn (array $r): array => ['id' => (int) $r['id'], 'name' => (string) $r['name'], 'description' => (string) $r['description'],
            'allowed' => $this->holdsAll($r['permissions']), 'builtin' => $r['role_key'] !== null], App::roles()->all());
    }

    /** A role's name for messages and the audit log; '' when it doesn't exist. Escaped where it is shown. */
    private function roleName(int $roleId): string
    {
        return (string) (App::roles()->find($roleId)['name'] ?? '');
    }

    /** @return array<string,mixed> */
    private function findOr404(array $params): array
    {
        $target = App::users()->find((int) ($params['id'] ?? 0)) ?? throw new HttpException(404);
        // A user outside the signed-in user's clients doesn't exist for them (1.79.1).
        return $this->maySee($target) ? $target : throw new HttpException(404);
    }
}
