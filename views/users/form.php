<?php
/**
 * Add or edit a user.
 * Expects: $mode ('create'|'edit'), $values (untrusted form values or public user fields),
 *          $errors (field => message), $roles (UserController::roleChoices: roles you may give are 'allowed'),
 *          $clients (the clients you may give; $values['client_ids'] is null for every client, 1.41),
 *          and in edit mode $target (public fields), $isSelf and $outranks (the user's role has permissions you
 *          don't hold: shown read-only, no resets).
 */
use Sentinel\Auth\Passwords;
use Sentinel\Core\Csrf;

$isEdit = $mode === 'edit';
$isSelf = $isSelf ?? false;
$outranks = $outranks ?? false;
$action = $isEdit ? url('/users/' . (int) $target['id']) : url('/users');
$invalid = static fn (string $f): string => !empty($errors[$f]) ? ' is-invalid' : '';
?>
<div class="row g-3">
<div class="col-lg-7">
<div class="card">
    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e($isEdit ? __('Account details') : __('New user')) ?></h2></div>
    <form method="post" action="<?= e($action) ?>" novalidate>
    <div class="card-body">
        <?php // 1.80: why some fields are locked is said first, not under the fields. ?>
        <?php if ($isSelf): ?>
        <div class="alert alert-info py-2" data-testid="user-locked-note"><i class="bi bi-info-circle-fill" aria-hidden="true"></i><?= e(__('You cannot change your own role or clients, or disable your own account.')) ?></div>
        <?php elseif ($outranks): ?>
        <div class="alert alert-info py-2" data-testid="user-locked-note"><i class="bi bi-info-circle-fill" aria-hidden="true"></i><?= e(__('This user\'s role has permissions you don\'t hold, so you can\'t change their account, password or two-factor authentication.')) ?></div>
        <?php endif; ?>
        <?= Csrf::field() ?>
        <div class="mb-3">
            <label for="username" class="form-label"><?= e(__('Username')) ?></label>
            <?php if ($isEdit): ?>
            <input type="text" class="form-control" id="username" value="<?= e($values['username']) ?>" disabled>
            <?php else: ?>
            <input type="text" class="form-control<?= $invalid('username') ?>" id="username" name="username" value="<?= e($values['username']) ?>" required maxlength="50" autocapitalize="none" spellcheck="false">
            <?php $field = 'username'; require __DIR__ . '/../partials/field_error.php'; ?>
            <?php endif; ?>
        </div>
        <div class="mb-3">
            <label for="display_name" class="form-label"><?= e(__('Full name')) ?></label>
            <input type="text" class="form-control<?= $invalid('display_name') ?>" id="display_name" name="display_name" value="<?= e($values['display_name']) ?>" required maxlength="100">
            <?php $field = 'display_name'; require __DIR__ . '/../partials/field_error.php'; ?>
        </div>
        <div class="mb-3">
            <label for="email" class="form-label"><?= e(__('Email (optional)')) ?></label>
            <input type="email" class="form-control<?= $invalid('email') ?>" id="email" name="email" value="<?= e($values['email']) ?>" maxlength="190">
            <?php $field = 'email'; require __DIR__ . '/../partials/field_error.php'; ?>
        </div>
        <div class="mb-3">
            <label for="role_id" class="form-label"><?= e(__('Role')) ?></label>
            <select class="form-select<?= $invalid('role_id') ?>" id="role_id" name="role_id" <?= $isSelf || $outranks ? 'disabled' : '' ?>>
                <?php foreach ($roles as $r): ?>
                <?php $selected = (int) $values['role_id'] === $r['id']; ?>
                <option value="<?= e($r['id']) ?>" <?= $selected ? 'selected' : '' ?> <?= !$r['allowed'] && !$selected ? 'disabled' : '' ?>><?= e($r['name']) ?><?= !$r['allowed'] ? ' ' . e(__('(has permissions you don\'t hold)')) : '' ?></option>
                <?php endforeach; ?>
            </select>
            <div class="form-text"><?= e(__('Viewer reads everything and changes nothing; Technician does the day-to-day work; Admin can do everything. What each role allows is on the Roles page.')) ?> <a href="<?= e(url('/admin/roles')) ?>"><?= e(__('Roles')) ?></a></div>
            <?php $field = 'role_id'; require __DIR__ . '/../partials/field_error.php'; ?>
        </div>
        <div class="mb-3" role="group" aria-labelledby="clients-label">
            <div class="form-label" id="clients-label"><?= e(__('Clients')) ?></div>
            <input type="hidden" name="clients_field" value="1">
            <?php $allClients = $values['client_ids'] === null; ?>
            <div class="form-check">
                <input type="checkbox" class="form-check-input" id="all_clients" name="all_clients" value="1" <?= $allClients ? 'checked' : '' ?> <?= $isSelf || $outranks || ($currentUser['client_ids'] ?? null) !== null ? 'disabled' : '' ?>>
                <label class="form-check-label" for="all_clients"><?= e(__('All clients (also clients added later)')) ?></label>
            </div>
            <div class="form-text mb-1"><?= e(__('Or only these (when "All clients" is off). The user sees nothing of other clients: not in lists, search, alerts or emails. Hold Ctrl (Cmd on a Mac) to choose several.')) ?></div>
            <select class="form-select<?= $invalid('clients') ?>" id="clients" name="clients[]" multiple size="<?= e(min(8, max(3, count($clients)))) ?>" aria-label="<?= e(__('Clients')) ?>" <?= $isSelf || $outranks ? 'disabled' : '' ?>>
                <?php foreach ($clients as $c): ?>
                <option value="<?= e($c['id']) ?>" <?= !$allClients && in_array((int) $c['id'], $values['client_ids'], true) ? 'selected' : '' ?>><?= e($c['name']) ?><?= (int) $c['is_archived'] === 1 ? ' ' . e(__('(archived)')) : '' ?></option>
                <?php endforeach; ?>
            </select>
            <?php $field = 'clients'; require __DIR__ . '/../partials/field_error.php'; ?>
            <?php if (($currentUser['client_ids'] ?? null) !== null): ?><div class="form-text"><?= e(__('You can only give clients you see yourself.')) ?></div><?php endif; ?>
        </div>
        <?php if ($isEdit): ?>
        <div class="form-check mb-1">
            <input type="hidden" name="password_field" value="1">
            <input type="checkbox" class="form-check-input" id="password_login" name="password_login" value="1" <?= (int) ($values['password_login'] ?? 1) === 1 ? 'checked' : '' ?> <?= $isSelf || $outranks ? 'disabled' : '' ?>>
            <label class="form-check-label" for="password_login"><?= e(__('Password sign-in allowed')) ?></label>
            <?php if (!empty($errors['password_login'])): ?><div class="text-danger small" role="alert"><?= e($errors['password_login']) ?></div><?php endif; ?>
        </div>
        <div class="form-text mb-3"><?= e(__('Off: this user can only use "Sign in with Microsoft". One active Admin who sees every client always keeps it.')) ?>
            <?= e(($target['sso_subject'] ?? null) !== null ? __('Linked to a Microsoft account.') : __('Not linked to a Microsoft account yet (link it below, or the user links it under My profile).')) ?>
            <?php if (\Sentinel\Auth\SsoPolicy::required(\Sentinel\Core\App::settings())): ?><?= e(__('Microsoft sign-in is required, so passwords only work on emergency accounts.')) ?><?php endif; ?></div>
        <?php // 1.75: emergency account: keeps password sign-in while Microsoft sign-in is required. ?>
        <div class="form-check mb-1">
            <input type="hidden" name="break_glass_field" value="1">
            <input type="checkbox" class="form-check-input" id="break_glass" name="break_glass" value="1" <?= (int) ($values['break_glass'] ?? 0) === 1 ? 'checked' : '' ?> <?= $isSelf || $outranks ? 'disabled' : '' ?>>
            <label class="form-check-label" for="break_glass"><?= e(__('Emergency account')) ?></label>
            <?php if (!empty($errors['break_glass'])): ?><div class="text-danger small" role="alert"><?= e($errors['break_glass']) ?></div><?php endif; ?>
        </div>
        <div class="form-text mb-3"><?= e(__('Keeps password sign-in (with Sentinel\'s code) when Microsoft sign-in is required, in case Microsoft is unavailable. Only for an active Admin who sees every client; at most two. Keep its password in a safe place.')) ?></div>
        <div class="form-check mb-3">
            <input type="checkbox" class="form-check-input" id="is_active" name="is_active" value="1" <?= (int) $values['is_active'] === 1 ? 'checked' : '' ?> <?= $isSelf ? 'disabled' : '' ?>>
            <label class="form-check-label" for="is_active"><?= e(__('Account is active')) ?></label>
        </div>
        <?php if (!$isSelf && !$outranks): ?>
        <div class="mb-3">
            <label for="my_password" class="form-label"><?= e(__('Your own password (only needed when changing the role, clients or access)')) ?></label>
            <input type="password" class="form-control<?= $invalid('my_password') ?>" id="my_password" name="my_password" autocomplete="current-password">
            <?php $field = 'my_password'; require __DIR__ . '/../partials/field_error.php'; ?>
        </div>
        <?php endif; ?>
        <?php else: ?>
        <div class="mb-3">
            <label for="password" class="form-label"><?= e(__('Temporary password')) ?></label>
            <input type="password" class="form-control<?= $invalid('password') ?>" id="password" name="password" required autocomplete="new-password" minlength="<?= e(Passwords::MIN_LENGTH) ?>">
            <div class="form-text"><?= e(__('At least {n} characters. The user must change it, and set up two-factor authentication, at first sign-in.', ['n' => Passwords::MIN_LENGTH])) ?></div>
            <?php $field = 'password'; require __DIR__ . '/../partials/field_error.php'; ?>
        </div>
        <div class="mb-3">
            <label for="my_password_new" class="form-label"><?= e(__('Your own password (to confirm)')) ?></label>
            <input type="password" class="form-control<?= $invalid('my_password') ?>" id="my_password_new" name="my_password" required autocomplete="current-password">
            <?php $field = 'my_password'; require __DIR__ . '/../partials/field_error.php'; ?>
        </div>
        <?php endif; ?>
    </div>
    <div class="card-footer">
        <?php if (!$outranks): ?><button type="submit" class="btn btn-primary"><?= e($isEdit ? __('Save changes') : __('Create user')) ?></button><?php endif; ?>
        <a href="<?= e(url('/users')) ?>" class="btn btn-outline-secondary"><?= e(__('Cancel')) ?></a>
    </div>
    </form>
</div>
</div>

<?php if ($isEdit && !$isSelf && !$outranks): ?>
<div class="col-lg-5">
    <?php if (($target['sso_blocked_at'] ?? null) !== null): ?>
    <div class="alert alert-warning small" role="status" data-testid="sso-blocked">
        <?= e(__('Blocked since {at}: the linked Microsoft 365 account is {why}. Sign-in and API tokens are refused until Microsoft shows it enabled again (checked every 15 minutes).', ['at' => when((string) $target['sso_blocked_at']), 'why' => ($target['sso_blocked_reason'] ?? '') === 'deleted' ? __('deleted') : __('disabled')])) ?>
    </div>
    <?php endif; ?>
    <?php $dir = $directory ?? ['available' => false, 'query' => '', 'results' => [], 'error' => '']; ?>
    <?php if (($target['sso_subject'] ?? null) === null && $dir['available']): // 1.75: link from the Microsoft 365 directory ?>
    <div class="card mb-3" id="microsoft">
        <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Microsoft account')) ?></h2></div>
        <div class="card-body small">
            <p><?= e(__('Not linked. Find this person in your Microsoft 365 directory and link their account: they can then use "Sign in with Microsoft", and Sentinel blocks them if the account is disabled.')) ?></p>
            <form method="get" action="<?= e(url('/users/' . (int) $target['id'])) ?>" class="d-flex gap-2 mb-2" role="search">
                <label class="visually-hidden" for="dir-q"><?= e(__('Search the directory')) ?></label>
                <input class="form-control form-control-sm" id="dir-q" name="dir" value="<?= e($dir['query']) ?>" placeholder="<?= e(__('Name or email')) ?>" minlength="2" maxlength="60">
                <button class="btn btn-outline-primary btn-sm" type="submit"><?= e(__('Search')) ?></button>
            </form>
            <?php if ($dir['error'] !== ''): ?><div class="text-danger" role="alert"><?= e($dir['error']) ?></div><?php endif; ?>
            <?php if ($dir['query'] !== '' && $dir['error'] === '' && $dir['results'] === []): ?><p class="text-body-secondary mb-0"><?= e(__('No matching accounts.')) ?></p><?php endif; ?>
            <?php if ($dir['results'] !== []): ?>
            <form method="post" action="<?= e(url('/users/' . (int) $target['id'] . '/sso-directory-link')) ?>" data-testid="dir-results">
                <?= Csrf::field() ?>
                <fieldset class="mb-2"><legend class="visually-hidden"><?= e(__('Accounts found')) ?></legend>
                <?php foreach ($dir['results'] as $i => $r): ?>
                <div class="form-check">
                    <input class="form-check-input" type="radio" name="oid" id="dir-<?= (int) $i ?>" value="<?= e($r['id']) ?>" <?= $r['enabled'] ? '' : 'disabled' ?> <?= $i === 0 && $r['enabled'] ? 'checked' : '' ?>>
                    <label class="form-check-label" for="dir-<?= (int) $i ?>"><?= e($r['name']) ?> <span class="text-body-secondary"><?= e($r['upn']) ?></span><?php if (!$r['enabled']): ?> <span class="badge text-bg-secondary"><?= e(__('Disabled')) ?></span><?php endif; ?></label>
                </div>
                <?php endforeach; ?>
                </fieldset>
                <label class="form-label" for="dir-mine"><?= e(__('Your own password (to confirm)')) ?></label>
                <input class="form-control form-control-sm mb-2" type="password" id="dir-mine" name="my_password" required autocomplete="current-password">
                <button class="btn btn-primary btn-sm" type="submit"><?= e(__('Link this account')) ?></button>
            </form>
            <?php endif; ?>
        </div>
    </div>
    <?php endif; ?>
    <?php if (($target['sso_subject'] ?? null) !== null): ?>
    <div class="card mb-3">
        <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Microsoft account')) ?></h2></div>
        <form method="post" action="<?= e(url('/users/' . (int) $target['id'] . '/sso-unlink')) ?>" data-confirm="<?= e(__('Unlink the Microsoft account? The user is signed out and must link it again under My profile to use Microsoft sign-in.')) ?>">
        <div class="card-body small"><?= Csrf::field() ?><?= e(__('Linked to {who}: this user can use "Sign in with Microsoft". Unlinking also turns password sign-in back on.', ['who' => ($target['sso_name'] ?? '') !== '' ? $target['sso_name'] : __('a Microsoft account')])) ?></div>
        <div class="card-body small pt-0">
            <?php if (($target['sso_blocked_at'] ?? null) !== null): ?><p class="text-danger mb-2"><?= e(__('This user is blocked because their Microsoft 365 account is disabled. Unlinking lifts the block: they can sign in with their old Sentinel password again. Turn the user off instead if they left.')) ?></p><?php endif; ?>
            <?php if ((int) $target['id'] !== (int) $currentUser['id']): ?>
            <label class="form-label mb-1" for="unlink_mine"><?= e(__('Your own password (to confirm)')) ?></label>
            <input class="form-control form-control-sm" type="password" id="unlink_mine" name="my_password" required autocomplete="current-password">
            <?php endif; ?></div>
        <div class="card-footer"><button type="submit" class="btn btn-outline-danger btn-sm"><?= e(__('Unlink Microsoft account')) ?></button></div>
        </form>
    </div>
    <?php endif; ?>
    <div class="card mb-3">
        <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Reset password')) ?></h2></div>
        <form method="post" data-confirm="<?= e(__('Set a temporary password for this user? Their current password stops working and they must change it at the next sign-in.')) ?>" action="<?= e(url('/users/' . (int) $target['id'] . '/password')) ?>" novalidate>
        <div class="card-body">
            <?= Csrf::field() ?>
            <label for="reset_password" class="form-label"><?= e(__('New temporary password')) ?></label>
            <input type="password" class="form-control" id="reset_password" name="password" required autocomplete="new-password" minlength="<?= e(Passwords::MIN_LENGTH) ?>">
            <div class="form-text"><?= e(__('Signs the user out everywhere. They must change it at next sign-in.')) ?></div>
            <label for="reset_password_mine" class="form-label small mt-2"><?= e(__('Your own password (to confirm)')) ?></label>
            <input type="password" class="form-control form-control-sm" id="reset_password_mine" name="my_password" required autocomplete="current-password">
        </div>
        <div class="card-footer"><button type="submit" class="btn btn-warning btn-sm"><?= e(__('Set temporary password')) ?></button></div>
        </form>
    </div>
    <div class="card">
        <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Two-factor authentication')) ?></h2></div>
        <div class="card-body">
            <p class="mb-2"><?= e($target['totp_enabled_at'] !== null ? __('Turned on since {date}.', ['date' => when($target['totp_enabled_at'])]) : __('Not set up yet. The user will be asked at next sign-in.')) ?></p>
            <?php if ($target['totp_enabled_at'] !== null): ?>
            <form method="post" action="<?= e(url('/users/' . (int) $target['id'] . '/2fa-reset')) ?>" data-confirm="<?= e(__('Reset two-factor authentication for this user? They will be signed out and must set it up again.')) ?>" novalidate>
                <?= Csrf::field() ?>
                <label for="reset_2fa_password" class="form-label small"><?= e(__('New temporary password (required)')) ?></label>
                <input type="password" class="form-control form-control-sm mb-2" id="reset_2fa_password" name="password" required autocomplete="new-password" minlength="<?= e(Passwords::MIN_LENGTH) ?>">
                <div class="form-text mb-2"><?= e(__('The password is replaced too, so nobody who knows the old one can set up two-factor authentication in the user\'s place. Give it to the user directly.')) ?></div>
                <label for="reset_2fa_mine" class="form-label small "><?= e(__('Your own password (to confirm)')) ?></label>
            <input type="password" class="form-control form-control-sm" id="reset_2fa_mine" name="my_password" required autocomplete="current-password"><div class="mb-2"></div>
                <button type="submit" class="btn btn-outline-danger btn-sm"><?= e(__('Reset two-factor authentication')) ?></button>
            </form>
            <?php endif; ?>
        </div>
    </div>
</div>
<?php endif; ?>
</div>
