<?php
/**
 * My profile (1.67): a header with who you are and your sign-in status, then side tabs: Account, Sign-in & security,
 * Preferences (one form, one Save). The tabs follow the address (#account, #security, #preferences), like Settings.
 * Expects: $currentUser (public fields), $recoveryLeft (int). Every value is escaped; no inline styles or scripts.
 */
use Sentinel\Core\App;
use Sentinel\Core\Csrf;

$u = $currentUser;
$name = (string) ($u['display_name'] !== '' ? $u['display_name'] : $u['username']);
// Initials for the avatar: first letters of the first two words of the name.
$initials = mb_strtoupper(implode('', array_map(static fn (string $w): string => mb_substr($w, 0, 1), array_slice(preg_split('/\s+/u', trim($name)) ?: [], 0, 2))));
$ssoAvailable = App::entraSso(true) !== null || ($u['sso_subject'] ?? null) !== null; // set up, even before the sign-in button is on (1.63.1)
$linked = ($u['sso_subject'] ?? null) !== null;
$clients = ($u['client_ids'] ?? null) === null ? __('All clients') : __('{n} client(s)', ['n' => count($u['client_ids'])]);
$orgZone = App::settings()->get('display_timezone');
$tabs = ['account' => [__('Account'), 'bi-person'], 'security' => [__('Sign-in & security'), 'bi-shield-lock'], 'preferences' => [__('Preferences'), 'bi-sliders']];
?>
<div class="row"><div class="col-xl-10">
<section class="card profile-head mb-3" aria-label="<?= e(__('Your account')) ?>">
    <div class="card-body d-flex flex-wrap align-items-center gap-3">
        <span class="profile-avatar" aria-hidden="true"><?= e($initials !== '' ? $initials : '?') ?></span>
        <div class="me-auto">
            <div class="h5 mb-1"><?= e($name) ?></div>
            <div class="small text-body-secondary"><?= e($u['username']) ?><?= $u['email'] !== '' ? ' · ' . e($u['email']) : '' ?></div>
        </div>
        <div class="d-flex flex-wrap gap-2">
            <span class="badge text-bg-secondary"><i class="bi bi-person-badge me-1" aria-hidden="true"></i><?= e(role_label($u)) ?></span>
            <span class="badge text-bg-secondary"><i class="bi bi-buildings me-1" aria-hidden="true"></i><?= e($clients) ?></span>
            <span class="badge text-bg-success"><i class="bi bi-shield-check me-1" aria-hidden="true"></i><?= e(__('Two-factor on')) ?></span>
            <?php if ($ssoAvailable): ?>
            <span class="badge <?= $linked ? 'text-bg-success' : 'text-bg-warning' ?>"><i class="bi bi-microsoft me-1" aria-hidden="true"></i><?= e($linked ? __('Microsoft linked') : __('Microsoft not linked')) ?></span>
            <?php endif; ?>
        </div>
    </div>
</section>
</div></div>

<div class="row g-3">
    <div class="col-md-3">
        <div class="nav flex-column nav-pills profile-tabs" role="tablist" aria-orientation="vertical" data-hash-tabs>
            <?php foreach ($tabs as $id => [$label, $icon]): ?>
            <button class="nav-link text-start<?= $id === 'account' ? ' active' : '' ?>" id="<?= e($id) ?>-tab" data-bs-toggle="pill" data-bs-target="#<?= e($id) ?>" type="button" role="tab"
                aria-controls="<?= e($id) ?>" aria-selected="<?= $id === 'account' ? 'true' : 'false' ?>"><i class="bi <?= e($icon) ?> me-2" aria-hidden="true"></i><?= e($label) ?></button>
            <?php endforeach; ?>
        </div>
    </div>
    <div class="col-md-9 col-xl-7">
        <div class="tab-content">

            <div class="tab-pane fade show active" id="account" role="tabpanel" aria-labelledby="account-tab" tabindex="0">
                <div class="card">
                    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('Account')) ?></h2></div>
                    <ul class="list-group list-group-flush profile-rows">
                        <li class="list-group-item"><span class="pr-label"><?= e(__('Username')) ?></span><span class="pr-value"><?= e($u['username']) ?></span></li>
                        <li class="list-group-item"><span class="pr-label"><?= e(__('Name')) ?></span><span class="pr-value"><?= e($u['display_name']) ?></span></li>
                        <li class="list-group-item"><span class="pr-label"><?= e(__('Email')) ?></span><span class="pr-value"><?= e($u['email'] !== '' ? $u['email'] : '—') ?></span></li>
                        <li class="list-group-item"><span class="pr-label"><?= e(__('Role')) ?></span><span class="pr-value"><?= e(role_label($u)) ?></span></li>
                        <li class="list-group-item"><span class="pr-label"><?= e(__('Clients')) ?></span><span class="pr-value"><?= e($clients) ?></span></li>
                    </ul>
                    <div class="card-footer small text-body-secondary"><?= e(__('Your name, email, role and clients are managed by an admin under Users.')) ?></div>
                </div>
            </div>

            <div class="tab-pane fade" id="security" role="tabpanel" aria-labelledby="security-tab" tabindex="0">
                <div class="card">
                    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('Sign-in & security')) ?></h2></div>
                    <ul class="list-group list-group-flush profile-rows">
                        <li class="list-group-item">
                            <span class="pr-label"><?= e(__('Password')) ?></span>
                            <span class="pr-value text-body-secondary"><?= e(__('Used with Sentinel\'s 6-digit code.')) ?></span>
                            <a href="<?= e(url('/profile/password')) ?>" class="btn btn-outline-primary btn-sm pr-action"><i class="bi bi-key me-1" aria-hidden="true"></i><?= e(__('Change password')) ?></a>
                        </li>
                        <li class="list-group-item">
                            <span class="pr-label"><?= e(__('Two-factor')) ?></span>
                            <span class="pr-value"><span class="badge text-bg-success"><i class="bi bi-shield-lock me-1" aria-hidden="true"></i><?= e(__('On')) ?></span>
                                <span class="small text-body-secondary"><?= e(__('{n} unused recovery codes left.', ['n' => $recoveryLeft])) ?></span></span>
                            <details class="pr-detail">
                                <summary class="btn btn-outline-warning btn-sm"><?= e(__('New recovery codes')) ?></summary>
                                <form method="post" class="d-flex flex-wrap align-items-end gap-2 mt-2" data-confirm="<?= e(__('Create new recovery codes? Your current recovery codes stop working.')) ?>" action="<?= e(url('/profile/recovery-codes')) ?>" novalidate>
                                    <?= Csrf::field() ?>
                                    <div><label for="current_password_rc" class="form-label small mb-0"><?= e(__('Current password')) ?></label>
                                        <input type="password" class="form-control form-control-sm" id="current_password_rc" name="current_password" required autocomplete="current-password"></div>
                                    <button type="submit" class="btn btn-outline-warning btn-sm"><?= e(__('Create new recovery codes')) ?></button>
                                    <div class="form-text w-100"><?= e(__('Creating new codes makes all old codes stop working.')) ?></div>
                                </form>
                            </details>
                        </li>
                        <?php if ($ssoAvailable): ?>
                        <li class="list-group-item" id="microsoft">
                            <span class="pr-label"><?= e(__('Microsoft account')) ?></span>
                            <?php if ($linked): ?>
                            <span class="pr-value"><?= e(__('Linked to {who}: you can use "Sign in with Microsoft".', ['who' => ($u['sso_name'] ?? '') !== '' ? $u['sso_name'] : __('a Microsoft account')])) ?></span>
                            <form method="post" action="<?= e(url('/profile/sso-unlink')) ?>" class="pr-action" data-confirm="<?= e(__('Unlink your Microsoft account? You then sign in with your password and Sentinel\'s code.')) ?>"><?= Csrf::field() ?>
                                <button class="btn btn-outline-danger btn-sm" type="submit"><?= e(__('Unlink')) ?></button></form>
                            <?php else: ?>
                            <span class="pr-value"><?= e(__('Not linked. Link your Microsoft 365 work account once, then use "Sign in with Microsoft" on the sign-in page.')) ?></span>
                            <form method="post" action="<?= e(url('/profile/sso-link')) ?>" class="pr-detail d-flex flex-wrap align-items-end gap-2"><?= Csrf::field() ?>
                                <div><label class="form-label small mb-0" for="sso-link-pw"><?= e(__('Your password')) ?></label>
                                    <input class="form-control form-control-sm" type="password" id="sso-link-pw" name="my_password" required autocomplete="current-password"></div>
                                <button class="btn btn-outline-primary btn-sm" type="submit"><i class="bi bi-microsoft me-1" aria-hidden="true"></i><?= e(__('Link my Microsoft account')) ?></button>
                                <div class="form-text w-100"><?= e(__('Microsoft asks you to sign in to prove it is yours. Pick your own account: whoever owns the linked account can sign in as you.')) ?></div>
                            </form>
                            <?php endif; ?>
                        </li>
                        <?php endif; ?>
                    </ul>
                </div>
            </div>

            <div class="tab-pane fade" id="preferences" role="tabpanel" aria-labelledby="preferences-tab" tabindex="0">
                <div class="card">
                    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('Preferences')) ?></h2></div>
                    <form method="post" action="<?= e(url('/profile/preferences')) ?>" novalidate>
                        <?= Csrf::field() ?>
                        <ul class="list-group list-group-flush profile-rows">
                            <li class="list-group-item">
                                <label class="pr-label" for="alert_email"><?= e(__('Email alerts')) ?></label>
                                <div class="pr-value">
                                    <select class="form-select form-select-sm" id="alert_email" name="alert_email" aria-describedby="alert_email-help">
                                        <?php foreach (['immediate' => __('New Fail findings, immediately'), 'digest' => __('A summary after each scan'), 'both' => __('Both'), 'none' => __('No emails (in-app notifications only)')] as $k => $l): ?>
                                        <option value="<?= e($k) ?>" <?= ($u['alert_email'] ?? 'immediate') === $k ? 'selected' : '' ?>><?= e($l) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                    <div class="form-text" id="alert_email-help"><?= e($u['email'] !== '' ? __('Emails go to {email}.', ['email' => $u['email']]) : __('Your account has no email address: ask an admin to add one.')) ?></div>
                                </div>
                            </li>
                            <li class="list-group-item">
                                <span class="pr-label" id="ui_theme-label"><?= e(__('Appearance')) ?></span>
                                <div class="pr-value" role="radiogroup" aria-labelledby="ui_theme-label">
                                    <?php foreach (['dark' => __('Dark console'), 'light' => __('Light, for bright rooms')] as $k => $l): ?>
                                    <div class="form-check form-check-inline">
                                        <input class="form-check-input" type="radio" name="ui_theme" id="theme-<?= e($k) ?>" value="<?= e($k) ?>" <?= ($u['ui_theme'] ?? 'dark') === $k ? 'checked' : '' ?>>
                                        <label class="form-check-label" for="theme-<?= e($k) ?>"><?= e($l) ?></label>
                                    </div>
                                    <?php endforeach; ?>
                                    <div class="form-text"><?= e(__('Only changes how Sentinel looks for you. Client reports always use their own printable style.')) ?></div>
                                </div>
                            </li>
                            <li class="list-group-item">
                                <label class="pr-label" for="my-timezone"><?= e(__('Time zone')) ?></label>
                                <div class="pr-value">
                                    <input class="form-control form-control-sm" id="my-timezone" name="timezone" list="my-timezone-list" value="<?= e($u['timezone'] ?? '') ?>" autocomplete="off" spellcheck="false" placeholder="<?= e(__('The organization\'s: {zone}', ['zone' => $orgZone])) ?>" aria-describedby="my-timezone-help">
                                    <datalist id="my-timezone-list">
                                        <?php foreach (\DateTimeZone::listIdentifiers() as $tz): ?><option value="<?= e($tz) ?>"></option><?php endforeach; ?>
                                    </datalist>
                                    <div class="form-text" id="my-timezone-help"><?= e(__('Leave empty to use the organization\'s ({zone}). Only changes how times are shown to you; scan windows follow each client\'s own time zone.', ['zone' => $orgZone])) ?></div>
                                </div>
                            </li>
                        </ul>
                        <div class="card-footer"><button type="submit" class="btn btn-primary btn-sm"><?= e(__('Save changes')) ?></button></div>
                    </form>
                </div>
            </div>

        </div>
    </div>
</div>
