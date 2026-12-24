<?php
/**
 * System page (admins): health checks, version/updates, data retention.
 * Expects: $checks, $backups (BackupStatus::history, 1.37), $demoLoaded (bool), $version, $build (null or branch/commit/development), $branchStatus (null or branch/behind/head),
 *          $webUpdate (available, pending, status, log), $newer, $updateEnabled, $checkedAt, $retention, $retentionLast, $sourceUrl.
 * 1.86: in tabs like Settings (each pane's id is its address: #health, #updates, #agents, #backups, #retention), so the
 * redirects after saving land on the right one. Every value is escaped. Status is shown with an icon and a word, not colour alone.
 */
use Sentinel\Core\Csrf;

$badge = ['ok' => ['success', 'bi-check-circle', __('OK')], 'warn' => ['warning', 'bi-exclamation-triangle', __('Warning')], 'fail' => ['danger', 'bi-x-octagon', __('Problem')]];
$fails = count(array_filter($checks, static fn (array $c): bool => $c['status'] === 'fail'));
// 1.80: problems first, then warnings, then OK (stable within each), so what needs attention is at the top.
$rank = ['fail' => 0, 'warn' => 1, 'ok' => 2];
$checks = array_values($checks);
uksort($checks, static fn (int $x, int $y): int => [$rank[$checks[$x]['status']] ?? 3, $x] <=> [$rank[$checks[$y]['status']] ?? 3, $y]);
?>
<?php
$mayManage = can('system.manage');
$tabs = $mayManage ? ['health' => [__('Health'), 'bi-heart-pulse'], 'updates' => [__('Updates'), 'bi-arrow-up-circle'], 'agents' => [__('Agents'), 'bi-router'], 'backups' => [__('Backups'), 'bi-archive'], 'retention' => [__('Data'), 'bi-database']]
    : ['agents' => [__('Agents'), 'bi-router']];
$firstTab = array_key_first($tabs);
$paneAttr = static fn (string $id): string => 'class="tab-pane fade' . ($id === $firstTab ? ' show active' : '') . '" id="' . $id . '" role="tabpanel" aria-labelledby="' . $id . '-tab" tabindex="0"';
?>
<ul class="nav nav-tabs mb-3" role="tablist" data-hash-tabs>
    <?php foreach ($tabs as $id => [$label, $icon]): ?>
    <li class="nav-item" role="presentation"><button class="nav-link<?= $id === $firstTab ? ' active' : '' ?>" id="<?= e($id) ?>-tab" data-bs-toggle="tab" data-bs-target="#<?= e($id) ?>" type="button" role="tab"
        aria-controls="<?= e($id) ?>" aria-selected="<?= $id === $firstTab ? 'true' : 'false' ?>"><i class="bi <?= e($icon) ?> me-1" aria-hidden="true"></i><?= e($label) ?><?php if ($id === 'health' && $fails > 0): ?> <span class="tab-count"><?= $fails ?></span><?php endif; ?></button></li>
    <?php endforeach; ?>
</ul>
<div class="tab-content">
<?php if ($mayManage): ?>
<div <?= $paneAttr('health') ?>>
<div class="card mb-3">
    <div class="card-header d-flex align-items-center"><h2 class="card-title h5 mb-0"><?= e(__('Health')) ?></h2>
        <span class="ms-auto small text-body-secondary"><?= e(__('Same checks from the command line: php bin/doctor.php')) ?></span></div>
    <?php if ($fails > 0): ?><div class="card-body pb-0"><div class="alert alert-danger mb-0"><?= e(__('{n} problem(s) need attention.', ['n' => $fails])) ?></div></div><?php endif; ?>
    <div class="card-body p-0 table-responsive">
        <table class="table align-middle mb-0 small">
            <tbody>
            <?php foreach ($checks as $c): [$cls, $icon, $word] = $badge[$c['status']]; ?>
            <tr><td class="text-nowrap"><span class="badge text-bg-<?= e($cls) ?>"><i class="bi <?= e($icon) ?> me-1" aria-hidden="true"></i><?= e($word) ?></span></td>
                <th scope="row" class="text-md-nowrap"><?= e($c['label']) ?><div class="row-sub fw-normal"><?= e($c['detail']) ?></div></th><td class="d-none d-md-table-cell"><?= e($c['detail']) ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
</div>
<div <?= $paneAttr('updates') ?>>
<div class="card mb-3 sn-readable">
    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('Version and updates')) ?></h2></div>
    <div class="card-body small">
        <p class="mb-2"><?= e(__('Installed: {v}', ['v' => $version])) ?><?php if ($build !== null): ?> · <?= e(__('branch {b}, commit {c}', ['b' => $build['branch'], 'c' => $build['commit']])) ?><?php endif; ?></p>
        <?php if ($build !== null && $build['development']): ?>
        <div class="alert alert-warning py-2"><?= e(__('Development build: this server follows the {b} branch, so it gets changes before they are released. Use it to test, not for client work. Update now (below) or sudo msp-sentinel-update fetches the newest {b}.', ['b' => $build['branch']])) ?></div>
        <?php endif; ?>
        <?php if ($newer !== null): ?>
        <div class="alert alert-info py-2"><?= e(__('Version {v} is available.', ['v' => $newer])) ?> <a href="<?= e(rtrim($sourceUrl, '/') . '/releases') ?>" rel="noopener noreferrer" target="_blank"><?= e(__('Release notes')) ?></a></div>
        <?php endif; ?>
        <?php if ($branchStatus !== null): ?>
        <?php if ($branchStatus['behind'] > 0): ?>
        <div class="alert alert-info py-2"><i class="bi bi-arrow-up-circle me-1" aria-hidden="true"></i><?= e(__('Update available: the {b} branch has {n} new commit(s) since this install (newest {h}).', ['b' => $branchStatus['branch'], 'n' => $branchStatus['behind'], 'h' => $branchStatus['head'] !== '' ? $branchStatus['head'] : '?'])) ?></div>
        <?php else: ?>
        <p class="mb-2"><i class="bi bi-check-circle text-success me-1" aria-hidden="true"></i><?= e(__('Up to date with the {b} branch.', ['b' => $branchStatus['branch']])) ?></p>
        <?php endif; ?>
        <?php endif; ?>
        <?php $wu = $webUpdate; $st = $wu['status']; ?>
        <div class="border rounded p-2 mb-3" id="update-now">
            <h3 class="h6"><?= e(__('Update now')) ?></h3>
            <?php if (!$wu['available']): ?>
            <p class="mb-0 text-body-secondary"><?= e($build !== null
                ? __('Updating from the web interface is turned off on this server. Run sudo msp-sentinel-update on the server.')
                : __('Update now is not available here: this server was installed from a release download. To update, download the new release and run its installer on the server (docs/upgrade.md, "With the installer").')) ?></p>
            <?php else: ?>
            <?php if ($wu['pending'] && $wu['unclaimed']): ?>
            <div class="alert alert-warning py-2 mb-2"><?= e(__('The update request was not picked up: the update helper on the server is stopped. On the server, run: sudo systemctl reset-failed msp-sentinel-web-update.path && sudo systemctl restart msp-sentinel-web-update.path (or run sudo msp-sentinel-update).')) ?>
                <form method="post" data-confirm="<?= e(__('Remove the waiting update request? The update will not run.')) ?>" action="<?= e(url('/admin/system/update')) ?>" class="mt-2"><?= Csrf::field() ?><input type="hidden" name="action" value="cancel"><button type="submit" class="btn btn-outline-danger btn-sm"><?= e(__('Remove the waiting request')) ?></button></form></div>
            <?php elseif ($wu['pending']): ?>
            <p class="mb-2"><span class="badge text-bg-info"><?= e(__('Waiting')) ?></span> <?= e(__('The update was requested and starts within a few seconds.')) ?></p>
            <?php elseif ($st['state'] === 'running' && !$st['stale']): ?>
            <p class="mb-2"><span class="badge text-bg-warning"><i class="bi bi-arrow-repeat me-1" aria-hidden="true"></i><?= e(__('Running')) ?></span> <?= e(__('Started {t}. Sentinel may be unavailable for a minute while it restarts; refresh this page to follow it.', ['t' => when($st['started'])])) ?></p>
            <?php elseif ($st['state'] === 'done'): ?>
            <p class="mb-2"><span class="badge text-bg-success"><i class="bi bi-check-circle me-1" aria-hidden="true"></i><?= e(__('Done')) ?></span> <?= e(__('Last update finished {t}.', ['t' => when($st['finished'])])) ?></p>
            <?php elseif ($st['state'] === 'failed' || $st['stale']): ?>
            <p class="mb-2"><span class="badge text-bg-danger"><i class="bi bi-x-octagon me-1" aria-hidden="true"></i><?= e(__('Failed')) ?></span> <?= e($st['stale'] ? __('The last update started {t} and never finished (the server may have restarted).', ['t' => when($st['started'])]) : __('The last update stopped with an error at {t} (exit code {c}). Sentinel kept running the previous version; see the output below.', ['t' => when($st['finished']), 'c' => $st['exit']])) ?></p>
            <?php endif; ?>
            <?php if ($wu['log'] !== ''): ?>
            <details class="mb-2"<?= $st['state'] === 'failed' || ($st['state'] === 'running' && !$st['stale']) ? ' open' : '' ?>><summary><?= e(__('Output of the last update')) ?></summary><pre class="small mb-0 mt-1 update-log"><?= e($wu['log']) ?></pre></details>
            <?php endif; ?>
            <?php if (!$wu['pending'] && !($st['state'] === 'running' && !$st['stale']) && $wu['wait'] > 0): ?>
            <p class="text-body-secondary mb-0"><?= e(__('One update every 15 minutes: you can start the next one in {m} minute(s).', ['m' => (int) ceil($wu['wait'] / 60)])) ?></p>
            <?php elseif (!$wu['pending'] && !($st['state'] === 'running' && !$st['stale'])): ?>
            <p class="text-body-secondary mb-2"><?= e($build !== null
                ? __('Fetches the newest {b} branch, backs up first, applies database changes and checks health. Same as sudo msp-sentinel-update on the server.', ['b' => $build['branch']])
                : __('Backs up first, applies database changes and checks health.')) ?></p>
            <?php if ($build !== null): ?>
            <p class="small text-body-secondary mb-2"><?= e(__('Installed commit: {c}. Newest commit on {b} at the last check: {h}. Branch code is not signed: it is whatever the repository holds when the update runs, so check the commit on GitHub first if in doubt (docs/upgrade.md).', [
                'c' => substr((string) ($build['sha'] ?? ''), 0, 12) ?: '?', 'b' => $build['branch'],
                'h' => $branchStatus !== null && $branchStatus['head'] !== '' ? $branchStatus['head'] : __('not known yet')])) ?></p>
            <?php endif; ?>
            <form method="post" action="<?= e(url('/admin/system/update')) ?>" data-confirm="<?= e(__('Update Sentinel now? It backs up first and may be unavailable for a minute.')) ?>">
                <?= Csrf::field() ?>
                <button type="submit" class="btn btn-primary btn-sm"><i class="bi bi-cloud-arrow-down me-1" aria-hidden="true"></i><?= e(__('Update now')) ?></button>
            </form>
            <?php endif; ?>
            <?php endif; ?>
        </div>
        <p class="text-body-secondary"><?= e($updateEnabled ? __('Once a day the worker asks GitHub for the latest release (and, for installs that follow a branch, how many commits the branch has moved on). Nothing else is sent. Last check: {t}', ['t' => $checkedAt !== '' ? when($checkedAt) : __('not yet')]) : __('The update check is off.')) ?></p>
        <form method="post" action="<?= e(url('/admin/system/updates')) ?>" class="mb-2">
            <?= Csrf::field() ?>
            <div class="form-check"><input class="form-check-input" type="checkbox" id="update_check_enabled" name="update_check_enabled" value="1" <?= $updateEnabled ? 'checked' : '' ?>>
                <label class="form-check-label" for="update_check_enabled"><?= e(__('Check for updates daily')) ?></label></div>
            <button type="submit" class="btn btn-primary btn-sm mt-1"><?= e(__('Save update checks')) ?></button>
        </form>
        <?php if ($updateEnabled): ?>
        <form method="post" action="<?= e(url('/admin/system/updates')) ?>"><?= Csrf::field() ?><input type="hidden" name="action" value="check"><button type="submit" class="btn btn-outline-secondary btn-sm"><?= e(__('Check now')) ?></button></form>
        <?php endif; ?>
    </div>
</div>
</div>
<?php endif; ?>
<div <?= $paneAttr('agents') ?>>
<div class="card mb-3 sn-readable">
    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('On-premises agent updates')) ?></h2></div>
    <div class="card-body small">
        <?php $rel = $agentRelease->version(); ?>
        <?php if ($rel !== null): ?>
            <p><?= e(__('This Sentinel can hand agents version {v}, signed with your release key. Agents install it only when the signature checks with the key they pinned at install.', ['v' => $rel])) ?></p>
        <?php else: ?>
            <p class="text-body-secondary"><?= e(__('No signed agent release to hand out: {why}. Agents can still be upgraded by hand.', ['why' => $agentRelease->why()])) ?></p>
        <?php endif; ?>
        <p class="mb-2"><?= e(__('Agents by version:')) ?>
            <?php foreach ($agentVersions as $v): ?><span class="badge text-bg-light border font-monospace me-1"><?= e(($v['version'] ?: '?') . ' × ' . (int) $v['n']) ?></span><?php endforeach; ?>
            <?php if ($agentVersions === []): ?><span class="text-body-secondary"><?= e(__('none yet')) ?></span><?php endif; ?></p>
        <?php
        $rk = $releaseKey;
        $fp = $rk['key'] !== '' ? \Sentinel\System\ReleaseManifest::keyFingerprint($rk['key']) : '';
        $keyAttrs = 'data-insecure-text="' . e(__('The release key is made and used in your browser, which needs an HTTPS page: open Sentinel through its https:// address.')) . '"'
            . ' data-failed-text="' . e(__('That did not work: ')) . '" data-password-text="' . e(__('use a key password of at least 12 characters, typed twice the same')) . '"'
            . ' data-wrong-key-text="' . e(__('this key file is not the release key Sentinel uses')) . '"';
        $newPw = static fn (string $f): string => '<div class="col-md-4"><label class="form-label" for="rk-1-' . $f . '">' . e(__('Key file password')) . '</label><input id="rk-1-' . $f . '" class="form-control form-control-sm" type="password" data-key-field="new-password" autocomplete="new-password" minlength="12"></div>'
            . '<div class="col-md-4"><label class="form-label" for="rk-2-' . $f . '">' . e(__('Key file password again')) . '</label><input id="rk-2-' . $f . '" class="form-control form-control-sm" type="password" data-key-field="new-password2" autocomplete="new-password"></div>';
        $sentinelPw = static fn (string $f): string => '<div class="col-md-4"><label class="form-label" for="rk-3-' . $f . '">' . e(__('Your Sentinel password')) . '</label><input id="rk-3-' . $f . '" class="form-control form-control-sm" type="password" name="password" autocomplete="current-password" required></div>';
        $note = '<div class="col-12"><div class="alert alert-warning py-1 px-2 mb-0 d-none" data-key-note role="status"></div></div>';
        ?>
<?php if (can('release.manage')): ?>
        <h3 class="h6 mt-2"><?= e(__('Release key')) ?></h3>
        <p class="text-body-secondary"><?= e(__('Agents install only releases signed with this key. It is made in your browser: the private key goes into a password-protected file on YOUR computer and never to Sentinel; Sentinel keeps only the public half and gives it to agents. It does not expire. Keep the file and its password safe: without them you can\'t sign releases.')) ?></p>
        <?php if ($rk['key'] === ''): ?>
        <form method="post" action="<?= e(url('/admin/system/release-key')) ?>" class="row g-2 mb-3" data-confirm="<?= e(__('Create the release key? Your browser downloads the key file: keep it and its password safe, Sentinel can\'t give it back.')) ?>" data-release-key="create" <?= $keyAttrs ?>><?= \Sentinel\Core\Csrf::field() ?>
            <input type="hidden" name="mode" value="create"><input type="hidden" name="public_key" value="">
            <?= $newPw('1') . $sentinelPw('1') . $note ?>
            <div class="col-12"><button class="btn btn-sm btn-primary" type="submit"><i class="bi bi-key me-1" aria-hidden="true"></i><?= e(__('Create release key (downloads the key file)')) ?></button></div>
        </form>
        <?php else: ?>
        <p><?= e(__('Key {fp}', ['fp' => $fp])) ?><?= $rk['created'] !== '' ? ' · ' . e(__('created {t}', ['t' => when($rk['created'])])) : '' ?></p>
        <?php if ($rk['manifest'] !== null): $mf = json_decode($rk['manifest'], true); ?>
        <form method="post" data-confirm="<?= e(__('Sign version {v} (manifest SHA-256 {h}) with the release key? Every agent will accept it as an update.', ['v' => $mf['version'] ?? '?', 'h' => hash('sha256', $rk['manifest'])])) ?>" data-hash-text="<?= e(__('the files on this server do not match the hash you entered: do not sign, and check the server')) ?>" action="<?= e(url('/admin/system/release-sign')) ?>" class="row g-2 mb-3" data-release-key="sign" data-public-key="<?= e($rk['key']) ?>" <?= $keyAttrs ?>><?= \Sentinel\Core\Csrf::field() ?>
            <input type="hidden" name="manifest" value="<?= e($rk['manifest']) ?>"><input type="hidden" name="signature" value=""><input type="hidden" name="expected_hash" value="">
            <div class="col-12"><?= e(__('Sign version {v} ({n} files) so agents can be updated to it.', ['v' => $mf['version'] ?? '?', 'n' => count($mf['files'] ?? [])])) ?>
                <div class="form-text"><?= e(__('Sentinel signs a list of every agent file and its fingerprint. Paste the expected hash of that list below: from the release notes of version {v} (AGENT-MANIFEST-SHA256), or computed on your own computer with: php bin/release-sign.php hash --ref v{v}. The browser signs only if it matches exactly; a difference means files on this server were changed, so do not sign.', ['v' => $mf['version'] ?? '?'])) ?></div>
                <div class="font-monospace small text-break" data-manifest-hash><?= e(__('Manifest SHA-256: {h}', ['h' => hash('sha256', $rk['manifest'])])) ?></div>
                <details class="small"><summary><?= e(__('Files that will be signed')) ?></summary>
                    <pre class="small mb-0 update-log"><?php foreach (($mf['files'] ?? []) as $path => $hash): ?><?= e($hash . '  ' . $path) ?>
<?php endforeach; ?></pre></details></div>
            <div class="col-12"><label class="form-label" for="expected-hash"><?= e(__('Expected manifest SHA-256 (64 hex characters)')) ?></label><input class="form-control form-control-sm font-monospace" id="expected-hash" data-key-field="expected-hash" maxlength="64" autocomplete="off" spellcheck="false" required></div>
            <div class="col-md-5"><label class="form-label" for="rk-4"><?= e(__('Key file')) ?></label><input id="rk-4" class="form-control form-control-sm" type="file" accept=".json,application/json" data-key-field="file"></div>
            <div class="col-md-4"><label class="form-label" for="rk-5"><?= e(__('Key file password')) ?></label><input id="rk-5" class="form-control form-control-sm" type="password" data-key-field="password" autocomplete="off"></div>
            <?= $note ?>
            <div class="col-12"><button class="btn btn-sm btn-primary" type="submit"><i class="bi bi-pen me-1" aria-hidden="true"></i><?= e(__('Sign this version')) ?></button></div>
        </form>
        <?php else: ?>
        <p class="text-success"><i class="bi bi-patch-check me-1" aria-hidden="true"></i><?= e(__('This version is signed.')) ?></p>
        <?php endif; ?>
        <details class="mb-2"><summary><?= e(__('Rotate the key (you have the current key file)')) ?></summary>
            <form method="post" action="<?= e(url('/admin/system/release-key')) ?>" class="row g-2 mt-1" data-confirm="<?= e(__('Rotate the release key? Agents move to the new key; keep the new key file and its password safe.')) ?>" data-release-key="rotate" data-public-key="<?= e($rk['key']) ?>" <?= $keyAttrs ?>><?= \Sentinel\Core\Csrf::field() ?>
                <input type="hidden" name="mode" value="rotate"><input type="hidden" name="public_key" value=""><input type="hidden" name="statement" value=""><input type="hidden" name="statement_signature" value="">
                <div class="col-md-5"><label class="form-label" for="rk-6"><?= e(__('Current key file')) ?></label><input id="rk-6" class="form-control form-control-sm" type="file" accept=".json,application/json" data-key-field="file"></div>
                <div class="col-md-4"><label class="form-label" for="rk-7"><?= e(__('Its password')) ?></label><input id="rk-7" class="form-control form-control-sm" type="password" data-key-field="password" autocomplete="off"></div>
                <?= $newPw('2') . $sentinelPw('2') . $note ?>
                <div class="col-12 form-text"><?= e(__('The current key signs the change, so agents accept the new key on their own. A new key file downloads; sign this version again with it.')) ?></div>
                <div class="col-12"><button class="btn btn-sm btn-outline-primary" type="submit"><?= e(__('Rotate key')) ?></button></div>
            </form></details>
        <details class="mb-3"><summary class="text-danger"><?= e(__('Replace the key (the key file or its password is lost)')) ?></summary>
            <form method="post" action="<?= e(url('/admin/system/release-key')) ?>" class="row g-2 mt-1" data-release-key="replace" <?= $keyAttrs ?> data-confirm="<?= e(__('Replace the release key? Agents that pinned the old key will need the new one given by hand: on each Linux agent, echo NEWKEY | sudo tee /etc/sentinel-agent/release-key.pub (no installed code is run).')) ?>"><?= \Sentinel\Core\Csrf::field() ?>
                <input type="hidden" name="mode" value="replace"><input type="hidden" name="public_key" value="">
                <?= $newPw('3') . $sentinelPw('3') . $note ?>
                <div class="col-12"><button class="btn btn-sm btn-outline-danger" type="submit"><?= e(__('Replace key')) ?></button></div>
            </form></details>
        <?php
        $behind = array_values(array_filter($agentMove['agents'], static fn (array $ag): bool => (string) ($ag['release_key_fp'] ?? '') !== $fp));
        if ($behind !== []): ?>
        <p class="mb-1"><?= e(__('Agents without this key yet:')) ?></p>
        <ul class="list-unstyled mb-3">
            <?php foreach ($behind as $ag): $agFp = (string) ($ag['release_key_fp'] ?? ''); ?>
            <li><?= e($ag['client_name'] . ' · ' . $ag['name']) ?>:
                <?php if ($agFp === '' && preg_match('/^\d+\.\d+\.\d+$/', (string) $ag['version']) === 1 && version_compare((string) $ag['version'], '1.24.0', '<')): ?><span class="text-warning"><?= e(__('needs agent 1.24.0 or later (upgrade it once by hand)')) ?></span>
                <?php elseif ($agFp === ''): ?><span class="text-warning"><?= e(__('has no release key yet: it will trust the key Sentinel offers at its next check-in')) ?></span>
                <?php elseif (in_array($agFp, $rk['followable'], true)): ?><span class="text-body-secondary"><?= e(__('follows the rotation at its next check-in')) ?></span>
                <?php else: ?><span class="text-danger"><?= e(__('pinned another key ({fp}): give it the new key by hand (Linux: echo NEWKEY | sudo tee /etc/sentinel-agent/release-key.pub; Windows: install-agent.ps1 -Upgrade -ReleaseKey NEWKEY from a fresh download)', ['fp' => $agFp])) ?></span><?php endif; ?></li>
            <?php endforeach; ?>
        </ul>
        <?php endif; ?>
        <?php endif; ?>
        <script src="<?= e(asset('js/release-key.js')) ?>"></script>
<?php endif; ?>

<?php if (can('system.manage')): ?>
        <h3 class="h6 mt-3"><?= e(__('Move agents to a new Sentinel address')) ?></h3>
        <p class="text-body-secondary"><?= e(__('When Sentinel gets a new address or certificate authority: agents switch at their next check-in between scans, only after the new address proves it is this Sentinel (it signs a challenge for that address with this Sentinel\'s key; nothing is sent to it before). Shortly after a move, an agent goes back on its own if the new address keeps failing; while moved, it checks with its original address every 6 hours so it can always be recalled. Keep the old address working. Agents need version 1.23.1 or later.')) ?></p>
        <?php if ($agentMove['url'] !== ''): ?>
            <?php $mvVars = ['url' => $agentMove['url'], 'ca' => $agentMove['ca'] ? ' ' . __('(with its CA)') : '', 't' => when($agentMove['since'])]; ?>
            <p><?= e($agentMove['complete'] ? __('Move to {url}{ca} complete (since {t}): moved agents stay there; no more agents are asked to move.', $mvVars)
                                           : __('Moving agents to {url}{ca}, since {t}.', $mvVars)) ?></p>
            <ul class="list-unstyled">
            <?php foreach ($agentMove['agents'] as $ag): $mr = json_decode((string) ($ag['move_result'] ?? ''), true); $there = rtrim((string) $ag['server_url'], '/') === rtrim($agentMove['url'], '/'); ?>
                <li><?= e($ag['client_name'] . ' · ' . $ag['name']) ?>:
                    <?php if ($there): ?><span class="text-success"><?= e(__('moved')) ?></span>
                    <?php elseif (is_array($mr) && ($mr['ok'] ?? true) === false && rtrim((string) ($mr['server'] ?? ''), '/') === rtrim($agentMove['url'], '/') && (string) $ag['move_result_at'] >= $agentMove['since']): ?><span class="text-danger"><?= e(__('not moved: {why}', ['why' => $mr['message'] ?? ''])) ?></span>
                    <?php elseif (preg_match('/^\d+\.\d+\.\d+$/', (string) $ag['version']) === 1 && version_compare((string) $ag['version'], '1.23.1', '<')): ?><span class="text-warning"><?= e(__('needs agent 1.23.1 or later (update it first)')) ?></span>
                    <?php else: ?><span class="text-body-secondary"><?= e(__('waiting for its next check-in')) ?></span><?php endif; ?></li>
            <?php endforeach; ?>
            </ul>
            <form method="post" data-confirm="<?= e(__('Mark the move as complete? Agents that haven\'t moved yet will no longer be told the new address.')) ?>" action="<?= e(url('/admin/system/agents-move')) ?>" class="d-flex flex-wrap gap-2 align-items-end mb-3"><?= \Sentinel\Core\Csrf::field() ?>
                <div><label class="form-label mb-0" for="move-confirm"><?= e(__('Your password')) ?></label>
                    <input class="form-control form-control-sm" id="move-confirm" name="password" type="password" autocomplete="current-password" required></div>
                <?php if (!$agentMove['complete']): ?><button class="btn btn-sm btn-outline-primary" type="submit" name="complete" value="1"><?= e(__('Move complete (stop asking agents)')) ?></button><?php endif; ?>
                <button class="btn btn-sm btn-outline-danger" type="submit" name="cancel" value="1" data-confirm="<?= e(__('Cancel the move? Agents that moved come BACK to their original address within about 6 hours.')) ?>"><?= e(__('Cancel and recall agents')) ?></button></form>
        <?php endif; ?>
        <form method="post" action="<?= e(url('/admin/system/agents-move')) ?>" class="row g-2 mb-3" data-confirm="<?= e(__('Move every agent to this address? Each switches only after the address proves it is this Sentinel.')) ?>"><?= \Sentinel\Core\Csrf::field() ?>
            <div class="col-md-5"><label class="form-label" for="move-url"><?= e(__('New Sentinel address')) ?></label>
                <input class="form-control form-control-sm" id="move-url" name="url" maxlength="255" placeholder="https://sentinel.msp.example" value="<?= e($agentMove['url']) ?>" required></div>
            <div class="col-md-7"><label class="form-label" for="move-ca"><?= e(__('CA certificate for it (only for a private CA; PEM)')) ?></label>
                <textarea class="form-control form-control-sm font-monospace" id="move-ca" name="ca" rows="2" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div>
            <div class="col-md-5"><label class="form-label" for="move-password"><?= e(__('Your password (to confirm)')) ?></label>
                <input class="form-control form-control-sm" id="move-password" name="password" type="password" autocomplete="current-password" required></div>
            <div class="col-12"><button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-signpost-split me-1" aria-hidden="true"></i><?= e(__('Move agents')) ?></button></div>
        </form>
        <?php if ($rel !== null): ?>
        <form method="post" action="<?= e(url('/admin/system/agents-update')) ?>" data-confirm="<?= e(__('Update every agent that runs an older version to {v}, at each one\'s next check-in between scans?', ['v' => $rel])) ?>"><?= \Sentinel\Core\Csrf::field() ?>
            <button class="btn btn-sm btn-primary" type="submit"><i class="bi bi-cloud-arrow-down me-1" aria-hidden="true"></i><?= e(__('Update all agents to {v}', ['v' => $rel])) ?></button></form>
        <?php endif; ?>
<?php endif; ?>
    </div>
</div>
</div>

<?php if ($mayManage): ?>
<div <?= $paneAttr('backups') ?>>
<div class="card mb-3 sn-readable">
    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('Backups')) ?></h2></div>
    <div class="card-body">
        <?php if (($backups ?? []) === []): ?>
        <p class="text-body-secondary mb-0"><?= e(__('No backup recorded yet. The nightly backup job (added by the installer) records each run here; run bin/backup.php to make one now.')) ?></p>
        <?php else: ?>
        <div class="table-responsive"><table class="table table-sm mb-2">
            <thead><tr><th><?= e(__('When')) ?></th><th><?= e(__('Result')) ?></th><th><?= e(__('Size')) ?></th><th><?= e(__('Encrypted')) ?></th><th><?= e(__('File or error')) ?></th></tr></thead>
            <tbody>
            <?php foreach ($backups as $b): ?>
            <tr><td><?= e(when($b['at'])) ?></td>
                <td><span class="badge <?= $b['ok'] ? 'text-bg-success' : 'text-bg-danger' ?>"><?= e($b['ok'] ? __('OK') : __('Failed')) ?></span></td>
                <td><?= e($b['ok'] ? round($b['bytes'] / 1_000_000, 1) . ' MB' : '–') ?></td>
                <td><?= e($b['encrypted'] ? __('yes') : __('no')) ?></td>
                <td class="small text-break"><?= e($b['ok'] ? $b['file'] : $b['error']) ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table></div>
        <?php endif; ?>
        <p class="small text-body-secondary"><?= e(__('Backups are kept on the server in /var/backups/msp-sentinel: copy them off the server too. Admins are alerted when a backup fails or the last good one is more than 2 days old.')) ?></p>
        <form method="post" action="<?= e(url('/admin/system/backups')) ?>" class="d-flex flex-wrap align-items-center gap-2"><?= \Sentinel\Core\Csrf::field() ?>
            <div class="form-check mb-0"><input class="form-check-input" type="checkbox" id="backup_external" name="backup_external" value="1" <?= !empty($backupExternal) ? 'checked' : '' ?>>
                <label class="form-check-label small" for="backup_external"><?= e(__('Backups are made another way (for example VM snapshots): don\'t warn or alert about Sentinel\'s own backup job')) ?></label></div>
            <button type="submit" class="btn btn-sm btn-primary"><?= e(__('Save backup settings')) ?></button>
        </form>
    </div>
</div>

</div>
<div <?= $paneAttr('retention') ?>>
<div class="row g-3"><div class="col-xl-6">
<div class="card mb-3">
    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('Data retention')) ?></h2></div>
    <form method="post" data-confirm="<?= e(__('Save the retention periods? The next clean-up permanently deletes data older than these periods.')) ?>" action="<?= e(url('/admin/system/retention')) ?>" novalidate>
        <?= Csrf::field() ?>
        <div class="card-body small">
            <p class="text-body-secondary"><?= e(__('Months to keep (0 = keep forever). The worker removes older data once a day. The audit log is always kept.')) ?></p>
            <?php foreach (['scans' => __('Scan history (finished scans and their log)'), 'findings' => __('Resolved findings and their history'), 'reports' => __('Reports')] as $k => $label): ?>
            <div class="row g-2 align-items-center mb-2">
                <label class="col-8 col-form-label" for="retention_<?= e($k) ?>"><?= e($label) ?></label>
                <div class="col-4"><input class="form-control form-control-sm" type="number" min="0" max="120" step="1" id="retention_<?= e($k) ?>" name="retention_<?= e($k) ?>" value="<?= e($retention[$k]) ?>"></div>
            </div>
            <?php endforeach; ?>
            <p class="text-body-secondary mb-0"><?= e(__('Last run: {t}', ['t' => $retentionLast !== '' ? when($retentionLast) : __('not yet')])) ?></p>
        </div>
        <div class="card-footer"><button type="submit" class="btn btn-primary btn-sm"><?= e(__('Save retention')) ?></button></div>
    </form>
</div>
</div><div class="col-xl-6">
<div class="card mb-3" id="demo">
    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('Demo data')) ?></h2></div>
    <div class="card-body small">
        <p><?= e(__('Made-up clients with findings, devices, scan history and reports, for trying Sentinel out or training. They use *.example names and documentation addresses, are marked Demo, and are never scanned. Removing them deletes only demo clients and what belongs to them.')) ?></p>
        <?php if ($demoLoaded): ?>
        <form method="post" action="<?= e(url('/admin/system/demo')) ?>" data-confirm="<?= e(__('Remove all demo clients and everything that belongs to them?')) ?>"><?= Csrf::field() ?><input type="hidden" name="action" value="remove">
            <button type="submit" class="btn btn-outline-danger btn-sm"><i class="bi bi-trash me-1" aria-hidden="true"></i><?= e(__('Remove demo data')) ?></button>
        </form>
        <?php else: ?>
        <form method="post" action="<?= e(url('/admin/system/demo')) ?>" data-confirm="<?= e(__('Load four demo clients? Demo findings are assigned to you.')) ?>"><?= Csrf::field() ?><input type="hidden" name="action" value="load">
            <button type="submit" class="btn btn-outline-primary btn-sm"><i class="bi bi-easel me-1" aria-hidden="true"></i><?= e(__('Load demo data')) ?></button>
        </form>
        <?php endif; ?>
    </div>
</div>
</div></div>
</div>
<?php endif; ?>
</div>
