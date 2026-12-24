<?php
/**
 * A client's header on each of its pages (1.86): the name with a quick switch to another client, its risk, the main
 * actions, and its sections as tabs (a second row for sections that share a tab).
 * Expects: $clientNav (ClientController::nav), $title, $currentUser. Client names are typed in or synced: always escaped.
 * Actions show only to roles that may use them; their routes check again.
 */
use Sentinel\Core\Csrf;

$n = $clientNav;
$sub = [];
foreach ($n['tabs'] as $t) {
    if ($t['active'] && isset($t['items'])) {
        $sub = $t['items'];
    }
}
$levelText = ['risk' => __('At risk'), 'attention' => __('Needs attention'), 'good' => __('Good')][$n['level']] ?? '';
$levelIcons = ['risk' => 'bi-x-octagon', 'attention' => 'bi-exclamation-triangle', 'good' => 'bi-check-circle'];
$badge = static fn (int $b): string => $b > 0 ? ' <span class="tab-count">' . $b . '</span>' : '';
?>
<div class="client-head">
    <div class="client-bar">
        <div class="dropdown client-switch">
            <button type="button" class="client-name" data-bs-toggle="dropdown" data-bs-auto-close="outside" aria-expanded="false" title="<?= e(__('Switch to another client')) ?>">
                <span class="client-name-text"><?= e($n['name']) ?></span><i class="bi bi-chevron-expand" aria-hidden="true"></i><span class="visually-hidden"><?= e(__('Switch to another client')) ?></span></button>
            <div class="dropdown-menu client-switch-menu">
                <a class="dropdown-item" href="<?= e(url('/clients')) ?>"><i class="bi bi-arrow-left me-2" aria-hidden="true"></i><?= e(__('All clients')) ?></a>
                <?php if ($n['others'] !== []): ?>
                <div class="px-2 py-1"><label class="visually-hidden" for="client-switch-q"><?= e(__('Find a client')) ?></label>
                    <input class="form-control form-control-sm" type="search" id="client-switch-q" data-filter-list="#client-switch-list" placeholder="<?= e(__('Find a client…')) ?>" autocomplete="off"></div>
                <div id="client-switch-list" class="client-switch-list">
                    <?php foreach ($n['others'] as $o): ?><a class="dropdown-item" data-filter-item href="<?= e(url('/clients/' . (int) $o['id'] . $n['other_path'])) ?>"><?= e($o['name']) ?></a><?php endforeach; ?>
                </div>
                <?php endif; ?>
            </div>
        </div>
        <?php if ($n['score'] !== null): ?><span class="client-risk level-<?= e($n['level']) ?>" title="<?= e(__('Risk score, 0 (good) to 100')) ?>"><i class="bi <?= e($levelIcons[$n['level']] ?? 'bi-circle') ?>" aria-hidden="true"></i> <b><?= (int) $n['score'] ?></b> <?= e($levelText) ?></span><?php endif; ?>
        <?php if ($n['demo']): ?><span class="badge text-bg-info"><?= e(__('Demo')) ?></span><?php endif; ?>
        <?php if ($n['archived']): ?><span class="badge text-bg-secondary"><?= e(__('Archived')) ?></span><?php endif; ?>
        <div class="client-actions">
            <?php if ($n['can_scan'] && $n['section'] !== 'scans'): ?>
            <form method="post" action="<?= e(url('/clients/' . $n['id'] . '/scan')) ?>" data-confirm="<?= e(__('Start a scan of this client now? Only addresses and names in its active authorization are scanned.')) ?>"><?= Csrf::field() ?>
                <button type="submit" class="btn btn-sm btn-outline-primary"><i class="bi bi-broadcast me-1" aria-hidden="true"></i><?= e(__('Scan now')) ?></button></form>
            <?php elseif ($n['needs_authorisation'] && !in_array($n['section'], ['overview', 'authorisations'], true)): ?>
            <a class="btn btn-sm btn-outline-primary" href="<?= e(url('/clients/' . $n['id'] . '/authorisations/new')) ?>"><i class="bi bi-file-earmark-plus me-1" aria-hidden="true"></i><?= e(__('Record authorization')) ?></a>
            <?php endif; ?>
            <?php if (!$n['archived'] && $n['section'] !== 'reports' && can('reports.create')): ?><a class="btn btn-sm btn-outline-secondary" href="<?= e(url('/clients/' . $n['id'] . '/reports')) ?>"><i class="bi bi-file-earmark-plus me-1" aria-hidden="true"></i><?= e(__('Create report')) ?></a><?php endif; ?>
        </div>
    </div>
    <nav class="client-tabs" aria-label="<?= e(__('Client sections')) ?>">
        <?php foreach ($n['tabs'] as $t): $here = $t['active'] && !isset($t['items']); ?>
        <a href="<?= e(url($t['url'])) ?>" class="nav-link<?= $t['active'] ? ' active' : '' ?>"<?= $here ? ' aria-current="page"' : '' ?>><i class="bi <?= e($t['icon']) ?>" aria-hidden="true"></i><?= e($t['label']) ?><?= $badge((int) $t['badge']) ?></a>
        <?php endforeach; ?>
    </nav>
    <?php if ($sub !== []): ?>
    <nav class="client-subtabs" aria-label="<?= e(__('More of this section')) ?>">
        <?php foreach ($sub as $t): ?>
        <a href="<?= e(url($t['url'])) ?>" class="nav-link<?= $t['active'] ? ' active' : '' ?>"<?= $t['active'] ? ' aria-current="page"' : '' ?>><?= e($t['label']) ?></a>
        <?php endforeach; ?>
    </nav>
    <?php endif; ?>
</div>
