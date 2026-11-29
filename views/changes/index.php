<?php
/**
 * Changes across the clients the user sees (1.70), newest first.
 * Expects: $changes, $siteNames, $changeFilter ('all'|'risky'). Every value is escaped (see the partial). Changes are
 * marked expected on each client's own Changes page.
 */
?>
<div class="card">
    <div class="card-header d-flex flex-wrap align-items-center gap-2">
        <h2 class="h6 mb-0 me-auto"><?= e(__('Recent changes, all clients')) ?></h2>
        <div class="btn-group btn-group-sm" role="group" aria-label="<?= e(__('Show')) ?>">
            <a class="btn btn-outline-secondary<?= $changeFilter === 'all' ? ' active' : '' ?>" href="<?= e(url('/changes')) ?>"<?= $changeFilter === 'all' ? ' aria-current="page"' : '' ?>><?= e(__('All')) ?></a>
            <a class="btn btn-outline-secondary<?= $changeFilter === 'risky' ? ' active' : '' ?>" href="<?= e(url('/changes?show=risky')) ?>"<?= $changeFilter === 'risky' ? ' aria-current="page"' : '' ?>><?= e(__('Risky, not reviewed')) ?></a>
        </div>
    </div>
    <div class="card-body">
        <?php $showClient = true; $markClient = null; $canMark = false; require __DIR__ . '/../partials/change-list.php'; ?>
    </div>
</div>
