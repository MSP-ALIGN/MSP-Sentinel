<?php
/**
 * One finding in the side panel (1.86), served alone by GET /findings/{id}/panel and put into the page by sentinel.js.
 * The same parts and forms as its full page; each form carries where to come back to ("return", filled in by the script and
 * checked by FindingController::after), so the list opens at the same place again.
 * Expects: as findings/show.php. Finding text comes from scans and outside systems: always escaped.
 */
require __DIR__ . '/../partials/finding_badges.php';
require __DIR__ . '/parts/setup.php';
$act = '';
$panel = true;
$returnField = '<input type="hidden" name="return" value="" data-panel-return>';
?>
<div data-panel-body data-finding="<?= (int) $finding['id'] ?>">
    <p class="small text-body-secondary mb-1"><a href="<?= e(url('/clients/' . (int) $finding['client_id'])) ?>"><?= e($finding['client_name']) ?></a> · #<?= (int) $finding['id'] ?></p>
    <h2 class="panel-heading"><?= e($finding['title']) ?></h2>
    <p class="d-flex flex-wrap gap-1 mb-3"><?= $findingSeverityBadge((string) $finding['severity']) ?> <?= $findingStatusBadge((string) $finding['status'], (int) $finding['reappeared'] === 1) ?> <?= $findingDueBadge($finding) ?></p>
<?php require __DIR__ . '/parts/about.php'; ?>
    <section class="panel-section small" aria-label="<?= e(__('Fix')) ?>">
        <h3 class="panel-title"><?= e(__('Fix')) ?></h3>
<?php require __DIR__ . '/parts/fix.php'; ?>
    </section>
    <?php if ($canTriage && $finding['status'] !== 'resolved' && (int) $finding['client_archived'] !== 1): ?>
    <section class="panel-section panel-decide" aria-label="<?= e(__('Triage')) ?>">
        <h3 class="panel-title"><?= e(__('Triage')) ?></h3>
<?php require __DIR__ . '/parts/decide.php'; ?>
        <?php if (can('findings.rules')): ?><p class="small mt-2 mb-0"><a href="<?= e(url('/findings/' . (int) $finding['id'])) ?>"><?= e(__('Decide for many clients')) ?></a></p><?php endif; ?>
    </section>
    <?php endif; ?>
    <details class="panel-section">
        <summary class="panel-title"><?= e(__('History')) ?></summary>
<?php require __DIR__ . '/parts/history.php'; ?>
    </details>
</div>
