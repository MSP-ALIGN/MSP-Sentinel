<?php
/**
 * A client's Changes section (1.70): what changed since Sentinel's earlier looks (exposed ports, email records,
 * Domain Admins), newest first, with "mark expected".
 * Expects: $client, $changes, $siteNames, $changeFilter ('all'|'risky'). Every value is escaped (see the partial).
 */
$cid = (int) $client['id'];
?>
<div class="card">
    <div class="card-header d-flex flex-wrap align-items-center gap-2">
        <h2 class="h6 mb-0 me-auto"><?= e(__('What changed')) ?></h2>
        <div class="btn-group btn-group-sm" role="group" aria-label="<?= e(__('Show')) ?>">
            <a class="btn btn-outline-secondary<?= $changeFilter === 'all' ? ' active' : '' ?>" href="<?= e(url('/clients/' . $cid . '/changes')) ?>"<?= $changeFilter === 'all' ? ' aria-current="page"' : '' ?>><?= e(__('All')) ?></a>
            <a class="btn btn-outline-secondary<?= $changeFilter === 'risky' ? ' active' : '' ?>" href="<?= e(url('/clients/' . $cid . '/changes?show=risky')) ?>"<?= $changeFilter === 'risky' ? ' aria-current="page"' : '' ?>><?= e(__('Risky, not reviewed')) ?></a>
        </div>
    </div>
    <div class="card-body">
        <p class="small text-body-secondary"><?= e(__('Sentinel compares each scan with the last one: ports exposed to the internet, the domains\' email records, and who is in Domain Admins (with an on-premises agent). Risky changes send an alert. Mark a change expected when you know why it happened.')) ?></p>
        <?php $showClient = false; $markClient = $cid; $canMark = can('findings.triage'); require __DIR__ . '/../partials/change-list.php'; ?>
    </div>
</div>
