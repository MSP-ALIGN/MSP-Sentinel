<?php
/**
 * Main dashboard ("command view"). The panels refresh every 60 seconds from
 * /dashboard/live while the tab is visible (public/assets/js/sentinel.js).
 * Expects: $d (dashboard data), $globallyPaused, $awaitingApproval (engagements this admin may approve), $setup (first-run
 * checklist steps, or [] when it is not shown, 1.51), $fixCounts (FixWorkflow::counts, 1.80: "Work queue"), $demoClients
 * (int), $currentUser. Every value is escaped.
 */
?>
<?php if ($globallyPaused): ?>
<?php require __DIR__ . '/partials/kill_switch.php'; ?>
<div class="dash-actions"><button type="button" class="btn btn-sm btn-outline-secondary refresh-toggle" data-refresh-toggle aria-pressed="false" data-label-pause="<?= e(__('Pause live refresh')) ?>" data-label-resume="<?= e(__('Resume live refresh')) ?>" title="<?= e(__('Stops this page refreshing itself every minute. Scans are not affected.')) ?>"><?= e(__('Pause live refresh')) ?></button></div>
<?php else: ?>
<?php // 1.80: the kill switch on the left, well apart from the harmless "Pause live refresh" on the right. ?>
<div class="dash-actions justify-content-between"><div><?php require __DIR__ . '/partials/kill_switch.php'; ?></div><button type="button" class="btn btn-sm btn-outline-secondary refresh-toggle" data-refresh-toggle aria-pressed="false" data-label-pause="<?= e(__('Pause live refresh')) ?>" data-label-resume="<?= e(__('Resume live refresh')) ?>" title="<?= e(__('Stops this page refreshing itself every minute. Scans are not affected.')) ?>"><?= e(__('Pause live refresh')) ?></button></div>
<?php endif; ?>
<?php
// 1.80: "Work queue": what needs doing across this user's clients (and what is assigned to them), linked to the matching Findings lists.
$fc = $fixCounts ?? ['mine' => 0, 'overdue' => 0, 'due_soon' => 0, 'unassigned' => 0];
$work = [
    ['label' => __('Assigned to me'), 'n' => $fc['mine'], 'params' => ['assignee' => 'me', 'status' => 'open'], 'icon' => 'bi-person-check', 'cls' => ''],
    ['label' => __('Overdue'), 'n' => $fc['overdue'], 'params' => ['due' => 'overdue'], 'icon' => 'bi-alarm', 'cls' => $fc['overdue'] > 0 ? ' is-bad' : ''],
    ['label' => __('Due within {d} days', ['d' => \Sentinel\Findings\FixWorkflow::DUE_SOON_DAYS]), 'n' => $fc['due_soon'], 'params' => ['due' => 'soon'], 'icon' => 'bi-hourglass-split', 'cls' => $fc['due_soon'] > 0 ? ' is-warn' : ''],
    ['label' => __('Unassigned'), 'n' => $fc['unassigned'], 'params' => ['assignee' => 'none', 'status' => 'open'], 'icon' => 'bi-person-dash', 'cls' => ''],
];
?>
<nav class="my-work mb-3" aria-label="<?= e(__('Work queue')) ?>" data-testid="my-work">
    <span class="my-work-title"><?= e(__('Work queue')) ?></span>
    <?php foreach ($work as $w): ?>
    <a class="my-work-item<?= e($w['cls']) ?>" href="<?= e(url('/findings', $w['params'])) ?>"><i class="bi <?= e($w['icon']) ?>" aria-hidden="true"></i><b><?= (int) $w['n'] ?></b> <?= e($w['label']) ?></a>
    <?php endforeach; ?>
</nav>
<?php if (($awaitingApproval ?? []) !== []): ?>
<div class="alert alert-warning d-flex flex-wrap align-items-center gap-2" role="status">
    <i class="bi bi-hourglass-split" aria-hidden="true"></i>
    <span><?= e(\Sentinel\Controllers\EngagementController::twoPerson() ? __('{n} pen-test engagement(s) awaiting your approval: nothing runs until a second admin approves.', ['n' => count($awaitingApproval)])
        : __('{n} pen-test engagement(s) awaiting approval: nothing runs until it is approved.', ['n' => count($awaitingApproval)])) ?></span>
    <a class="btn btn-sm btn-warning ms-auto" href="<?= e(url(count($awaitingApproval) === 1 ? '/engagements/' . (int) $awaitingApproval[0]['id'] : '/engagements')) ?>"><?= e(__('Review')) ?></a>
</div>
<?php endif; ?>
<?php if (($setup ?? []) !== []): $doneN = count(array_filter($setup, static fn (array $s): bool => $s['done'])); ?>
<?php
// 1.80: the checklist folds to one line (with the next step) once anything is done or there are demo clients to look at,
// so it doesn't push the dashboard down; it opens again with a click.
$nextStep = null;
foreach ($setup as $st) { if (!$st['done']) { $nextStep = $st; break; } }
$setupOpen = $doneN === 0 && ($demoClients ?? 0) === 0;
?>
<section class="card mb-3 setup-checklist" aria-labelledby="h-setup">
    <details<?= $setupOpen ? ' open' : '' ?>>
    <summary class="card-header d-flex align-items-center flex-wrap gap-2">
        <h2 id="h-setup" class="card-title h5 mb-0"><i class="bi bi-list-check me-1" aria-hidden="true"></i><?= e(__('Getting started')) ?></h2>
        <span class="small text-body-secondary"><?= e(__('{done} of {n} done', ['done' => $doneN, 'n' => count($setup)])) ?><?php if ($nextStep !== null): ?> · <?= e(__('Next: {step}', ['step' => $nextStep['label']])) ?><?php endif; ?></span>
    </summary>
    <?php if (($demoClients ?? 0) > 0): ?><p class="small text-body-secondary px-3 pt-2 mb-0"><i class="bi bi-easel me-1" aria-hidden="true"></i><?= e(__('Demo clients don\'t count: these steps are for your real clients.')) ?></p><?php endif; ?>
    <ol class="list-group list-group-flush list-group-numbered">
        <?php foreach ($setup as $step): ?>
        <li class="list-group-item d-flex align-items-start gap-2" data-step="<?= e($step['key']) ?>">
            <i class="bi <?= $step['done'] ? 'bi-check-circle-fill text-success' : 'bi-circle text-body-secondary' ?>" aria-hidden="true"></i>
            <div class="flex-grow-1">
                <?php if ($step['done']): ?><s><?= e($step['label']) ?></s> <span class="visually-hidden"><?= e(__('(done)')) ?></span>
                <?php else: ?><a href="<?= e(url($step['url'])) ?>"><?= e($step['label']) ?></a><?php endif; ?>
                <div class="small text-body-secondary"><?= e($step['hint']) ?></div>
            </div>
        </li>
        <?php endforeach; ?>
    </ol>
    <?php // The form sits in the body, not the summary (a summary may only hold text and a heading). ?>
    <div class="card-footer d-flex">
    <form method="post" action="<?= e(url('/dashboard/setup-checklist/hide')) ?>" class="ms-auto" data-confirm="<?= e(__('Hide this checklist for everyone? The same steps are in Help, "Your first day".')) ?>">
        <?= \Sentinel\Core\Csrf::field() ?>
        <button type="submit" class="btn btn-sm btn-outline-secondary"><?= e(__('Hide checklist')) ?></button>
    </form>
    </div>
    </details>
</section>
<?php endif; ?>
<div id="live-dashboard" data-refresh-url="<?= e(url('/dashboard/live')) ?>" aria-live="off">
    <?php require __DIR__ . '/dashboard/panels.php'; ?>
</div>
