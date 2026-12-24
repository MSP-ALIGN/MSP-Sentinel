<?php
/**
 * The "Fix first" card (1.82), on the dashboard (all the user's clients) and a client's Overview (that client).
 * Expects: $fixItems (FixFirst::top(): grouped issues, already limited to the user's clients), $fixCount (all issues on
 * the list), $fixClientId (null on the dashboard: then each item names its client), $fixHeadingId (a unique id).
 * Titles, targets, client and owner names and ticket references come from scans and outside systems: always escaped.
 */
$fixAll = url('/findings', array_filter(['fix' => 'first', 'client' => $fixClientId], static fn ($v): bool => $v !== null));
?>
<section class="hud hud-exposures hud-fixfirst" aria-labelledby="<?= e($fixHeadingId) ?>" data-testid="fix-first">
    <h2 id="<?= e($fixHeadingId) ?>" class="hud-title"><i class="bi bi-lightning-charge me-1" aria-hidden="true"></i><?= e(__('Fix first')) ?></h2>
    <?php if ($fixItems === []): ?>
    <p class="hud-empty"><?= e(__('Nothing to fix first: nothing known to be exploited and no Fails reachable from the internet.')) ?></p>
    <?php else: ?>
    <ol class="hud-list fix-list">
        <?php foreach ($fixItems as $it):
            // One target: the finding itself; several: that issue's group in the findings list.
            $href = $it['targets'] > 1 ? url('/findings', ['group' => $it['group_key'], 'status' => 'open', 'fix' => 'first']) : url('/findings/' . $it['finding_id']);
            $working = $it['owner'] !== '' ? __('Owner: {name}', ['name' => $it['owner']])
                : ($it['owners'] > 1 ? __('{n} owners', ['n' => $it['owners']]) : '');
            if ($working !== '' && $it['unassigned'] > 0) {
                $working .= ' ' . __('(some targets unassigned)');
            }
        ?>
        <li class="fix-tier-<?= (int) $it['tier'] ?>">
            <a class="fw-semibold"<?= $it['targets'] > 1 ? '' : ' data-peek="' . (int) $it['finding_id'] . '"' ?> href="<?= e($href) ?>"><?= e($it['title']) ?></a><?php if ($it['tier'] === 1): ?> <span class="kev-tag"><?= e(__('KEV')) ?></span><?php endif; ?>
            <?php if ($it['overdue']): ?> <span class="badge text-bg-danger"><i class="bi bi-alarm me-1" aria-hidden="true"></i><?= e(__('Overdue')) ?></span><?php endif; ?>
            <span class="hud-meta"><i class="bi bi-lightning-charge me-1" aria-hidden="true"></i><?= e($it['reason']) ?></span>
            <span class="hud-meta">
                <?php if ($fixClientId === null): ?><?= e($it['client_name']) ?> · <?php endif; ?>
                <?= $it['targets'] > 1 ? e(__('on {n} targets', ['n' => $it['targets']])) : '<code>' . e($it['target']) . '</code>' ?>
                <?php if ($working !== ''): ?> · <i class="bi bi-person-check" aria-hidden="true"></i> <?= e($working) ?><?php endif; ?>
                <?php if ($it['ticket'] !== ''): ?> · <i class="bi bi-ticket-perforated" aria-hidden="true"></i> <?= e(__('Ticket {ref}', ['ref' => $it['ticket']])) ?><?php endif; ?>
                <?php if ($working === '' && $it['ticket'] === ''): ?> · <?= e(__('Unassigned')) ?><?php endif; ?>
            </span>
        </li>
        <?php endforeach; ?>
    </ol>
    <a class="small" href="<?= e($fixAll) ?>"><?= e($fixCount > count($fixItems) ? __('See all {n}', ['n' => $fixCount]) : __('Open in Findings')) ?> <i class="bi bi-arrow-right" aria-hidden="true"></i></a>
    <?php endif; ?>
</section>
