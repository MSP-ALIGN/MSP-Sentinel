<?php
/**
 * A list of configuration changes (1.70), shared by a client's Changes page and the Changes page across clients.
 * Expects: $changes (ChangeRepository::recent rows), $siteNames (site ID => name), $showClient (bool), $canMark (bool:
 * findings.triage), $markClient (int|null: the client whose page this is; marking happens only there).
 * Every value is escaped: subjects, items and before/after texts came from scans, DNS and the agent. No inline styles
 * or scripts. Risk is never shown by color alone (icon and word).
 */
use Sentinel\Changes\ChangeRepository;
use Sentinel\Core\Csrf;
?>
<?php if ($changes === []): ?>
<?php $emptyIcon = 'bi-clock-history'; $emptyText = __('No changes yet.'); $emptyHint = __('Sentinel records the current state on its first look, then lists what changes after that.'); require __DIR__ . '/empty.php'; ?>
<?php else: ?>
<ul class="list-group list-group-flush change-list">
    <?php foreach ($changes as $c): $site = str_starts_with((string) $c['subject'], 'site:') ? (string) ($siteNames[(int) substr((string) $c['subject'], 5)] ?? '') : ''; ?>
    <li class="list-group-item">
        <div class="d-flex flex-wrap align-items-start gap-2">
            <div class="me-auto">
                <div class="fw-semibold">
                    <?php if ((int) $c['risky'] === 1 && $c['expected_at'] === null): ?><i class="bi bi-exclamation-triangle text-warning me-1" aria-hidden="true"></i><span class="badge text-bg-warning me-1"><?= e(__('Risky')) ?></span>
                    <?php elseif ($c['expected_at'] !== null): ?><i class="bi bi-check-circle text-success me-1" aria-hidden="true"></i><span class="badge text-bg-secondary me-1"><?= e(__('Expected')) ?></span>
                    <?php else: ?><i class="bi bi-info-circle text-body-secondary me-1" aria-hidden="true"></i><?php endif; ?>
                    <?= e(ChangeRepository::describe($c, $site)) ?>
                </div>
                <div class="small text-body-secondary">
                    <?= e(ChangeRepository::kindLabel((string) $c['kind'])) ?> · <?= e(when((string) $c['created_at'])) ?>
                    <?php if ($showClient): ?> · <a href="<?= e(url('/clients/' . (int) $c['client_id'] . '/changes')) ?>"><?= e($c['client_name']) ?></a><?php endif; ?>
                </div>
                <?php if ($c['change_type'] === 'changed' || ($c['kind'] !== 'domain_admins' && ($c['before_text'] !== '' || $c['after_text'] !== ''))): ?>
                <div class="small change-diff">
                    <?php if ($c['before_text'] !== ''): ?><div><span class="text-body-secondary"><?= e(__('Before:')) ?></span> <code><?= e($c['before_text']) ?></code></div><?php endif; ?>
                    <?php if ($c['after_text'] !== ''): ?><div><span class="text-body-secondary"><?= e(__('Now:')) ?></span> <code><?= e($c['after_text']) ?></code></div><?php endif; ?>
                </div>
                <?php endif; ?>
                <?php if ($c['expected_at'] !== null): ?>
                <div class="small text-body-secondary"><?= e(__('Marked expected by {u} on {d}: {n}', ['u' => $c['expected_by_name'] ?? '?', 'd' => substr(when((string) $c['expected_at']), 0, 10), 'n' => $c['expected_note']])) ?></div>
                <?php endif; ?>
            </div>
            <?php if ($showClient && $markClient === null && (int) $c['risky'] === 1 && $c['expected_at'] === null): ?>
            <?php // 1.80: across clients, a risky change links to its client's page, where it is reviewed. ?>
            <a class="btn btn-sm btn-outline-secondary" href="<?= e(url('/clients/' . (int) $c['client_id'] . '/changes')) ?>"><?= e(__('Review on the client\'s page')) ?> <i class="bi bi-arrow-right" aria-hidden="true"></i></a>
            <?php endif; ?>
            <?php if ($canMark && $markClient !== null && $c['expected_at'] === null): ?>
            <form method="post" action="<?= e(url('/clients/' . $markClient . '/changes/expected')) ?>" class="d-flex gap-1 change-expected">
                <?= Csrf::field() ?><input type="hidden" name="change_id" value="<?= (int) $c['id'] ?>">
                <label class="visually-hidden" for="expected-note-<?= (int) $c['id'] ?>"><?= e(__('Why it was expected')) ?></label>
                <input class="form-control form-control-sm" id="expected-note-<?= (int) $c['id'] ?>" name="note" maxlength="300" required placeholder="<?= e(__('Why it was expected')) ?>">
                <button type="submit" class="btn btn-sm btn-outline-secondary text-nowrap"><?= e(__('Mark expected')) ?></button>
            </form>
            <?php endif; ?>
        </div>
    </li>
    <?php endforeach; ?>
</ul>
<?php endif; ?>
