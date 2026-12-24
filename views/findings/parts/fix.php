<?php
/**
 * Working on a finding: owner, due date and recheck, with their forms (each by its own permission; the routes check again).
 * Used by findings/show.php (the full page) and findings/panel.php (the side panel, 1.86; $panel true): the same data and
 * the same forms. Finding text comes from scans and outside systems: always escaped.
 */
use Sentinel\Core\Csrf;
?>
                <?php if (!empty($errors['assign'])): ?><div class="alert alert-danger py-2"><?= e($errors['assign']) ?></div><?php endif; ?>
                <?php if (!empty($errors['due'])): ?><div class="alert alert-danger py-2"><?= e($errors['due']) ?></div><?php endif; ?>
                <dl class="row mb-2">
                    <dt class="col-5"><?= e(__('Owner')) ?></dt>
                    <dd class="col-7"><?php if ($finding['assigned_to'] === null): ?><span class="text-body-secondary"><?= e(__('Unassigned')) ?></span>
                        <?php else: ?><i class="bi bi-person me-1" aria-hidden="true"></i><?= e(($finding['assignee_display'] ?? '') !== '' ? $finding['assignee_display'] : ($finding['assignee_username'] ?? '?')) ?><?php if ((int) ($finding['assignee_active'] ?? 1) !== 1): ?> <span class="badge text-bg-secondary"><?= e(__('inactive')) ?></span><?php endif; ?>
                        <div class="text-body-secondary"><?= e(__('by {user}, {date}', ['user' => ($finding['assigned_by_display'] ?? '') !== '' ? $finding['assigned_by_display'] : ($finding['assigned_by_username'] ?? '?'), 'date' => when($finding['assigned_at'] ?? '?')])) ?></div><?php endif; ?></dd>
                    <dt class="col-5"><?= e(__('Due')) ?></dt>
                    <dd class="col-7"><?php if ($finding['status'] !== 'open' || $finding['due_at'] === null): ?><span class="text-body-secondary"><?= e(__('Not due (only open findings are due)')) ?></span>
                        <?php else: ?><?= e(substr((string) $finding['due_at'], 0, 10)) ?> <span class="text-body-secondary"><?= e((int) $finding['due_custom'] === 1 ? __('(set by hand)') : __('(policy)')) ?></span><?php endif; ?></dd>
                    <dt class="col-5"><?= e(__('Last recheck')) ?></dt>
                    <dd class="col-7"><?php if ($finding['verify_job_id'] === null): ?><span class="text-body-secondary"><?= e(__('Never')) ?></span>
                        <?php elseif (in_array($finding['verify_status'], ['queued', 'running'], true)): ?><span class="badge text-bg-info"><i class="bi bi-arrow-repeat me-1" aria-hidden="true"></i><?= e($finding['verify_status'] === 'queued' ? __('Waiting') : __('Running')) ?></span>
                        <?php else: ?><?= e(match ($verifyResult) { 'fixed' => __('Fixed'), 'still_present' => __('Still present'), default => __('Could not finish') }) ?> <span class="text-body-secondary"><?= e(when($finding['verify_finished_at'] ?? '')) ?></span><?php endif; ?></dd>
                </dl>
                <?php if ($editable && (can('findings.assign') || can('findings.verify') || $isAdmin)): ?>
                <?php if (can('findings.assign')): ?>
                <form method="post" action="<?= e(url('/findings/' . (int) $finding['id'] . '/assign')) ?>" class="mb-2">
                    <?= Csrf::field() ?><?= $returnField ?>
                    <label class="form-label mb-1" for="assignee"><?= e(__('Assign to')) ?></label>
                    <div class="input-group input-group-sm">
                        <select class="form-select" id="assignee" name="assignee">
                            <option value=""><?= e(__('Nobody (unassigned)')) ?></option>
                            <?php foreach ($assignable as $u): ?><option value="<?= e($u['id']) ?>" <?= (int) ($finding['assigned_to'] ?? 0) === $u['id'] ? 'selected' : '' ?>><?= e($u['display_name'] !== '' ? $u['display_name'] . ' (' . $u['username'] . ')' : $u['username']) ?></option><?php endforeach; ?>
                        </select>
                        <button type="submit" class="btn btn-outline-primary"><?= e(__('Assign')) ?></button>
                    </div>
                </form>
                <?php if ((int) ($finding['assigned_to'] ?? 0) !== (int) $currentUser['id']): ?>
                <form method="post" action="<?= e(url('/findings/' . (int) $finding['id'] . '/assign')) ?>" class="d-inline">
                    <?= Csrf::field() ?><?= $returnField ?><input type="hidden" name="assignee" value="me">
                    <button type="submit" class="btn btn-sm <?= $act === 'assign' ? 'btn-primary' : 'btn-outline-secondary' ?>"<?= $act === 'assign' ? ' autofocus' : '' ?>><i class="bi bi-person-check me-1" aria-hidden="true"></i><?= e(__('Assign to me')) ?></button>
                </form>
                <?php endif; ?>
                <?php endif; ?>
                <?php if ($verifiable && can('findings.verify')): ?>
                <form method="post" data-confirm="<?= e(__('Recheck this finding now? Sentinel scans just this target again.')) ?>" action="<?= e(url('/findings/' . (int) $finding['id'] . '/verify')) ?>" class="mt-2">
                    <?= Csrf::field() ?><?= $returnField ?>
                    <button type="submit" class="btn btn-sm btn-primary"><i class="bi bi-arrow-repeat me-1" aria-hidden="true"></i><?= e(__('Verify fix')) ?></button>
                    <div class="form-text"><?= e(__('Rescans just this target in the client\'s scan window. Once every 10 minutes.')) ?></div>
                    <?php if (can('scans.outside_window')): ?>
                    <?php // 1.80: the rarely used override is tucked away. ?>
                    <details class="small mt-1"><summary><?= e(__('Run it now instead')) ?></summary>
                        <div class="form-check mt-1"><input class="form-check-input" type="checkbox" name="outside_window" value="1" id="verify-outside"><label class="form-check-label" for="verify-outside"><?= e(__('Now, even outside the scan window')) ?></label></div>
                    </details>
                    <?php endif; ?>
                </form>
                <?php endif; ?>
                <?php if ($isAdmin && $finding['status'] === 'open'): ?>
                <details class="mt-2"<?= !empty($errors['due']) ? ' open' : '' ?>>
                    <summary><?= e(__('Change the due date')) ?></summary>
                    <form method="post" action="<?= e(url('/findings/' . (int) $finding['id'] . '/due')) ?>" class="mt-2">
                        <?= Csrf::field() ?><?= $returnField ?>
                        <label class="form-label mb-1" for="due_date"><?= e(__('Due date (end of that day, UTC)')) ?></label>
                        <input type="date" class="form-control form-control-sm mb-2" id="due_date" name="due_date" value="<?= e(substr((string) $finding['due_at'], 0, 10)) ?>">
                        <label class="form-label mb-1" for="due_note"><?= e(__('Reason (required)')) ?></label>
                        <input type="text" class="form-control form-control-sm mb-2" id="due_note" name="due_note" maxlength="500" required>
                        <button type="submit" class="btn btn-sm btn-outline-primary"><?= e(__('Set date')) ?></button>
                        <?php if ((int) $finding['due_custom'] === 1): ?><button type="submit" name="reset" value="1" class="btn btn-sm btn-outline-secondary"><?= e(__('Follow the policy again')) ?></button><?php endif; ?>
                    </form>
                </details>
                <?php endif; ?>
                <?php endif; ?>
