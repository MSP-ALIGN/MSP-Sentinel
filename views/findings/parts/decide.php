<?php
/**
 * Deciding a finding: accept the risk, false positive or reopen (technicians and admins; the route checks again).
 * Used by findings/show.php (the full page) and findings/panel.php (the side panel, 1.86; $panel true): the same data and
 * the same forms. Finding text comes from scans and outside systems: always escaped.
 */
use Sentinel\Core\Csrf;
?>
            <form method="post" action="<?= e(url('/findings/' . (int) $finding['id'] . '/triage')) ?>" novalidate>
            <div class="card-body">
                <?= Csrf::field() ?><?= $returnField ?>
                <fieldset class="mb-3">
                    <legend class="form-label fs-6"><?= e(__('Decision')) ?></legend>
                    <?php foreach (['accepted' => __('Accept the risk (the client knows and accepts it)'), 'false_positive' => __('False positive (this is not really a problem; reopens if the evidence changes)'), 'open' => __('Reopen (undo an earlier decision)')] as $v => $l): ?>
                    <?php if ($v === $finding['status']) { continue; } ?>
                    <div class="form-check">
                        <input class="form-check-input" type="radio" name="status" id="st-<?= e($v) ?>" value="<?= e($v) ?>" <?= $values['status'] === $v ? 'checked' : '' ?>>
                        <label class="form-check-label" for="st-<?= e($v) ?>"><?= e($l) ?></label>
                    </div>
                    <?php endforeach; ?>
                    <?php $field = 'status'; require __DIR__ . '/../../partials/field_error.php'; ?>
                </fieldset>
                <label for="note" class="form-label"><?= e(__('Note (required)')) ?></label>
                <textarea class="form-control<?= !empty($errors['note']) ? ' is-invalid' : '' ?>" id="note" name="note" rows="3" maxlength="2000" required<?= $act === 'accept' ? ' autofocus' : '' ?>><?= e($values['note']) ?></textarea>
                <?php $field = 'note'; require __DIR__ . '/../../partials/field_error.php'; ?>
            </div>
            <div class="card-footer"><button type="submit" class="btn btn-primary btn-sm"><?= e(__('Save decision')) ?></button></div>
            </form>
