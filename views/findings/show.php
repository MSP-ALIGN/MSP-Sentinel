<?php
/**
 * One finding as a page: details, guidance and history on the left, working on it (owner, due date, verify fix) and
 * deciding it on the right (parts/, shared with the side panel), and (1.83, findings.rules) $ruleForm for "Decide for many clients" (null: hidden).
 * Expects: $finding, $events, $errors, $values, $assignable, $verifiable, $guidance (meaning, fix), $currentUser.
 */
use Sentinel\Core\Csrf;

require __DIR__ . '/../partials/finding_badges.php';
require __DIR__ . '/parts/setup.php';
$act = $act ?? '';
$panel = false;
$returnField = ($returnTo ?? '') !== '' ? '<input type="hidden" name="return" value="' . e($returnTo) . '">' : ''; // after a form error from the panel
?>
<?php // 1.84: opened from an alert's button: say what to do next (the form below is ready; nothing changed yet). ?>
<?php $actEditable = (int) $finding['client_archived'] !== 1; ?>
<?php if ($act === 'assign' && can('findings.assign') && $actEditable && (int) ($finding['assigned_to'] ?? 0) !== (int) $currentUser['id']): ?>
<div class="alert alert-info" role="status" data-testid="act-hint"><i class="bi bi-person-check me-1" aria-hidden="true"></i><?= e(__('From the alert: click Assign to me under Fix to take this finding.')) ?></div>
<?php elseif ($act === 'accept' && can('findings.triage') && $actEditable): ?>
<div class="alert alert-info" role="status" data-testid="act-hint"><i class="bi bi-hand-thumbs-up me-1" aria-hidden="true"></i><?= e(__('From the alert: Accept the risk is chosen under Triage. Write why the client accepts it, then Save decision.')) ?></div>
<?php endif; ?>
<div class="row g-3">
    <div class="col-lg-7">
        <div class="card mb-3">
            <div class="card-header d-flex align-items-center flex-wrap gap-2">
                <?= $findingSeverityBadge((string) $finding['severity']) ?> <?= $findingStatusBadge((string) $finding['status'], (int) $finding['reappeared'] === 1) ?>
                <?php // 1.80: the title is the page heading and the client is named above it, so the header only adds the number. ?>
                <span class="ms-auto small text-body-secondary">#<?= e($finding['id']) ?></span>
            </div>
            <div class="card-body">
<?php require __DIR__ . '/parts/about.php'; ?>
            </div>
        </div>
        <div class="card mb-3">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('History')) ?></h2></div>
<?php require __DIR__ . '/parts/history.php'; ?>
        </div>
    </div>
    <div class="col-lg-5">
        <div class="card mb-3" id="fix">
            <div class="card-header d-flex align-items-center gap-2"><h2 class="card-title h6 mb-0"><?= e(__('Fix')) ?></h2><span class="ms-auto"><?= $findingDueBadge($finding) ?></span></div>
            <div class="card-body small">
<?php require __DIR__ . '/parts/fix.php'; ?>
            </div>
        </div>
        <?php // 1.80: Triage (the exception) after Fix (the usual path), so on a phone Fix comes first. ?>
        <?php if ($canTriage && $finding['status'] !== 'resolved' && (int) $finding['client_archived'] !== 1): ?>
        <div class="card mb-3">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Triage')) ?></h2></div>
<?php require __DIR__ . '/parts/decide.php'; ?>
        </div>
        <?php elseif (!empty($errors['status'])): ?>
        <div class="alert alert-info"><?= e($errors['status']) ?></div>
        <?php endif; ?>
        <?php // 1.83: decide this issue once for many clients (a triage rule). ?>
        <?php if (($ruleForm ?? null) !== null): ?>
        <details class="card mb-3" data-testid="rule-form">
            <summary class="card-header"><h2 class="card-title h6 mb-0 d-inline"><?= e(__('Decide for many clients')) ?></h2>
                <span class="small text-body-secondary ms-1"><?= e(__('{n} open finding(s) of this issue across {c} client(s) you can see.', ['n' => $ruleForm['findings'], 'c' => $ruleForm['clients']])) ?></span></summary>
            <?php if ($ruleForm['kev']): ?>
            <div class="card-body small"><?= e(__('This vulnerability is known to be exploited, so it is never decided by a rule: decide each one on its own.')) ?></div>
            <?php elseif ($ruleForm['bundle']): ?>
            <div class="card-body small"><?= e(__('This finding bundles several vulnerabilities that change as updates come out, so it is never decided by a rule: decide it on its own.')) ?></div>
            <?php else: ?>
            <form method="post" action="<?= e(url('/findings/' . (int) $finding['id'] . '/rule')) ?>" data-confirm="<?= e(__('Make this triage rule? It decides the matching open findings of the chosen clients now, and new ones until it expires.')) ?>">
            <div class="card-body">
                <?= Csrf::field() ?>
                <p class="small text-body-secondary"><?= e(__('A triage rule decides this issue ({grade}, the same {what}) now and for new findings for {m} months, for the clients you choose. It never decides known-exploited findings or this issue at another grade.',
                    ['grade' => $finding['severity'] === 'fail' ? __('Fail') : __('Warning'), 'what' => (string) ($finding['cve_id'] ?? '') !== '' ? $finding['cve_id'] : __('title'), 'm' => \Sentinel\Findings\TriageRules::EXPIRY_MONTHS])) ?></p>
                <fieldset class="mb-3">
                    <legend class="form-label fs-6"><?= e(__('Decision')) ?></legend>
                    <div class="form-check"><input class="form-check-input" type="radio" name="decision" id="rd-accepted" value="accepted" required>
                        <label class="form-check-label" for="rd-accepted"><?= e(__('Accept the risk')) ?></label></div>
                    <div class="form-check"><input class="form-check-input" type="radio" name="decision" id="rd-fp" value="false_positive">
                        <label class="form-check-label" for="rd-fp"><?= e(__('False positive')) ?></label></div>
                </fieldset>
                <fieldset class="mb-3">
                    <legend class="form-label fs-6"><?= e(__('Clients')) ?></legend>
                    <div class="form-check"><input class="form-check-input" type="radio" name="scope" id="rs-this" value="this" checked>
                        <label class="form-check-label" for="rs-this"><?= e(__('This client only ({name})', ['name' => $finding['client_name']])) ?></label></div>
                    <div class="form-check"><input class="form-check-input" type="radio" name="scope" id="rs-chosen" value="chosen">
                        <label class="form-check-label" for="rs-chosen"><?= e(__('Chosen clients')) ?></label></div>
                    <div class="ms-4 mb-1" data-show-when="rs-chosen">
                        <label class="visually-hidden" for="rule-clients"><?= e(__('Clients the rule covers')) ?></label>
                        <select class="form-select form-select-sm" id="rule-clients" name="client_ids[]" multiple size="5">
                            <?php foreach ($ruleForm['choices'] as $c): ?><option value="<?= (int) $c['id'] ?>"<?= (int) $c['id'] === (int) $finding['client_id'] ? ' selected' : '' ?>><?= e($c['name']) ?></option><?php endforeach; ?>
                        </select>
                        <div class="form-text"><?= e(__('Hold Ctrl (Cmd on a Mac) to pick several.')) ?></div>
                    </div>
                    <?php if ($ruleForm['seesAll']): ?>
                    <div class="form-check"><input class="form-check-input" type="radio" name="scope" id="rs-all" value="all">
                        <label class="form-check-label" for="rs-all"><?= e(__('Every client, also clients added later')) ?></label></div>
                    <?php endif; ?>
                </fieldset>
                <label for="rule-note" class="form-label"><?= e(__('Note (required)')) ?></label>
                <textarea class="form-control" id="rule-note" name="note" rows="2" maxlength="500" required placeholder="<?= e(__('Why this applies everywhere the rule is used')) ?>"></textarea>
            </div>
            <div class="card-footer"><button type="submit" class="btn btn-primary btn-sm"><?= e(__('Make rule')) ?></button>
                <a class="small ms-2" href="<?= e(url('/findings/rules')) ?>"><?= e(__('All triage rules')) ?></a></div>
            </form>
            <?php endif; ?>
        </details>
        <?php endif; ?>
    </div>
</div>
