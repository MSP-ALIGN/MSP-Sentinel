<?php
/**
 * One finding: details, guidance (why it matters, how to fix), the fix card (owner, due date, verify fix), history and the
 * triage form (technicians and admins), and (1.83, findings.rules) $ruleForm for "Decide for many clients" (null: hidden).
 * Expects: $finding, $events, $errors, $values, $assignable, $verifiable, $guidance (meaning, fix), $currentUser.
 */
use Sentinel\Core\Csrf;

require __DIR__ . '/../partials/finding_badges.php';
// Each action by its own permission (1.40); the routes check them again.
$canTriage = can('findings.triage');
$isAdmin = can('findings.due');
$editable = $finding['status'] !== 'resolved' && (int) $finding['client_archived'] !== 1;
$verifyResult = is_string($finding['verify_summary'] ?? null) ? (json_decode($finding['verify_summary'], true)['verify_result'] ?? null) : null;
$values = ($values ?? []) + ['status' => '', 'note' => ''];
$eventLabels = [
    'opened' => __('First seen'), 'resolved' => __('Resolved automatically'), 'reopened' => __('Seen again (reopened)'),
    'evidence_changed' => __('Reopened: evidence changed'), 'version_changed' => __('Version changed, decision kept'), 'severity_changed' => __('Grade changed'), 'alerted' => __('Alert sent'),
    'triaged_accepted' => __('Marked as accepted risk'), 'triaged_false_positive' => __('Marked as false positive'), 'triaged_open' => __('Reopened by a user'),
    'assigned' => __('Assigned'), 'unassigned' => __('Unassigned'), 'due_changed' => __('Due date changed'),
    'verify_requested' => __('Recheck requested'), 'verified' => __('Recheck finished'), 'itflow_ticket' => __('ITFlow ticket'),
];
$act = $act ?? '';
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
        <div class="card">
            <div class="card-header d-flex align-items-center flex-wrap gap-2">
                <?= $findingSeverityBadge((string) $finding['severity']) ?> <?= $findingStatusBadge((string) $finding['status'], (int) $finding['reappeared'] === 1) ?>
                <?php // 1.80: the title is the page heading and the client is named above it, so the header only adds the number. ?>
                <span class="ms-auto small text-body-secondary">#<?= e($finding['id']) ?></span>
            </div>
            <div class="card-body">
                <p class="mb-2"><code><?= e($finding['target']) ?></code>
                    <?php if (($finding['device_id'] ?? null) !== null): ?> · <a href="<?= e(url('/clients/' . (int) $finding['client_id'] . '/devices/' . (int) $finding['device_id'])) ?>"><i class="bi bi-pc-display me-1" aria-hidden="true"></i><?= e(__('Device details')) ?></a> <span class="badge text-bg-dark"><?= e(__('Internal')) ?></span><?php endif; ?></p>
                <p class="text-pre-line"><?= e($finding['detail']) ?></p>
                <?php if (($guidance['meaning'] ?? '') !== '' || ($guidance['fix'] ?? '') !== ''): ?>
                <div class="border rounded p-2 mb-3 bg-body-tertiary">
                    <p class="mb-1"><strong><?= e(__('Why it matters')) ?></strong><br><?= e($guidance['meaning']) ?></p>
                    <p class="mb-0"><strong><?= e(__('How to fix')) ?></strong><br><?= e($guidance['fix']) ?></p>
                </div>
                <?php endif; ?>
                <?php $stateText = ['pending' => __('being opened'), 'failed' => __('ITFlow refused it; retried later'), 'open' => __('open'),
                    'sentinel_resolved' => __('resolved by Sentinel (fixed)'), 'awaiting_check' => __('closed in ITFlow; Sentinel is checking'),
                    'done' => __('done'), 'replaced' => __('closed in ITFlow; replaced by a new ticket'), 'unconfirmed' => __('closed in ITFlow; fix not confirmed'),
                    'gone' => __('gone from ITFlow')]; ?>
                <?php foreach ($itflowTickets ?? [] as $tk): ?>
                <p class="small mb-1"><i class="bi bi-ticket-perforated me-1" aria-hidden="true"></i><?= e($tk['finding_id'] !== null ? __('ITFlow ticket') : __('Earlier ITFlow ticket')) ?>:
                    <?php $tRef = $tk['reference'] !== '' ? $tk['reference'] : ((int) $tk['itflow_ticket_id'] > 0 ? '#' . (int) $tk['itflow_ticket_id'] : '—'); ?>
                    <?php if ($tk['link'] !== ''): ?><a href="<?= e($tk['link']) ?>" rel="noopener noreferrer" target="_blank"><?= e($tRef) ?></a><?php else: ?><?= e($tRef) ?><?php endif; ?>
                    <span class="badge text-bg-light border"><?= e($stateText[$tk['state']] ?? $tk['state']) ?></span>
                    <span class="text-body-secondary">(<?= e(__('opened {t}', ['t' => when($tk['created_at'])])) ?>)</span>
                    <?php if ($tk['state'] === 'failed' && $tk['last_error'] !== ''): ?><br><span class="text-danger"><?= e($tk['last_error']) ?></span><?php endif; ?></p>
                <?php endforeach; ?>
                <?php if ($finding['cve_id'] !== null): ?>
                <p class="small"><a href="https://nvd.nist.gov/vuln/detail/<?= e(rawurlencode((string) $finding['cve_id'])) ?>" target="_blank" rel="noopener noreferrer"><?= e(__('{cve} on NVD', ['cve' => $finding['cve_id']])) ?></a></p>
                <?php endif; ?>
                <dl class="row small mb-0">
                    <dt class="col-sm-4"><?= e(__('First seen')) ?></dt><dd class="col-sm-8"><?= e(when($finding['first_seen'])) ?></dd>
                    <dt class="col-sm-4"><?= e(__('Last seen')) ?></dt><dd class="col-sm-8"><?= e(when($finding['last_seen'])) ?></dd>
                    <?php if ($finding['asset_last_scanned'] !== null): ?><dt class="col-sm-4"><?= e(__('Host last scanned')) ?></dt><dd class="col-sm-8"><?= e(when($finding['asset_last_scanned'])) ?></dd><?php endif; ?>
                    <?php if ($finding['resolved_at'] !== null): ?><dt class="col-sm-4"><?= e(__('Resolved')) ?></dt><dd class="col-sm-8"><?= e(when($finding['resolved_at'])) ?></dd><?php endif; ?>
                    <?php if ((int) $finding['reopened_count'] > 0): ?><dt class="col-sm-4"><?= e(__('Reopened')) ?></dt><dd class="col-sm-8"><?= e(__('{n} time(s)', ['n' => $finding['reopened_count']])) ?></dd><?php endif; ?>
                    <?php if (($finding['triage_rule_id'] ?? null) !== null && in_array($finding['status'], ['accepted', 'false_positive'], true)): ?>
                    <dt class="col-sm-4"><?= e(__('Decided by')) ?></dt>
                    <dd class="col-sm-8"><?= can('findings.rules') ? '<a href="' . e(url('/findings/rules')) . '">' . e(__('Triage rule #{id}', ['id' => (int) $finding['triage_rule_id']])) . '</a>' : e(__('Triage rule #{id}', ['id' => (int) $finding['triage_rule_id']])) ?></dd>
                    <?php endif; ?>
                    <?php if ($finding['triage_note'] !== null): ?>
                    <dt class="col-sm-4"><?= e(__('Last triage note')) ?></dt>
                    <dd class="col-sm-8 text-pre-line"><?= e($finding['triage_note']) ?><div class="text-body-secondary"><?= e(__('{user}, {date}', ['user' => $finding['triaged_by_username'] ?? ($finding['triaged_by'] === null ? (str_contains((string) $finding['triage_note'], 'from ITFlow ticket') ? __('ITFlow') : __('automatic')) : '?'), 'date' => when($finding['triaged_at'])])) ?></div></dd>
                    <?php endif; ?>
                </dl>
            </div>
        </div>

    </div>
    <div class="col-lg-5">
        <div class="card mb-3" id="fix">
            <div class="card-header d-flex align-items-center gap-2"><h2 class="card-title h6 mb-0"><?= e(__('Fix')) ?></h2><span class="ms-auto"><?= $findingDueBadge($finding) ?></span></div>
            <div class="card-body small">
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
                    <?= Csrf::field() ?>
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
                    <?= Csrf::field() ?><input type="hidden" name="assignee" value="me">
                    <button type="submit" class="btn btn-sm <?= $act === 'assign' ? 'btn-primary' : 'btn-outline-secondary' ?>"<?= $act === 'assign' ? ' autofocus' : '' ?>><i class="bi bi-person-check me-1" aria-hidden="true"></i><?= e(__('Assign to me')) ?></button>
                </form>
                <?php endif; ?>
                <?php endif; ?>
                <?php if ($verifiable && can('findings.verify')): ?>
                <form method="post" data-confirm="<?= e(__('Recheck this finding now? Sentinel scans just this target again.')) ?>" action="<?= e(url('/findings/' . (int) $finding['id'] . '/verify')) ?>" class="mt-2">
                    <?= Csrf::field() ?>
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
                        <?= Csrf::field() ?>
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
            </div>
        </div>
        <?php // 1.80: Triage (the exception) after Fix (the usual path), so on a phone Fix comes first. ?>
        <?php if ($canTriage && $finding['status'] !== 'resolved' && (int) $finding['client_archived'] !== 1): ?>
        <div class="card mb-3">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Triage')) ?></h2></div>
            <form method="post" action="<?= e(url('/findings/' . (int) $finding['id'] . '/triage')) ?>" novalidate>
            <div class="card-body">
                <?= Csrf::field() ?>
                <fieldset class="mb-3">
                    <legend class="form-label fs-6"><?= e(__('Decision')) ?></legend>
                    <?php foreach (['accepted' => __('Accept the risk (the client knows and accepts it)'), 'false_positive' => __('False positive (this is not really a problem; reopens if the evidence changes)'), 'open' => __('Reopen (undo an earlier decision)')] as $v => $l): ?>
                    <?php if ($v === $finding['status']) { continue; } ?>
                    <div class="form-check">
                        <input class="form-check-input" type="radio" name="status" id="st-<?= e($v) ?>" value="<?= e($v) ?>" <?= $values['status'] === $v ? 'checked' : '' ?>>
                        <label class="form-check-label" for="st-<?= e($v) ?>"><?= e($l) ?></label>
                    </div>
                    <?php endforeach; ?>
                    <?php $field = 'status'; require __DIR__ . '/../partials/field_error.php'; ?>
                </fieldset>
                <label for="note" class="form-label"><?= e(__('Note (required)')) ?></label>
                <textarea class="form-control<?= !empty($errors['note']) ? ' is-invalid' : '' ?>" id="note" name="note" rows="3" maxlength="2000" required<?= $act === 'accept' ? ' autofocus' : '' ?>><?= e($values['note']) ?></textarea>
                <?php $field = 'note'; require __DIR__ . '/../partials/field_error.php'; ?>
            </div>
            <div class="card-footer"><button type="submit" class="btn btn-primary btn-sm"><?= e(__('Save decision')) ?></button></div>
            </form>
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
        <div class="card">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('History')) ?></h2></div>
            <ul class="list-group list-group-flush small">
                <?php foreach ($events as $ev): ?>
                <li class="list-group-item">
                    <strong><?= e($eventLabels[$ev['event']] ?? $ev['event']) ?></strong>
                    <span class="text-body-secondary"><?= e(when($ev['created_at'])) ?><?= $ev['username'] !== null ? ' · ' . e($ev['username']) : ' · ' . e(__('automatic')) ?></span>
                    <?php if ($ev['note'] !== null && $ev['note'] !== ''): ?><div class="text-pre-line"><?= e($ev['note']) ?></div><?php endif; ?>
                </li>
                <?php endforeach; ?>
            </ul>
        </div>
    </div>
</div>
