<?php
/**
 * What a finding is: target, details, why it matters and how to fix it, tickets and dates.
 * Used by findings/show.php (the full page) and findings/panel.php (the side panel, 1.86; $panel true): the same data and
 * the same forms. Finding text comes from scans and outside systems: always escaped.
 */
use Sentinel\Core\Csrf;
?>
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
