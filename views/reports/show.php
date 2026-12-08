<?php
/**
 * One saved report: details, rating, totals and actions.
 * Expects: $report (without HTML), $counts, $rating, $emailTo (the client's monthly-report recipients), $emailOn,
 * $isDemo, $isArchived, $currentUser. Every value is escaped. Delete and Email are shown only with their permissions (the routes
 * enforce them too). The heading is the report type (1.80); the client is named above it and the period below.
 */
use Sentinel\Core\Csrf;

$id = (int) $report['id'];
$ratingLabel = ['risk' => [__('At risk'), 'danger', 'bi-x-octagon'], 'attention' => [__('Needs attention'), 'warning', 'bi-exclamation-triangle'], 'good' => [__('Good'), 'success', 'bi-check-circle']];
$rt = $rating !== null ? ($ratingLabel[$rating['level']] ?? null) : null;
?>
<div class="row g-3">
    <div class="col-lg-8">
        <div class="card">
            <div class="card-body">
                <?php if ($rt !== null): ?>
                <p class="h5"><span class="badge text-bg-<?= e($rt[1]) ?>"><i class="bi <?= e($rt[2]) ?> me-1" aria-hidden="true"></i><?= e($rt[0]) ?></span> <span class="small"><?= e($rating['reason']) ?><?= isset($rating['score']) ? ' · ' . e(__('Risk score {s} of 100', ['s' => (int) $rating['score']])) : '' ?></span></p>
                <?php endif; ?>
                <dl class="row small mb-3">
                    <dt class="col-sm-4"><?= e(__('Client')) ?></dt><dd class="col-sm-8"><a href="<?= e(url('/clients/' . (int) $report['client_id'])) ?>"><?= e($report['client_name']) ?></a></dd>
                    <dt class="col-sm-4"><?= e(__('Type')) ?></dt><dd class="col-sm-8"><?= e(\Sentinel\Controllers\ReportController::kindLabel((string) $report['kind'])) ?><?= $report['source'] === 'scheduled' ? ' · ' . e(__('Monthly')) : '' ?></dd>
                    <dt class="col-sm-4"><?= e(__('Period')) ?></dt><dd class="col-sm-8"><?= e($report['period_start'] . ' – ' . $report['period_end']) ?></dd>
                    <dt class="col-sm-4"><?= e(__('Created')) ?></dt><dd class="col-sm-8"><?= e(when($report['generated_at'])) ?> · <?= e($report['generated_by_name'] ?? __('Monthly schedule')) ?></dd>
                    <dt class="col-sm-4"><?= e(__('Totals')) ?></dt><dd class="col-sm-8"><?= e(__('{f} Fail, {w} Warning, {x} fixed this period, {a} accepted, {p} false positive', ['f' => $counts['fail'] ?? 0, 'w' => $counts['warn'] ?? 0, 'x' => $counts['fixed'] ?? 0, 'a' => $counts['accepted'] ?? 0, 'p' => $counts['false_positive'] ?? 0])) ?></dd>
                    <dt class="col-sm-4"><?= e(__('SHA-256')) ?></dt><dd class="col-sm-8"><code class="small text-break"><?= e($report['html_sha256']) ?></code></dd>
                </dl>
                <p class="small text-body-secondary"><?= e(__('This report is frozen: it shows the data as it was when it was created and never changes. The SHA-256 above identifies the exact document.')) ?></p>
                <div class="d-flex flex-wrap gap-2">
                    <a class="btn btn-primary btn-sm" href="<?= e(url('/reports/' . $id . '/view')) ?>" target="_blank" rel="noopener"><i class="bi bi-eye me-1" aria-hidden="true"></i><?= e(__('Open / print to PDF')) ?></a>
                    <a class="btn btn-outline-secondary btn-sm" href="<?= e(url('/reports/' . $id . '/download')) ?>"><i class="bi bi-download me-1" aria-hidden="true"></i><?= e(__('Download HTML')) ?></a>
                    <a class="btn btn-outline-secondary btn-sm" href="<?= e(url('/reports/' . $id . '/csv')) ?>"><i class="bi bi-filetype-csv me-1" aria-hidden="true"></i><?= e(__('Download findings (CSV)')) ?></a>
                </div>
            </div>
            <?php if (can('reports.delete')): ?>
            <div class="card-footer">
                <form method="post" action="<?= e(url('/reports/' . $id . '/delete')) ?>" data-confirm="<?= e(__('Delete this report? This cannot be undone.')) ?>">
                    <?= Csrf::field() ?>
                    <button type="submit" class="btn btn-sm btn-outline-danger"><i class="bi bi-trash me-1" aria-hidden="true"></i><?= e(__('Delete report')) ?></button>
                </form>
            </div>
            <?php endif; ?>
        </div>
    </div>
    <?php if (can('reports.create')): ?>
    <div class="col-lg-4">
        <div class="card" id="email-report">
            <div class="card-header"><h2 class="card-title h6 mb-0"><i class="bi bi-envelope me-1" aria-hidden="true"></i><?= e(__('Email this report')) ?></h2></div>
            <div class="card-body small">
                <?php if ($isDemo): ?>
                <p class="mb-0 text-body-secondary"><?= e(__('Demo clients never email reports.')) ?></p>
                <?php elseif ($isArchived ?? false): ?>
                <p class="mb-0 text-body-secondary"><?= e(__('This client is archived: restore it to email its reports.')) ?></p>
                <?php elseif (!$emailOn): ?>
                <p class="mb-0 text-body-secondary"><?= e(__('Email is turned off.')) ?><?php if (can('settings.manage')): ?> <a href="<?= e(url('/admin/settings')) ?>#alerts"><?= e(__('Turn it on in Settings → Alerts.')) ?></a><?php endif; ?></p>
                <?php else: ?>
                <form method="post" action="<?= e(url('/reports/' . $id . '/email')) ?>" novalidate data-confirm="<?= e(__('Email this report to these addresses now?')) ?>">
                    <?= Csrf::field() ?>
                    <label class="form-label" for="report-recipients"><?= e(__('To (up to 5, separated by commas)')) ?></label>
                    <input class="form-control form-control-sm mb-2" type="text" id="report-recipients" name="recipients" maxlength="600" value="<?= e($emailTo) ?>" required autocomplete="off">
                    <p class="text-body-secondary"><?= e(__('Sent as an attached HTML file that opens in any browser. Review it before forwarding to the client.')) ?></p>
                    <button type="submit" class="btn btn-primary btn-sm"><i class="bi bi-send me-1" aria-hidden="true"></i><?= e(__('Send')) ?></button>
                </form>
                <?php endif; ?>
                <p class="mt-3 mb-0 text-body-secondary"><?= e(__('Monthly reports can be emailed automatically from the client\'s Reports page.')) ?> <a href="<?= e(url('/clients/' . (int) $report['client_id'] . '/reports')) ?>"><?= e(__('Schedule')) ?></a></p>
            </div>
        </div>
    </div>
    <?php endif; ?>
</div>
