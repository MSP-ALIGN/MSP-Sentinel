<?php
/**
 * One prospect scan (1.69): the grade, every check grouped by area, and the actions (report, make a client, delete).
 * Expects: $p (ProspectRepository::find, with the decoded result).
 * Every value is escaped: the company and domain were typed by a user, the rest came from DNS, certificate logs and
 * the prospect's website. No inline styles or scripts. Status is never shown by color alone (icon and word).
 */
use Sentinel\Core\Csrf;

$r = $p['result'];
$areas = ['email' => __('Email'), 'website' => __('Website'), 'footprint' => __('Public footprint')];
$marks = ['fail' => ['bi-x-octagon text-danger', __('Problem')], 'warn' => ['bi-exclamation-triangle text-warning', __('Worth fixing')],
          'ok' => ['bi-check-circle text-success', __('Good')], 'info' => ['bi-info-circle text-body-secondary', __('Note')]];
$gradeClass = ['A' => 'text-bg-success', 'B' => 'text-bg-success', 'C' => 'text-bg-warning', 'D' => 'text-bg-warning', '-' => 'text-bg-secondary'][$p['grade']] ?? 'text-bg-danger';
$noGrade = $p['grade'] === '-';
?>
<p class="mb-3"><a href="<?= e(url('/prospects')) ?>"><i class="bi bi-arrow-left me-1" aria-hidden="true"></i><?= e(__('All prospect scans')) ?></a></p>
<div class="card mb-4">
    <div class="card-body d-flex flex-wrap align-items-center gap-3">
        <span class="badge fs-3 <?= e($gradeClass) ?>" aria-label="<?= e($noGrade ? __('No grade') : __('Grade {g}', ['g' => $p['grade']])) ?>"><?= e($noGrade ? '?' : $p['grade']) ?></span>
        <div class="me-auto">
            <div class="h5 mb-0"><?= e($p['company']) ?></div>
            <div class="text-body-secondary"><?= e($p['domain']) ?> · <?= e($noGrade ? __('too little to grade') : __('score {s} of 100', ['s' => (int) $p['score']])) ?> · <?= e(when((string) $p['created_at'])) ?><?= $p['username'] !== null ? ' · ' . e($p['username']) : '' ?></div>
        </div>
        <a class="btn btn-primary" href="<?= e(url('/prospects/' . (int) $p['id'] . '/report')) ?>" target="_blank" rel="noopener"><i class="bi bi-file-earmark-text me-1" aria-hidden="true"></i><?= e(__('Open the one-page report')) ?></a>
        <?php if (can('clients.manage')): ?>
        <a class="btn btn-outline-secondary" href="<?= e(url('/clients/new?prospect=' . (int) $p['id'])) ?>"><i class="bi bi-building-add me-1" aria-hidden="true"></i><?= e(__('Make a client')) ?></a>
        <?php endif; ?>
        <form method="post" action="<?= e(url('/prospects/' . (int) $p['id'] . '/delete')) ?>" data-confirm="<?= e(__('Delete this prospect scan? This cannot be undone.')) ?>"><?= Csrf::field() ?>
            <button type="submit" class="btn btn-outline-danger"><i class="bi bi-trash me-1" aria-hidden="true"></i><?= e(__('Delete')) ?></button></form>
    </div>
</div>
<div class="row g-4">
    <?php foreach ($areas as $area => $label): $list = array_values(array_filter($r['checks'] ?? [], static fn (array $c): bool => $c['area'] === $area)); if ($list === []) { continue; } ?>
    <div class="col-lg-4">
        <div class="card h-100">
            <div class="card-header"><h2 class="h6 mb-0"><?= e($label) ?></h2></div>
            <ul class="list-group list-group-flush">
                <?php foreach ($list as $c): [$icon, $word] = $marks[$c['status']] ?? $marks['info']; ?>
                <li class="list-group-item">
                    <div class="fw-semibold"><i class="bi <?= e($icon) ?> me-1" aria-hidden="true"></i><span class="visually-hidden"><?= e($word) ?>: </span><?= e($c['title']) ?></div>
                    <div class="small text-body-secondary"><?= e($c['detail']) ?></div>
                </li>
                <?php endforeach; ?>
            </ul>
            <?php if ($area === 'footprint' && ($r['names']['sample'] ?? []) !== []): ?>
            <div class="card-footer small text-body-secondary"><?= e(implode(', ', $r['names']['sample'])) ?><?= ($r['names']['count'] ?? 0) > count($r['names']['sample']) ? ' …' : '' ?></div>
            <?php endif; ?>
        </div>
    </div>
    <?php endforeach; ?>
</div>
<p class="small text-body-secondary mt-3"><?= e(__('Public checks at one point in time, not a full assessment. Deleted on {d}.', ['d' => substr(when((string) $p['expires_at']), 0, 10)])) ?></p>
