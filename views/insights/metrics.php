<?php
/**
 * Time-to-fix metrics (1.85). Expects: $days (one of FixMetrics::PERIODS), $totals, $clients (per client and grade),
 * $trend (overdue per week, an estimate), $team (per technician, or null without metrics.team). Names come from the
 * database: always escaped. The period links use fixed values only.
 */
use Sentinel\Dashboard\Svg;
use Sentinel\Findings\FixMetrics;

$num = static fn (?float $v): string => $v === null ? '—' : number_format($v, 1);
$pct = static fn (?int $v): string => $v === null ? '—' : $v . '%';
// At most 13 bars: for a long period, every n-th week (always ending today).
$step = max(1, (int) ceil(count($trend) / 13));
$points = array_values(array_filter(array_reverse($trend), static fn ($p, int $i): bool => $i % $step === 0, ARRAY_FILTER_USE_BOTH));
$bars = array_map(static fn (array $p): array => ['label' => $p['day'], 'count' => $p['overdue'], 'risk' => $p['overdue'] > 0], array_reverse($points));
?>
<nav class="d-flex flex-wrap gap-2 mb-3" aria-label="<?= e(__('Period')) ?>">
    <?php foreach (FixMetrics::PERIODS as $p): ?>
    <a class="btn btn-sm <?= $p === $days ? 'btn-primary' : 'btn-outline-secondary' ?>" href="<?= e(url('/metrics', ['days' => $p])) ?>"<?= $p === $days ? ' aria-current="page"' : '' ?>><?= e(__('Last {n} days', ['n' => $p])) ?></a>
    <?php endforeach; ?>
</nav>
<div class="findings-kpis mb-3" data-testid="metrics-totals">
    <div class="kpi"><span class="kpi-n"><?= e((string) $totals['n']) ?></span><span class="kpi-l"><?= e(__('Fixed')) ?></span></div>
    <div class="kpi"><span class="kpi-n"><?= e($num($totals['median'])) ?></span><span class="kpi-l"><?= e(__('Median days to fix')) ?></span></div>
    <div class="kpi"><span class="kpi-n"><?= e($pct($totals['on_time'])) ?></span><span class="kpi-l"><?= e(__('Fixed on time')) ?></span></div>
    <div class="kpi kpi-fail"><span class="kpi-n"><?= e((string) $totals['overdue']) ?></span><span class="kpi-l"><?= e(__('Overdue now')) ?></span></div>
</div>
<div class="row g-3">
    <div class="col-xl-8">
        <div class="card">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Per client')) ?></h2></div>
            <div class="card-body p-0 table-responsive">
                <table class="table table-sm align-middle mb-0" data-testid="metrics-clients">
                    <thead><tr>
                        <th scope="col"><?= e(__('Client')) ?></th>
                        <th scope="col" class="text-end"><?= e(__('Fail fixed')) ?></th><th scope="col" class="text-end"><?= e(__('Median days')) ?></th>
                        <th scope="col" class="text-end d-none d-md-table-cell"><?= e(__('Warnings fixed')) ?></th><th scope="col" class="text-end d-none d-md-table-cell"><?= e(__('Median days')) ?></th>
                        <th scope="col" class="text-end"><?= e(__('On time')) ?></th><th scope="col" class="text-end"><?= e(__('Overdue now')) ?></th>
                    </tr></thead>
                    <tbody>
                    <?php if ($clients === []): ?><tr><td colspan="7" class="text-center text-body-secondary py-3"><?= e(__('Nothing fixed or open in this period.')) ?></td></tr><?php endif; ?>
                    <?php foreach ($clients as $c): $onTime = $c['all']['on_time']; ?>
                    <tr>
                        <td><a href="<?= e(url('/clients/' . $c['client_id'])) ?>"><?= e($c['client_name']) ?></a></td>
                        <td class="text-end"><?= e((string) $c['fail']['n']) ?></td><td class="text-end"><?= e($num($c['fail']['median'])) ?></td>
                        <td class="text-end d-none d-md-table-cell"><?= e((string) $c['warn']['n']) ?></td><td class="text-end d-none d-md-table-cell"><?= e($num($c['warn']['median'])) ?></td>
                        <td class="text-end"><?= e($pct($onTime)) ?></td>
                        <td class="text-end"><?= $c['overdue'] > 0 ? '<a class="text-danger-emphasis" href="' . e(url('/findings', ['client' => $c['client_id'], 'due' => 'overdue'])) . '">' . e((string) $c['overdue']) . '</a>' : '0' ?></td>
                    </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <div class="col-xl-4">
        <div class="card">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Overdue findings, by week')) ?></h2></div>
            <div class="card-body">
                <?= Svg::bars($bars, __('Overdue findings at the end of each week')) ?>
                <p class="small text-body-secondary mt-2 mb-0"><?= e(__('Estimated from each finding\'s dates; a finding decided and reopened during the period counts by its latest decision, and weeks older than the findings kept (Settings, data retention) are undercounted.')) ?></p>
            </div>
        </div>
    </div>
</div>
<?php if ($team !== null): ?>
<div class="card mt-3">
    <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Per technician')) ?></h2></div>
    <div class="card-body p-0 table-responsive">
        <table class="table table-sm align-middle mb-0" data-testid="metrics-team">
            <thead><tr><th scope="col"><?= e(__('Owner')) ?></th><th scope="col" class="text-end"><?= e(__('Fixed')) ?></th><th scope="col" class="text-end"><?= e(__('Median days')) ?></th>
                <th scope="col" class="text-end"><?= e(__('On time')) ?></th><th scope="col" class="text-end"><?= e(__('Open now')) ?></th><th scope="col" class="text-end"><?= e(__('Overdue now')) ?></th></tr></thead>
            <tbody>
            <?php if ($team === []): ?><tr><td colspan="6" class="text-center text-body-secondary py-3"><?= e(__('No findings with an owner in this period.')) ?></td></tr><?php endif; ?>
            <?php foreach ($team as $t): ?>
            <tr><td><?= e($t['name']) ?></td><td class="text-end"><?= e((string) $t['n']) ?></td><td class="text-end"><?= e($num($t['median'])) ?></td>
                <td class="text-end"><?= e($pct($t['on_time'])) ?></td><td class="text-end"><?= e((string) $t['open']) ?></td><td class="text-end"><?= e((string) $t['overdue']) ?></td></tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif; ?>
<p class="small text-body-secondary mt-3"><?= e(__('A fix is a finding Sentinel\'s own checks no longer see, counted from when it was opened (or last reopened). Findings closed because their device left the RMM or was marked not-in-RMM by design are not fixes. On time means fixed by its due date.')) ?></p>
