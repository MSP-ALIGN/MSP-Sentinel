<?php
/**
 * Coverage gaps (1.85): where Sentinel isn't watching a client as it should.
 * Expects: $gaps (Dashboard\Coverage::gaps(), already limited to the user's clients). Client, site and agent names
 * come from the database: always escaped. Links are built from fixed paths and integer IDs.
 */
$icons = ['no_auth' => 'bi-file-earmark-x', 'stale_scan' => 'bi-hourglass-bottom', 'site_no_agent' => 'bi-hdd-network', 'agent_offline' => 'bi-wifi-off',
    'unscanned_devices' => 'bi-pc-display', 'no_rmm' => 'bi-link-45deg'];
?>
<p class="text-body-secondary"><?= e(__('Where Sentinel isn\'t watching a client as it should: no current authorization, no recent scan, sites without an agent, agents that stopped checking in, computers the agents\' network scans never found, and clients not linked to the RMM. Fix these before something is missed.')) ?></p>
<?php if ($gaps === []): ?>
<?php $emptyIcon = 'bi-bullseye'; $emptyText = __('No coverage gaps: every client is authorized, scanned and watched.'); require __DIR__ . '/../partials/empty.php'; ?>
<?php else: ?>
<div class="card">
    <div class="card-body p-0 table-responsive">
        <table class="table align-middle mb-0" data-testid="coverage-gaps">
            <thead><tr><th scope="col"><?= e(__('Client')) ?></th><th scope="col"><?= e(__('Gaps')) ?></th></tr></thead>
            <tbody>
            <?php foreach ($gaps as $c): ?>
            <tr class="align-top">
                <td><a class="fw-semibold" href="<?= e(url('/clients/' . (int) $c['client_id'])) ?>"><?= e($c['client_name']) ?></a>
                    <div class="small text-body-secondary"><?= e(__('{n} gap(s)', ['n' => count($c['gaps'])])) ?></div></td>
                <td>
                    <ul class="list-unstyled mb-0 small">
                        <?php foreach ($c['gaps'] as $g): ?>
                        <li class="mb-1"><i class="bi <?= e($icons[$g['code']] ?? 'bi-exclamation-circle') ?> me-1 text-warning-emphasis" aria-hidden="true"></i>
                            <a href="<?= e(url($g['link'])) ?>"><?= e($g['text']) ?></a></li>
                        <?php endforeach; ?>
                    </ul>
                </td>
            </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<?php endif; ?>
