<?php
/**
 * Triage rules (1.83): each rule decides one issue for the chosen clients, now and for new findings until it expires.
 * Expects: $rules (TriageRules::forClients(): only rules this user may manage, each with 'clients' as id => name and
 * 'decided'). Notes, titles and client names come from users and scans: always escaped. Renew and delete post with CSRF.
 */
use Sentinel\Core\Csrf;
use Sentinel\Findings\TriageRules;

$typeLabels = ['port' => __('Exposed service'), 'tls' => __('Certificate'), 'web' => __('Web page'), 'vuln' => __('Vulnerability'), 'email' => __('Email security'), 'patch' => __('Missing updates'), 'device' => __('Device security'), 'directory' => __('Active Directory'), 'dns' => __('DNS'), 'breach' => __('Breached account'), 'pentest' => __('Pen-test engagement')];
$now = time();
?>
<p class="text-body-secondary"><?= e(__('A rule decides one issue (the same finding type and CVE, or the same title) for the clients it covers: the open findings when it was made, and new ones until it expires. Known-exploited findings, findings of another grade and bundles of many vulnerabilities (missing updates on a server, a program with several CVEs) are never decided by a rule. Make a rule from a finding\'s page, under Decide for many clients.')) ?></p>
<?php if ($rules === []): ?>
<?php $emptyIcon = 'bi-funnel'; $emptyText = __('No triage rules yet.'); $emptyHint = __('Open a finding you would decide the same way for several clients, and use Decide for many clients.'); $emptyAction = ['url' => '/findings', 'label' => __('Open findings')]; require __DIR__ . '/../partials/empty.php'; ?>
<?php else: ?>
<div class="card">
    <div class="card-body p-0 table-responsive">
        <table class="table align-middle mb-0" data-testid="triage-rules">
            <thead><tr>
                <th scope="col"><?= e(__('Rule')) ?></th>
                <th scope="col"><?= e(__('Decision')) ?></th>
                <th scope="col" class="d-none d-md-table-cell"><?= e(__('Clients')) ?></th>
                <th scope="col" class="d-none d-md-table-cell"><?= e(__('Expires')) ?></th>
                <th scope="col"><span class="visually-hidden"><?= e(__('Actions')) ?></span></th>
            </tr></thead>
            <tbody>
            <?php foreach ($rules as $r):
                $exp = (int) strtotime($r['expires_at'] . ' UTC');
                $expired = $exp <= $now;
                $soon = !$expired && $exp - $now < TriageRules::EXPIRING_SOON_DAYS * 86400;
                $clients = (int) $r['all_clients'] === 1 ? __('Every client') : implode(', ', $r['clients']);
            ?>
            <tr>
                <td>
                    <span class="fw-semibold">#<?= (int) $r['id'] ?> <?= e($r['cve_id'] !== '' ? $r['cve_id'] : $r['title']) ?></span>
                    <div class="small text-body-secondary"><?= e($typeLabels[$r['finding_type']] ?? $r['finding_type']) ?> · <?= e($r['severity'] === 'fail' ? __('Fail') : __('Warning')) ?> · <?= e(__('{n} decided', ['n' => (int) $r['decided']])) ?> · <?= e(__('by {user}', ['user' => $r['created_by_name'] ?? '?'])) ?></div>
                    <div class="small text-pre-line"><?= e($r['note']) ?></div>
                    <span class="row-sub"><?= e($clients) ?> · <?= e($expired ? __('Expired') : __('Expires {date}', ['date' => substr((string) $r['expires_at'], 0, 10)])) ?></span>
                </td>
                <td><?= $r['decision'] === 'accepted' ? '<span class="badge text-bg-info">' . e(__('Accepted risk')) . '</span>' : '<span class="badge text-bg-secondary">' . e(__('False positive')) . '</span>' ?></td>
                <td class="small d-none d-md-table-cell"><?= e($clients) ?></td>
                <td class="small text-nowrap d-none d-md-table-cell">
                    <?php if ($expired): ?><span class="badge text-bg-danger"><?= e(__('Expired')) ?></span>
                    <?php else: ?><?= e(substr((string) $r['expires_at'], 0, 10)) ?><?php if ($soon): ?> <span class="badge text-bg-warning"><?= e(__('Soon')) ?></span><?php endif; ?><?php endif; ?>
                </td>
                <td class="text-end text-nowrap">
                    <form method="post" class="d-inline" action="<?= e(url('/findings/rules/' . (int) $r['id'] . '/renew')) ?>"><?= Csrf::field() ?>
                        <button type="submit" class="btn btn-sm btn-outline-primary"><?= e(__('Renew')) ?></button></form>
                    <form method="post" class="d-inline" action="<?= e(url('/findings/rules/' . (int) $r['id'] . '/delete')) ?>" data-confirm="<?= e(__('Delete triage rule #{id}? New findings will no longer be decided by it. Findings it already decided keep their decision, and its accepted risks are no longer reopened for review when it would have expired.', ['id' => (int) $r['id']])) ?>"><?= Csrf::field() ?>
                        <button type="submit" class="btn btn-sm btn-outline-danger"><?= e(__('Delete')) ?></button></form>
                </td>
            </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
<p class="small text-body-secondary mt-2"><?= e(__('When a rule expires, the risks it accepted reopen so someone looks at them again; false positives stay. Renew a rule to keep it for another {m} months (an expired one then decides its open findings again).', ['m' => TriageRules::EXPIRY_MONTHS])) ?></p>
<?php endif; ?>
