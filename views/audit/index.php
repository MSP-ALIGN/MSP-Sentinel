<?php
/**
 * Audit log (read-only). Expects: $entries (rows), $page, $pages, $q (text filter, 1.34), $total. All values escaped.
 * 1.80: plain action names for sign-in events, readable targets, Target/IP hidden on phones (target under the action).
 */
$q ??= '';
$auditValue = static fn (mixed $v): string => match (true) {
    $v === null => '–',
    is_bool($v) => $v ? __('yes') : __('no'),
    is_scalar($v) => (string) $v,
    default => (string) json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
};
// 1.80: plain words for the sign-in actions people look for most; anything else is made readable from its key.
$actionNames = [
    'auth.login' => __('Signed in'), 'auth.logout' => __('Signed out'), 'auth.login_failed' => __('Sign-in failed'),
    'auth.login_throttled' => __('Sign-in blocked (too many tries)'), 'auth.2fa_enrolled' => __('Two-factor set up'),
    'auth.2fa_failed' => __('Two-factor code wrong'), 'auth.sso_verified' => __('Signed in with Microsoft'),
    'auth.sso_failed' => __('Microsoft sign-in failed'), 'auth.sso_trusted' => __('Microsoft sign-in trusted'),
    'user.sso_linked' => __('Microsoft account linked'), 'user.sso_blocked' => __('Microsoft sign-in blocked'), 'user.sso_unblocked' => __('Microsoft sign-in unblocked'),
];
$actionName = static fn (string $a): string => $actionNames[$a] ?? ucfirst(str_replace(['.', '_'], ' ', $a));
$targetName = static fn (?string $type, mixed $id): string => $type === null ? '' : ucfirst(str_replace('_', ' ', $type)) . ' #' . (string) $id;
?>
<div class="card">
    <div class="card-header">
        <form method="get" action="<?= e(url('/admin/audit')) ?>" role="search" class="d-flex flex-wrap gap-2 align-items-center">
            <label class="visually-hidden" for="audit-q"><?= e(__('Filter the audit log')) ?></label>
            <input class="form-control form-control-sm sn-w-24" type="search" id="audit-q" name="q" maxlength="100" value="<?= e($q) ?>" placeholder="<?= e(__('Action, user or details contain…')) ?>">
            <button class="btn btn-sm btn-outline-primary" type="submit"><?= e(__('Filter')) ?></button>
            <?php if ($q !== ''): ?><a class="small" href="<?= e(url('/admin/audit')) ?>"><?= e(__('Clear')) ?></a> <span class="small text-body-secondary"><?= e(__('{n} matching entries', ['n' => (int) ($total ?? 0)])) ?></span><?php endif; ?>
        </form>
    </div>
    <div class="card-body p-0 table-responsive">
        <table class="table table-sm table-striped align-middle mb-0">
            <thead>
            <tr>
                <th scope="col"><?= e(__('Time')) ?></th>
                <th scope="col"><?= e(__('User')) ?></th>
                <th scope="col"><?= e(__('Action')) ?></th>
                <th scope="col" class="d-none d-md-table-cell"><?= e(__('Target')) ?></th>
                <th scope="col" class="d-none d-lg-table-cell"><?= e(__('IP address')) ?></th>
                <th scope="col"><?= e(__('Details')) ?></th>
            </tr>
            </thead>
            <tbody>
            <?php if ($entries === []): ?>
            <tr><td colspan="6" class="text-center text-body-secondary py-3"><?= e(__('No entries yet.')) ?></td></tr>
            <?php endif; ?>
            <?php foreach ($entries as $row): ?>
            <tr>
                <td class="text-nowrap"><?= e(when($row['created_at'], null, '–', true)) ?></td>
                <td><?= e($row['username'] ?? '—') ?></td>
                <?php // Readable action ("finding.assigned" -> "Finding assigned"); the exact key stays visible for searching. ?>
                <?php $tgt = $targetName($row['target_type'], $row['target_id']); ?>
                <td><?= e($actionName((string) $row['action'])) ?><br><code class="small text-body-secondary"><?= e($row['action']) ?></code><?php if ($tgt !== ''): ?><span class="row-sub"><?= e($tgt) ?></span><?php endif; ?></td>
                <td class="d-none d-md-table-cell"><?= e($tgt) ?></td>
                <td class="d-none d-lg-table-cell"><?= e($row['ip'] ?? '') ?></td>
                <?php $det = json_decode((string) ($row['details'] ?? ''), true); ?>
                <td class="small text-break audit-details"><?php if (is_array($det) && $det !== []): ?><?php foreach ($det as $dk => $dv): ?><span class="me-2"><span class="text-body-secondary"><?= e(str_replace('_', ' ', (string) $dk)) ?>:</span> <?= e($auditValue($dv)) ?></span><?php endforeach; ?><?php else: ?><?= e($row['details'] ?? '') ?><?php endif; ?></td>
            </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php if ($pages > 1): ?>
    <div class="card-footer">
        <nav aria-label="<?= e(__('Audit log pages')) ?>">
            <ul class="pagination pagination-sm mb-0">
                <li class="page-item<?= $page <= 1 ? ' disabled' : '' ?>"><a class="page-link" href="<?= e(url('/admin/audit', array_filter(['page' => max(1, $page - 1), 'q' => $q]))) ?>"><?= e(__('Newer')) ?></a></li>
                <li class="page-item disabled"><span class="page-link"><?= e(__('Page {p} of {n}', ['p' => $page, 'n' => $pages])) ?></span></li>
                <li class="page-item<?= $page >= $pages ? ' disabled' : '' ?>"><a class="page-link" href="<?= e(url('/admin/audit', array_filter(['page' => min($pages, $page + 1), 'q' => $q]))) ?>"><?= e(__('Older')) ?></a></li>
            </ul>
        </nav>
    </div>
    <?php endif; ?>
</div>
