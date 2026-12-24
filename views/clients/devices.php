<?php
/**
 * Internal devices card on the client's pages (inventory sources such as NinjaOne).
 * Expects: $client, $inventorySources (name => label), $inventoryLinks (name => link row|null), $clientLinks (every link to a
 * registered RMM, on or off, by name: 1.52.1),
 * $devices (InventoryRepository::devicesForClient, first 500), $deviceTotal, $devicePatches (by device ID), $currentUser.
 * Device data comes from the source (untrusted) and is always escaped.
 */
use Sentinel\Core\Csrf;
use Sentinel\Inventory\DeviceRules;

$isAdmin = can('integrations.link'); // unlink an inventory source
// Linking lists every organization in the RMM, so only someone who sees every client may link (1.79.1).
$mayLink = $isAdmin && \Sentinel\Core\App::auth()->clientIds() === null;
$isTech = can('scans.run'); // sync now
$chip = static function (string $sev, string $text): string {
    [$cls, $icon] = match ($sev) { 'fail' => ['danger', 'bi-x-octagon'], 'warn' => ['warning', 'bi-exclamation-triangle'], 'ok' => ['success', 'bi-check-circle'], default => ['secondary', 'bi-info-circle'] };
    return '<span class="badge text-bg-' . $cls . ' me-1 mb-1 text-wrap text-start"><i class="bi ' . $icon . ' me-1" aria-hidden="true"></i>' . e($text) . '</span>';
};
?>
<div class="card mb-3" id="devices">
    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('Internal devices')) ?></h2></div>
    <div class="card-body">
        <?php if ($inventorySources === []): ?>
        <p class="small text-body-secondary mb-0"><?= e(__('No RMM is connected yet. When one is (for example NinjaOne, under Administration → Integrations), someone who can link integrations links this client to its organization there, and its devices, installed software and missing updates appear here.')) ?></p>
        <?php endif; ?>
        <?php foreach ($inventorySources as $name => $label): $link = $inventoryLinks[$name] ?? null; ?>
        <div class="d-flex flex-wrap align-items-center gap-2 mb-2 small">
            <strong><?= e($label) ?>:</strong>
            <?php if ($link === null): ?>
                <span class="text-body-secondary"><?= e(__('not linked')) ?></span>
                <?php $otherLinked = array_diff(array_keys($clientLinks ?? []), [$name]) !== []; ?>
                <?php if ($otherLinked): ?><span class="small text-body-secondary"><?= e(__('(linked to another RMM: one at a time)')) ?></span>
                <?php elseif ($mayLink): ?><a class="btn btn-sm btn-outline-primary" href="<?= e(url('/clients/' . (int) $client['id'] . '/inventory/link', ['source' => $name])) ?>"><?= e(__('Link to an organization')) ?></a><?php endif; ?>
            <?php else: ?>
                <span><?= e(__('linked to {org}', ['org' => $link['org_name']])) ?></span>
                <span class="text-body-secondary">· <?= e($link['last_sync_at'] !== null ? __('last sync {t}', ['t' => when($link['last_sync_at'])]) : __('first sync pending')) ?></span>
                <?php if ($link['last_sync_status'] === 'error'): ?><span class="badge text-bg-danger"><i class="bi bi-x-octagon me-1" aria-hidden="true"></i><?= e(__('Sync failed')) ?></span>
                <?php elseif ($link['last_sync_status'] === 'partial'): ?><span class="badge text-bg-warning"><i class="bi bi-exclamation-triangle me-1" aria-hidden="true"></i><?= e(__('Partial data')) ?></span><?php endif; ?>
                <?php if ($isTech): ?>
                <form method="post" action="<?= e(url('/clients/' . (int) $client['id'] . '/inventory/sync')) ?>" class="d-inline"><?= Csrf::field() ?><input type="hidden" name="source" value="<?= e($name) ?>"><button type="submit" class="btn btn-sm btn-outline-primary"><i class="bi bi-arrow-repeat me-1" aria-hidden="true"></i><?= e(__('Sync now')) ?></button></form>
                <?php endif; ?>
                <?php if ($isAdmin): ?>
                <form method="post" action="<?= e(url('/clients/' . (int) $client['id'] . '/inventory/unlink')) ?>" class="d-inline" data-confirm="<?= e(__('Unlink? Its devices disappear from Sentinel and their findings are resolved.')) ?>"><?= Csrf::field() ?><input type="hidden" name="source" value="<?= e($name) ?>"><button type="submit" class="btn btn-sm btn-outline-danger"><?= e(__('Unlink')) ?></button></form>
                <?php endif; ?>
                <?php if ($link['last_sync_message'] !== ''): ?><div class="w-100 text-body-secondary"><?= e($link['last_sync_message']) ?></div><?php endif; ?>
            <?php endif; ?>
        </div>
        <?php endforeach; ?>
        <?php // Links to an RMM that is turned off or not filled in (1.52.1): shown, so they can still be removed. ?>
        <?php foreach ($clientLinks ?? [] as $offName => $offLink): if (isset($inventorySources[$offName])) { continue; } ?>
        <div class="d-flex flex-wrap align-items-center gap-2 mb-2 small">
            <strong><?= e(\Sentinel\Inventory\Sources::type($offName)?->label() ?? $offName) ?>:</strong>
            <span><?= e(__('linked to {org}', ['org' => $offLink['org_name']])) ?></span>
            <span class="text-body-secondary">· <?= e(__('this RMM is turned off under Administration → Integrations, so it is not synced')) ?></span>
            <?php if ($isAdmin): ?>
            <form method="post" action="<?= e(url('/clients/' . (int) $client['id'] . '/inventory/unlink')) ?>" class="d-inline" data-confirm="<?= e(__('Unlink? Its devices disappear from Sentinel and their findings are resolved.')) ?>"><?= Csrf::field() ?><input type="hidden" name="source" value="<?= e($offName) ?>"><button type="submit" class="btn btn-sm btn-outline-danger"><?= e(__('Unlink')) ?></button></form>
            <?php endif; ?>
        </div>
        <?php endforeach; ?>
        <?php if ($devices !== []): ?>
        <?php // 1.65: unmanaged computers (found by the agent, not in the RMM) can be listed on their own; 1.66: and those
        // marked "Not in RMM by design", which are not checked. Marking needs findings.triage.
        $show = $deviceShow ?? 'all';
        $unmanagedCount = (int) ($unmanagedCount ?? 0); // all of the client's, not only the first 500 listed
        $shownDevices = match ($show) {
            'unmanaged' => array_values(array_filter($devices, static fn (array $d): bool => ($d['unmanaged'] ?? '') !== '')),
            'exempt' => array_values(array_filter($devices, static fn (array $d): bool => ($d['rmm_exempt_at'] ?? null) !== null)),
            default => $devices,
        };
        $pick = in_array($show, ['unmanaged', 'exempt'], true) && can('findings.triage') && $shownDevices !== [];
        $tab = static fn (string $key, string $label, string $href) => '<a class="btn btn-outline-secondary' . ($show === $key ? ' active' : '') . '" href="' . e(url($href)) . '"' . ($show === $key ? ' aria-current="true"' : '') . '>' . e($label) . '</a>'; ?>
        <nav class="btn-group btn-group-sm mb-2 flex-wrap" aria-label="<?= e(__('Which devices')) ?>">
            <?= $tab('all', __('All devices'), '/clients/' . (int) $client['id'] . '/devices') ?>
            <?= $tab('unmanaged', __('Unmanaged computers ({n})', ['n' => $unmanagedCount]), '/clients/' . (int) $client['id'] . '/devices?show=unmanaged') ?>
            <?= $tab('exempt', __('Not in RMM by design ({n})', ['n' => (int) ($exemptCount ?? 0)]), '/clients/' . (int) $client['id'] . '/devices?show=exempt') ?>
        </nav>
        <?php if ($show === 'unmanaged' && $shownDevices === []): ?><p class="small text-body-secondary"><?= e(__('No unmanaged computers: every computer the agent found on the network is in your RMM (or is too new to judge: computers count after {d} days).', ['d' => \Sentinel\Inventory\DeviceRules::UNMANAGED_GRACE_DAYS])) ?></p><?php endif; ?>
        <?php if ($show === 'exempt' && $shownDevices === []): ?><p class="small text-body-secondary"><?= e(__('No computers are marked as not in the RMM by design.')) ?></p><?php endif; ?>
        <?php if ($pick): ?>
        <form method="post" action="<?= e(url('/clients/' . (int) $client['id'] . '/devices/rmm-exempt' . ($show === 'exempt' ? '/undo' : ''))) ?>" id="exempt-form"><?= Csrf::field() ?>
            <input type="hidden" name="back" value="<?= e('/clients/' . (int) $client['id'] . '/devices?show=' . $show) ?>">
            <div class="d-flex flex-wrap align-items-end gap-2 mb-2">
                <?php if ($show === 'unmanaged'): ?>
                <div class="flex-grow-1"><label class="form-label small mb-0" for="exempt-note"><?= e(__('Why can\'t the ticked computers be in the RMM?')) ?></label>
                    <input class="form-control form-control-sm" id="exempt-note" name="note" maxlength="300" required placeholder="<?= e(__('For example: lab machine with no internet access')) ?>"></div>
                <button class="btn btn-sm btn-outline-primary" type="submit"><?= e(__('Mark ticked as not in RMM by design')) ?></button>
                <?php else: ?>
                <button class="btn btn-sm btn-outline-secondary" type="submit"><?= e(__('Check ticked computers again')) ?></button>
                <?php endif; ?>
            </div>
        </form>
        <?php endif; ?>
        <div class="table-responsive">
        <div class="d-flex align-items-center gap-2 mb-2"><label class="visually-hidden" for="devices-filter"><?= e(__('Filter this list')) ?></label><input class="form-control form-control-sm sn-w-20" type="search" id="devices-filter" maxlength="100" data-filter-list="#devices-table" data-filter-count="#devices-filter-count" placeholder="<?= e(__('Filter devices by name, address or finding…')) ?>"><span class="small text-body-secondary" id="devices-filter-count" aria-live="polite"></span></div>
        <table class="table table-sm align-middle small mb-0" id="devices-table">
            <thead><tr><?php if ($pick): ?><th scope="col"><span class="visually-hidden"><?= e(__('Pick')) ?></span></th><?php endif; ?><th><?= e(__('Device')) ?></th><th class="d-none d-md-table-cell"><?= e(__('Operating system')) ?></th><th><?= e(__('Problems')) ?></th><th class="text-end d-none d-md-table-cell"><?= e(__('Vulnerabilities')) ?></th><th class="text-nowrap d-none d-lg-table-cell"><?= e(__('Last contact')) ?></th></tr></thead>
            <tbody>
            <?php foreach ($shownDevices as $d): $issues = DeviceRules::issues($d, $devicePatches[(int) $d['id']] ?? []); ?>
            <tr>
                <?php if ($pick): ?><td><input class="form-check-input" type="checkbox" name="device_ids[]" value="<?= (int) $d['id'] ?>" form="exempt-form" id="pick-<?= (int) $d['id'] ?>" aria-label="<?= e(__('Pick {d}', ['d' => $d['name'] !== '' ? $d['name'] : $d['source_id']])) ?>"></td><?php endif; ?>
                <td><a href="<?= e(url('/clients/' . (int) $client['id'] . '/devices/' . (int) $d['id'])) ?>"><?= e($d['name'] !== '' ? $d['name'] : $d['source_id']) ?></a>
                    <div class="text-body-secondary"><?= e(match ($d['device_class']) { 'server' => __('Server'), 'workstation' => __('Workstation'), default => __('Other') }) ?>
                        <?php if ($d['ip_addresses'] !== ''): ?> · <span class="font-monospace"><?= e(str_replace(',', ', ', mb_strimwidth((string) $d['ip_addresses'], 0, 60, '…'))) ?></span><?php endif; ?>
                        <?php if ($d['source'] === 'agent'): ?> · <?= e(__('found by agent')) ?><?php endif; ?>
                        <?php if (($d['unmanaged'] ?? '') !== ''): ?> · <span class="badge text-bg-warning"><i class="bi bi-question-diamond me-1" aria-hidden="true"></i><?= e(__('Unmanaged')) ?></span><?php endif; ?>
                        <?php if (($d['rmm_exempt_at'] ?? null) !== null): ?> · <span class="badge text-bg-secondary" title="<?= e((string) $d['rmm_exempt_note']) ?>"><i class="bi bi-slash-circle me-1" aria-hidden="true"></i><?= e(__('Not in RMM by design')) ?></span><?php if ($show === 'exempt'): ?><div class="small"><?= e((string) $d['rmm_exempt_note']) ?></div><?php endif; ?><?php endif; ?>
                        <?php if ((int) ($d['merged_count'] ?? 0) > 0): ?> · <span class="badge text-bg-secondary"><?= e(__('also found by agent')) ?></span><?php endif; ?></div>
                    <?php // On a phone the hidden columns' gist goes on another line. ?>
                    <span class="row-sub"><?= e(implode(' · ', array_filter([(string) ($d['os_name'] ?: '?'), (int) $d['vuln_count'] > 0 ? __('Vulnerabilities: {n}', ['n' => (int) $d['vuln_count']]) : null]))) ?></span></td>
                <td class="d-none d-md-table-cell"><?= e($d['os_name'] ?: '?') ?><?php if ($d['os_build'] !== ''): ?> <span class="text-body-secondary font-monospace"><?= e($d['os_build']) ?></span><?php endif; ?>
                    <?php if (($d['os_reason'] ?? '') !== ''): ?><div class="small text-body-secondary"><?= e($d['os_reason']) ?></div><?php endif; ?></td>
                <?php $open = (int) $d['open_fail'] + (int) $d['open_warn']; ?>
                <td><?php if ($issues === [] && $open === 0): ?><?= $chip('ok', __('No findings')) ?><?php endif; ?>
                    <?php foreach ($issues as $i): ?><?= $chip($i['severity'], $i['text']) ?><?php endforeach; ?>
                    <?php if ($open > 0): ?><a href="<?= e(url('/clients/' . (int) $client['id'] . '/devices/' . (int) $d['id'])) ?>"><?= $chip((int) $d['open_fail'] > 0 ? 'fail' : 'warn', __('{n} open finding(s)', ['n' => $open])) ?></a><?php endif; ?></td>
                <td class="text-end d-none d-md-table-cell"><?= (int) $d['vuln_count'] > 0 ? '<span class="badge text-bg-danger">' . e($d['vuln_count']) . '</span>' : '<span class="text-body-secondary">0</span>' ?></td>
                <td class="text-nowrap d-none d-lg-table-cell"><?= e(when($d['last_contact'] ?? null, null, '?')) ?></td>
            </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        </div>
        <?php if (($deviceTotal ?? 0) > count($devices)): ?><p class="small text-body-secondary mt-2 mb-0"><?= e(__('Showing the first {n} of {m} devices; the findings list covers all of them.', ['n' => count($devices), 'm' => $deviceTotal])) ?></p><?php endif; ?>
        <?php elseif ($inventorySources !== []): ?>
        <p class="small text-body-secondary mb-0"><?= e(__('No devices yet.')) ?></p>
        <?php endif; ?>
    </div>
</div>
