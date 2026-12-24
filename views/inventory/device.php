<?php
/**
 * One internal device: status, problems, open findings, installed software (catalogue matches and CVEs) and missing updates.
 * Expects: $client, $device (with software, patches), $deviceFindings, $issues, $ports (agent-found open ports, also of
 *          merged agent devices), $merged (agent devices merged into it, 1.38), $mergeCandidates (for an unmerged agent
 *          device: inventory devices it may be merged into), $currentUser.
 * All device data comes from the inventory source (untrusted) and is escaped.
 */
require __DIR__ . '/../partials/finding_badges.php';
$chip = static function (string $sev, string $text): string {
    [$cls, $icon] = match ($sev) { 'fail' => ['danger', 'bi-x-octagon'], 'warn' => ['warning', 'bi-exclamation-triangle'], default => ['secondary', 'bi-info-circle'] };
    return '<span class="badge text-bg-' . $cls . ' me-1 mb-1 text-wrap text-start"><i class="bi ' . $icon . ' me-1" aria-hidden="true"></i>' . e($text) . '</span>';
};
$matched = array_values(array_filter($device['software'], static fn (array $s): bool => $s['cpe'] !== ''));
$other = count($device['software']) - count($matched);
?>
<div class="row g-3">
    <div class="col-lg-5">
        <div class="card mb-3">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Device')) ?></h2></div>
            <div class="card-body small">
                <dl class="row mb-0">
                    <dt class="col-5"><?= e(__('Source')) ?></dt><dd class="col-7"><?= e($device['source']) ?> · <span class="font-monospace"><?= e($device['source_id']) ?></span></dd>
                    <dt class="col-5"><?= e(__('Operating system')) ?></dt><dd class="col-7"><?= e($device['os_name'] ?: '?') ?> <span class="font-monospace"><?= e($device['os_build']) ?></span></dd>
                    <dt class="col-5"><?= e(__('Addresses')) ?></dt><dd class="col-7 font-monospace"><?= e(str_replace(',', ', ', $device['ip_addresses']) ?: '-') ?></dd>
                    <dt class="col-5"><?= e(__('Antivirus / EDR')) ?></dt><dd class="col-7"><?= e(trim($device['av_product'] . ' ' . match ($device['av_state']) { 'on' => __('(on)'), 'off' => __('(off)'), 'missing' => __('none reported'), default => __('unknown') })) ?></dd>
                    <dt class="col-5"><?= e(__('Disk encryption')) ?></dt><dd class="col-7"><?= e(match ($device['encryption']) { 'on' => __('On'), 'off' => __('Off'), default => __('Unknown') }) ?></dd>
                    <dt class="col-5"><?= e(__('Last contact')) ?></dt><dd class="col-7"><?= e(when($device['last_contact'] ?? '?')) ?></dd>
                </dl>
                <?php if (($device['source'] ?? '') === 'agent' && $device['os_name'] !== ''): ?><div class="text-body-secondary mt-1"><?= e(($device['os_reason'] ?? '') !== '' ? __('Worked out from the network: {why}.', ['why' => $device['os_reason']]) : __('Operating system and type worked out from the network (Windows over SMB, or service banners).')) ?></div><?php endif; ?>
                <?php $canMerge = can('devices.merge'); ?>
                <?php foreach ($merged ?? [] as $m): ?>
                <div class="alert alert-info mt-2 mb-0 py-2"><i class="bi bi-intersect me-1" aria-hidden="true"></i><?= e(__('Also found by the on-premises agent as {name} ({ip}): shown as one device ({how}).', [
                    'name' => (string) ($m['name'] ?: $m['dns_name'] ?: '?'), 'ip' => str_replace(',', ', ', (string) $m['ip_addresses']),
                    'how' => $m['merge_state'] === 'manual' ? __('merged by hand') : __('matched by address and name')])) ?>
                    <?php if ($canMerge): ?><form method="post" action="<?= e(url('/clients/' . (int) $client['id'] . '/devices/' . (int) $m['id'] . '/merge')) ?>" class="d-inline" data-confirm="<?= e(__('Show the agent\'s device as a separate machine? It stays separate until merged again by hand.')) ?>"><?= \Sentinel\Core\Csrf::field() ?><input type="hidden" name="target" value=""><button type="submit" class="btn btn-sm btn-link p-0 ms-1"><?= e(__('Not the same machine: split')) ?></button></form><?php endif; ?></div>
                <?php endforeach; ?>
                <?php if ($canMerge && ($mergeCandidates ?? []) !== []): ?>
                <form method="post" action="<?= e(url('/clients/' . (int) $client['id'] . '/devices/' . (int) $device['id'] . '/merge')) ?>" class="d-flex flex-wrap gap-2 align-items-end mt-2"><?= \Sentinel\Core\Csrf::field() ?>
                    <div><label class="form-label mb-0" for="merge-target"><?= e(__('Same machine as an inventory device?')) ?></label>
                        <select class="form-select form-select-sm" id="merge-target" name="target" required><option value=""><?= e(__('Choose…')) ?></option>
                            <?php foreach ($mergeCandidates as $cand): ?><option value="<?= e((int) $cand['id']) ?>"><?= e($cand['name'] . ($cand['same_ip'] ? ' · ' . __('same address') : '')) ?></option><?php endforeach; ?></select></div>
                    <button type="submit" class="btn btn-sm btn-outline-primary"><?= e(__('Merge')) ?></button>
                </form>
                <?php endif; ?>
                <?php // 1.66: an agent-found computer can be marked "Not in RMM by design" (or the mark undone).
                if ($device['source'] === 'agent' && ($device['rmm_exempt_at'] !== null || ($device['unmanaged'] ?? '') !== '')): ?>
                <div class="border rounded p-2 mt-2">
                    <?php if ($device['rmm_exempt_at'] !== null): ?>
                    <p class="mb-1"><span class="badge text-bg-secondary"><i class="bi bi-slash-circle me-1" aria-hidden="true"></i><?= e(__('Not in RMM by design')) ?></span>
                        <?= e(__('Marked by {u} on {t}: {note}', ['u' => $device['rmm_exempt_by_name'] !== '' ? $device['rmm_exempt_by_name'] : __('a former user'), 't' => when($device['rmm_exempt_at']), 'note' => (string) $device['rmm_exempt_note']])) ?></p>
                    <?php if (can('findings.triage')): ?>
                    <form method="post" action="<?= e(url('/clients/' . (int) $client['id'] . '/devices/rmm-exempt/undo')) ?>" class="d-inline"><?= \Sentinel\Core\Csrf::field() ?>
                        <input type="hidden" name="device_ids[]" value="<?= (int) $device['id'] ?>"><input type="hidden" name="back" value="<?= e('/clients/' . (int) $client['id'] . '/devices/' . (int) $device['id']) ?>">
                        <button type="submit" class="btn btn-sm btn-outline-secondary"><?= e(__('Check it again')) ?></button></form>
                    <?php endif; ?>
                    <?php elseif (can('findings.triage')): ?>
                    <form method="post" action="<?= e(url('/clients/' . (int) $client['id'] . '/devices/rmm-exempt')) ?>" class="d-flex flex-wrap gap-2 align-items-end"><?= \Sentinel\Core\Csrf::field() ?>
                        <input type="hidden" name="device_ids[]" value="<?= (int) $device['id'] ?>"><input type="hidden" name="back" value="<?= e('/clients/' . (int) $client['id'] . '/devices/' . (int) $device['id']) ?>">
                        <div class="flex-grow-1"><label class="form-label mb-0" for="exempt-note"><?= e(__('Can\'t be in {rmm}? Say why:', ['rmm' => $device['unmanaged']])) ?></label>
                            <input class="form-control form-control-sm" id="exempt-note" name="note" maxlength="300" required placeholder="<?= e(__('For example: lab machine with no internet access')) ?>"></div>
                        <button type="submit" class="btn btn-sm btn-outline-primary"><?= e(__('Mark as not in RMM by design')) ?></button></form>
                    <?php endif; ?>
                </div>
                <?php endif; ?>
                <?php if ($device['removed_at'] !== null): ?><div class="alert alert-secondary mt-2 mb-0 py-2"><?= e(__('No longer reported by the source since {t}.', ['t' => when($device['removed_at'])])) ?></div><?php endif; ?>
            </div>
        </div>
        <?php $snmpInfo = json_decode((string) ($device['snmp'] ?? ''), true); if (is_array($snmpInfo)): // 1.71: what the device reported over SNMP (untrusted, escaped) ?>
        <div class="card mb-3">
            <div class="card-header"><h2 class="card-title h6 mb-0"><i class="bi bi-hdd-network me-1" aria-hidden="true"></i><?= e(__('Network device (SNMP)')) ?></h2></div>
            <div class="card-body small">
                <dl class="row mb-0">
                    <?php if (($snmpInfo['vendor'] ?? '') !== ''): ?><dt class="col-sm-4"><?= e(__('Brand')) ?></dt><dd class="col-sm-8"><?= e($snmpInfo['vendor']) ?></dd><?php endif; ?>
                    <dt class="col-sm-4"><?= e(__('Model')) ?></dt><dd class="col-sm-8"><?= e(($snmpInfo['model'] ?? '') !== '' ? $snmpInfo['model'] : __('not reported')) ?></dd>
                    <dt class="col-sm-4"><?= e(__('Firmware')) ?></dt><dd class="col-sm-8"><?= e(($snmpInfo['firmware'] ?? '') !== '' ? $snmpInfo['firmware'] : (($snmpInfo['vendor'] ?? '') === 'Meraki' ? __('managed by Meraki (not reported)') : __('not reported'))) ?></dd>
                    <?php ['fw' => $fwInfo, 'life' => $life] = $firmwareSupport ?? ['fw' => null, 'life' => null]; ?>
                    <?php if ($fwInfo !== null): ?><dt class="col-sm-4"><?= e(__('Vendor support')) ?></dt><dd class="col-sm-8">
                        <?php if ($life === null): ?><span class="text-body-secondary"><?= e($fwInfo['eol'] === '' ? __('not known for this firmware (no public end-of-life data)') : __('not known yet (end-of-life data not loaded, or this release line isn\'t listed)')) ?></span>
                        <?php elseif ($life['ended']): ?><span class="text-danger"><i class="bi bi-x-octagon me-1" aria-hidden="true"></i><?= e($life['eol_date'] !== null ? __('ended {d} ({c})', ['d' => $life['eol_date'], 'c' => $fwInfo['name'] . ' ' . $life['cycle']]) : __('ended ({c})', ['c' => $fwInfo['name'] . ' ' . $life['cycle']])) ?></span>
                        <?php else: ?><span class="text-success"><i class="bi bi-check-circle me-1" aria-hidden="true"></i><?= e($life['eol_date'] !== null ? __('supported until {d} ({c})', ['d' => $life['eol_date'], 'c' => $fwInfo['name'] . ' ' . $life['cycle']]) : __('supported ({c})', ['c' => $fwInfo['name'] . ' ' . $life['cycle']])) ?></span><?php endif; ?>
                        <?php if ($fwInfo['cpe'] === ''): ?><div class="text-body-secondary"><?= e(__('Known vulnerabilities can\'t be matched for this firmware (no reliable product ID in the vulnerability feeds).')) ?></div><?php endif; ?></dd><?php endif; ?>
                    <?php if (is_int($snmpInfo['uptime_s'] ?? null)): ?><dt class="col-sm-4"><?= e(__('Running for')) ?></dt><dd class="col-sm-8"><?= e(__('{n} days', ['n' => intdiv($snmpInfo['uptime_s'], 86400)])) ?></dd><?php endif; ?>
                    <?php if (($snmpInfo['name'] ?? '') !== ''): ?><dt class="col-sm-4"><?= e(__('Name')) ?></dt><dd class="col-sm-8"><?= e($snmpInfo['name']) ?></dd><?php endif; ?>
                    <dt class="col-sm-4"><?= e(__('Read with')) ?></dt><dd class="col-sm-8"><?= e(($snmpInfo['version'] ?? '') === '3' ? 'SNMPv3' : 'SNMPv2c') ?> · <?= e(when((string) $device['snmp_seen_at'])) ?></dd>
                    <?php if (($snmpInfo['descr'] ?? '') !== ''): ?><dt class="col-sm-4"><?= e(__('Description')) ?></dt><dd class="col-sm-8 text-break"><?= e($snmpInfo['descr']) ?></dd><?php endif; ?>
                </dl>
            </div>
        </div>
        <?php endif; ?>
        <?php if (($linuxServer ?? null) !== null): $lx = $linuxServer['target']; // 1.78: read over SSH (untrusted values, escaped) ?>
        <div class="card mb-3" id="linux">
            <div class="card-header"><h2 class="card-title h6 mb-0"><i class="bi bi-terminal me-1" aria-hidden="true"></i><?= e(__('Linux server (signed in over SSH)')) ?></h2></div>
            <div class="card-body small">
                <dl class="row mb-0">
                    <dt class="col-sm-4"><?= e(__('System')) ?></dt><dd class="col-sm-8"><?= e($lx['os_name'] !== '' ? $lx['os_name'] : __('not read yet')) ?></dd>
                    <?php if ($lx['kernel'] !== ''): ?><dt class="col-sm-4"><?= e(__('Kernel')) ?></dt><dd class="col-sm-8 font-monospace"><?= e($lx['kernel']) ?></dd><?php endif; ?>
                    <dt class="col-sm-4"><?= e(__('Packages')) ?></dt><dd class="col-sm-8"><?= e($lx['read_at'] !== null ? __('{n} installed ({m}), read {t}', ['n' => (int) $lx['package_count'], 'm' => $lx['manager'], 't' => when($lx['read_at'])]) : __('not read yet')) ?></dd>
                    <dt class="col-sm-4"><?= e(__('Last sign-in')) ?></dt><dd class="col-sm-8"><?= e(\Sentinel\Agent\SshRepository::statusLabel((string) $lx['status'])) ?><?= $lx['checked_at'] !== null ? ' · ' . e(when($lx['checked_at'])) : '' ?></dd>
                    <dt class="col-sm-4"><?= e(__('Security data')) ?></dt><dd class="col-sm-8">
                        <?php if ($linuxServer['release'] === null): ?><span class="text-body-secondary"><?= e(__('This distribution is not covered: its packages are listed but not matched to vulnerabilities.')) ?></span>
                        <?php elseif (!$linuxServer['has_data']): ?><span class="text-body-secondary"><?= e(__('{r}: not downloaded yet (at the next vulnerability data refresh).', ['r' => $linuxServer['release']['label']])) ?></span>
                        <?php else: ?><?= e(__('{r} (OSV.dev distribution data)', ['r' => $linuxServer['release']['label']])) ?><?php endif; ?></dd>
                </dl>
            </div>
            <?php if ($linuxServer['vulns'] !== []): ?>
            <div class="card-body small p-0 border-top">
                <div class="table-responsive"><table class="table table-sm mb-0"><caption class="px-3"><?= e(__('Security fixes published by the distribution but not installed')) ?></caption>
                <thead><tr><th scope="col"><?= e(__('Package: installed → fixed in')) ?></th><th scope="col"><?= e(__('CVE and rating')) ?></th></tr></thead><tbody>
                <?php foreach ($linuxServer['vulns'] as $v): ?>
                <tr><td class="font-monospace"><strong><?= e($v['package']) ?></strong><div class="text-nowrap"><?= e($v['installed']) ?> →</div><div class="text-nowrap"><?= e($v['fixed']) ?></div></td>
                    <td><span class="font-monospace text-nowrap"><?= e($v['cve']) ?></span><?php if ($v['advisory'] !== '' && $v['advisory'] !== $v['cve']): ?><div class="font-monospace text-body-secondary text-break"><?= e($v['advisory']) ?></div><?php endif; ?>
                        <div><?= e(ucfirst((string) $v['severity'])) ?><?= $v['score'] !== null ? ' ' . e((string) $v['score']) : '' ?></div></td></tr>
                <?php endforeach; ?>
                </tbody></table></div>
            </div>
            <?php endif; ?>
        </div>
        <?php endif; ?>
        <?php if (($windowsServer ?? null) !== null): $wx = $windowsServer['target']; // 1.79: read over WinRM (untrusted values, escaped) ?>
        <div class="card mb-3" id="windows">
            <div class="card-header"><h2 class="card-title h6 mb-0"><i class="bi bi-windows me-1" aria-hidden="true"></i><?= e(__('Windows server (signed in over WinRM)')) ?></h2></div>
            <div class="card-body small">
                <dl class="row mb-0">
                    <dt class="col-sm-4"><?= e(__('System')) ?></dt><dd class="col-sm-8"><?= e($wx['caption'] !== '' ? $wx['caption'] : ($wx['product'] !== '' ? $wx['product'] : __('not read yet'))) ?><?= (string) $wx['display_version'] !== '' ? ' · ' . e($wx['display_version']) : '' ?></dd>
                    <?php if ((int) $wx['build'] > 0): ?><dt class="col-sm-4"><?= e(__('Build')) ?></dt><dd class="col-sm-8 font-monospace"><?= e(\Sentinel\Vulns\MsrcFeed::buildLabel((int) $wx['build'], (int) $wx['ubr'])) ?></dd><?php endif; ?>
                    <?php if ((string) $wx['latest_build'] !== ''): ?><dt class="col-sm-4"><?= e(__('Newest security update')) ?></dt><dd class="col-sm-8"><span class="font-monospace"><?= e($wx['latest_build']) ?></span> (<?= e($wx['latest_kb']) ?><?= $wx['latest_released_at'] !== null ? ', ' . e(substr((string) $wx['latest_released_at'], 0, 7)) : '' ?>)
                        <?php if ((int) $wx['months_behind'] > 0): ?><span class="text-danger"> · <?= e(__('{n} monthly update(s) behind', ['n' => (int) $wx['months_behind']])) ?></span><?php elseif ($wx['match_state'] === 'matched'): ?><span class="text-success"> · <?= e(__('up to date')) ?></span><?php endif; ?></dd><?php endif; ?>
                    <?php if ($wx['boot_at'] !== null): ?><dt class="col-sm-4"><?= e(__('Last restart')) ?></dt><dd class="col-sm-8"><?= e(when($wx['boot_at'])) ?></dd><?php endif; ?>
                    <dt class="col-sm-4"><?= e(__('Programs and updates')) ?></dt><dd class="col-sm-8"><?= e($wx['read_at'] !== null ? __('{n} programs, {u} installed updates, read {t}', ['n' => (int) $wx['program_count'], 'u' => count($windowsServer['hotfixes']), 't' => when($wx['read_at'])]) : __('not read yet')) ?></dd>
                    <dt class="col-sm-4"><?= e(__('Last sign-in')) ?></dt><dd class="col-sm-8"><?= e(\Sentinel\Agent\WinRmRepository::statusLabel((string) $wx['status'])) ?><?= $wx['checked_at'] !== null ? ' · ' . e(when($wx['checked_at'])) : '' ?></dd>
                    <dt class="col-sm-4"><?= e(__('Security data')) ?></dt><dd class="col-sm-8">
                        <?php if ($wx['match_state'] === 'matched'): ?><?= e(__('{p} (Microsoft security updates)', ['p' => $wx['match_product']])) ?>
                        <?php elseif ($wx['match_state'] === 'unknown_product'): ?><span class="text-body-secondary"><?= e(__('This Windows version is not in Microsoft\'s current security data (out of support, or not recognized): its build is not compared.')) ?></span>
                        <?php elseif ($wx['match_state'] === 'stale'): ?><span class="text-warning-emphasis"><?= e(__('{p}: the newest Microsoft data could not be downloaded yet, so the newest missing fixes may not be listed.', ['p' => $wx['match_product']])) ?></span>
                        <?php elseif ($wx['match_state'] === 'no_build_data'): ?><span class="text-warning-emphasis"><?= e(__('{p}: Microsoft\'s current data lists no updates for this build, so it is not compared (an older or very new build line).', ['p' => $wx['match_product']])) ?></span>
                        <?php elseif ($wx['match_state'] === 'unknown_build'): ?><span class="text-warning-emphasis"><?= e(__('The server did not report its update revision, so its build is not compared.')) ?></span>
                        <?php else: ?><span class="text-body-secondary"><?= e(__('Not downloaded yet (at the next vulnerability data refresh).')) ?></span><?php endif; ?>
                        <?php if ($wx['match_state'] !== 'matched' && $windowsServer['missing'] !== []): ?><div class="text-body-secondary"><?= e(__('The fixes below were found missing earlier and the server\'s build still lacks them.')) ?></div><?php endif; ?></dd>
                </dl>
            </div>
            <?php if ($windowsServer['missing'] !== []): ?>
            <div class="card-body small p-0 border-top">
                <div class="table-responsive"><table class="table table-sm mb-0"><caption class="px-3"><?= e(__('Security fixes Microsoft published for this build but not installed')) ?></caption>
                <thead><tr><th scope="col"><?= e(__('CVE and rating')) ?></th><th scope="col"><?= e(__('Fixed by')) ?></th></tr></thead><tbody>
                <?php foreach ($windowsServer['missing'] as $m): ?>
                <tr><td><span class="font-monospace text-nowrap"><?= e($m['cve']) ?></span><?php if ((int) $m['exploited'] === 1): ?> <span class="badge text-bg-danger"><?= e(__('exploited')) ?></span><?php endif; ?>
                        <div><?= e(ucfirst((string) $m['severity'])) ?><?= $m['score'] !== null ? ' ' . e((string) $m['score']) : '' ?></div><?php if ((string) $m['title'] !== ''): ?><div class="text-body-secondary"><?= e($m['title']) ?></div><?php endif; ?></td>
                    <td class="font-monospace"><div class="text-nowrap"><?= e($m['kb']) ?></div><div class="text-nowrap text-body-secondary"><?= e($m['fixed_build']) ?></div></td></tr>
                <?php endforeach; ?>
                </tbody></table></div>
            </div>
            <?php endif; ?>
        </div>
        <?php endif; ?>
    </div>
    <div class="col-lg-7">
        <?php // 1.86: what is wrong with it first, then what is on it. ?>
        <div class="card mb-3">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Problems and findings')) ?></h2></div>
            <div class="card-body small">
                <?php if ($issues === [] && $deviceFindings === []): ?><span class="text-body-secondary"><?= e(__('No findings.')) ?></span><?php endif; ?>
                <?php // 1.86: a problem that is also a finding is listed once, as the finding (which can be worked on). ?>
                <?php $findingTitles = array_column($deviceFindings, 'title'); foreach ($issues as $i): if (in_array($i['text'], $findingTitles, true)) { continue; } ?><div><?= $chip($i['severity'], $i['text']) ?><?php if ($i['detail'] !== ''): ?><span class="text-body-secondary"><?= e($i['detail']) ?></span><?php endif; ?></div><?php endforeach; ?>
                <?php if ($deviceFindings !== []): ?><ul class="list-unstyled mt-2 mb-0"><?php foreach ($deviceFindings as $f): ?><li class="mb-1"><?= $findingSeverityBadge((string) $f['severity']) ?> <a data-peek="<?= (int) $f['id'] ?>" href="<?= e(url('/findings/' . (int) $f['id'])) ?>"><?= e($f['title']) ?></a></li><?php endforeach; ?></ul><?php endif; ?>
            </div>
        </div>
        <?php if ($ports !== []): ?>
        <div class="card mb-3">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Open services (found by the agent)')) ?></h2></div>
            <div class="card-body small p-0">
                <table class="table table-sm mb-0"><thead><tr><th><?= e(__('Port')) ?></th><th><?= e(__('Service')) ?></th><th><?= e(__('Certificate / page')) ?></th></tr></thead><tbody>
                <?php foreach ($ports as $p): $tls = json_decode((string) ($p['tls'] ?? ''), true); $web = json_decode((string) ($p['web'] ?? ''), true); ?>
                <tr><td class="font-monospace"><?= e($p['port']) ?>/tcp</td>
                    <td><?= e(trim($p['service'] . ' · ' . trim($p['product'] . ' ' . $p['version']), ' ·')) ?></td>
                    <td><?php if (is_array($tls)): ?><div><?= e(__('Certificate {cn}, until {until}', ['cn' => $tls['subject_cn'] ?: '?', 'until' => substr((string) ($tls['not_after'] ?? '?'), 0, 10)])) ?></div><?php endif; ?>
                        <?php if (is_array($web)): ?><div class="text-body-secondary"><?= e(($web['title'] ?? '') !== '' ? $web['title'] : __('(no title)')) ?> · HTTP <?= e($web['status'] ?? '?') ?></div><?php endif; ?></td></tr>
                <?php endforeach; ?>
                </tbody></table>
            </div>
        </div>
        <?php endif; ?>
        <div class="card mb-3">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Installed software')) ?></h2></div>
            <div class="card-body small p-0">
                <p class="text-body-secondary px-3 pt-3"><?= e(__('Programs in Sentinel\'s software catalog are matched to known vulnerabilities for the installed version. {n} other program(s) are listed but not matched (not in the catalog).', ['n' => $other])) ?></p>
                <div class="table-responsive sn-scroll"><table class="table table-sm mb-0"><thead><tr><th><?= e(__('Program')) ?></th><th><?= e(__('Version')) ?></th><th><?= e(__('Vulnerabilities')) ?></th></tr></thead><tbody>
                <?php foreach ($device['software'] as $s): ?>
                <tr><td><?= e($s['name']) ?><?php if ($s['publisher'] !== ''): ?><div class="text-body-secondary"><?= e($s['publisher']) ?></div><?php endif; ?></td>
                    <td class="font-monospace"><?= e($s['version']) ?></td>
                    <td><?php if ($s['cpe'] === ''): ?><span class="text-body-secondary"><?= e(__('not matched')) ?></span>
                        <?php elseif ((string) $s['cves'] === ''): ?><span class="text-body-secondary"><?= e(__('none known')) ?></span>
                        <?php else: ?><?php foreach (array_slice(explode(',', (string) $s['cves']), 0, 8) as $cve): ?><a class="badge text-bg-danger me-1" href="https://nvd.nist.gov/vuln/detail/<?= e(rawurlencode($cve)) ?>" target="_blank" rel="noopener noreferrer"><?= e($cve) ?></a><?php endforeach; ?><?php endif; ?></td></tr>
                <?php endforeach; ?>
                </tbody></table></div>
            </div>
        </div>
        <div class="card">
            <div class="card-header"><h2 class="card-title h6 mb-0"><?= e(__('Missing updates')) ?></h2></div>
            <div class="card-body small p-0">
                <?php if ($device['patches'] === []): ?><p class="text-body-secondary p-3 mb-0"><?= e(__('None reported.')) ?></p><?php else: ?>
                <table class="table table-sm mb-0"><thead><tr><th><?= e(__('Update')) ?></th><th><?= e(__('Severity')) ?></th><th><?= e(__('Status')) ?></th><th><?= e(__('Since')) ?></th></tr></thead><tbody>
                <?php foreach ($device['patches'] as $p): ?><tr><td><?= e($p['kb'] !== '' ? $p['kb'] . ' · ' : '') ?><?= e($p['name']) ?></td><td><?= e($p['severity'] ?: '-') ?></td><td><?= e($p['status'] === 'failed' ? __('Failed') : __('Pending')) ?></td><td class="text-nowrap"><?= e(($p['detected_at'] ?? '') !== '' ? substr(when((string) $p['detected_at']), 0, 10) : '?') ?></td></tr><?php endforeach; ?>
                </tbody></table><?php endif; ?>
            </div>
        </div>
    </div>
</div>
