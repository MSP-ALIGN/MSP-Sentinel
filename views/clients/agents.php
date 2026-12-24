<?php
/**
 * On-premises agents card on the client's pages: per site, the internal authorisation, agents, kill switch and recent scans.
 * Expects: $client, $agentSites (ClientController::agentSites), $currentUser, $globallyPaused.
 * Agent-reported names and versions, and the directory certificate subject the agent saw, are untrusted and escaped.
 * 1.86: per site the daily things first (agents, scan now, recent scans); each one-time setup is folded with its state.
 * The directory password is never on this page: only its sealed state (where it is) is shown.
 */
use Sentinel\Core\Csrf;

$agentRelease = \Sentinel\Core\App::agentRelease()->version(); // the signed agent release this Sentinel can hand out
$cid = (int) $client['id'];
$jobLabel = static fn (array $j): string => match ($j['status']) {
    'done' => __('done'), 'partial' => __('partial'), 'failed' => __('failed'), 'cancelled' => __('canceled'), 'expired' => __('expired (agent offline?)'),
    'sent' => __('running'), default => __('waiting for the agent'),
};
?>
<div class="card mb-3" id="agents">
    <div class="card-header"><h2 class="card-title h5 mb-0"><?= e(__('Agents at each site')) ?></h2></div>
    <div class="card-body">
        <?php $hasAgents = array_filter($agentSites, static fn (array $s): bool => $s['agents'] !== []) !== []; ?>
        <?php if (can('agents.manage') && $agentRelease !== null && $hasAgents): ?>
        <?php ob_start(); // 1.80: a page action, right of the heading, instead of floating inside the text ?>
        <form method="post" action="<?= e(url('/clients/' . $cid . '/agents-update')) ?>" data-confirm="<?= e(__('Update every agent of this client that runs an older version to {v}?', ['v' => $agentRelease])) ?>"><?= Csrf::field() ?>
            <button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-cloud-arrow-down me-1" aria-hidden="true"></i><?= e(__('Update all agents to {v}', ['v' => $agentRelease])) ?></button></form>
        <?php \Sentinel\Core\View::setActions((string) ob_get_clean()); ?>
        <?php endif; ?>
        <p class="small text-body-secondary"><?= e(__('An agent is a small Linux or Windows machine (or VM) at the client\'s site. It connects out to Sentinel, scans only the internal networks approved in a signed internal authorization, and reports devices, open services and certificates. A full scan runs weekly and a light sweep daily, inside the scan window.')) ?></p>
        <?php $anyAgent = array_filter($agentSites, static fn (array $s): bool => $s['agents'] !== []) !== []; ?>
        <details class="border rounded p-2 mb-3 small" <?= $anyAgent ? '' : 'open' ?>>
            <summary class="fw-semibold"><?= e(__('How to add an agent')) ?></summary>
            <ol class="mt-2 mb-1">
                <li><?= e(__('Record an internal authorization for the site below: who at the client approved internal scanning, the dates, and the private networks to scan.')) ?></li>
                <li><?= e(__('Prepare a mini-PC or VM at the site that stays on: Debian 13 (or Debian 12 / Ubuntu 24.04), 2 CPU cores, 2 GB memory, 20 GB disk, on the internal network (a VM needs a bridged adapter, not NAT), with outbound HTTPS to Sentinel. No inbound firewall rule is needed. Or a Windows Server 2022/2025 or Windows 11 machine.')) ?></li>
                <li><?= e(__('Click Create an enrollment code for the site (admins). The next page shows the code once, the install command for your Sentinel address with a copy button, and how to check it worked.')) ?></li>
                <li><?= e(__('Run the command on the agent host and type the code when asked. The agent shows up here within a minute, and scans inside the client\'s scan window.')) ?></li>
            </ol>
            <a href="<?= e(url('/help')) ?>#on-premises-agents-internal-scans"><?= e(__('More in Help')) ?></a>
        </details>
        <?php foreach ($agentSites as $s): $site = $s['site']; $sid = (int) $site['id']; ?>
        <div class="border rounded p-3 mb-3">
            <div class="d-flex flex-wrap align-items-center gap-2 mb-2">
                <h3 class="h6 mb-0"><i class="bi bi-building me-1" aria-hidden="true"></i><?= e($site['name']) ?></h3>
                <?php if ((int) $site['scanning_paused'] === 1): ?><span class="badge text-bg-warning"><i class="bi bi-pause-circle me-1" aria-hidden="true"></i><?= e(__('Agent scans paused')) ?></span><?php endif; ?>
                <span class="ms-auto d-flex gap-2">
                <?php if ((int) $site['scanning_paused'] === 0 && can('scanning.pause')): ?>
                    <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/pause')) ?>" data-confirm="<?= e(__('Stop agent scans at this site now?')) ?>"><?= Csrf::field() ?><button class="btn btn-sm btn-outline-danger" type="submit"><i class="bi bi-stop-circle me-1" aria-hidden="true"></i><?= e(__('Pause')) ?></button></form>
                <?php elseif ((int) $site['scanning_paused'] === 1 && can('scanning.resume')): ?>
                    <form method="post" data-confirm="<?= e(__('Resume scanning for this site? Its agent starts taking scans again.')) ?>" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/resume')) ?>"><?= Csrf::field() ?><button class="btn btn-sm btn-outline-primary" type="submit"><?= e(__('Resume')) ?></button></form>
                <?php endif; ?>
                </span>
            </div>
            <div class="small mb-2">
                <strong><?= e(__('Internal authorization:')) ?></strong>
                <?php if ($s['active'] === null): ?>
                    <span class="text-body-secondary"><?= e(__('none valid. Agents at this site do not scan.')) ?></span>
                <?php else: ?>
                    <span class="font-monospace"><?= e(implode(', ', $s['active']['ranges_list'])) ?></span>
                    <span class="text-body-secondary">· <?= e(__('approved by {name}, valid until {date}', ['name' => $s['active']['approved_by_name'], 'date' => $s['active']['valid_until']])) ?></span>
                    <i class="bi bi-patch-check text-success" aria-hidden="true"></i><span class="visually-hidden"><?= e(__('signed')) ?></span>
                    <?php if (can('authorisations.manage')): ?>
                    <details class="d-inline-block ms-2"><summary class="text-danger"><?= e(__('Revoke authorization')) ?></summary>
                        <form method="post" data-confirm="<?= e(__('Revoke this internal authorization? The site\'s agent stops scanning straight away and nothing internal is scanned until a new one is recorded.')) ?>" action="<?= e(url('/clients/' . $cid . '/internal-authorisations/' . (int) $s['active']['id'] . '/revoke')) ?>" class="d-flex gap-2 mt-1"><?= Csrf::field() ?>
                            <input class="form-control form-control-sm" name="reason" maxlength="500" placeholder="<?= e(__('Reason (required)')) ?>" required aria-label="<?= e(__('Reason')) ?>">
                            <button class="btn btn-sm btn-outline-danger" type="submit"><?= e(__('Revoke authorization')) ?></button></form></details>
                    <?php endif; ?>
                <?php endif; ?>
                <?php if (can('authorisations.manage')): ?><div class="mt-1"><a href="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/internal-authorisations/new')) ?>"><i class="bi bi-file-earmark-plus me-1" aria-hidden="true"></i><?= e(__('Record a new internal authorization')) ?></a></div><?php endif; ?>
            </div>
            <div class="table-responsive">
            <table class="table table-sm small align-middle mb-2 agents-table">
                <thead><tr><th><?= e(__('Agent')) ?></th><th><?= e(__('Version')) ?></th><th><?= e(__('Last check-in')) ?></th><th><?= e(__('Status')) ?></th><th></th></tr></thead>
                <tbody>
                <?php if ($s['agents'] === []): ?><tr><td colspan="5" class="text-body-secondary"><?= e(__('No agent enrolled yet.')) ?></td></tr><?php endif; ?>
                <?php foreach ($s['agents'] as $a): $online = $a['last_seen_at'] !== null && strtotime($a['last_seen_at'] . ' UTC') > time() - 600; ?>
                <tr>
                    <td><?= e($a['name']) ?><div class="text-body-secondary"><?= e($a['last_ip']) ?></div>
                        <?php if ($a['status'] === 'active' && (string) $a['box_public_key'] !== ''): ?><div class="text-body-secondary small"><?= e(__('Key')) ?> <span class="font-monospace"><?= e(\Sentinel\AgentClient\AgentKey::fingerprint((string) $a['box_public_key'])) ?></span></div><?php endif; ?>
                        <?php if ($a['status'] === 'active' && (string) ($a['box_key_pending'] ?? '') !== ''): $pfp = \Sentinel\AgentClient\AgentKey::fingerprint((string) $a['box_key_pending']); ?>
                        <div class="alert alert-warning small py-1 px-2 mt-1 mb-0"><?= e(__('The agent reported a NEW key {fp} ({t}). Passwords are not sealed to it until someone approves it. Approve only if the agent was reinstalled and its status command shows this fingerprint.', ['fp' => $pfp, 't' => when($a['box_key_pending_at'])])) ?>
                            <?php if (can('agents.manage')): ?><form method="post" action="<?= e(url('/clients/' . $cid . '/agents/' . (int) $a['id'] . '/approve-key')) ?>" class="mt-1" data-confirm="<?= e(__('Approve this new agent key? Compare the fingerprint with the agent\'s status output first.')) ?>"><?= Csrf::field() ?>
                                <input type="hidden" name="fingerprint" value="<?= e($pfp) ?>"><button class="btn btn-sm btn-outline-warning" type="submit"><?= e(__('Approve new key')) ?></button></form><?php endif; ?></div>
                        <?php endif; ?></td>
                    <td class="font-monospace"><?= e($a['version'] ?: '?') ?>
                        <?php $inst = (string) ($a['install_type'] ?? ''); if ($inst !== ''): ?><span class="badge text-bg-secondary font-sans-serif"><?= e($inst === 'docker' ? __('Docker') : __('LXC')) ?></span><?php endif; ?>
                        <?php if ($inst === 'docker' && $a['status'] === 'active' && $agentRelease !== null && \Sentinel\System\ReleaseManifest::newer($agentRelease, (string) $a['version'])): ?>
                        <div class="small text-body-secondary font-sans-serif"><?= e(__('Update by pulling image {v} and recreating the container.', ['v' => $agentRelease])) ?></div><?php endif; ?>
                        <?php if ($a['status'] === 'active' && preg_match('/^\d+\.\d+\.\d+$/', (string) $a['version']) === 1 && version_compare((string) $a['version'], '1.21.0', '<')): ?>
                        <div class="small text-warning font-sans-serif"><?= e(__('Upgrade this agent: before 1.21.0 it ignores the gentleness setting, Restart and Diagnostics.')) ?></div><?php endif; ?>
                        <?php if ($a['status'] === 'active' && (string) ($a['update_to'] ?? '') !== ''): ?><div class="small text-body-secondary"><?= e(__('update to {v} requested', ['v' => $a['update_to']])) ?></div><?php endif; ?>
                        <?php $ur = json_decode((string) ($a['update_result'] ?? ''), true); if ($a['status'] === 'active' && is_array($ur)): ?>
                        <div class="small <?= ($ur['ok'] ?? false) ? 'text-success' : 'text-danger' ?>"><?= e(($ur['ok'] ?? false) ? __('Updated to {v} ({t})', ['v' => $ur['version'] ?? '?', 't' => when($a['update_result_at'])]) : __('Update to {v} refused: {why}', ['v' => $ur['version'] ?? '?', 'why' => $ur['message'] ?? ''])) ?></div><?php endif; ?></td>
                    <td><?= e(when($a['last_seen_at'], null, '-')) ?></td>
                    <td><?php if ($a['status'] === 'revoked'): ?><span class="badge text-bg-secondary"><?= e(__('Revoked')) ?></span>
                        <?php elseif ($online): ?><span class="badge text-bg-success"><i class="bi bi-wifi me-1" aria-hidden="true"></i><?= e(__('Online')) ?></span>
                        <?php else: ?><span class="badge text-bg-warning"><i class="bi bi-wifi-off me-1" aria-hidden="true"></i><?= e(__('Offline')) ?></span><?php endif; ?></td>
                    <td class="text-end"><?php if (can('agents.manage') && $a['status'] === 'active'): ?>
                        <div class="d-flex flex-wrap gap-1 justify-content-end">
                        <?php if ((string) ($a['install_type'] ?? '') !== 'docker' && $agentRelease !== null && \Sentinel\System\ReleaseManifest::newer($agentRelease, (string) $a['version']) && \Sentinel\Agent\AgentRepository::canUpdateRemotely((string) $a['version']) && (string) ($a['update_to'] ?? '') !== $agentRelease): ?>
                        <form method="post" action="<?= e(url('/clients/' . $cid . '/agents/' . (int) $a['id'] . '/update')) ?>" data-confirm="<?= e(__('Update this agent to {v} at its next check-in between scans?', ['v' => $agentRelease])) ?>"><?= Csrf::field() ?><button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-cloud-arrow-down me-1" aria-hidden="true"></i><?= e(__('Update to {v}', ['v' => $agentRelease])) ?></button></form>
                        <?php endif; ?>
                        <form method="post" action="<?= e(url('/clients/' . $cid . '/agents/' . (int) $a['id'] . '/diagnostics')) ?>" data-confirm="<?= e(__('Ask this agent for a diagnostics report at its next check-in? It reports its version, settings and health, never passwords.')) ?>"><?= Csrf::field() ?><button class="btn btn-sm btn-outline-secondary" type="submit"><i class="bi bi-clipboard-pulse me-1" aria-hidden="true"></i><?= e(__('Diagnostics')) ?></button></form>
                        <form method="post" action="<?= e(url('/clients/' . $cid . '/agents/' . (int) $a['id'] . '/restart')) ?>" data-confirm="<?= e(__('Restart this agent at its next check-in? A running scan finishes first.')) ?>"><?= Csrf::field() ?><button class="btn btn-sm btn-outline-secondary" type="submit"><i class="bi bi-arrow-clockwise me-1" aria-hidden="true"></i><?= e(__('Restart')) ?></button></form>
                        <form method="post" action="<?= e(url('/clients/' . $cid . '/agents/' . (int) $a['id'] . '/revoke')) ?>" data-confirm="<?= e(__('Revoke this agent? Its token stops working immediately.')) ?>"><?= Csrf::field() ?><button class="btn btn-sm btn-outline-danger" type="submit"><?= e(__('Revoke agent')) ?></button></form>
                        </div>
                        <?php if ((int) ($a['restart_requested'] ?? 0) === 1): ?><div class="small text-body-secondary"><?= e(__('restart requested')) ?></div><?php endif; ?>
                        <?php if ((int) ($a['diagnostics_requested'] ?? 0) === 1): ?><div class="small text-body-secondary"><?= e(__('diagnostics requested')) ?></div><?php endif; ?>
                    <?php endif; ?></td>
                </tr>
                <?php $diag = json_decode((string) ($a['diagnostics'] ?? ''), true); if (is_array($diag) && $a['status'] === 'active'): ?>
                <tr><td colspan="5" class="small">
                    <details><summary><?= e(__('Diagnostics reported by the agent, {t}', ['t' => when($a['diagnostics_at'])])) ?></summary>
                    <?php $reportedFp = (string) ($diag['key_fingerprint'] ?? ''); $knownFp = (string) $a['box_public_key'] !== '' ? \Sentinel\AgentClient\AgentKey::fingerprint((string) $a['box_public_key']) : ''; ?>
                    <?php if ($reportedFp !== '' && $knownFp !== '' && $reportedFp !== $knownFp): ?><div class="alert alert-warning py-1 px-2 my-1"><?= e(__('The key this report names is not the pinned key ({fp}). Compare on the agent host itself (status command) before approving any key.', ['fp' => $knownFp])) ?></div><?php endif; ?>
                    <dl class="row mb-0 mt-1">
                        <?php foreach ([__('Agent version') => $diag['version'] ?? '', __('PHP') => $diag['php'] ?? '', __('System') => $diag['os'] ?? '', __('nmap') => $diag['nmap'] ?? '',
                                        __('Free disk') => isset($diag['disk_free_mb']) ? $diag['disk_free_mb'] . ' MB' : '', __('Free memory') => isset($diag['memory_mb']) ? $diag['memory_mb'] . ' MB' : '',
                                        __('Load') => (string) ($diag['load'] ?? ''), __('Up for') => isset($diag['uptime_seconds']) ? __('{d} day(s)', ['d' => intdiv((int) $diag['uptime_seconds'], 86400)]) : '',
                                        __('Results waiting to upload') => (string) ($diag['pending_results'] ?? ''),
                                        __('Clock difference') => isset($diag['clock_skew_seconds']) ? $diag['clock_skew_seconds'] . ' s' . (abs((int) $diag['clock_skew_seconds']) > 120 ? ' — ' . __('fix the appliance\'s clock (NTP): jobs carry expiry times') : '') : '',
                                        __('Agent key') => $diag['key_fingerprint'] ?? '', __('Directory password held') => ($diag['holds_directory'] ?? false) ? __('yes (sealed)') : __('no'),
                                        __('Name listening') => $diag['name_listening'] ?? ''] as $label => $value): ?>
                        <?php if ((string) $value !== ''): ?><dt class="col-sm-4"><?= e($label) ?></dt><dd class="col-sm-8"><?= e((string) $value) ?></dd><?php endif; ?>
                        <?php endforeach; ?>
                    </dl></details></td></tr>
                <?php endif; ?>
                <?php endforeach; ?>
                </tbody>
            </table>
            </div>
            <?php if (can('agents.manage') && $s['agents'] !== []): ?>
                <form method="post" data-confirm="<?= e(__('Start an internal scan of this site now? Its agent scans the authorized ranges at the site\'s pace.')) ?>" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/scan')) ?>" class="d-flex gap-2"><?= Csrf::field() ?>
                    <input class="form-control form-control-sm" name="reason" maxlength="300" placeholder="<?= e(__('Reason for a scan now')) ?>" aria-label="<?= e(__('Reason for a scan now')) ?>">
                    <button class="btn btn-sm btn-primary" type="submit"><i class="bi bi-radar me-1" aria-hidden="true"></i><?= e(__('Scan now')) ?></button></form>
            <?php endif; ?>
            <?php if ($s['jobs'] !== []): ?>
            <ul class="list-unstyled small mb-0">
                <?php foreach ($s['jobs'] as $j): $sum = json_decode((string) ($j['summary'] ?? ''), true) ?: []; ?>
                <li>#<?= e($j['id']) ?> · <?= e($j['kind'] === 'full' ? __('full scan') : __('light sweep')) ?> · <?= e($jobLabel($j)) ?> · <?= e(when($j['created_at'])) ?>
                    <?php if (isset($sum['hosts'])): ?>· <?= e(__('{n} device(s), {m} new', ['n' => $sum['hosts'], 'm' => $sum['new_devices'] ?? 0])) ?><?php endif; ?>
                    <?php foreach ((array) ($sum['messages'] ?? []) as $msg): ?><div class="text-body-secondary ps-3"><?= e((string) $msg) ?></div><?php endforeach; ?></li>
                <?php endforeach; ?>
            </ul>
            <?php endif; ?>
            <?php if (can('agents.manage')): ?>
            <details class="setup-block"<?= $s['agents'] === [] ? ' open' : '' ?>><summary><i class="bi bi-sliders" aria-hidden="true"></i><?= e(__('Agent settings and enrollment')) ?></summary>
            <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/agent-settings')) ?>" class="d-flex flex-wrap align-items-end gap-2 mb-2 small"><?= Csrf::field() ?>
                <div><label class="form-label mb-0" for="timing-<?= $sid ?>"><?= e(__('Scan gentleness')) ?></label>
                    <select class="form-select form-select-sm" id="timing-<?= $sid ?>" name="timing">
                        <?php foreach (['very_gentle' => __('Very gentle (one probe at a time, at most 10 a second; slowest)'), 'gentle' => __('Gentle (nmap polite timing -T2; default)'), 'normal' => __('Faster (nmap normal timing -T3, parallel, up to 200 a second; much more traffic)')] as $v => $l): ?>
                        <option value="<?= e($v) ?>" <?= ($site['agent_timing'] ?? 'gentle') === $v ? 'selected' : '' ?>><?= e($l) ?></option>
                        <?php endforeach; ?></select></div>
                <div><label class="form-label mb-0" for="poll-<?= $sid ?>"><?= e(__('Check-in every')) ?></label>
                    <select class="form-select form-select-sm" id="poll-<?= $sid ?>" name="poll_seconds">
                        <?php foreach (\Sentinel\Controllers\AgentController::POLL_CHOICES as $sec): ?>
                        <option value="<?= $sec ?>" <?= (int) ($site['agent_poll_seconds'] ?? 60) === $sec ? 'selected' : '' ?>><?= e($sec < 60 ? __('{n} seconds', ['n' => $sec]) : __('{n} minute(s)', ['n' => intdiv($sec, 60)])) ?></option>
                        <?php endforeach; ?></select></div>
                <button class="btn btn-sm btn-outline-primary" type="submit"><?= e(__('Save agent settings')) ?></button>
            </form>
            <div class="d-flex flex-wrap gap-2 mb-2">
                <?php if ($s['active'] === null): ?>
                <span class="small text-body-secondary align-self-center"><?= e(__('Record an internal authorization for this site first; then you can create an enrollment code.')) ?></span>
                <?php else: ?>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/enrol')) ?>"><?= Csrf::field() ?><button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-key me-1" aria-hidden="true"></i><?= e(__('Create an enrollment code')) ?></button></form>
                <?php endif; ?>
            </div>
            </details>
            <?php endif; ?>
            <?php // Active Directory checks: settings, where the password is (never the password: Sentinel doesn't have it), the DC certificate.
            $dir = $s['directory'];
            $siteAgent = null;
            foreach ($s['agents'] as $a) { if ($a['status'] === 'active') { $siteAgent = $a; break; } }
            $fp = static fn (string $h): string => implode(':', str_split(strtoupper($h), 2));
            ?>
            <details class="setup-block" id="directory-<?= $sid ?>"<?= $dir !== null && (($dir['cert_seen'] !== '' && $dir['cert_seen'] !== $dir['cert_trusted']) || $dir['last_error'] !== '' || $dir['cred_state'] === 'failed') ? ' open' : '' ?>>
                <summary><i class="bi bi-diagram-3" aria-hidden="true"></i><?= e(__('Active Directory checks')) ?> <span class="setup-state"><?= e($dir === null ? __('not set up') : ($dir['cert_seen'] !== '' && $dir['cert_seen'] !== $dir['cert_trusted'] ? __('needs you: certificate to trust') : ($dir['last_error'] !== '' || $dir['cred_state'] === 'failed' ? __('has a problem') : $dir['domain']))) ?></span></summary>
                <p class="small text-body-secondary mb-2"><?= e(__('With a read-only domain account, the agent reads the directory during each full scan for what attackers look for first: accounts that can be cracked offline, too many or stale admins, unconstrained delegation, an old krbtgt password, missing LAPS and LDAP signing. Nothing is changed in the directory.')) ?></p>
                <?php if ($dir !== null): ?>
                <ul class="list-unstyled small mb-2">
                    <li><strong><?= e(__('Domain:')) ?></strong> <?= e($dir['domain']) ?> · <?= e(__('domain controller')) ?> <span class="font-monospace"><?= e($dir['dc_ip']) ?></span> · <?= e(__('account')) ?> <span class="font-monospace"><?= e($dir['username']) ?></span></li>
                    <li><strong><?= e(__('Password:')) ?></strong>
                        <?php if ($dir['cred_state'] === 'held'): ?><span class="text-success"><i class="bi bi-shield-lock me-1" aria-hidden="true"></i><?= e(__('held by the agent (sealed), confirmed {t}', ['t' => when($dir['cred_confirmed_at'])])) ?></span>
                        <?php elseif ($dir['cred_state'] === 'waiting'): ?><span class="text-warning"><?= e(__('sealed and waiting for the agent to collect it (set {t})', ['t' => when($dir['cred_set_at'])])) ?></span>
                        <?php elseif ($dir['cred_state'] === 'failed'): ?><span class="text-danger"><?= e(__('not with the agent: {why}', ['why' => $dir['cred_error']])) ?></span>
                        <?php else: ?><span class="text-body-secondary"><?= e(__('not set')) ?></span><?php endif; ?>
                        <span class="text-body-secondary">· <?= e(__('Sentinel never has the password: only the agent can open it.')) ?></span></li>
                    <li><strong><?= e(__('Domain controller certificate:')) ?></strong>
                        <?php if ($dir['cert_seen'] !== '' && $dir['cert_seen'] !== $dir['cert_trusted']): ?>
                            <span class="text-warning"><?= e($dir['cert_trusted'] === '' ? __('waiting for you to trust it') : __('CHANGED since you trusted it: the agent will not sign in until you trust the new one')) ?></span>
                            <div class="font-monospace text-break ps-3"><?= e($dir['cert_seen_subject']) ?><br>SHA-256 <?= e($fp($dir['cert_seen'])) ?></div>
                            <?php if (can('directory.manage')): ?>
                            <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/directory/trust')) ?>" class="ps-3 mt-1" data-confirm="<?= e(__('Trust this certificate? Check that the fingerprint matches the domain controller\'s certificate first.')) ?>"><?= Csrf::field() ?>
                                <input type="hidden" name="fingerprint" value="<?= e($dir['cert_seen']) ?>">
                                <button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-patch-check me-1" aria-hidden="true"></i><?= e(__('Trust this certificate')) ?></button></form>
                            <?php endif; ?>
                        <?php elseif ($dir['cert_trusted'] !== ''): ?><span class="text-success"><?= e(__('trusted')) ?></span> <span class="font-monospace text-body-secondary small"><?= e(substr($fp($dir['cert_trusted']), 0, 23)) ?>…</span>
                        <?php else: ?><span class="text-body-secondary"><?= e(__('not seen yet: the agent fetches it at its next full scan (it does not sign in before you trust it).')) ?></span><?php endif; ?></li>
                    <li><strong><?= e(__('Last directory read:')) ?></strong>
                        <?= e($dir['checked_at'] !== null ? __('{t}', ['t' => when($dir['checked_at'])]) : __('not yet')) ?>
                        <?php if ($dir['last_error'] !== ''): ?><div class="text-danger ps-3"><?= e($dir['last_error']) ?> <?= e($dir['last_attempt_at'] !== null ? '(' . when($dir['last_attempt_at']) . ')' : '') ?></div><?php endif; ?></li>
                </ul>
                <?php endif; ?>
                <?php if (can('directory.manage')): ?>
                <details><summary class="small"><?= e($dir === null ? __('Set up Active Directory checks') : __('Change settings or replace the password')) ?></summary>
                <?php if ($siteAgent === null): ?>
                    <p class="small text-body-secondary mt-2"><?= e(__('Enroll an agent for this site first: the password is sealed for that agent.')) ?></p>
                <?php elseif ((string) ($siteAgent['box_key_pending'] ?? '') !== ''): ?>
                    <p class="small text-warning mt-2"><?= e(__('The agent reported a new key. Approve it (above) before setting a password: nothing is sealed to an unapproved key.')) ?></p>
                <?php else: $nonce = bin2hex(random_bytes(16)); ?>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/directory')) ?>" class="row g-2 mt-1 small" autocomplete="off"
                      data-agent-seal data-agent-key="<?= e((string) $siteAgent['box_public_key']) ?>"
                      data-aad-prefix="<?= e(\Sentinel\AgentClient\AgentKey::directoryAad((int) $siteAgent['id'], $nonce, '')) ?>"
                      data-insecure-text="<?= e(__('Passwords can only be sealed on an HTTPS page. Open Sentinel through its https:// address to set or replace the password.')) ?>"
                      data-missing-text="<?= e(__('Enter the account name too.')) ?>"
                      data-failed-text="<?= e(__('The password could not be sealed in your browser. Nothing was sent.')) ?>"
                      data-nokey-text="<?= e(__('This agent is too old to receive passwords: upgrade it first.')) ?>"><?= Csrf::field() ?>
                    <input type="hidden" name="sealed" value=""><input type="hidden" name="nonce" value="<?= e($nonce) ?>"><input type="hidden" name="agent_id" value="<?= (int) $siteAgent['id'] ?>">
                    <input type="hidden" name="seal_js" value="0">
                    <div class="col-md-4"><label class="form-label" for="dir-domain-<?= $sid ?>"><?= e(__('Domain')) ?></label>
                        <input class="form-control form-control-sm" id="dir-domain-<?= $sid ?>" name="domain" maxlength="253" required placeholder="corp.example" value="<?= e($dir['domain'] ?? '') ?>"></div>
                    <div class="col-md-3"><label class="form-label" for="dir-dc-<?= $sid ?>"><?= e(__('Domain controller IP')) ?></label>
                        <input class="form-control form-control-sm font-monospace" id="dir-dc-<?= $sid ?>" name="dc_ip" maxlength="45" required placeholder="10.0.0.10" value="<?= e($dir['dc_ip'] ?? '') ?>"></div>
                    <div class="col-md-5"><label class="form-label" for="dir-user-<?= $sid ?>"><?= e(__('Read-only account')) ?></label>
                        <input class="form-control form-control-sm font-monospace" id="dir-user-<?= $sid ?>" name="username" maxlength="256" required placeholder="svc-sentinel@corp.example" value="<?= e($dir['username'] ?? '') ?>"></div>
                    <div class="col-md-7"><label class="form-label" for="dir-pass-<?= $sid ?>"><?= e($dir !== null && $dir['cred_state'] !== 'none' ? __('New password (leave empty to keep the current one)') : __('Password')) ?></label>
                        <input class="form-control form-control-sm" id="dir-pass-<?= $sid ?>" type="password" data-seal-password autocomplete="new-password">
                        <div class="form-text"><?= e(__('Sealed in your browser for this site\'s agent before it is sent. Sentinel only relays it and cannot read it; the agent keeps it sealed on the appliance.')) ?>
                            <?php if ((string) $siteAgent['box_public_key'] !== ''): ?><?= e(__('Agent key {fp}: it should match the agent\'s status output.', ['fp' => \Sentinel\AgentClient\AgentKey::fingerprint((string) $siteAgent['box_public_key'])])) ?><?php endif; ?></div></div>
                    <div class="col-md-5 d-flex align-items-end gap-2">
                        <button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-lock me-1" aria-hidden="true"></i><?= e(__('Save directory check')) ?></button></div>
                    <div class="col-12"><div class="alert alert-warning py-1 px-2 mb-0 d-none" data-seal-note role="status"></div></div>
                </form>
                <?php endif; ?>
                <?php if ($dir !== null): ?>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/directory/remove')) ?>" class="mt-2" data-confirm="<?= e(__('Turn off Active Directory checks for this site? The agent deletes the password.')) ?>"><?= Csrf::field() ?>
                    <button class="btn btn-sm btn-outline-danger" type="submit"><?= e(__('Turn off')) ?></button></form>
                <?php endif; ?>
                </details>
                <?php endif; ?>
            </details>
            <?php // 1.71: network devices over SNMP (settings and where the credentials are; never the secrets).
            $snmp = $s['snmp']; ?>
            <details class="setup-block" id="snmp-<?= $sid ?>"<?= ($snmp['cred_state'] ?? '') === 'failed' ? ' open' : '' ?>>
                <summary><i class="bi bi-hdd-network" aria-hidden="true"></i><?= e(__('Network devices (SNMP)')) ?> <span class="setup-state"><?= e($snmp === null ? __('not set up') : ($snmp['cred_state'] === 'failed' ? __('has a problem') : __('on'))) ?></span></summary>
                <p class="small text-body-secondary mb-2"><?= e(__('With read-only SNMP credentials, the agent reads each device\'s model, firmware and uptime during full scans (one read-only request per device), so firewalls, switches and access points show up with their firmware, and Sentinel flags SNMPv2c in use and devices not restarted for over a year. Nothing is changed on any device.')) ?></p>
                <?php if ($snmp !== null): ?>
                <ul class="list-unstyled small mb-2">
                    <li><strong><?= e(__('Version:')) ?></strong> <?= e($snmp['version'] === '3' ? 'SNMPv3 · ' . __('user') . ' ' . $snmp['username'] . ' · ' . (\Sentinel\Agent\SnmpRepository::AUTH[$snmp['auth']] ?? $snmp['auth']) . ' / ' . (\Sentinel\Agent\SnmpRepository::PRIV[$snmp['priv']] ?? $snmp['priv']) : 'SNMPv2c') ?></li>
                    <li><strong><?= e(__('Devices:')) ?></strong> <span class="font-monospace"><?= e(implode(', ', \Sentinel\Agent\SnmpRepository::targets($snmp))) ?></span></li>
                    <li><strong><?= e(__('Credentials:')) ?></strong>
                        <?php if ($snmp['cred_state'] === 'held'): ?><span class="text-success"><i class="bi bi-shield-lock me-1" aria-hidden="true"></i><?= e(__('held by the agent (sealed), confirmed {t}', ['t' => when($snmp['cred_confirmed_at'])])) ?></span>
                        <?php elseif ($snmp['cred_state'] === 'waiting'): ?><span class="text-warning"><?= e(__('sealed and waiting for the agent to collect them (set {t})', ['t' => when($snmp['cred_set_at'])])) ?></span>
                        <?php elseif ($snmp['cred_state'] === 'failed'): ?><span class="text-danger"><?= e(__('not with the agent: {why}', ['why' => $snmp['cred_error']])) ?></span>
                        <?php else: ?><span class="text-body-secondary"><?= e(__('not set')) ?></span><?php endif; ?></li>
                    <li><strong><?= e(__('Last read:')) ?></strong> <?= e($snmp['last_read_at'] !== null ? when($snmp['last_read_at']) . ': ' . $snmp['last_result'] : __('not yet (at the next full scan)')) ?></li>
                </ul>
                <?php endif; ?>
                <?php if (can('directory.manage')): ?>
                <details><summary class="small"><?= e($snmp === null ? __('Set up SNMP reads') : __('Change settings or replace the credentials')) ?></summary>
                <?php if ($siteAgent === null): ?>
                    <p class="small text-body-secondary mt-2"><?= e(__('Enroll an agent for this site first: the credentials are sealed for that agent.')) ?></p>
                <?php elseif ((string) ($siteAgent['box_key_pending'] ?? '') !== ''): ?>
                    <p class="small text-warning mt-2"><?= e(__('The agent reported a new key. Approve it (above) before setting credentials.')) ?></p>
                <?php else: $snonce = bin2hex(random_bytes(16)); ?>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/snmp')) ?>" class="row g-2 mt-1 small" autocomplete="off"
                      data-agent-seal data-seal-json data-agent-key="<?= e((string) $siteAgent['box_public_key']) ?>"
                      data-aad-prefix="<?= e(\Sentinel\AgentClient\AgentKey::snmpAad((int) $siteAgent['id'], $snonce, '')) ?>"
                      data-insecure-text="<?= e(__('Credentials can only be sealed on an HTTPS page. Open Sentinel through its https:// address to set them.')) ?>"
                      data-missing-text="<?= e(__('Enter the user name and the passwords (the privacy password too when privacy is AES).')) ?>"
                      data-failed-text="<?= e(__('The credentials could not be sealed in your browser. Nothing was sent.')) ?>"
                      data-nokey-text="<?= e(__('This agent is too old to receive credentials: upgrade it first.')) ?>"><?= Csrf::field() ?>
                    <input type="hidden" name="sealed" value=""><input type="hidden" name="nonce" value="<?= e($snonce) ?>"><input type="hidden" name="agent_id" value="<?= (int) $siteAgent['id'] ?>">
                    <input type="hidden" name="seal_js" value="0"><input type="hidden" name="bind_name" value="">
                    <div class="col-md-3"><label class="form-label" for="snmp-version-<?= $sid ?>"><?= e(__('Version')) ?></label>
                        <select class="form-select form-select-sm" id="snmp-version-<?= $sid ?>" name="version">
                            <option value="3"<?= ($snmp['version'] ?? '3') === '3' ? ' selected' : '' ?>><?= e(__('SNMPv3 (recommended)')) ?></option>
                            <option value="2c"<?= ($snmp['version'] ?? '') === '2c' ? ' selected' : '' ?>>SNMPv2c</option>
                        </select></div>
                    <div class="col-md-3"><label class="form-label" for="snmp-user-<?= $sid ?>"><?= e(__('SNMPv3 user name')) ?></label>
                        <input class="form-control form-control-sm font-monospace" id="snmp-user-<?= $sid ?>" name="username" maxlength="32" value="<?= e($snmp['username'] ?? '') ?>"></div>
                    <div class="col-md-3"><label class="form-label" for="snmp-auth-<?= $sid ?>"><?= e(__('Authentication')) ?></label>
                        <select class="form-select form-select-sm" id="snmp-auth-<?= $sid ?>" name="auth">
                            <?php foreach (\Sentinel\Agent\SnmpRepository::AUTH as $k => $label): ?><option value="<?= e($k) ?>"<?= ($snmp['auth'] ?? 'SHA') === $k ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                        </select></div>
                    <div class="col-md-3"><label class="form-label" for="snmp-priv-<?= $sid ?>"><?= e(__('Privacy (encryption)')) ?></label>
                        <select class="form-select form-select-sm" id="snmp-priv-<?= $sid ?>" name="priv">
                            <?php foreach (\Sentinel\Agent\SnmpRepository::PRIV as $k => $label): ?><option value="<?= e($k) ?>"<?= ($snmp['priv'] ?? 'AES') === $k ? ' selected' : '' ?>><?= e($label) ?></option><?php endforeach; ?>
                        </select></div>
                    <div class="col-12"><label class="form-label" for="snmp-targets-<?= $sid ?>"><?= e(__('Network device addresses (one address or range per line)')) ?></label>
                        <textarea class="form-control form-control-sm font-monospace" id="snmp-targets-<?= $sid ?>" name="targets" rows="3" required placeholder="10.0.0.1&#10;10.0.0.240/28"><?= e(implode("\n", \Sentinel\Agent\SnmpRepository::targets($snmp))) ?></textarea>
                        <div class="form-text"><?= e(__('Your firewalls, switches and access points, inside the site\'s internal authorization. The credentials are only ever sent to these addresses, never to other computers on the network.')) ?></div></div>
                    <div class="col-md-4"><label class="form-label" for="snmp-authpass-<?= $sid ?>"><?= e(__('Authentication password')) ?></label>
                        <input class="form-control form-control-sm" id="snmp-authpass-<?= $sid ?>" type="password" data-seal-part="auth_pass" autocomplete="new-password"></div>
                    <div class="col-md-4"><label class="form-label" for="snmp-privpass-<?= $sid ?>"><?= e(__('Privacy password')) ?></label>
                        <input class="form-control form-control-sm" id="snmp-privpass-<?= $sid ?>" type="password" data-seal-part="priv_pass" autocomplete="new-password"></div>
                    <div class="col-md-4"><label class="form-label" for="snmp-community-<?= $sid ?>"><?= e(__('SNMPv2c community (v2c only)')) ?></label>
                        <input class="form-control form-control-sm" id="snmp-community-<?= $sid ?>" type="password" data-seal-part="community" autocomplete="new-password"></div>
                    <div class="col-12 form-text"><?= e(__('Use a read-only SNMP account on your devices. The passwords are sealed in your browser for this site\'s agent; Sentinel only relays them and cannot read them. Leave them empty to keep the current ones.')) ?></div>
                    <div class="col-12"><button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-lock me-1" aria-hidden="true"></i><?= e(__('Save SNMP settings')) ?></button></div>
                    <div class="col-12"><div class="alert alert-warning py-1 px-2 mb-0 d-none" data-seal-note role="status"></div></div>
                </form>
                <?php endif; ?>
                <?php if ($snmp !== null): ?>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/snmp/remove')) ?>" class="mt-2" data-confirm="<?= e(__('Turn off SNMP reads for this site? The agent deletes the credentials, and what the devices reported is cleared.')) ?>"><?= Csrf::field() ?>
                    <button class="btn btn-sm btn-outline-danger" type="submit"><?= e(__('Turn off')) ?></button></form>
                <?php endif; ?>
                </details>
                <?php endif; ?>
            </details>
            <?php // 1.78: Linux servers the agent signs in to over SSH (listed addresses, pinned host keys, the optional sealed password).
            $sshPw = $s['ssh'];
            $sshTargets = $s['ssh_targets'];
            $sshKey = (string) ($siteAgent['ssh_public_key'] ?? '');
            ?>
            <details class="setup-block" id="ssh-<?= $sid ?>"<?= ($sshPw['cred_state'] ?? '') === 'failed' || array_filter($sshTargets, static fn (array $t): bool => !in_array((string) $t['status'], ['ok', 'new'], true)) !== [] ? ' open' : '' ?>>
                <summary><i class="bi bi-terminal" aria-hidden="true"></i><?= e(__('Linux servers (signed in over SSH)')) ?> <span class="setup-state"><?= e(($sshPw['cred_state'] ?? '') === 'failed' ? __('has a problem') : ($sshTargets === [] ? __('not set up') : __('{n} server(s)', ['n' => count($sshTargets)]))) ?></span></summary>
                <p class="small text-body-secondary mb-2"><?= e(__('The agent signs in to the servers you list, runs one fixed read-only command (the OS release and the installed packages) and matches the packages against the distribution\'s security data. Nothing is changed on the servers, and the package lists never leave Sentinel.')) ?></p>
                <?php if ($sshTargets !== []): ?>
                <div class="table-responsive"><table class="table table-sm small align-middle mb-2">
                    <thead><tr><th scope="col"><?= e(__('Server')) ?></th><th scope="col"><?= e(__('Sign-in')) ?></th><th scope="col"><?= e(__('Status')) ?></th><th scope="col"><?= e(__('System')) ?></th><?php if (can('directory.manage')): ?><th scope="col"><span class="visually-hidden"><?= e(__('Actions')) ?></span></th><?php endif; ?></tr></thead>
                    <tbody>
                    <?php foreach ($sshTargets as $t): $tid = (int) $t['id']; $pfp = ''; ?>
                    <tr>
                        <td class="font-monospace"><?= e($t['ip']) ?><?= (int) $t['port'] !== 22 ? ':' . (int) $t['port'] : '' ?></td>
                        <td><span class="font-monospace"><?= e($t['username']) ?></span> · <?= e($t['auth'] === 'password' ? __('password') : __('agent key')) ?></td>
                        <td class="<?= e(match ((string) $t['status']) { 'ok' => 'text-success', 'new' => 'text-body-secondary', 'host_key_changed', 'auth_failed' => 'text-danger', default => 'text-warning' }) ?>">
                            <?= e(\Sentinel\Agent\SshRepository::statusLabel((string) $t['status'])) ?><?php if ((string) $t['error'] !== '' && $t['status'] !== 'ok'): ?> <span class="text-body-secondary">(<?= e($t['error']) ?>)</span><?php endif; ?>
                            <?php if ($t['checked_at'] !== null): ?><div class="text-body-secondary"><?= e(__('checked {t}', ['t' => when($t['checked_at'])])) ?></div><?php endif; ?>
                            <?php if ((string) $t['pending_key'] !== ''): $pfp = \Sentinel\Agent\SshRepository::fingerprint((string) $t['pending_key']); ?>
                            <div class="mt-1 text-body"><?= e(__('Pinned:')) ?> <span class="font-monospace text-break"><?= e(\Sentinel\Agent\SshRepository::fingerprint((string) $t['host_key'])) ?></span></div>
                            <div class="text-body"><?= e(__('Presented now:')) ?> <span class="font-monospace text-break"><?= e($pfp !== '' ? $pfp : __('could not be read')) ?></span></div>
                            <?php elseif ((string) $t['host_key'] !== ''): ?>
                            <div class="text-body-secondary"><?= e(__('Host key pinned {t}:', ['t' => when($t['key_pinned_at'])])) ?> <span class="font-monospace text-break"><?= e(\Sentinel\Agent\SshRepository::fingerprint((string) $t['host_key'])) ?></span></div>
                            <?php endif; ?></td>
                        <td><?= e($t['os_name'] !== '' ? $t['os_name'] : '—') ?><?php if ((int) $t['package_count'] > 0): ?><div class="text-body-secondary"><?= e(__('{n} packages, read {t}', ['n' => (int) $t['package_count'], 't' => when($t['read_at'])])) ?></div><?php endif; ?></td>
                        <?php if (can('directory.manage')): ?>
                        <td class="text-end text-nowrap">
                            <?php if ((string) $t['pending_key'] !== '' && $pfp !== ''): ?>
                            <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/ssh/targets/' . $tid . '/accept-key')) ?>" class="d-inline" data-confirm="<?= e(__('Pin the new host key? Compare the fingerprint with the server first (ssh-keygen -lf on its host key files). A key you did not expect can mean someone is in the middle.')) ?>"><?= Csrf::field() ?>
                                <input type="hidden" name="fingerprint" value="<?= e($pfp) ?>">
                                <button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-patch-check me-1" aria-hidden="true"></i><?= e(__('Accept new key')) ?></button></form>
                            <?php endif; ?>
                            <?php if ((string) $t['pending_key'] !== '' || (string) $t['host_key'] !== ''): ?>
                            <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/ssh/targets/' . $tid . '/reset-key')) ?>" class="d-inline" data-confirm="<?= e(__('Forget the pinned key? The agent pins whatever key the server presents at the next full scan.')) ?>"><?= Csrf::field() ?>
                                <button class="btn btn-sm btn-outline-danger" type="submit"><?= e(__('Forget pinned key')) ?></button></form>
                            <?php endif; ?>
                            <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/ssh/targets/' . $tid . '/remove')) ?>" class="d-inline" data-confirm="<?= e(__('Stop signing in to this server? Its package list and findings are removed.')) ?>"><?= Csrf::field() ?>
                                <button class="btn btn-sm btn-outline-danger" type="submit" aria-label="<?= e(__('Remove {ip}', ['ip' => $t['ip']])) ?>"><i class="bi bi-x-lg" aria-hidden="true"></i></button></form>
                        </td>
                        <?php endif; ?>
                    </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table></div>
                <?php endif; ?>
                <?php if (can('directory.manage')): ?>
                <details><summary class="small"><?= e($sshTargets === [] ? __('Set up Linux server reads') : __('Add a server, the agent key, or the SSH password')) ?></summary>
                <?php if ($siteAgent === null): ?>
                    <p class="small text-body-secondary mt-2"><?= e(__('Enroll an agent for this site first: it signs in with its own key.')) ?></p>
                <?php else: ?>
                <div class="small mt-2">
                    <p class="mb-1"><strong><?= e(__('1. Allow the agent\'s key on each server')) ?></strong> — <?= e(__('add this line to the authorized_keys file of a dedicated, unprivileged account (for example /home/sentinel/.ssh/authorized_keys). It lets the key run only the read-only command, with no terminal or forwarding.')) ?></p>
                    <?php if ($sshKey !== ''): ?>
                    <textarea class="form-control form-control-sm font-monospace" rows="3" readonly aria-label="<?= e(__('authorized_keys line for the agent')) ?>"><?= e(\Sentinel\Agent\SshRepository::authorizedKeysLine($sshKey)) ?></textarea>
                    <?php else: ?>
                    <p class="text-body-secondary"><?= e(__('The agent has not sent its SSH key yet. It does at its next check-in once it runs {v} or newer with OpenSSH installed.', ['v' => \Sentinel\Agent\SshRepository::AGENT_SINCE])) ?></p>
                    <?php endif; ?>
                </div>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/ssh/targets')) ?>" class="row g-2 mt-1 small" autocomplete="off"><?= Csrf::field() ?>
                    <div class="col-12"><strong><?= e(__('2. List the server')) ?></strong></div>
                    <div class="col-md-4"><label class="form-label" for="ssh-ip-<?= $sid ?>"><?= e(__('IP address')) ?></label>
                        <input class="form-control form-control-sm font-monospace" id="ssh-ip-<?= $sid ?>" name="ip" maxlength="45" required placeholder="10.0.0.20"></div>
                    <div class="col-md-2"><label class="form-label" for="ssh-port-<?= $sid ?>"><?= e(__('Port')) ?></label>
                        <input class="form-control form-control-sm" id="ssh-port-<?= $sid ?>" name="port" type="number" min="1" max="65535" value="22"></div>
                    <div class="col-md-3"><label class="form-label" for="ssh-user-<?= $sid ?>"><?= e(__('User name')) ?></label>
                        <input class="form-control form-control-sm font-monospace" id="ssh-user-<?= $sid ?>" name="username" maxlength="32" required placeholder="sentinel"></div>
                    <div class="col-md-3"><label class="form-label" for="ssh-auth-<?= $sid ?>"><?= e(__('Sign in with')) ?></label>
                        <select class="form-select form-select-sm" id="ssh-auth-<?= $sid ?>" name="auth">
                            <option value="key"><?= e(__('Agent key (recommended)')) ?></option>
                            <option value="password"><?= e(__('Password (Linux agents only)')) ?></option>
                        </select></div>
                    <div class="col-12 form-text"><?= e(__('One private address inside the site\'s internal authorization. The first time, the agent pins the host key the server presents; if it ever changes, sign-in stops and you are alerted until you accept the new one here.')) ?></div>
                    <div class="col-12"><button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-plus-lg me-1" aria-hidden="true"></i><?= e(__('Add server')) ?></button></div>
                </form>
                <?php if ((string) ($siteAgent['box_key_pending'] ?? '') !== ''): ?>
                    <p class="small text-warning mt-2"><?= e(__('The agent reported a new key. Approve it (above) before setting a password.')) ?></p>
                <?php else: $hnonce = bin2hex(random_bytes(16)); ?>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/ssh/password')) ?>" class="row g-2 mt-3 small" autocomplete="off"
                      data-agent-seal data-agent-key="<?= e((string) $siteAgent['box_public_key']) ?>"
                      data-aad-prefix="<?= e(\Sentinel\AgentClient\AgentKey::sshAad((int) $siteAgent['id'], $hnonce, '')) ?>"
                      data-insecure-text="<?= e(__('Passwords can only be sealed on an HTTPS page. Open Sentinel through its https:// address to set the password.')) ?>"
                      data-missing-text="<?= e(__('Enter the user name too.')) ?>"
                      data-failed-text="<?= e(__('The password could not be sealed in your browser. Nothing was sent.')) ?>"
                      data-nokey-text="<?= e(__('This agent is too old to receive passwords: upgrade it first.')) ?>"><?= Csrf::field() ?>
                    <input type="hidden" name="sealed" value=""><input type="hidden" name="nonce" value="<?= e($hnonce) ?>"><input type="hidden" name="agent_id" value="<?= (int) $siteAgent['id'] ?>">
                    <input type="hidden" name="seal_js" value="0">
                    <div class="col-12"><strong><?= e(__('Optional: an SSH password')) ?></strong> — <?= e(__('only for servers listed with password sign-in, and only for this user name.')) ?>
                        <?php if ($sshPw !== null): ?><span class="ms-1">
                        <?php if ($sshPw['cred_state'] === 'held'): ?><span class="text-success"><i class="bi bi-shield-lock me-1" aria-hidden="true"></i><?= e(__('held by the agent (sealed), confirmed {t}', ['t' => when($sshPw['cred_confirmed_at'])])) ?></span>
                        <?php elseif ($sshPw['cred_state'] === 'waiting'): ?><span class="text-warning"><?= e(__('sealed and waiting for the agent to collect it (set {t})', ['t' => when($sshPw['cred_set_at'])])) ?></span>
                        <?php elseif ($sshPw['cred_state'] === 'failed'): ?><span class="text-danger"><?= e(__('not with the agent: {why}', ['why' => $sshPw['cred_error']])) ?></span>
                        <?php else: ?><span class="text-body-secondary"><?= e(__('not set')) ?></span><?php endif; ?></span><?php endif; ?></div>
                    <div class="col-md-4"><label class="form-label" for="ssh-pwuser-<?= $sid ?>"><?= e(__('User name')) ?></label>
                        <input class="form-control form-control-sm font-monospace" id="ssh-pwuser-<?= $sid ?>" name="username" maxlength="32" required value="<?= e($sshPw['username'] ?? '') ?>"></div>
                    <div class="col-md-5"><label class="form-label" for="ssh-pass-<?= $sid ?>"><?= e($sshPw !== null && $sshPw['cred_state'] !== 'none' ? __('New password (leave empty to keep the current one)') : __('Password')) ?></label>
                        <input class="form-control form-control-sm" id="ssh-pass-<?= $sid ?>" type="password" data-seal-password autocomplete="new-password"></div>
                    <div class="col-md-3 d-flex align-items-end"><button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-lock me-1" aria-hidden="true"></i><?= e(__('Save password')) ?></button></div>
                    <div class="col-12 form-text"><?= e(__('Sealed in your browser for this site\'s agent before it is sent. Sentinel only relays it and cannot read it.')) ?></div>
                    <div class="col-12"><div class="alert alert-warning py-1 px-2 mb-0 d-none" data-seal-note role="status"></div></div>
                </form>
                <?php if ($sshPw !== null): ?>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/ssh/password/remove')) ?>" class="mt-2" data-confirm="<?= e(__('Remove the SSH password? The agent deletes it, and servers listed with password sign-in are no longer read.')) ?>"><?= Csrf::field() ?>
                    <button class="btn btn-sm btn-outline-danger" type="submit"><?= e(__('Remove password')) ?></button></form>
                <?php endif; ?>
                <?php endif; ?>
                <?php endif; ?>
                </details>
                <?php endif; ?>
            </details>
            <?php // 1.79: Windows servers the agent signs in to over WinRM (listed addresses, pinned certificate keys, the sealed account).
            $winAcct = $s['winrm'];
            $winTargets = $s['winrm_targets'];
            ?>
            <details class="setup-block" id="winrm-<?= $sid ?>"<?= ($winAcct['cred_state'] ?? '') === 'failed' || array_filter($winTargets, static fn (array $t): bool => !in_array((string) $t['status'], ['ok', 'new'], true)) !== [] ? ' open' : '' ?>>
                <summary><i class="bi bi-windows" aria-hidden="true"></i><?= e(__('Windows servers (signed in over WinRM)')) ?> <span class="setup-state"><?= e(($winAcct['cred_state'] ?? '') === 'failed' ? __('has a problem') : ($winTargets === [] ? __('not set up') : __('{n} server(s)', ['n' => count($winTargets)]))) ?></span></summary>
                <p class="small text-body-secondary mb-2"><?= e(__('The agent signs in over HTTPS to the servers you list, runs one fixed read-only PowerShell script (the Windows version and build, installed programs and updates) and compares the build with Microsoft\'s security updates. Nothing is changed on the servers, and the account needs no admin rights.')) ?></p>
                <?php if ($winTargets !== []): ?>
                <div class="table-responsive"><table class="table table-sm small align-middle mb-2">
                    <thead><tr><th scope="col"><?= e(__('Server')) ?></th><th scope="col"><?= e(__('Status')) ?></th><th scope="col"><?= e(__('System')) ?></th><?php if (can('directory.manage')): ?><th scope="col"><span class="visually-hidden"><?= e(__('Actions')) ?></span></th><?php endif; ?></tr></thead>
                    <tbody>
                    <?php foreach ($winTargets as $t): $tid = (int) $t['id']; $pending = (string) $t['pending_pin']; $canAccept = \Sentinel\AgentClient\WinRmInventory::validPin($pending); ?>
                    <tr>
                        <td class="font-monospace"><?= e($t['ip']) ?><?= (int) $t['port'] !== 5986 ? ':' . (int) $t['port'] : '' ?><?php if ((string) $t['computer_name'] !== ''): ?><div class="text-body-secondary"><?= e($t['computer_name']) ?></div><?php endif; ?></td>
                        <td class="<?= e(match ((string) $t['status']) { 'ok' => 'text-success', 'new' => 'text-body-secondary', 'cert_changed', 'auth_failed' => 'text-danger', default => 'text-warning' }) ?>">
                            <?= e(\Sentinel\Agent\WinRmRepository::statusLabel((string) $t['status'])) ?><?php if ((string) $t['error'] !== '' && $t['status'] !== 'ok'): ?> <span class="text-body-secondary">(<?= e($t['error']) ?>)</span><?php endif; ?>
                            <?php if ($t['checked_at'] !== null): ?><div class="text-body-secondary"><?= e(__('checked {t}', ['t' => when($t['checked_at'])])) ?></div><?php endif; ?>
                            <?php if ($pending !== ''): ?>
                            <div class="mt-1 text-body"><?= e(__('Pinned:')) ?> <span class="font-monospace text-break"><?= e((string) $t['cert_thumbprint'] !== '' ? $t['cert_thumbprint'] : substr((string) $t['cert_pin'], 8)) ?></span></div>
                            <div class="text-body"><?= e(__('Presented now:')) ?> <span class="font-monospace text-break"><?= e(!$canAccept ? __('could not be read') : ((string) $t['pending_thumbprint'] !== '' ? $t['pending_thumbprint'] : substr($pending, 8))) ?></span></div>
                            <?php elseif ((string) $t['cert_pin'] !== ''): ?>
                            <div class="text-body-secondary"><?= e(__('Certificate pinned {t}:', ['t' => when($t['pin_at'])])) ?> <span class="font-monospace text-break"><?= e((string) $t['cert_thumbprint'] !== '' ? $t['cert_thumbprint'] : substr((string) $t['cert_pin'], 8)) ?></span></div>
                            <?php endif; ?></td>
                        <td><?= e($t['caption'] !== '' ? $t['caption'] : ($t['product'] !== '' ? $t['product'] : '—')) ?>
                            <?php if ((int) $t['build'] > 0): ?><div class="text-body-secondary font-monospace"><?= e(__('build {b}', ['b' => \Sentinel\Vulns\MsrcFeed::buildLabel((int) $t['build'], (int) $t['ubr'])])) ?><?= (string) $t['display_version'] !== '' ? ' · ' . e($t['display_version']) : '' ?></div><?php endif; ?>
                            <?php if ($t['read_at'] !== null): ?><div class="text-body-secondary"><?= e(__('{n} programs, read {t}', ['n' => (int) $t['program_count'], 't' => when($t['read_at'])])) ?></div><?php endif; ?></td>
                        <?php if (can('directory.manage')): ?>
                        <td class="text-end text-nowrap">
                            <?php if ($canAccept): ?>
                            <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/winrm/targets/' . $tid . '/accept-pin')) ?>" class="d-inline" data-confirm="<?= e(__('Pin the new certificate? Compare the thumbprint with the server first (Get-ChildItem WSMan:\localhost\Listener on it shows the listener\'s certificate thumbprint). A certificate you did not expect can mean someone is in the middle.')) ?>"><?= Csrf::field() ?>
                                <input type="hidden" name="pin" value="<?= e($pending) ?>">
                                <button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-patch-check me-1" aria-hidden="true"></i><?= e(__('Accept new certificate')) ?></button></form>
                            <?php endif; ?>
                            <?php if ($pending !== '' || (string) $t['cert_pin'] !== ''): ?>
                            <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/winrm/targets/' . $tid . '/reset-pin')) ?>" class="d-inline" data-confirm="<?= e(__('Forget the pinned certificate? The agent pins whatever certificate the server presents at the next full scan.')) ?>"><?= Csrf::field() ?>
                                <button class="btn btn-sm btn-outline-danger" type="submit"><?= e(__('Forget pinned certificate')) ?></button></form>
                            <?php endif; ?>
                            <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/winrm/targets/' . $tid . '/remove')) ?>" class="d-inline" data-confirm="<?= e(__('Stop signing in to this server? Its program list and findings are removed.')) ?>"><?= Csrf::field() ?>
                                <button class="btn btn-sm btn-outline-danger" type="submit" aria-label="<?= e(__('Remove {ip}', ['ip' => $t['ip']])) ?>"><i class="bi bi-x-lg" aria-hidden="true"></i></button></form>
                        </td>
                        <?php endif; ?>
                    </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table></div>
                <?php endif; ?>
                <?php if (can('directory.manage')): ?>
                <details><summary class="small"><?= e($winTargets === [] ? __('Set up Windows server reads') : __('Add a server or change the Windows account')) ?></summary>
                <?php if ($siteAgent === null): ?>
                    <p class="small text-body-secondary mt-2"><?= e(__('Enroll an agent for this site first: the account is sealed for it.')) ?></p>
                <?php else: ?>
                <div class="small mt-2">
                    <p class="mb-1"><strong><?= e(__('1. Prepare each server')) ?></strong> — <?= e(__('turn on the WinRM HTTPS listener (port 5986) and add a dedicated account to the local Remote Management Users group (no admin rights). For example, in an elevated PowerShell on the server:')) ?></p>
                    <textarea class="form-control form-control-sm font-monospace" rows="4" readonly aria-label="<?= e(__('PowerShell to prepare a Windows server')) ?>">$c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force
New-NetFirewallRule -DisplayName 'WinRM HTTPS (Sentinel)' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
Add-LocalGroupMember -Group 'Remote Management Users' -Member 'EXAMPLE\svc-sentinel'</textarea>
                </div>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/winrm/targets')) ?>" class="row g-2 mt-1 small" autocomplete="off"><?= Csrf::field() ?>
                    <div class="col-12"><strong><?= e(__('2. List the server')) ?></strong></div>
                    <div class="col-md-5"><label class="form-label" for="winrm-ip-<?= $sid ?>"><?= e(__('IP address')) ?></label>
                        <input class="form-control form-control-sm font-monospace" id="winrm-ip-<?= $sid ?>" name="ip" maxlength="45" required placeholder="10.0.0.30"></div>
                    <div class="col-md-3"><label class="form-label" for="winrm-port-<?= $sid ?>"><?= e(__('HTTPS port')) ?></label>
                        <input class="form-control form-control-sm" id="winrm-port-<?= $sid ?>" name="port" type="number" min="1" max="65535" value="5986"></div>
                    <div class="col-md-4 d-flex align-items-end"><button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-plus-lg me-1" aria-hidden="true"></i><?= e(__('Add server')) ?></button></div>
                    <div class="col-12 form-text"><?= e(__('One private address inside the site\'s internal authorization. The first time, the agent pins the certificate the server presents (without signing in); if it ever changes, sign-in stops and you are alerted until you accept the new one here. The password is only ever sent to the pinned certificate.')) ?></div>
                </form>
                <?php if ((string) ($siteAgent['box_key_pending'] ?? '') !== ''): ?>
                    <p class="small text-warning mt-2"><?= e(__('The agent reported a new key. Approve it (above) before setting the account.')) ?></p>
                <?php else: $wnonce = bin2hex(random_bytes(16)); ?>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/winrm/account')) ?>" class="row g-2 mt-3 small" autocomplete="off"
                      data-agent-seal data-agent-key="<?= e((string) $siteAgent['box_public_key']) ?>"
                      data-aad-prefix="<?= e(\Sentinel\AgentClient\AgentKey::winrmAad((int) $siteAgent['id'], $wnonce, '')) ?>"
                      data-insecure-text="<?= e(__('Passwords can only be sealed on an HTTPS page. Open Sentinel through its https:// address to set the password.')) ?>"
                      data-missing-text="<?= e(__('Enter the account too.')) ?>"
                      data-failed-text="<?= e(__('The password could not be sealed in your browser. Nothing was sent.')) ?>"
                      data-nokey-text="<?= e(__('This agent is too old to receive passwords: upgrade it first.')) ?>"><?= Csrf::field() ?>
                    <input type="hidden" name="sealed" value=""><input type="hidden" name="nonce" value="<?= e($wnonce) ?>"><input type="hidden" name="agent_id" value="<?= (int) $siteAgent['id'] ?>">
                    <input type="hidden" name="seal_js" value="0">
                    <div class="col-12"><strong><?= e(__('3. The Windows account')) ?></strong> — <?= e(__('one account for all of this site\'s listed servers.')) ?>
                        <?php if ($winAcct !== null): ?><span class="ms-1">
                        <?php if ($winAcct['cred_state'] === 'held'): ?><span class="text-success"><i class="bi bi-shield-lock me-1" aria-hidden="true"></i><?= e(__('held by the agent (sealed), confirmed {t}', ['t' => when($winAcct['cred_confirmed_at'])])) ?></span>
                        <?php elseif ($winAcct['cred_state'] === 'waiting'): ?><span class="text-warning"><?= e(__('sealed and waiting for the agent to collect it (set {t})', ['t' => when($winAcct['cred_set_at'])])) ?></span>
                        <?php elseif ($winAcct['cred_state'] === 'failed'): ?><span class="text-danger"><?= e(__('not with the agent: {why}', ['why' => $winAcct['cred_error']])) ?></span>
                        <?php else: ?><span class="text-body-secondary"><?= e(__('not set')) ?></span><?php endif; ?></span><?php endif; ?></div>
                    <div class="col-md-4"><label class="form-label" for="winrm-user-<?= $sid ?>"><?= e(__('Account')) ?></label>
                        <input class="form-control form-control-sm font-monospace" id="winrm-user-<?= $sid ?>" name="username" maxlength="104" required placeholder="EXAMPLE\svc-sentinel" value="<?= e($winAcct['username'] ?? '') ?>"></div>
                    <div class="col-md-5"><label class="form-label" for="winrm-pass-<?= $sid ?>"><?= e($winAcct !== null && $winAcct['cred_state'] !== 'none' ? __('New password (leave empty to keep the current one)') : __('Password')) ?></label>
                        <input class="form-control form-control-sm" id="winrm-pass-<?= $sid ?>" type="password" data-seal-password autocomplete="new-password"></div>
                    <div class="col-md-3 d-flex align-items-end"><button class="btn btn-sm btn-outline-primary" type="submit"><i class="bi bi-lock me-1" aria-hidden="true"></i><?= e(__('Save account')) ?></button></div>
                    <div class="col-12 form-text"><?= e(__('Sealed in your browser for this site\'s agent before it is sent. Sentinel only relays it and cannot read it.')) ?></div>
                    <div class="col-12"><div class="alert alert-warning py-1 px-2 mb-0 d-none" data-seal-note role="status"></div></div>
                </form>
                <?php if ($winAcct !== null): ?>
                <form method="post" action="<?= e(url('/clients/' . $cid . '/sites/' . $sid . '/winrm/account/remove')) ?>" class="mt-2" data-confirm="<?= e(__('Remove the Windows account? The agent deletes it, and the Windows servers are no longer read.')) ?>"><?= Csrf::field() ?>
                    <button class="btn btn-sm btn-outline-danger" type="submit"><?= e(__('Remove account')) ?></button></form>
                <?php endif; ?>
                <?php endif; ?>
                <?php endif; ?>
                </details>
                <?php endif; ?>
            </details>
        </div>
        <?php endforeach; ?>
    </div>
</div>
<?php if ((can('agents.manage') || can('directory.manage'))): ?><script src="<?= e(asset('js/agent-seal.js')) ?>"></script><?php endif; ?>
