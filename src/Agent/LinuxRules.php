<?php

declare(strict_types=1);

namespace Sentinel\Agent;

/**
 * Findings for signed-in Linux servers (1.78). One finding per server for its missing security updates (not one per
 * CVE: "install the updates" is one job), graded by the worst: a known-exploited CVE (CISA KEV) or a critical rating
 * is a Fail, a high rating a Warning; medium, low and unrated ones are listed with it but never raise a finding alone.
 * A host key that changed (sign-in stopped until an admin accepts it) is a Warning of its own.
 *
 * Untrusted: package names, versions and CVE IDs (stored after validation; the views escape them). Pure functions.
 */
final class LinuxRules
{
    /** Packages listed in a finding's details at most. */
    private const LIST_PACKAGES = 15;

    /**
     * The missing-updates finding of one server, or null when nothing reaches a Warning.
     *
     * @param array<string,mixed> $target ssh_targets row
     * @param list<array<string,mixed>> $vulns its ssh_vulns rows
     * @param array<string,true> $kev CVE IDs in the KEV catalog
     * @return array{code:string, severity:string, text:string, detail:string, evidence:string, cve:string}|null
     */
    public static function updatesIssue(array $target, array $vulns, array $kev): ?array
    {
        if ($vulns === []) {
            return null;
        }
        $rank = \Sentinel\Vulns\DistroFeed::RANK;
        $packages = [];
        $cves = [];
        $kevHits = [];
        $worst = null;
        $worstKey = static fn (array $v, bool $k): array => [$k ? 1 : 0, $rank[$v['severity']] ?? 0, (float) ($v['score'] ?? 0)];
        foreach ($vulns as $v) {
            $isKev = isset($kev[(string) $v['cve']]);
            $cves[(string) $v['cve']] = true;
            if ($isKev) {
                $kevHits[(string) $v['cve']] = true;
            }
            $p = &$packages[(string) $v['package']];
            $p ??= ['installed' => (string) $v['installed'], 'fixed' => (string) $v['fixed'], 'rank' => 0, 'kev' => false];
            $p['rank'] = max($p['rank'], $rank[$v['severity']] ?? 0);
            $p['kev'] = $p['kev'] || $isKev;
            unset($p);
            if ($worst === null || $worstKey($v, $isKev) > $worstKey($worst, isset($kev[(string) $worst['cve']]))) {
                $worst = $v;
            }
        }
        $top = max(array_map(static fn (array $p): int => $p['rank'], $packages));
        $severity = match (true) {
            $kevHits !== [] || $top >= $rank['critical'] => 'fail',
            $top >= $rank['high'] => 'warn',
            default => null,
        };
        if ($severity === null) {
            return null;
        }
        uasort($packages, static fn (array $a, array $b): int => [$b['kev'], $b['rank']] <=> [$a['kev'], $a['rank']]);
        $list = [];
        foreach (array_slice($packages, 0, self::LIST_PACKAGES, true) as $name => $p) {
            $list[] = $name . ' ' . $p['installed'] . ' → ' . $p['fixed'];
        }
        $more = count($packages) - count($list);
        $os = (string) ($target['os_name'] !== '' ? $target['os_name'] : $target['os_id']);
        $nCves = count($cves);
        $title = ($kevHits !== [] ? __('Known exploited: ') : '')
            . __('Security updates missing on {server}: {n} package(s), {c} CVE(s) (worst: {cve}, {sev})',
                ['server' => (string) $target['ip'], 'n' => count($packages), 'c' => $nCves, 'cve' => (string) $worst['cve'],
                 // A known-exploited CVE leads even when its rating is lower: say why it is the worst.
                 'sev' => isset($kev[(string) $worst['cve']]) ? __('known exploited') : ucfirst((string) $worst['severity'])]);
        $detail = __('{os}: the distribution has published fixes that are not installed. Install the pending security updates (for example "apt upgrade" or "dnf upgrade --security") and restart the services or the server as the updates require.', ['os' => $os])
            . ' ' . __('Packages (installed → fixed): {list}', ['list' => implode('; ', $list) . ($more > 0 ? ' ' . __('and {n} more', ['n' => $more]) : '')])
            . ($kevHits !== [] ? ' ' . __('Known exploited (CISA KEV): {list}.', ['list' => implode(', ', array_slice(array_keys($kevHits), 0, 10))]) : '');
        // The evidence changes with the set of packages, not with every new CVE, so the finding isn't reopened needlessly.
        $names = array_keys($packages);
        sort($names);
        return ['code' => 'linux_updates', 'severity' => $severity, 'text' => $title, 'detail' => $detail,
                'evidence' => 'linux_updates|' . hash('sha256', implode(',', $names)) . '|' . count($names), 'cve' => (string) $worst['cve'],
                'exploited' => array_map('strval', array_keys($kevHits))];
    }

    /**
     * The changed-host-key finding of one server (sign-in stopped), or null.
     *
     * @param array<string,mixed> $target ssh_targets row
     * @return array{code:string, severity:string, text:string, detail:string, evidence:string}|null
     */
    public static function hostKeyIssue(array $target): ?array
    {
        if ((string) ($target['pending_key'] ?? '') === '') {
            return null;
        }
        return ['code' => 'ssh_host_key_changed', 'severity' => 'warn',
                'text' => __('SSH host key changed on {server}: Sentinel stopped signing in', ['server' => (string) $target['ip']]),
                'detail' => __('The server presented a different host key than the one pinned at first contact. If the server was rebuilt or its keys were replaced, compare the new fingerprint with the server and accept it on the Agents page. If nobody changed it, something may be intercepting connections to it: find out before accepting.'),
                'evidence' => 'ssh_host_key_changed|' . hash('sha256', (string) $target['pending_key'])];
    }
}
