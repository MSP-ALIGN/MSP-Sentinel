<?php

declare(strict_types=1);

namespace Sentinel\Agent;

use Sentinel\Vulns\MsrcFeed;

/**
 * Findings for signed-in Windows servers (1.79). One finding per server for its missing security updates (not one per
 * CVE: "install the latest cumulative update" is one job), graded by the worst: a fix Microsoft saw exploited or that is
 * in CISA's KEV catalog, a Critical rating, or two or more monthly updates missing is a Fail; an Important rating a
 * Warning; Moderate and Low ones are listed with it but never raise a finding alone. A certificate key that changed
 * (sign-in stopped until an admin accepts it) is a Warning of its own.
 *
 * Untrusted: CVE IDs, KB numbers, titles and builds (stored after validation; the views escape them). Pure functions.
 */
final class WindowsRules
{
    /** CVEs listed in a finding's details at most. */
    private const LIST_CVES = 12;
    /** Monthly updates missing from which a server fails whatever the ratings. */
    public const FAIL_MONTHS = 2;

    /**
     * The missing-updates finding of one server, or null when nothing reaches a Warning.
     *
     * @param array<string,mixed> $target winrm_targets row
     * @param list<array<string,mixed>> $missing its winrm_missing rows
     * @param array<string,true> $kev CVE IDs in the KEV catalog
     * @return array{code:string, severity:string, text:string, detail:string, evidence:string, cve:string}|null
     */
    public static function updatesIssue(array $target, array $missing, array $kev): ?array
    {
        // Any state: outside "matched" the rows are fixes found missing earlier that the current build still lacks
        // (MsrcFeed keeps only those), so a feed problem never resolves the finding.
        if ($missing === [] || (string) ($target['match_state'] ?? '') === '') {
            return null;
        }
        $rank = MsrcFeed::RANK;
        $exploited = [];
        $kbs = [];
        $key = static fn (array $m): array => [(int) $m['exploited'] === 1 || isset($kev[(string) $m['cve']]) ? 1 : 0, $rank[$m['severity']] ?? 0, (float) ($m['score'] ?? 0)];
        usort($missing, static fn (array $a, array $b): int => $key($b) <=> $key($a));
        $top = 0;
        foreach ($missing as $m) {
            if ((int) $m['exploited'] === 1 || isset($kev[(string) $m['cve']])) {
                $exploited[(string) $m['cve']] = true;
            }
            $kbs[(string) $m['kb']] = true;
            $top = max($top, $rank[$m['severity']] ?? 0);
        }
        $months = (int) ($target['months_behind'] ?? 0);
        $severity = match (true) {
            $exploited !== [] || $top >= $rank['critical'] || $months >= self::FAIL_MONTHS => 'fail',
            $top >= $rank['important'] => 'warn',
            default => null,
        };
        if ($severity === null) {
            return null;
        }
        $worst = $missing[0];
        $build = MsrcFeed::buildLabel((int) $target['build'], (int) $target['ubr']);
        $latest = (string) ($target['latest_build'] ?? '');
        $title = ($exploited !== [] ? __('Known exploited: ') : '')
            . __('Windows updates missing on {server}: {m} monthly update(s) behind, {c} CVE(s) (worst: {cve}, {sev})',
                ['server' => (string) $target['ip'], 'm' => max(1, $months), 'c' => count($missing), 'cve' => (string) $worst['cve'],
                 'sev' => isset($exploited[(string) $worst['cve']]) ? __('known exploited') : ucfirst((string) $worst['severity'])]);
        $list = [];
        foreach (array_slice($missing, 0, self::LIST_CVES) as $m) {
            $list[] = $m['cve'] . ' (' . ucfirst((string) $m['severity']) . (isset($exploited[(string) $m['cve']]) ? ', ' . __('exploited') : '') . ', ' . $m['kb'] . ')';
        }
        $more = count($missing) - count($list);
        $detail = __('{product} at build {build}; Microsoft\'s newest security update for it brings build {latest} ({kb}). Install the latest cumulative update (Windows Update, WSUS or your RMM) and restart the server.',
                ['product' => (string) ($target['match_product'] ?: $target['product']), 'build' => $build, 'latest' => $latest !== '' ? $latest : '?', 'kb' => (string) ($target['latest_kb'] ?: '?')])
            . ' ' . __('Fixes missing: {list}', ['list' => implode('; ', $list) . ($more > 0 ? ' ' . __('and {n} more', ['n' => $more]) : '')])
            . ($exploited !== [] ? ' ' . __('Known exploited: {list}.', ['list' => implode(', ', array_slice(array_keys($exploited), 0, 10))]) : '')
            . ((string) $target['match_state'] !== 'matched' ? ' ' . __('Microsoft\'s data could not be fully compared at the last check, so newer missing fixes may not be listed yet; these were found missing earlier and the server\'s build still lacks them.') : '');
        // The evidence changes when the server's build changes, not with every newly published CVE.
        return ['code' => 'windows_updates', 'severity' => $severity, 'text' => $title, 'detail' => $detail,
                'evidence' => 'windows_updates|' . $build, 'cve' => (string) $worst['cve'],
                'exploited' => array_map('strval', array_keys($exploited))];
    }

    /**
     * The changed-certificate finding of one server (sign-in stopped), or null.
     *
     * @param array<string,mixed> $target winrm_targets row
     * @return array{code:string, severity:string, text:string, detail:string, evidence:string}|null
     */
    public static function certificateIssue(array $target): ?array
    {
        if ((string) ($target['pending_pin'] ?? '') === '') {
            return null;
        }
        return ['code' => 'winrm_cert_changed', 'severity' => 'warn',
                'text' => __('WinRM certificate changed on {server}: Sentinel stopped signing in', ['server' => (string) $target['ip']]),
                'detail' => __('The server presented a different certificate key on its WinRM HTTPS port than the one pinned at first contact, so the agent no longer sends the account\'s password there. If the certificate was replaced (renewed or re-created), compare the new thumbprint with the server and accept it on the Agents page. If nobody changed it, something may be intercepting connections to it: find out before accepting.'),
                'evidence' => 'winrm_cert_changed|' . hash('sha256', (string) $target['pending_pin'])];
    }
}
