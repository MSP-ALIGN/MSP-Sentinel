<?php

declare(strict_types=1);

namespace Sentinel\Findings;

use PDO;
use Sentinel\Scanning\EndpointRepository;
use Sentinel\Scanning\ExposureRules;
use Sentinel\Scanning\PortProfile;
use Sentinel\Vulns\VulnRepository;
use Sentinel\Web\WebsiteRepository;

/**
 * Builds each client's findings from what is currently known (open services,
 * TLS endpoints, web pages, vulnerability matches), graded with
 * ExposureRules. Only Fail and Warning items become findings.
 *
 * Lifecycle, per finding (identified by a stable key such as "vuln:203.0.113.5:22:CVE-..."):
 * - first seen                       -> open
 * - seen again                       -> last_seen moves; open, accepted and false positive stay as they are,
 *                                       except a false positive whose evidence changed (e.g. another version) reopens
 * - no longer seen                   -> resolved (with the date)
 * - seen again after being resolved  -> the same finding reopens, flagged "reappeared"; if it had been accepted
 *                                       or marked false positive and the evidence is unchanged, that decision is restored
 *
 * "No longer seen" only happens when a check really saw the problem gone:
 * services are only closed by a complete scan of that host, TLS and web rows
 * only change on successful checks, and vulnerability matches only change when
 * data exists. A host that simply wasn't scanned keeps its findings, and a
 * vulnerability finding isn't resolved while its service's new data is pending.
 * Evidence fingerprints use only stable facts (port and service name; page
 * category; CPE; certificate subject and expiry).
 *
 * Security assumptions: titles and details come from scan data (untrusted)
 * and are escaped by the views. Every state change is written to finding_events.
 */
final class FindingsEngine
{
    /** WARN-level ports that aren't in PortProfile::HIGH_RISK. */
    private const WARN_PORTS = [21 => 'FTP (unencrypted file transfer)'];

    /** Uses the stores of the earlier steps. */
    public function __construct(
        private readonly PDO $db,
        private readonly EndpointRepository $endpoints,
        private readonly VulnRepository $vulns,
        private readonly ?WebsiteRepository $website = null,
        private readonly ?FixWorkflow $workflow = null,
        private readonly ?\Sentinel\Inventory\InventoryRepository $inventory = null,
        // 1.72: firmware end-of-life (network devices read over SNMP).
        private readonly ?\Sentinel\Vulns\EolFeed $eol = null,
        // 1.83: triage rules decide matching new and returning findings right after each refresh.
        private readonly ?TriageRules $rules = null,
    ) {
    }

    /**
     * Recompute one client's findings.
     *
     * Runs under a per-client lock (so two refreshes, e.g. the feeds job and a
     * scan job, never interleave), and reads the current issues INSIDE the
     * lock, so a decision is never made on a stale snapshot.
     *
     * @return array{opened:int, reopened:int, resolved:int, current:int, opened_ids:list<int>, reopened_ids:list<int>, resolved_ids:list<int>, escalated_ids:list<int>}
     */
    public function refreshClient(int $clientId): array
    {
        $lock = $this->db->quote('msp_sentinel_findings_' . substr(hash('sha256', (string) $this->db->query('SELECT DATABASE()')->fetchColumn()), 0, 16) . '_' . $clientId);
        if ((int) $this->db->query("SELECT GET_LOCK({$lock}, 60)")->fetchColumn() !== 1) {
            throw new \RuntimeException('Another findings refresh for this client is still running.');
        }
        try {
            $result = $this->refreshLocked($clientId);
            // 1.83: triage rules decide matching findings that are new or came back (still under the client's lock). They
            // leave the alert lists: a decided finding raises no alert or ticket.
            $decided = $this->rules?->applyToNew($clientId, array_values(array_unique(array_merge($result['opened_ids'], $result['reopened_ids'], $result['escalated_ids']))),
                $result['evidence_changed_ids']) ?? [];
            if ($decided !== []) {
                foreach (['opened_ids', 'reopened_ids', 'escalated_ids'] as $list) {
                    $result[$list] = array_values(array_diff($result[$list], $decided));
                }
                $result['rule_decided'] = count($decided);
            }
            $this->workflow?->recomputeDue($clientId); // due dates follow severity and KEV changes
            return $result;
        } finally {
            $this->db->query("SELECT RELEASE_LOCK({$lock})");
        }
    }

    /**
     * The refresh itself (caller holds the client lock).
     *
     * @return array{opened:int, reopened:int, resolved:int, current:int}
     */
    private function refreshLocked(int $clientId): array
    {
        $current = $this->currentIssues($clientId);
        // Vulnerability findings of services still waiting for NVD data are left alone:
        // missing data is not evidence that a problem was fixed.
        $awaiting = $this->vulns->servicesAwaitingData($clientId);
        $awaitingSites = $this->vulns->componentsAwaitingData($clientId); // 1.85.2: website components too
        $awaitingDevices = $this->inventory?->devicesAwaitingData($clientId) ?? [];
        $stats = ['opened' => 0, 'reopened' => 0, 'resolved' => 0, 'current' => count($current), 'opened_ids' => [], 'reopened_ids' => [], 'resolved_ids' => [], 'escalated_ids' => [], 'evidence_changed_ids' => []];
        $this->db->beginTransaction();
        try {
            $stmt = $this->db->prepare('SELECT * FROM findings WHERE client_id = :c FOR UPDATE');
            $stmt->execute(['c' => $clientId]);
            $existing = [];
            foreach ($stmt->fetchAll() as $row) {
                $existing[(string) $row['finding_key']] = $row;
            }
            $update = $this->db->prepare(
                // updated_at first: MariaDB evaluates SET left to right, and it must only move on a real change.
                'UPDATE findings SET updated_at = IF(:chg = 1, UTC_TIMESTAMP(), updated_at), severity = :sev, title = :t, detail = :d, target = :tg, evidence = :ev, asset_id = :a, cve_id = :cve, cve_set = :cves,
                        device_id = :dev,
                        status = :st, last_seen = UTC_TIMESTAMP(), resolved_at = IF(:resolved = 1, resolved_at, NULL),
                        resolved_from = IF(:resolved2 = 1, resolved_from, NULL),
                        reappeared = IF(:reap = 1, 1, reappeared), reopened_count = reopened_count + :inc,
                        opened_at = IF(:reopen = 1, UTC_TIMESTAMP(), opened_at), due_custom = IF(:reopen2 = 1, 0, due_custom)
                 WHERE id = :id'
            );
            $firstRun = \Sentinel\Vulns\CveFirstRun::active($this->db);
            $ordinary = [];
            foreach ($current as $key => $issue) {
                $row = $existing[$key] ?? null;
                if ($row === null) {
                    $stats['opened_ids'][] = $this->insert($clientId, $key, $issue);
                    $stats['opened']++;
                    continue;
                }
                $id = (int) $row['id'];
                $status = (string) $row['status'];
                $newStatus = $status;
                $sameEvidence = $row['evidence'] === $issue['evidence'];
                // 1.85.1: a decision on a CVE finding survives an update that only changes the version (see decisionHolds).
                $holds = self::decisionHolds($key, $row, $issue);
                // An accepted risk covers what was there when it was accepted, not a serious CVE that joined since. The same for
                // a false positive on a server's missing updates, whose evidence (the build) doesn't change when CVEs are added.
                $decision = $status === 'resolved' ? (string) ($row['resolved_from'] ?? '') : $status;
                if (!$firstRun && (int) ($row['first_run'] ?? 0) === 1 && self::newSerious($key, $row, $issue) !== []) {
                    $ordinary[] = $id; // a serious CVE joined after the first complete lookup: the normal rules again (1.85.4)
                }
                $serious = $decision === 'accepted' || ($decision === 'false_positive' && !self::isCveKey($key)) ? self::newSerious($key, $row, $issue) : [];
                if ($status === 'resolved') {
                    // Seen again. If a decision was made before it resolved and the evidence is the same,
                    // that decision still applies; otherwise it is open again.
                    $previous = (string) ($row['resolved_from'] ?? 'open');
                    $newStatus = in_array($previous, ['accepted', 'false_positive'], true) && $holds && $serious === [] ? $previous : 'open';
                    $this->event($id, 'reopened', null, $newStatus === 'open'
                        ? __('Seen again after it was resolved.')
                        : __('Seen again after it was resolved. The earlier decision ({status}) still applies: the evidence is unchanged, or only the version changed.', ['status' => $previous]));
                    $stats['reopened']++;
                    if ($newStatus === 'open') {
                        $stats['reopened_ids'][] = $id; // only findings that need attention again trigger alerts
                    }
                } elseif ($status === 'false_positive' && !$holds) {
                    $newStatus = 'open';
                    $this->event($id, 'evidence_changed', null, __('Marked as a false positive, but the evidence changed ({old} → {new}), so it was reopened.',
                        ['old' => mb_substr((string) $row['evidence'], 0, 120), 'new' => mb_substr($issue['evidence'], 0, 120)]));
                    $stats['reopened']++;
                    $stats['reopened_ids'][] = $id;
                    $stats['evidence_changed_ids'][] = $id; // 1.83: a triage rule never decides it again
                } elseif (in_array($status, ['accepted', 'false_positive'], true) && $serious !== []) {
                    $newStatus = 'open';
                    $this->event($id, 'evidence_changed', null, __('It was decided before these CVEs were known exploited or graded Fail here, so it was reopened: {list}.',
                        ['list' => implode(', ', array_slice($serious, 0, 10)) . (count($serious) > 10 ? ' …' : '')]));
                    $stats['reopened']++;
                    $stats['reopened_ids'][] = $id;
                    $stats['evidence_changed_ids'][] = $id; // a triage rule never accepts it again
                } elseif ($status === 'false_positive' && !$sameEvidence) {
                    // 1.85.1: only the version changed (no new CVE, no stronger match): the decision stays, and says so.
                    $this->event($id, 'version_changed', null, __('The evidence changed ({old} → {new}) but no new CVE appeared and the match is no stronger, so it stays a false positive.',
                        ['old' => mb_substr((string) $row['evidence'], 0, 120), 'new' => mb_substr($issue['evidence'], 0, 120)]));
                }
                // 1.50.1: a Warning accepted or marked false positive that becomes a Fail (an expiring certificate that
                // expired) needs attention again: the decision was about the Warning.
                $escalated = $row['severity'] === 'warn' && $issue['severity'] === 'fail';
                if ($escalated && in_array($newStatus, ['accepted', 'false_positive'], true)) {
                    $this->event($id, 'reopened', null, __('Reopened: it was a Warning when marked {status}, and it is now a Fail.', ['status' => $newStatus]));
                    $newStatus = 'open';
                    $stats['reopened']++;
                }
                if ($row['severity'] !== $issue['severity']) {
                    $this->event($id, 'severity_changed', null, __('Severity changed from {old} to {new}.', ['old' => $row['severity'], 'new' => $issue['severity']]));
                    if ($issue['severity'] === 'fail' && $newStatus === 'open') {
                        $stats['escalated_ids'][] = $id; // an open Warning became a Fail: alert like a new Fail
                    }
                }
                if ($newStatus === 'open' && ($status !== 'open' || $escalated) && (int) ($row['due_custom'] ?? 0) === 1) {
                    $this->event($id, 'due_changed', null, $status !== 'open' ? __('Due date follows the policy again (the finding came back).') : __('Due date follows the policy again (it became a Fail).'));
                }
                $update->execute([
                    'sev' => $issue['severity'], 't' => $issue['title'], 'd' => $issue['detail'], 'tg' => $issue['target'], 'ev' => $issue['evidence'],
                    'a' => $issue['asset_id'], 'cve' => $issue['cve_id'], 'dev' => $issue['device_id'], 'st' => $newStatus, 'resolved' => 0, 'resolved2' => 0,
                    // 1.85.1: while a decision holds, the CVE list it was made on is kept; open findings follow the current list.
                    'cves' => in_array($newStatus, ['false_positive', 'accepted'], true) ? self::keptCveSet($key, $row, $issue) : self::cveSet($key, $issue),
                    'chg' => ($row['severity'] !== $issue['severity'] || $row['title'] !== $issue['title'] || $row['detail'] !== $issue['detail']
                        || $row['target'] !== $issue['target'] || !$sameEvidence || $newStatus !== $status) ? 1 : 0,
                    // Reopened after a "not in RMM by design" mark was undone (1.66): not a reappearance after a fix.
                    'reap' => $status === 'resolved' && (string) ($row['resolved_reason'] ?? '') !== 'exempt' ? 1 : 0, 'inc' => $status === 'resolved' || $newStatus !== $status ? 1 : 0, 'id' => $id,
                    // Seen again after being resolved, or a false positive whose evidence changed: a new problem, so a new
                    // fix deadline starts now (and an admin-set date no longer applies; the history says so below).
                    // A Warning that became a Fail starts the Fail's deadline now too (1.50.1), and so counts as new for
                    // ITFlow tickets on clients linked after the Warning first appeared.
                    'reopen' => $reopen = (($newStatus === 'open' && $status !== 'open') || ($escalated && $newStatus === 'open')) ? 1 : 0, 'reopen2' => $reopen,
                ]);
            }
            // 1.85.4: what the first complete CVE lookup brings isn't new: marked, so it doesn't flood people and tickets. A
            // finding that comes back later is an ordinary one again.
            if ($ordinary !== []) {
                $this->db->exec('UPDATE findings SET first_run = 0 WHERE id IN (' . implode(',', array_map('intval', $ordinary)) . ')');
            }
            $touched = array_merge($stats['opened_ids'], $stats['reopened_ids'], $stats['escalated_ids']);
            foreach (array_chunk($touched, 500) as $chunk) {
                $this->db->exec('UPDATE findings SET first_run = ' . ($firstRun ? "(finding_key LIKE 'vuln:%' OR finding_key LIKE 'webvuln:%' OR finding_key LIKE 'devvuln:%')" : '0')
                    . ' WHERE id IN (' . implode(',', array_map('intval', $chunk)) . ')');
            }
            $resolve = $this->db->prepare("UPDATE findings SET resolved_from = status, status = 'resolved', resolved_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP(), resolved_reason = :why WHERE id = :id");
            // Devices their source no longer reports (1.49): their findings close, but that is not a fix.
            $goneStmt = $this->db->prepare('SELECT id FROM devices WHERE client_id = :c AND removed_at IS NOT NULL');
            $goneStmt->execute(['c' => $clientId]);
            $goneDevices = array_fill_keys(array_map('intval', $goneStmt->fetchAll(PDO::FETCH_COLUMN)), true);
            // 1.65: while the client's RMM data isn't current, unmanaged computers can't be judged: hold their findings
            // (closing them would show as fixed, then reopen them all with alerts when the sync recovers).
            $rmmUnknown = $this->inventory !== null && $this->inventory->unmanagedRmm($clientId) === '';
            // 1.66: computers marked "Not in RMM by design": their unmanaged finding closes as exempt, not as fixed.
            $exStmt = $this->db->prepare("SELECT id, rmm_exempt_note FROM devices WHERE client_id = :c AND rmm_exempt_at IS NOT NULL");
            $exStmt->execute(['c' => $clientId]);
            $exempt = $exStmt->fetchAll(PDO::FETCH_KEY_PAIR);
            foreach ($existing as $key => $row) {
                if (isset($current[$key]) || $row['status'] === 'resolved') {
                    continue;
                }
                if ($rmmUnknown && str_ends_with((string) $row['finding_key'], ':unmanaged')) {
                    continue;
                }
                if ($row['finding_type'] === 'vuln' && isset($awaiting[$row['target']])) {
                    continue; // new version, data not there yet: decide when it is
                }
                if (str_starts_with((string) $row['finding_key'], 'webvuln:')
                    && array_filter($awaitingSites, static fn (string $prefix): bool => str_starts_with((string) $row['finding_key'], $prefix)) !== []) {
                    continue; // the website runs a new version of this software without data yet
                }
                if ($row['finding_type'] === 'vuln' && $row['device_id'] !== null && isset($awaitingDevices[(int) $row['device_id']])
                    && str_starts_with((string) $row['finding_key'], 'devvuln:')) {
                    continue; // installed software was updated and its new version has no data yet
                }
                $gone = $row['device_id'] !== null && isset($goneDevices[(int) $row['device_id']]);
                $isExempt = !$gone && $row['device_id'] !== null && array_key_exists((int) $row['device_id'], $exempt) && str_ends_with((string) $row['finding_key'], ':unmanaged');
                $resolve->execute(['id' => $row['id'], 'why' => $gone ? 'gone' : ($isExempt ? 'exempt' : '')]);
                $this->event((int) $row['id'], 'resolved', null, $gone ? __('Closed because the device is no longer reported by its source (not a confirmed fix).')
                    : ($isExempt ? __('Closed: marked as not in the RMM by design ({note}).', ['note' => mb_substr((string) $exempt[(int) $row['device_id']], 0, 300)]) : __('No longer seen by the latest checks.')));
                $stats['resolved']++;
                $stats['resolved_ids'][] = (int) $row['id'];
            }
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        return $stats;
    }

    /**
     * Recompute findings for every non-archived client. A problem with one
     * client is logged and the others still get refreshed.
     *
     * @param callable(int,array):void|null $onResult Called with each client's refresh result (e.g. to send alerts).
     * @return int Number of clients refreshed successfully.
     */
    public function refreshAll(?callable $onResult = null): int
    {
        $ok = 0;
        foreach ($this->db->query('SELECT id FROM clients WHERE is_archived = 0')->fetchAll(PDO::FETCH_COLUMN) as $id) {
            try {
                $result = $this->refreshClient((int) $id);
                if ($onResult !== null) {
                    $onResult((int) $id, $result);
                }
                $ok++;
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] findings refresh failed for client ' . $id . ': ' . $ex->getMessage());
            }
        }
        return $ok;
    }

    /**
     * The Fail/Warning issues currently known for a client, keyed by finding key.
     *
     * @return array<string,array{type:string,severity:string,title:string,detail:string,target:string,evidence:string,asset_id:?int,cve_id:?string}>
     */
    public function currentIssues(int $clientId): array
    {
        $issues = [];
        $protoByIp = [];
        $add = static function (string $key, array $issue) use (&$issues): void {
            $key = self::storageKey($key);
            foreach (['title' => 300, 'detail' => 1000, 'target' => 320, 'evidence' => 500] as $field => $max) {
                $issue[$field] = mb_substr((string) $issue[$field], 0, $max);
            }
            // If two sources produce the same key, keep the more severe one.
            if (!isset($issues[$key]) || ($issues[$key]['severity'] === 'warn' && $issue['severity'] === 'fail')) {
                $issues[$key] = $issue + ['asset_id' => null, 'cve_id' => null, 'source' => 'external', 'device_id' => null, 'cves' => null];
            }
        };

        // Exposed high-risk services
        $stmt = $this->db->prepare(
            "SELECT s.port, s.service_name, s.product, s.version, a.ip, a.id AS asset_id FROM services s JOIN assets a ON a.id = s.asset_id
             WHERE a.client_id = :c AND s.is_open = 1 AND s.protocol = 'tcp'"
        );
        $stmt->execute(['c' => $clientId]);
        foreach ($stmt->fetchAll() as $s) {
            $port = (int) $s['port'];
            $name = PortProfile::HIGH_RISK[$port] ?? self::WARN_PORTS[$port] ?? null;
            if ($name === null) {
                continue;
            }
            $add("port:{$s['ip']}:{$port}", [
                'type' => 'port', 'severity' => isset(PortProfile::HIGH_RISK[$port]) ? 'fail' : 'warn',
                'title' => __('{service} open to the internet', ['service' => $name]),
                'detail' => __('Port {port}/tcp is reachable from the internet. Reported service: {svc}.', ['port' => $port, 'svc' => trim($s['service_name'] . ' ' . $s['product'] . ' ' . $s['version']) ?: '?']),
                'target' => "{$s['ip']}:{$port}", 'evidence' => $port . '|' . $s['service_name'], 'asset_id' => (int) $s['asset_id'],
            ]);
        }

        // Certificates
        foreach ($this->endpoints->tlsForClient($clientId) as $t) {
            foreach (ExposureRules::tlsIssues($t) as $issue) {
                if ($issue['severity'] === 'info') {
                    continue;
                }
                $target = $t['ip'] . ':' . $t['port'] . ($t['sni'] !== '' ? ' (' . $t['sni'] . ')' : '');
                // Expiring and expired are one finding (1.50, key code "cert_validity") that escalates from Warning to Fail
                // on the day, keeping its triage, owner and ticket, instead of one resolving and another opening.
                $code = in_array($issue['code'], ['cert_expiring', 'cert_expired'], true) ? 'cert_validity' : $issue['code'];
                $add("tls:{$t['ip']}:{$t['port']}:{$t['sni']}:{$code}", [
                    'type' => 'tls', 'severity' => $issue['severity'], 'title' => $issue['text'],
                    'detail' => __('Certificate {cn} issued by {issuer}, valid until {until} UTC.', ['cn' => $t['subject_cn'] ?: '?', 'issuer' => $t['issuer'] ?: '?', 'until' => $t['not_after'] ?? '?']),
                    'target' => $target, 'evidence' => $code . '|' . $t['subject_cn'] . '|' . $t['not_after'], 'asset_id' => (int) $t['asset_id'],
                ]);
            }
        }

        // Website checks are read once: a daily edge-device result (1.77) replaces the generic page-title finding on the
        // same address, but only when it is at least as severe (a portal Warning never hides an admin-page Fail).
        $siteRows = $this->website !== null ? $this->website->checksForClient($clientId) : [];
        $rank = ['info' => 0, 'warn' => 1, 'fail' => 2];
        $edgeAt = [];
        foreach ($siteRows as $w) {
            foreach ((array) ($w['checks']['edge'] ?? []) as $e) {
                $rule = is_array($e) && in_array($e['kind'] ?? '', ['admin', 'portal'], true) ? ExposureRules::edgeIssue((string) $e['kind'], '') : null;
                if ($rule !== null) {
                    $at = $w['ip'] . ':' . $w['port'];
                    $edgeAt[$at] = max($edgeAt[$at] ?? 0, $rank[$rule['severity']]);
                }
            }
        }

        // Exposed admin pages and portals
        foreach ($this->endpoints->webForClient($clientId) as $w) {
            $issue = ExposureRules::webIssue($w['category']);
            if ($issue === null || $issue['severity'] === 'info' || ($edgeAt[$w['ip'] . ':' . $w['port']] ?? -1) >= $rank[$issue['severity']]) {
                continue;
            }
            $add("web:{$w['ip']}:{$w['port']}:{$w['category']}", [
                'type' => 'web', 'severity' => $issue['severity'], 'title' => $issue['text'],
                'detail' => __('Page title: "{title}" (HTTP {code}).', ['title' => $w['title'] ?: '?', 'code' => $w['status_code'] ?? '?']),
                'target' => "{$w['scheme']}://{$w['ip']}:{$w['port']}", 'evidence' => (string) $w['category'], 'asset_id' => (int) $w['asset_id'],
            ]);
        }

        // Vulnerabilities
        foreach ($this->vulns->forClient($clientId) as $v) {
            $sev = ExposureRules::vulnSeverity($v);
            if ($sev === 'info') {
                continue;
            }
            $kev = (int) $v['in_kev'] === 1;
            $how = match ($v['confidence']) {
                'confirmed' => __('confirmed for the reported version'),
                'distro' => __('distribution build, the fix may be backported'),
                'unverified' => self::unverifiedText(),
                default => __('product found, version unknown'),
            };
            $add("vuln:{$v['ip']}:{$v['port']}:{$v['cve_id']}", [
                'type' => 'vuln', 'severity' => $sev,
                'title' => ($kev ? __('Known exploited: ') : '') . $v['cve_id'] . ' (' . ($v['cvss_score'] ?? '?') . ' ' . ucfirst(strtolower((string) $v['cvss_severity'])) . ')',
                'detail' => trim(trim($v['product'] . ' ' . $v['version']) . ': ' . $how . '. ' . mb_strimwidth((string) $v['summary'], 0, 600, '…')),
                'target' => "{$v['ip']}:{$v['port']}", 'evidence' => $v['confidence'] . '|' . $v['cpe'], 'asset_id' => null, 'cve_id' => (string) $v['cve_id'],
                'cves' => [(string) $v['cve_id'] => Confidence::mark((string) $v['confidence'], $sev, $kev)],
            ]);
        }
        // Website checks (headers, cookies, HTTPS, exposed files) on open web services.
        if ($this->website !== null) {
            foreach ($siteRows as $w) {
                $target = ($w['scheme'] ?? 'http') . '://' . $w['ip'] . ':' . $w['port'];
                // Edge devices and admin pages recognized by Sentinel's curated daily checks (1.77). Product and kind
                // come from Sentinel's own templates; the stored version passed Engine::versionOf when it was saved.
                foreach ((array) ($w['checks']['edge'] ?? []) as $e) {
                    if (!is_array($e) || !is_string($e['id'] ?? null) || preg_match('/^sentinel-[a-z0-9-]{1,80}$/', $e['id']) !== 1) {
                        continue;
                    }
                    $version = \Sentinel\Checks\Engine::versionOf($e['version'] ?? '');
                    $rule = ExposureRules::edgeIssue((string) ($e['kind'] ?? ''), mb_substr((string) ($e['product'] ?? ''), 0, 80), $version);
                    if ($rule === null) {
                        continue;
                    }
                    $add("edge:{$w['ip']}:{$w['port']}:{$e['id']}", [
                        'type' => 'web', 'severity' => $rule['severity'], 'title' => $rule['text'],
                        'detail' => trim(__('Recognized from what the page shows publicly; no sign-in was tried.') . ' ' . ($version !== '' ? __('Version {v}.', ['v' => $version]) : '')),
                        'target' => $target, 'evidence' => $e['id'] . ($version !== '' ? '|' . $version : ''), 'asset_id' => (int) $w['asset_id'],
                    ]);
                }
                $codes = array_merge((array) ($w['checks']['issues'] ?? []), (array) ($w['checks']['exposed'] ?? []));
                foreach (array_unique($codes) as $code) {
                    $rule = ExposureRules::websiteIssue((string) $code);
                    if ($rule['severity'] === 'info') {
                        continue;
                    }
                    $detail = $code === 'insecure_cookies' && !empty($w['checks']['cookies'])
                        ? __('Cookies: {list}.', ['list' => implode(', ', (array) $w['checks']['cookies'])])
                        : ($w['host_header'] !== '' ? __('Checked as {host}.', ['host' => $w['host_header']]) : '');
                    $add("site:{$w['ip']}:{$w['port']}:{$code}", [
                        'type' => 'web', 'severity' => $rule['severity'], 'title' => $rule['text'], 'detail' => $detail,
                        'target' => $target, 'evidence' => (string) $code, 'asset_id' => (int) $w['asset_id'],
                    ]);
                }
            }
            // Known vulnerabilities in detected CMS and JavaScript libraries.
            foreach ($this->website->componentVulns($clientId) as $v) {
                $sev = ExposureRules::vulnSeverity(['confidence' => $v['confidence'], 'in_kev' => $v['in_kev'], 'cvss_score' => $v['cvss_score'], 'cvss_severity' => $v['cvss_severity']]);
                if ($sev === 'info') {
                    continue;
                }
                $kev = (int) $v['in_kev'] === 1;
                $add("webvuln:{$v['ip']}:{$v['port']}:{$v['name']}:{$v['cve_id']}", [
                    'type' => 'vuln', 'severity' => $sev,
                    'title' => ($kev ? __('Known exploited: ') : '') . $v['cve_id'] . ' ' . __('in {component}', ['component' => trim($v['name'] . ' ' . $v['version'])])
                        . ' (' . ($v['cvss_score'] ?? '?') . ' ' . ucfirst(strtolower((string) $v['cvss_severity'])) . ')',
                    'detail' => trim(match ($v['confidence']) { 'confirmed' => __('confirmed for the version on the page'), 'unverified' => self::unverifiedText(), default => __('product found, version unknown') } . '. ' . mb_strimwidth((string) $v['summary'], 0, 600, '…')),
                    'target' => "{$v['ip']}:{$v['port']}", 'evidence' => $v['confidence'] . '|' . $v['name'] . ' ' . $v['version'], 'asset_id' => (int) $v['asset_id'], 'cve_id' => (string) $v['cve_id'],
                    'cves' => [(string) $v['cve_id'] => Confidence::mark((string) $v['confidence'], $sev, $kev)],
                ]);
            }
            // Breached addresses of the client's verified domains (1.33): a breach in the last 12 months is a Fail.
            foreach (\Sentinel\Breach\BreachMonitor::forClient($this->db, $clientId) as $b) {
                $list = array_values(array_filter($b['breaches'], 'is_array'));
                if ($list === []) {
                    continue;
                }
                $recent = array_filter($list, static fn (array $x): bool => \Sentinel\Breach\BreachMonitor::recent((string) ($x['date'] ?? '')));
                $latest = $list[0];
                $add('breach:' . $b['email'], [
                    'type' => 'breach', 'severity' => $recent !== [] ? 'fail' : 'warn',
                    // The address is masked in the title and target (alerts, chat webhooks, lists); in full only in the detail.
                    'title' => __('{email} appeared in {n} data breach(es) (latest: {name}{date})', ['email' => \Sentinel\Breach\BreachMonitor::masked($b['email']), 'n' => count($list),
                        'name' => (string) ($latest['name'] ?? '?'), 'date' => (string) ($latest['date'] ?? '') !== '' ? ', ' . substr((string) $latest['date'], 0, 7) : '']),
                    'detail' => $b['email'] . ': ' . implode('; ', array_map(static fn (array $x): string => (string) ($x['name'] ?? '?') . ((string) ($x['date'] ?? '') !== '' ? ' (' . $x['date'] . ')' : '')
                        . ((array) ($x['data'] ?? []) !== [] ? ': ' . implode(', ', array_slice((array) $x['data'], 0, 8)) : ''), array_slice($list, 0, 20))),
                    'target' => \Sentinel\Breach\BreachMonitor::masked($b['email']),
                    // Sorted names: a new breach changes the evidence (and reopens a false positive); the provider's order doesn't.
                    'evidence' => (static function (array $l): string {
                        $n = array_map(static fn (array $x): string => (string) ($x['name'] ?? ''), $l);
                        sort($n);
                        return implode('|', $n);
                    })($list),
                ]);
            }
            // DNS: zone transfers and subdomain takeover (1.28).
            foreach ($this->website->domainChecksForClient($clientId) as $dc) {
                $r = $dc['result'];
                if ($dc['kind'] === 'zone') {
                    foreach ((array) ($r['nameservers'] ?? []) as $ns) {
                        if (($ns['status'] ?? '') !== 'open') {
                            continue;
                        }
                        $add('dns:' . $dc['name'] . ':' . $ns['ns'] . ':zone_transfer', [
                            'type' => 'dns', 'severity' => 'fail',
                            'title' => __('DNS zone transfer allowed: anyone can list every name in {d}', ['d' => $dc['name']]),
                            'detail' => __('Nameserver {ns} ({ip}) handed out {n} record(s) of the zone, for example: {sample}.', ['ns' => $ns['ns'], 'ip' => $ns['ip'],
                                'n' => (int) ($ns['records'] ?? 0), 'sample' => implode(', ', array_slice((array) ($ns['sample'] ?? []), 0, 8))]),
                            'target' => $dc['name'], 'evidence' => 'zone_transfer|' . $ns['ns'],
                        ]);
                    }
                } elseif (is_array($r['finding'] ?? null)) {
                    $f = $r['finding'];
                    $add('dns:' . $dc['name'] . ':takeover', [
                        'type' => 'dns', 'severity' => 'fail',
                        'title' => __('{h} can be taken over: it points at an unclaimed {p} name', ['h' => $dc['name'], 'p' => (string) ($f['provider'] ?? '?')]),
                        'detail' => (string) ($f['evidence'] ?? ''), 'target' => $dc['name'], 'evidence' => 'takeover|' . (string) ($f['cname'] ?? '') . '|' . (string) ($f['reason'] ?? ''),
                    ]);
                }
            }
            // Email security records (SPF, DMARC) for in-scope domains that receive mail.
            foreach ($this->website->emailForClient($clientId) as $e) {
                foreach ((array) ($e['issues'] ?? []) as $code) {
                    $rule = ExposureRules::emailIssue((string) $code);
                    if ($rule['severity'] === 'info') {
                        continue;
                    }
                    $add("email:{$e['domain']}:{$code}", [
                        'type' => 'email', 'severity' => $rule['severity'], 'title' => $rule['text'],
                        'detail' => trim(($e['spf'] ?? '') !== '' ? 'SPF: ' . $e['spf'] : '') . ((($e['dmarc'] ?? '') !== '') ? ' DMARC: ' . $e['dmarc'] : ''),
                        'target' => (string) $e['domain'], 'evidence' => (string) $code . '|' . ($e['spf_all'] ?? '') . '|' . ($e['dmarc_policy'] ?? ''), 'asset_id' => null,
                    ]);
                }
            }
        }
        // Internal devices from inventory sources (NinjaOne, later the agent): unsupported OS, antivirus,
        // encryption, missing patches, and known vulnerabilities in installed software (same grading as external).
        if ($this->inventory !== null) {
            $patches = $this->inventory->patchesByDevice($clientId);
            foreach ($this->inventory->devicesForClient($clientId) as $d) {
                foreach (\Sentinel\Inventory\DeviceRules::issues($d, $patches[(int) $d['id']] ?? []) as $issue) {
                    if ($issue['severity'] === 'info') {
                        continue;
                    }
                    $add("dev:{$d['source']}:{$d['source_id']}:{$issue['code']}", [
                        'type' => \Sentinel\Inventory\DeviceRules::type($issue['code']), 'severity' => $issue['severity'], 'title' => $issue['text'],
                        'detail' => $issue['detail'], 'target' => (string) ($d['name'] !== '' ? $d['name'] : $d['source_id']),
                        // Evidence: the code plus what makes it this problem (OS build, patch list), so a false positive reopens when it changes.
                        // Unmanaged (1.65): only the RMM's name, so a decision survives a new address or an absence.
                        'evidence' => $issue['code'] === 'unmanaged' ? 'unmanaged|' . (string) $d['unmanaged'] : $issue['code'] . '|' . $d['os_build'] . '|' . mb_substr($issue['detail'], 0, 200),
                        'source' => (string) $d['source'], 'device_id' => (int) $d['id'],
                    ]);
                }
            }
            // Risky internal protocols (on-premises agent): SMBv1, SMB signing, RDP without NLA, Telnet, FTP, SNMP defaults, HTTP logins.
            foreach ($this->inventory->agentDevicesWithPorts($clientId) as $d) {
                foreach (\Sentinel\Agent\ProtocolRules::issues($d, $d['ports'], $this->eol) as $issue) {
                    foreach (explode(',', (string) ($d['ip_addresses'] ?? '')) as $pip) {
                        $protoByIp[trim($pip)][$issue['code']] = true; // pen-test findings don't repeat these (below)
                    }
                    $add("proto:{$d['source']}:{$d['source_id']}:{$issue['code']}", [
                        'type' => 'device', 'severity' => $issue['severity'], 'title' => $issue['text'], 'detail' => $issue['detail'],
                        'target' => (string) $d['name'], 'evidence' => (string) ($issue['evidence'] ?? $issue['code']), 'source' => (string) $d['source'], 'device_id' => (int) $d['id'],
                    ]);
                }
            }
            // Active Directory (on-premises agent, per site): what the last successful directory read found, and devices
            // heard sending LLMNR/NetBIOS name requests. Stored results only change on a successful read or listen.
            $dirs = $this->db->prepare("SELECT d.site_id, d.domain, d.results, s.name AS site_name FROM site_directory d JOIN sites s ON s.id = d.site_id WHERE d.client_id = :c AND d.results IS NOT NULL");
            $dirs->execute(['c' => $clientId]);
            foreach ($dirs->fetchAll() as $d) {
                foreach (\Sentinel\Agent\DirectoryRules::issues((array) json_decode((string) $d['results'], true)) as $issue) {
                    $add("ad:{$d['site_id']}:{$issue['code']}", [
                        'type' => 'directory', 'severity' => $issue['severity'], 'title' => $issue['text'], 'detail' => $issue['detail'],
                        'target' => (string) $d['domain'], 'evidence' => $issue['evidence'], 'source' => 'agent',
                    ]);
                }
            }
            $heard = $this->db->prepare('SELECT id, name, llmnr_results FROM sites WHERE client_id = :c AND llmnr_results IS NOT NULL');
            $heard->execute(['c' => $clientId]);
            $sitesHeard = $heard->fetchAll();
            if ($sitesHeard !== []) {
                $names = $this->db->prepare("SELECT ip_addresses, name FROM devices WHERE client_id = :c AND source = 'agent' AND removed_at IS NULL");
                $names->execute(['c' => $clientId]);
                $byIp = [];
                foreach ($names->fetchAll() as $dev) {
                    $byIp[(string) $dev['ip_addresses']] = (string) $dev['name'] !== (string) $dev['ip_addresses'] ? (string) $dev['name'] : '';
                }
                foreach ($sitesHeard as $site) {
                    $issue = \Sentinel\Agent\DirectoryRules::nameIssue((array) json_decode((string) $site['llmnr_results'], true), static fn (string $ip): string => $byIp[$ip] ?? '');
                    if ($issue !== null) {
                        $add("names:{$site['id']}:{$issue['code']}", [
                            'type' => 'directory', 'severity' => $issue['severity'], 'title' => $issue['text'], 'detail' => $issue['detail'],
                            'target' => (string) $site['name'], 'evidence' => $issue['evidence'], 'source' => 'agent',
                        ]);
                    }
                }
            }
            // Certificates of internal services (on-premises agent): only problems that matter inside a network
            // (expired, old TLS, weak key); self-signed and name mismatches are normal on internal devices.
            foreach ($this->inventory->internalTls($clientId) as $t) {
                foreach (\Sentinel\Agent\AgentService::internalTlsIssues($t['tls']) as $issue) {
                    $add("dport:{$t['source']}:{$t['source_id']}:{$t['port']}:{$issue['code']}", [
                        'type' => 'tls', 'severity' => $issue['severity'], 'title' => $issue['text'],
                        'detail' => __('Certificate {cn} issued by {issuer}, valid until {until} UTC.', ['cn' => $t['tls']['subject_cn'] ?: '?', 'issuer' => $t['tls']['issuer'] ?: '?', 'until' => $t['tls']['not_after'] ?? '?']),
                        'target' => $t['device_name'] . ':' . $t['port'], 'evidence' => $issue['code'] . '|' . ($t['tls']['subject_cn'] ?? '') . '|' . ($t['tls']['not_after'] ?? ''),
                        'source' => (string) $t['source'], 'device_id' => (int) $t['device_id'],
                    ]);
                }
            }
            // Signed-in Linux servers (1.78): missing security updates per server (from the distribution's own data), and a
            // changed host key that stopped sign-in. Only servers read at least once; stored results change only on a read.
            $linux = $this->db->prepare("SELECT t.*, d.name AS device_name FROM ssh_targets t LEFT JOIN devices d ON d.id = t.device_id WHERE t.client_id = :c");
            $linux->execute(['c' => $clientId]);
            $linuxTargets = $linux->fetchAll();
            if ($linuxTargets !== []) {
                $vulnRows = $this->db->prepare('SELECT v.* FROM ssh_vulns v JOIN ssh_targets t ON t.id = v.target_id WHERE t.client_id = :c');
                $vulnRows->execute(['c' => $clientId]);
                $byTarget = [];
                foreach ($vulnRows->fetchAll() as $v) {
                    $byTarget[(int) $v['target_id']][] = $v;
                }
                $kevSet = [];
                $cveList = array_values(array_unique(array_merge([], ...array_map(static fn (array $l): array => array_column($l, 'cve'), array_values($byTarget)))));
                foreach (array_chunk($cveList, 500) as $chunk) {
                    $k = $this->db->prepare('SELECT cve_id FROM kev_catalog WHERE cve_id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')');
                    $k->execute($chunk);
                    foreach ($k->fetchAll(PDO::FETCH_COLUMN) as $id) {
                        $kevSet[(string) $id] = true;
                    }
                }
                foreach ($linuxTargets as $t) {
                    $name = (string) ($t['device_name'] ?? '') !== '' && (string) $t['device_name'] !== (string) $t['ip'] ? $t['device_name'] . ' (' . $t['ip'] . ')' : (string) $t['ip'];
                    $deviceId = $t['device_id'] !== null ? (int) $t['device_id'] : null;
                    foreach ([\Sentinel\Agent\LinuxRules::updatesIssue($t, $byTarget[(int) $t['id']] ?? [], $kevSet), \Sentinel\Agent\LinuxRules::hostKeyIssue($t)] as $issue) {
                        if ($issue === null) {
                            continue;
                        }
                        $add("linux:{$t['id']}:{$issue['code']}", [
                            'type' => $issue['code'] === 'linux_updates' ? 'vuln' : 'device', 'severity' => $issue['severity'], 'title' => $issue['text'], 'detail' => $issue['detail'],
                            'target' => $name, 'evidence' => $issue['evidence'], 'cve_id' => $issue['cve'] ?? null, 'source' => 'agent', 'device_id' => $deviceId,
                            'cves' => isset($issue['exploited']) ? array_fill_keys($issue['exploited'], 'k') : null,
                        ]);
                    }
                }
            }
            // Signed-in Windows servers (1.79): missing security updates per server (its build against Microsoft's data), and a
            // changed certificate key that stopped sign-in. Only servers read at least once.
            $win = $this->db->prepare("SELECT t.*, d.name AS device_name FROM winrm_targets t LEFT JOIN devices d ON d.id = t.device_id WHERE t.client_id = :c");
            $win->execute(['c' => $clientId]);
            $winTargets = $win->fetchAll();
            if ($winTargets !== []) {
                $missRows = $this->db->prepare('SELECT m.* FROM winrm_missing m JOIN winrm_targets t ON t.id = m.target_id WHERE t.client_id = :c');
                $missRows->execute(['c' => $clientId]);
                $missing = [];
                foreach ($missRows->fetchAll() as $m) {
                    $missing[(int) $m['target_id']][] = $m;
                }
                $winKev = [];
                $cveList = array_values(array_unique(array_merge([], ...array_map(static fn (array $l): array => array_column($l, 'cve'), array_values($missing)))));
                foreach (array_chunk($cveList, 500) as $chunk) {
                    $k = $this->db->prepare('SELECT cve_id FROM kev_catalog WHERE cve_id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')');
                    $k->execute($chunk);
                    foreach ($k->fetchAll(PDO::FETCH_COLUMN) as $id) {
                        $winKev[(string) $id] = true;
                    }
                }
                foreach ($winTargets as $t) {
                    $label = (string) ($t['device_name'] ?? '') !== '' ? (string) $t['device_name'] : (string) $t['computer_name'];
                    $name = $label !== '' && $label !== (string) $t['ip'] ? $label . ' (' . $t['ip'] . ')' : (string) $t['ip'];
                    $deviceId = $t['device_id'] !== null ? (int) $t['device_id'] : null;
                    foreach ([\Sentinel\Agent\WindowsRules::updatesIssue($t, $missing[(int) $t['id']] ?? [], $winKev), \Sentinel\Agent\WindowsRules::certificateIssue($t)] as $issue) {
                        if ($issue === null) {
                            continue;
                        }
                        $add("windows:{$t['id']}:{$issue['code']}", [
                            'type' => $issue['code'] === 'windows_updates' ? 'vuln' : 'device', 'severity' => $issue['severity'], 'title' => $issue['text'], 'detail' => $issue['detail'],
                            'target' => $name, 'evidence' => $issue['evidence'], 'cve_id' => $issue['cve'] ?? null, 'source' => 'agent', 'device_id' => $deviceId,
                            'cves' => isset($issue['exploited']) ? array_fill_keys($issue['exploited'], 'k') : null,
                        ]);
                    }
                }
            }
            // One finding per device and program (not per CVE): it lists the CVEs and takes the grade of the worst one,
            // so a few months of browser updates can't turn into thousands of findings.
            $groups = [];
            foreach ($this->inventory->softwareVulns($clientId) as $v) {
                $sev = ExposureRules::vulnSeverity(['confidence' => $v['confidence'], 'in_kev' => $v['in_kev'], 'cvss_score' => $v['cvss_score'], 'cvss_severity' => $v['cvss_severity']]);
                if ($sev === 'info') {
                    continue;
                }
                $g = &$groups[$v['source'] . ':' . $v['source_id'] . ':' . $v['product']];
                $g ??= ['v' => $v, 'sev' => 'warn', 'cves' => [], 'kev' => 0, 'worst' => $v, 'lead' => [0, 0, 0, -1.0], 'conf' => (string) $v['confidence']];
                $g['cves'][(string) $v['cve_id']] = Confidence::mark((string) $v['confidence'], $sev, (int) $v['in_kev'] === 1);
                // 1.85.1: the group's confidence is its strongest CVE's (rows come in no particular order).
                $g['conf'] = Confidence::strongest($g['conf'], (string) $v['confidence']);
                $g['sev'] = $sev === 'fail' ? 'fail' : $g['sev'];
                // 1.85.1 (review): an unverified known-exploited CVE never makes the group "known exploited" (title, ticket,
                // deadline, Fix first): it counts, and leads, only when its match is not unverified.
                $kevCounts = static fn (array $x): int => (int) $x['in_kev'] === 1 && $x['confidence'] !== 'unverified' ? 1 : 0;
                $g['kev'] += $kevCounts($v);
                // The lead CVE is one that carries the group's grade: known exploited, then a Fail, then anything that is not
                // unverified, then the score. An unverified CVE never leads a group that has a better match.
                $lead = [$kevCounts($v), $sev === 'fail' ? 1 : 0, $v['confidence'] !== 'unverified' ? 1 : 0, (float) ($v['cvss_score'] ?? 0)];
                if ($lead > $g['lead']) {
                    $g['worst'] = $v;
                    $g['lead'] = $lead;
                }
                unset($g);
            }
            foreach ($groups as $key => $g) {
                $v = $g['v'];
                $w = $g['worst'];
                ksort($g['cves']);
                $cves = array_map('strval', array_keys($g['cves']));
                $n = count($cves);
                // Unverified CVEs in a group with better matches are named as such, never as "confirmed for that version".
                $unsure = $g['conf'] === 'unverified' ? [] : array_map('strval', array_keys(array_filter($g['cves'], static fn (string $m): bool => $m[0] === '0')));
                // 1.57.2: the version the CVEs were matched against is in the title and first in the details. A service
                // the agent found is stored as "Product (port N)": the version goes after the product, before the port.
                $version = trim((string) $v['version']);
                $product = (string) $v['product'];
                $component = preg_match('/^(.*) \(port (\d+)\)$/', $product, $pm) === 1
                    ? trim($pm[1] . ' ' . ($version !== '' ? $version : __('(version unknown)'))) . ' ' . __('(port {p})', ['p' => $pm[2]])
                    : trim($product . ' ' . ($version !== '' ? $version : __('(version unknown)')));
                $add("devvuln:{$key}", [
                    'type' => 'vuln', 'severity' => $g['sev'],
                    'title' => ($g['kev'] > 0 ? __('Known exploited: ') : '') . __('{component}: {n} known CVE(s)', ['n' => $n, 'component' => $component])
                        . ' ' . __('(worst: {cve}, {score} {sev})', ['cve' => $w['cve_id'], 'score' => $w['cvss_score'] ?? '?', 'sev' => ucfirst(strtolower((string) $w['cvss_severity']))]),
                    'detail' => trim(($version !== '' ? __('Installed version: {v}.', ['v' => $version]) : __('Installed version: not reported.')) . ' '
                        . match ($g['conf']) { 'confirmed' => $unsure === [] ? __('These CVEs are confirmed for that version.') : __('{n} of these CVEs are unverified (no usable version range), not confirmed: {list}.', ['n' => count($unsure), 'list' => implode(', ', array_slice($unsure, 0, 5)) . (count($unsure) > 5 ? ' …' : '')]), 'distro' => __('A distribution build: the fixes may be backported, check the package version.'), 'unverified' => self::unverifiedText() . '.', default => __('The version is unknown, so these CVEs are possible, not confirmed.') }
                        . ' ' . __('CVEs: {list}', ['list' => implode(', ', array_slice($cves, 0, 30)) . ($n > 30 ? ' …' : '')]) . ' ' . __('Update {product} to the latest version.', ['product' => preg_replace('/ \(port \d+\)$/', '', $product)])),
                    'target' => (string) $v['device_name'], 'evidence' => $g['conf'] . '|' . $v['product'] . ' ' . $v['version'], 'cve_id' => (string) $w['cve_id'],
                    'source' => (string) $v['source'], 'device_id' => (int) $v['device_id'], 'cves' => $g['cves'],
                ]);
            }
        }
        // Pen-test engagements (1.39): each fail/warn issue an engagement confirmed is a finding. For each host and kind
        // of test, the newest engagement that ran that test on that host decides, so a retest resolves what it no longer
        // finds, and a retest without a test never resolves that test's findings. Issues a regular check already
        // reports for the same address (exposed ports and Telnet from external scans; the agent's protocol checks)
        // are not repeated.
        $this->pentestIssues($clientId, $add, $issues, $protoByIp);
        return $issues;
    }

    /** Codes the agent's own protocol checks (ProtocolRules) judge on every sweep: newer agent data wins over a pen test. */
    private const AGENT_PROTOCOL_CODES = ['ftp', 'http_login', 'rdp_no_nla', 'smb1', 'smb_signing', 'snmp_private', 'snmp_public', 'telnet', 'snmp_v2c', 'long_uptime', 'firmware_eol'];

    /**
     * Pen-test findings (1.39; rules tightened in 1.39.1 after review).
     *
     * - Only approved, not cancelled engagements; only Fail and Warning results.
     * - For each origin, host and test, the newest engagement that really ran that test on that host decides: a host
     *   result counts for a test only when it is complete (nmap finished: not stopped, timed out or failed) and holds
     *   that test's evidence (UDP answers, the share check where port 445 was open, the credential results). So a
     *   retest that was stopped, or skipped a test, never resolves that test's findings.
     * - Open-port results (test ''): a retest decides them only if it scanned all ports, or the engagement that found
     *   them didn't either (the same rule as the retest letter, EngagementReport::compare).
     * - Not repeated, and never revived from old evidence: a problem a regular check covers with data at least as new
     *   as the pen test (the external scan saw that port, open or closed, since; the agent swept that address since,
     *   for the codes its protocol checks judge).
     * - The masked default password stays in the pen-test report: the finding keeps only the account and service.
     *
     * Untrusted: the result rows (from the network, through Sentinel's scanner or an agent): analysed with fixed rules
     * (EngagementFindings), texts cut to length, escaped where shown.
     *
     * @param \Closure(string, array<string,mixed>):void $add
     * @param array<string, array<string,mixed>> $issues  what the other checks found (to avoid repeating them)
     * @param array<string, array<string,true>> $protoByIp  the agent's protocol issue codes per address
     */
    private function pentestIssues(int $clientId, \Closure $add, array $issues, array $protoByIp): void
    {
        $engs = $this->db->prepare("SELECT id, name, tests, window_start FROM engagements WHERE client_id = :c AND cancelled_at IS NULL AND approved_at IS NOT NULL ORDER BY window_start DESC, id DESC");
        $engs->execute(['c' => $clientId]);
        $engagements = $engs->fetchAll();
        if ($engagements === []) {
            return;
        }
        // When the regular checks last looked: the external scan per address and port, the agent's sweep per address.
        $svc = $this->db->prepare('SELECT a.ip, s.port, GREATEST(s.last_seen, COALESCE(s.closed_at, s.last_seen)) AS seen FROM services s JOIN assets a ON a.id = s.asset_id
                                   WHERE a.client_id = :c AND s.protocol = \'tcp\'');
        $svc->execute(['c' => $clientId]);
        $externalSeen = [];
        foreach ($svc->fetchAll() as $r) {
            $externalSeen[$r['ip'] . ':' . $r['port']] = (string) $r['seen'];
        }
        $dev = $this->db->prepare("SELECT ip_addresses, last_full_seen FROM devices WHERE client_id = :c AND source = 'agent' AND removed_at IS NULL AND last_full_seen IS NOT NULL");
        $dev->execute(['c' => $clientId]);
        $agentSeen = [];
        foreach ($dev->fetchAll() as $r) {
            foreach (explode(',', (string) $r['ip_addresses']) as $ip) {
                $ip = trim($ip);
                if ($ip !== '' && strcmp((string) $r['last_full_seen'], $agentSeen[$ip] ?? '') > 0) {
                    $agentSeen[$ip] = (string) $r['last_full_seen'];
                }
            }
        }
        $repo = new \Sentinel\Engagements\EngagementRepository($this->db);
        $decided = []; // origin|ip|test => ['id' => engagement that decides, 'full' => it scanned all ports]
        $silent = []; // origin|ip => [engagement, time]: the newest engagement got no answer at all there (1.85.2)
        foreach ($engagements as $e) {
            $tests = array_values(array_filter(explode(',', (string) $e['tests'])));
            $full = in_array('tcp_full', $tests, true);
            $results = $repo->results((int) $e['id']);
            if ($results === []) {
                continue;
            }
            $scannedAt = [];
            foreach ($results as $r) {
                $scannedAt[(string) $r['origin'] . '|' . (string) $r['ip']] = (string) $r['scanned_at'];
            }
            // A host that answered nothing proves nothing by itself (something may block Sentinel). Two engagements in a row, at
            // least 20 hours apart, that both got no answer do: whatever was found there earlier is no longer reachable.
            foreach ($results as $r) {
                $at = (string) $r['origin'] . '|' . (string) $r['ip'];
                if (($r['checks_list']['silent'] ?? false) !== true) {
                    $silent[$at] = null; // it answered (or wasn't tested to the end) in between
                    continue;
                }
                if (!array_key_exists($at, $silent)) {
                    $silent[$at] = ['id' => (int) $e['id'], 'at' => (string) $r['scanned_at']];
                } elseif ($silent[$at] !== null && strtotime($silent[$at]['at']) - strtotime((string) $r['scanned_at']) >= 20 * 3600) {
                    foreach (['', 'nse_safe', 'udp_common', 'anon_access', 'default_creds', 'templates'] as $t) {
                        $decided[$at . '|' . $t] ??= ['id' => $silent[$at]['id'], 'full' => true];
                    }
                }
            }
            foreach (\Sentinel\Engagements\EngagementFindings::analyse($results) as $f) {
                if (!in_array($f['severity'], ['fail', 'warn'], true)) {
                    continue; // "worth knowing" stays in the pen-test report only
                }
                $slot = $f['origin'] . '|' . $f['host'] . '|' . $f['test'];
                $d = $decided[$slot] ?? null;
                if ($d !== null && $d['id'] !== (int) $e['id'] && !($f['test'] === '' && !$d['full'] && $full)) {
                    continue; // a newer engagement ran this test on this host (all ports found here need an all-ports retest)
                }
                $at = $scannedAt[$f['origin'] . '|' . $f['host']] ?? '';
                $port = (int) (explode(':', $f['target'])[1] ?? 0);
                $regularNewer = $f['origin'] === 'external'
                    ? (str_starts_with($f['key'], 'exposed_') || $f['key'] === 'telnet') && strcmp($externalSeen[$f['host'] . ':' . $port] ?? '', $at) >= 0
                    : in_array($f['key'], self::AGENT_PROTOCOL_CODES, true) && strcmp($agentSeen[$f['host']] ?? '', $at) >= 0;
                $covered = ($f['origin'] === 'external' && (str_starts_with($f['key'], 'exposed_') || $f['key'] === 'telnet') && isset($issues['port:' . $f['target']]))
                    || ($f['origin'] === 'internal' && isset($protoByIp[$f['host']][$f['key']]));
                if ($covered || $regularNewer) {
                    continue;
                }
                $evidence = $f['key'] === 'default_login'
                    ? __('A published vendor default password worked (the masked password is in the pen-test report only).')
                    : $f['evidence'];
                $add('pentest:' . $f['key'] . ':' . $f['origin'] . ':' . $f['target'], [
                    'type' => 'pentest', 'severity' => $f['severity'], 'title' => $f['title'],
                    'detail' => $f['fix'] . ' ' . __('Found by the pen-test engagement "{name}" (#{id}).', ['name' => (string) $e['name'], 'id' => (int) $e['id']]),
                    'target' => $f['target'], 'evidence' => $f['key'] . '|' . mb_substr($evidence, 0, 400), 'source' => $f['origin'] === 'internal' ? 'agent' : 'external',
                ]);
            }
            // This engagement decides the slots it really covered for each host (also where it found nothing).
            foreach ($results as $r) {
                $ran = \Sentinel\Engagements\EngagementFindings::testsRan($r, $tests);
                foreach ($ran as $t => $yes) {
                    if ($yes) {
                        $decided[(string) $r['origin'] . '|' . (string) $r['ip'] . '|' . $t] ??= ['id' => (int) $e['id'], 'full' => $full];
                    }
                }
            }
        }
    }

    /** Insert a new open finding and its "opened" event. Returns the new ID. */
    private function insert(int $clientId, string $key, array $issue): int
    {
        $this->db->prepare(
            'INSERT INTO findings (client_id, asset_id, finding_key, finding_type, severity, title, detail, target, evidence, cve_id, cve_set, status, first_seen, last_seen, opened_at, source, device_id)
             VALUES (:c, :a, :k, :type, :sev, :t, :d, :tg, :ev, :cve, :cves, \'open\', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP(), :src, :dev)'
        )->execute([
            'c' => $clientId, 'a' => $issue['asset_id'], 'k' => $key, 'type' => $issue['type'], 'sev' => $issue['severity'],
            'src' => (string) $issue['source'], 'dev' => $issue['device_id'],
            't' => mb_substr($issue['title'], 0, 300), 'd' => mb_substr($issue['detail'], 0, 1000), 'tg' => mb_substr($issue['target'], 0, 320),
            'ev' => mb_substr($issue['evidence'], 0, 500), 'cve' => $issue['cve_id'], 'cves' => self::cveSet($key, $issue),
        ]);
        $id = (int) $this->db->lastInsertId();
        $this->event($id, 'opened', null, null);
        return $id;
    }

    /**
     * The key a finding is stored under. Long keys (IPv6 + long hostnames) keep a readable prefix plus a hash of the
     * whole key, so they never collide, and are never cut inside a character (1.39.1). Public for the CVE range dry
     * run (1.85.1), which must compute the same keys.
     */
    public static function storageKey(string $key): string
    {
        return strlen($key) > 190 ? mb_strcut($key, 0, 120, 'UTF-8') . '#' . hash('sha256', $key) : $key;
    }

    /** Finding keys of CVE matches, whose evidence starts with the match's confidence (1.85.1). */
    private const CVE_KEY_PREFIXES = ['vuln:', 'webvuln:', 'devvuln:'];

    /**
     * The CVEs a finding lists, sorted, as "CVE-ID:mark" (Confidence::mark) separated by commas (1.85.1). A multi-CVE
     * (devvuln) finding lists them all, a single-CVE finding its one CVE, a server's missing-updates finding only the
     * known-exploited ones ("" = none). Null for any other finding.
     *
     * @param array<string,mixed> $issue 'cves' is CVE => mark, or a plain list of CVEs without marks.
     */
    private static function cveSet(string $key, array $issue): ?string
    {
        $cves = $issue['cves'] ?? null;
        if (!is_array($cves)) {
            if (!self::isCveKey($key)) {
                return null;
            }
            $cves = array_filter([(string) ($issue['cve_id'] ?? '')]);
        }
        $out = [];
        foreach ($cves as $id => $mark) {
            $out[] = is_int($id) ? (string) $mark : $id . ':' . $mark;
        }
        sort($out);
        return implode(',', array_unique($out));
    }

    /**
     * Read a stored CVE list back: CVE => mark ('' when it was stored without one). Null when the finding has none:
     * then the CVE IDs in its details are used, or null when those were cut short or it is not a CVE finding.
     *
     * @param array<string,mixed> $row
     * @return array<string,string>|null
     */
    private static function storedCves(string $key, array $row): ?array
    {
        $out = [];
        if (($row['cve_set'] ?? null) !== null) {
            foreach (array_filter(explode(',', (string) $row['cve_set'])) as $item) {
                [$id, $mark] = explode(':', $item, 2) + [1 => ''];
                $out[$id] = $mark;
            }
            return $out;
        }
        if (!self::isCveKey($key) || str_contains((string) $row['detail'], '…')) {
            return null;
        }
        preg_match_all('/CVE-\d{4}-\d{4,7}/', (string) $row['detail'] . ' ' . (string) ($row['cve_id'] ?? ''), $m);
        return array_fill_keys($m[0], '');
    }

    /**
     * The CVE list kept with a standing decision: the one it was made on, so a CVE that drops out for a run and comes
     * back is still known. CVEs stored without a mark (before marks existed) take today's.
     *
     * @param array<string,mixed> $row
     * @param array<string,mixed> $issue
     */
    private static function keptCveSet(string $key, array $row, array $issue): ?string
    {
        $now = self::cveSet($key, $issue);
        if (($row['cve_set'] ?? null) === null) {
            return $now;
        }
        $marks = self::storedCves($key, ['cve_set' => (string) $now]) ?? [];
        $kept = [];
        foreach (self::storedCves($key, $row) ?? [] as $id => $mark) {
            $kept[$id] = $mark !== '' ? $mark : ($marks[$id] ?? '');
        }
        return self::cveSet($key, ['cves' => array_map(static fn (string $id): string => $id . ($kept[$id] !== '' ? ':' . $kept[$id] : ''), array_map('strval', array_keys($kept)))]);
    }

    /**
     * CVEs an accepted risk does not cover: known exploited now but not when it was accepted, or graded Fail now and
     * not listed as a Fail then. Never for a list that wasn't stored completely (then today's becomes the baseline).
     * Public for the CVE range dry run.
     *
     * @param array<string,mixed> $row   The stored finding.
     * @param array<string,mixed> $issue What the checks see now.
     * @return list<string>
     */
    public static function newSerious(string $key, array $row, array $issue): array
    {
        $old = self::storedCves($key, $row);
        $now = self::cveSet($key, $issue);
        if ($old === null || $now === null) {
            return [];
        }
        $out = [];
        foreach (self::storedCves($key, ['cve_set' => $now]) ?? [] as $id => $mark) {
            if (isset($old[$id]) && $old[$id] === '') {
                continue; // it was listed, but not how: no telling whether this is new
            }
            foreach (['k', 'f'] as $flag) {
                if (str_contains($mark, $flag) && !str_contains($old[$id] ?? '', $flag)) {
                    $out[] = (string) $id;
                    break;
                }
            }
        }
        return $out;
    }

    /** True for the finding keys of CVE matches (CVE_KEY_PREFIXES). */
    private static function isCveKey(string $key): bool
    {
        foreach (self::CVE_KEY_PREFIXES as $p) {
            if (str_starts_with($key, $p)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a decision made on a finding (false positive, or accepted before it resolved) still applies to what the
     * checks see now (1.85.1). Other findings: only with the same evidence. A CVE finding: yes when at most the
     * installed version changed, i.e. no CVE's confidence rose (unverified < possible < distro < confirmed), also not
     * one inside a group that was already confirmed, and no CVE appeared that the finding did not list when the decision
     * was made. Anything else: no, it is reopened.
     *
     * Rows stored before 1.85.1 have no CVE list: it is read from the CVE IDs in their details; when those were cut
     * short ("…", over 30 CVEs), only the confidence rule applies that once, and the full list is stored from then on.
     * Untrusted: evidence and details come from scan and inventory data; only CVE IDs and the confidence prefix are read.
     *
     * @param array<string,mixed> $row   The stored finding.
     * @param array<string,mixed> $issue What the checks see now.
     */
    public static function decisionHolds(string $key, array $row, array $issue): bool
    {
        if (!self::isCveKey($key)) {
            // Since 1.85.3 a port's service name also says whether it is encrypted ("ssl/...", "https"). That alone is the same
            // open port: it must not reopen what was decided before.
            $plain = static fn (string $e): string => preg_match('/^(port:|pentest:(exposed_|telnet|vnc))/', $key) === 1 ? str_replace(['|ssl/', '|https'], ['|', '|http'], str_starts_with($e, 'ssl/') ? substr($e, 4) : $e) : $e;
            return $plain((string) $row['evidence']) === $plain((string) $issue['evidence']);
        }
        // A CVE finding: even with the same evidence (same version), newer data can add a CVE or make one's match stronger.
        $old = self::storedCves($key, $row);
        $now = self::storedCves($key, ['cve_set' => (string) self::cveSet($key, $issue)]) ?? [];
        $marked = $old !== null;
        foreach ($now as $id => $mark) {
            if ($old !== null && !isset($old[$id])) {
                return false; // a CVE the decision never covered
            }
            if ($mark === '' || ($old[$id] ?? '') === '') {
                $marked = false;
            } elseif ((int) $mark[0] > (int) $old[$id][0]) {
                return false; // this CVE's own match got stronger
            }
        }
        if ($marked) {
            return true;
        }
        // Not every CVE's confidence is known (stored before marks existed): compare the findings' own confidence.
        $was = Confidence::of((string) $row['evidence']);
        $is = Confidence::of((string) $issue['evidence']);
        return $was !== null && $is !== null && Confidence::RANK[$is] <= Confidence::RANK[$was];
    }

    /**
     * Wording for an unverified match (1.85.1).
     */
    private static function unverifiedText(): string
    {
        return __('unverified: NVD gives no usable version range for it, or the version is too vague to check, so it is not confirmed and opens no ticket');
    }

    /** Append a history event. */
    private function event(int $findingId, string $event, ?int $userId, ?string $note): void
    {
        $this->db->prepare('INSERT INTO finding_events (finding_id, event, user_id, note, created_at) VALUES (:f, :e, :u, :n, UTC_TIMESTAMP())')
            ->execute(['f' => $findingId, 'e' => $event, 'u' => $userId, 'n' => $note]);
    }
}
