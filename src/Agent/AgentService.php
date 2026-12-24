<?php

declare(strict_types=1);

namespace Sentinel\Agent;

use PDO;
use Sentinel\Alerts\AlertService;
use Sentinel\Findings\FindingsEngine;
use Sentinel\Inventory\InventoryRepository;
use Sentinel\Scope\ScopeService;
use Sentinel\Scanning\ScanWindow;
use Sentinel\Vulns\VulnMatcher;

/**
 * The server side of on-premises agents: scheduling jobs, signing them for
 * the agent, and taking in results.
 *
 * Scope: a job is only ever signed for the agent's OWN site and client, with
 * that site's signed internal authorisation (re-verified at hand-out); its
 * targets are the authorisation's networks, or hosts inside them (resuming an
 * unfinished scan). The agent pinned its site and client at enrolment and
 * checks both signatures, its site and client, and that every target lies
 * inside the signed ranges. Results are accepted only for addresses inside
 * the job's authorisation, and not at all once it is revoked.
 *
 * Schedule (per site with an active agent and authorisation, not paused):
 * scheduled jobs start only inside the client's scan window and are stopped
 * when it closes; an unfinished full scan resumes with the hosts it didn't
 * reach in the next window. A full scan (discovery, ports, service versions,
 * certificates, start pages) is due weekly after the last complete one; a
 * light sweep (which devices are there) daily, for new-device alerts.
 * Admins' "Scan now" jobs ignore the window.
 *
 * Untrusted: everything in agent results. It is validated (addresses in
 * scope, numbers in range, known values), cleaned, shortened and capped.
 * Ports of a device are replaced only when the agent finished scanning it.
 */
final class AgentService
{
    public const FULL_DAYS = 7;
    /** Seconds a full scan listens for LLMNR/NetBIOS name requests. */
    public const LISTEN_SECONDS = 120;
    /** Quiet listens in a row before devices heard earlier no longer count. */
    public const QUIET_LISTENS = 3;
    public const LIGHT_HOURS = 20;
    public const JOB_HOURS = 12;
    public const MAX_HOSTS = 20000;
    public const MAX_PORTS_PER_HOST = 200;
    /** Most hosts a resumed full scan carries over. */
    public const MAX_RESUME = 5000;
    /** Devices no completed host scan has seen for this long are marked removed. */
    public const REMOVE_AFTER_DAYS = 30;
    /** Hosts saved per database transaction while taking in results. */
    private const BATCH = 250;
    /** Common internal service ports for full scans (TCP connect scan, gentle). */
    public const PORTS = [21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515, 548, 587, 631, 636, 873, 902, 993, 995, 1433, 1521, 2049,
        3000, 3306, 3389, 5000, 5001, 5432, 5900, 5985, 5986, 6379, 8000, 8006, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9100, 9200, 10000, 27017];
    /** Certificate problems that are findings for internal devices (self-signed and name mismatches are normal inside). */
    private const INTERNAL_TLS = ['cert_expired' => 'warn', 'tls_old_protocol' => 'warn', 'cert_weak_key' => 'warn'];

    /** Uses the stores and services of the other steps. */
    public function __construct(
        private readonly PDO $db,
        private readonly AgentRepository $agents,
        private readonly Signer $signer,
        private readonly ScopeService $scope,
        private readonly InventoryRepository $inventory,
        private readonly ?VulnMatcher $matcher,
        private readonly ?FindingsEngine $findings,
        private readonly ?AlertService $alerts,
        private readonly ?DirectoryRepository $directory = null,
        private readonly int $listenSeconds = self::LISTEN_SECONDS,
    ) {
    }

    /**
     * Queue due jobs for every site with an active agent (worker).
     *
     * @return int Jobs queued.
     */
    public function scheduleDue(): int
    {
        if ($this->scope->globallyPaused()) {
            return 0;
        }
        $count = 0;
        $sites = $this->db->query(
            "SELECT s.id AS site_id, s.client_id, c.timezone, c.scan_window_start, c.scan_window_end, c.scanning_paused, s.scanning_paused AS site_paused,
                    (SELECT MAX(a.id) FROM agents a WHERE a.site_id = s.id AND a.status = 'active') AS agent_id
             FROM sites s JOIN clients c ON c.id = s.client_id AND c.is_archived = 0 AND c.is_demo = 0
             WHERE EXISTS (SELECT 1 FROM agents a WHERE a.site_id = s.id AND a.status = 'active')"
        )->fetchAll();
        foreach ($sites as $s) {
            $siteId = (int) $s['site_id'];
            if ((int) $s['scanning_paused'] === 1 || (int) $s['site_paused'] === 1 || !ScanWindow::isOpen($s) || $this->agents->openJobs($siteId) > 0) {
                continue;
            }
            $auth = $this->agents->activeAuthorisation($siteId, ScopeService::today((string) $s['timezone']));
            if ($auth === null) {
                continue;
            }
            // An unfinished full scan of the last week resumes with the hosts it didn't reach.
            $lastFull = $this->db->prepare("SELECT status, summary, created_at FROM agent_jobs WHERE site_id = :s AND kind = 'full' AND status IN ('done','partial') ORDER BY id DESC LIMIT 1");
            $lastFull->execute(['s' => $siteId]);
            $lf = $lastFull->fetch() ?: null;
            $remaining = [];
            if ($lf !== null && $lf['status'] === 'partial' && strtotime($lf['created_at'] . ' UTC') > time() - self::FULL_DAYS * 86400) {
                $remaining = array_values(array_filter((array) (json_decode((string) $lf['summary'], true)['remaining'] ?? []), static fn ($ip): bool => is_string($ip)
                    && filter_var($ip, FILTER_VALIDATE_IP) !== false && InternalRanges::allWithin([$ip], $auth['ranges_list'])));
            }
            $doneFull = $this->db->prepare("SELECT MAX(created_at) FROM agent_jobs WHERE site_id = :s AND kind = 'full' AND status = 'done'");
            $doneFull->execute(['s' => $siteId]);
            $doneAt = $doneFull->fetchColumn();
            $lastAny = $this->db->prepare("SELECT MAX(created_at) FROM agent_jobs WHERE site_id = :s AND status NOT IN ('cancelled','expired','failed')");
            $lastAny->execute(['s' => $siteId]);
            $anyAt = $lastAny->fetchColumn();
            // A full scan that failed (its results were refused, say) is tried again after a day, not at every run (1.85.2).
            $failed = $this->db->prepare("SELECT COUNT(*) FROM agent_jobs WHERE site_id = :s AND kind = 'full' AND trigger_type = 'scheduled' AND status = 'failed' AND created_at > UTC_TIMESTAMP() - INTERVAL 20 HOUR
                                          AND id > COALESCE((SELECT MAX(id) FROM agent_jobs WHERE site_id = :s2 AND kind = 'full' AND status IN ('done','partial')), 0)");
            $failed->execute(['s' => $siteId, 's2' => $siteId]);
            $wait = (int) $failed->fetchColumn() > 0;
            if ($remaining !== [] && !$wait) {
                $targets = array_map(static fn (string $ip): string => $ip . (str_contains($ip, ':') ? '/128' : '/32'), array_slice($remaining, 0, self::MAX_RESUME));
                $this->agents->queueJob((int) $s['agent_id'], (int) $s['client_id'], $siteId, (int) $auth['id'], 'full', 'scheduled', null, self::PORTS, self::JOB_HOURS, $targets);
                $count++;
            } elseif (!$wait && ($doneAt === null || $doneAt === false || strtotime($doneAt . ' UTC') < time() - self::FULL_DAYS * 86400)) {
                $this->agents->queueJob((int) $s['agent_id'], (int) $s['client_id'], $siteId, (int) $auth['id'], 'full', 'scheduled', null, self::PORTS, self::JOB_HOURS);
                $count++;
            } elseif ($anyAt === null || $anyAt === false || strtotime($anyAt . ' UTC') < time() - self::LIGHT_HOURS * 3600) {
                $this->agents->queueJob((int) $s['agent_id'], (int) $s['client_id'], $siteId, (int) $auth['id'], 'light', 'scheduled', null, [], self::JOB_HOURS);
                $count++;
            }
        }
        return $count;
    }

    /**
     * True if a job may run now: scheduled jobs only inside the client's scan window ("Scan now" jobs any time).
     *
     * @param array<string,mixed> $job
     * @param array<string,mixed> $agent Authenticated agent with its client's window.
     */
    public static function inWindow(array $job, array $agent): bool
    {
        return $job['trigger_type'] === 'manual' || ScanWindow::isOpen($agent);
    }

    /**
     * The signed form of a job for its agent, or null when it may not run.
     *
     * @param array<string,mixed> $job   agent_jobs row.
     * @param array<string,mixed> $agent authenticated agent (with timezone).
     * @return array{payload:string, signature:string}|null
     */
    public function signedJob(array $job, array $agent): ?array
    {
        // Only the agent's own site and client: a job row pointing elsewhere (e.g. a changed database) is never signed.
        if ((int) $job['agent_id'] !== (int) $agent['id'] || (int) $job['site_id'] !== (int) $agent['site_id'] || (int) $job['client_id'] !== (int) $agent['client_id']) {
            return null;
        }
        $auth = $this->agents->activeAuthorisation((int) $job['site_id'], ScopeService::today((string) $agent['timezone']));
        if ($auth === null || (int) $auth['id'] !== (int) $job['authorisation_id']) {
            return null;
        }
        $targets = $auth['ranges_list'];
        if ($job['targets'] !== null && trim((string) $job['targets']) !== '') {
            $targets = array_values(array_filter(array_map('trim', explode("\n", (string) $job['targets']))));
            if ($targets === [] || !InternalRanges::allWithin($targets, $auth['ranges_list'])) {
                return null;
            }
        }
        $ports = array_values(array_filter(array_map('intval', explode(',', (string) $job['ports'])), static fn (int $p): bool => $p > 0 && $p < 65536));
        $extra = [];
        $udp = $job['kind'] === 'full' ? [161] : [];
        $expires = str_replace(' ', 'T', (string) $job['expires_at']) . 'Z';
        if ($job['kind'] === 'engagement') {
            // An engagement's internal tests: only while it is active, only its ranges for this site (inside the signed
            // authorisation, checked above), with its exclusions, tests, intensity and end time, all signed.
            $engagements = new \Sentinel\Engagements\EngagementRepository($this->db);
            $e = $engagements->find((int) ($job['engagement_id'] ?? 0));
            if ($e === null || (int) $e['client_id'] !== (int) $job['client_id'] || !$engagements->isActive((int) $e['id'])) {
                return null;
            }
            foreach ($targets as $t) {
                if (!\Sentinel\Engagements\EngagementRepository::internalAllows(array_filter($e['targets'], static fn (array $x): bool => $x['kind'] === 'internal'), (int) $job['site_id'], $t)) {
                    return null;
                }
            }
            $exclusions = [];
            foreach ($e['targets'] as $x) {
                if ($x['kind'] === 'exclude' && $x['entry_type'] !== 'domain' && isset(InternalRanges::parse((string) $x['value'])['cidr'])) {
                    $exclusions[] = (string) InternalRanges::parse((string) $x['value'])['cidr'];
                }
            }
            $tests = $e['tests_list'];
            $ports = in_array('tcp_full', $tests, true) ? [] : self::PORTS; // [] with tcp_full: all 65,535 TCP ports
            $udp = in_array('udp_common', $tests, true) ? [123, 161, 1900] : []; // NTP, SNMP, SSDP
            $ends = str_replace(' ', 'T', (string) $e['window_end']) . 'Z';
            $expires = min($expires, $ends);
            $extra['engagement'] = ['id' => (int) $e['id'], 'tests' => $tests, 'exclusions' => $exclusions, 'ends_at' => $ends];
            if (in_array('default_creds', $tests, true)) {
                // Re-runs never try an account twice: hosts already tested are skipped; a retest re-checks only what worked.
                $plan = $engagements->credsPlan($e);
                $inSite = static fn (string $ip): bool => InternalRanges::allWithin([$ip], $targets);
                $extra['engagement']['creds_done'] = array_values(array_slice(array_filter(array_map('strval', array_keys($plan['done'])), $inSite), 0, 4096));
                $extra['engagement']['creds_retest'] = $plan['retest'] === null ? null
                    : array_slice(array_filter($plan['retest'], static fn ($v, $ip): bool => $inSite((string) $ip), ARRAY_FILTER_USE_BOTH), 0, 4096, true);
            }
            $extra['timing'] = $e['intensity'] === 'normal' ? 'normal' : 'gentle';
        }
        if ($job['kind'] === 'full') {
            // Active Directory checks: only with a domain controller inside the signed ranges (the agent checks again).
            // The password isn't in the job: the agent holds it, sealed. The trusted certificate fingerprint is.
            $dir = $this->directory?->find((int) $job['site_id']);
            if ($dir !== null && InternalRanges::allWithin([(string) $dir['dc_ip']], $auth['ranges_list'])) {
                $extra['directory'] = ['domain' => (string) $dir['domain'], 'dc_ip' => (string) $dir['dc_ip'], 'cert_trusted' => (string) $dir['cert_trusted']];
            }
            $extra['listen'] = max(0, min(300, $this->listenSeconds));
            // 1.71: read the devices' model, firmware and uptime over SNMP, once this agent holds the site's credentials.
            $snmpRepo = new SnmpRepository($this->db);
            $snmpTargets = array_values(array_filter(SnmpRepository::targets($snmpRepo->find((int) $job['site_id'])),
                static fn (string $r): bool => InternalRanges::allWithin([$r], $auth['ranges_list'])));
            if (in_array(161, $udp, true) && $snmpTargets !== [] && $snmpRepo->ready((int) $job['site_id'], (int) $agent['id'])) {
                $extra['snmp_read'] = true;
                $extra['snmp_targets'] = $snmpTargets; // the only addresses the credentials are sent to (signed)
            }
            // 1.78: the Linux servers to sign in to over SSH (listed by an admin, inside the signed ranges, with their pinned
            // host keys; a server whose key changed is left out until an admin accepts the new one). Agents from 1.78.0.
            if (!\Sentinel\System\ReleaseManifest::newer(SshRepository::AGENT_SINCE, (string) ($agent['version'] ?? ''))) {
                $sshTargets = (new SshRepository($this->db))->jobTargets((int) $job['site_id'], (int) $agent['id'], $auth['ranges_list']);
                if ($sshTargets !== []) {
                    $extra['ssh'] = $sshTargets;
                }
            }
            // 1.79: the Windows servers to sign in to over WinRM (listed by an admin, inside the signed ranges, with their
            // pinned certificate keys; only once this agent holds the site's account; a server whose key changed is left
            // out until an admin accepts the new one). Agents from 1.79.0.
            if (!\Sentinel\System\ReleaseManifest::newer(WinRmRepository::AGENT_SINCE, (string) ($agent['version'] ?? ''))) {
                $winrmTargets = (new WinRmRepository($this->db))->jobTargets((int) $job['site_id'], (int) $agent['id'], $auth['ranges_list']);
                if ($winrmTargets !== []) {
                    $extra['winrm'] = $winrmTargets;
                }
            }
        }
        // The site's scan gentleness (an nmap timing profile; never faster than -T3), signed like the targets.
        $timing = (string) ($agent['agent_timing'] ?? 'gentle');
        $extra['timing'] ??= isset(\Sentinel\Scanning\NmapRunner::PROFILES[$timing]) ? $timing : 'gentle';
        return $this->signer->sign($extra + [
            'v' => 1, 'type' => 'agent_job', 'job_id' => (int) $job['id'], 'agent_id' => (int) $agent['id'], 'site_id' => (int) $job['site_id'], 'client_id' => (int) $job['client_id'],
            'kind' => (string) $job['kind'], 'ports' => $ports, 'targets' => $targets,
            // UDP ports the agent may send to (full scans: SNMP's read of the default communities).
            'udp_ports' => $udp,
            'issued_at' => gmdate('Y-m-d\TH:i:s\Z'), 'expires_at' => $expires,
            'authorisation' => ['payload' => (string) $auth['signed_payload'], 'signature' => (string) $auth['signature']],
        ]);
    }

    /**
     * Take in a job's results from its agent (the caller has claimed the job with claimIngest()).
     *
     * @param array<string,mixed> $job   agent_jobs row (sent to this agent).
     * @param array<string,mixed> $agent authenticated agent.
     * @param array<string,mixed> $data  decoded results (untrusted).
     * @return array{accepted:int, rejected:int, new_devices:int, status:string}
     */
    public function ingest(array $job, array $agent, array $data): array
    {
        $status = in_array($data['status'] ?? '', ['done', 'partial', 'failed', 'cancelled'], true) ? (string) $data['status'] : 'failed';
        $auth = $this->db->prepare('SELECT signed_payload, signature, revoked_at FROM internal_authorisations WHERE id = :id');
        $auth->execute(['id' => (int) $job['authorisation_id']]);
        $a = $auth->fetch();
        $ranges = [];
        if ($a !== false && $a['revoked_at'] === null && Signer::verify((string) $a['signed_payload'], (string) $a['signature'], $this->signer->publicKey())) {
            $ranges = array_values(array_map('strval', (array) (json_decode((string) $a['signed_payload'], true)['ranges'] ?? [])));
        }
        $siteId = (int) $job['site_id'];
        $clientId = (int) $job['client_id'];
        if ($job['kind'] === 'engagement' && $ranges !== []) {
            return $this->ingestEngagement($job, $data, $status, $ranges);
        }
        $full = $job['kind'] === 'full';
        $messages = array_slice(array_map(static fn ($m): string => InventoryRepository::clean($m, 300), (array) ($data['messages'] ?? [])), 0, 10);
        if ($ranges === []) {
            // Revoked (or no longer valid) authorisation: nothing from this job is stored.
            $this->agents->finishJob((int) $job['id'], 'cancelled', ['messages' => [__('Results ignored: the internal authorization was revoked or is no longer valid.')]]);
            return ['accepted' => 0, 'rejected' => count((array) ($data['hosts'] ?? [])), 'new_devices' => 0, 'status' => 'cancelled'];
        }
        $stats = ['accepted' => 0, 'rejected' => 0, 'new_devices' => 0, 'status' => $status];
        $snmpSeen = ['ok' => 0, 'failed' => 0, 'error' => '']; // 1.71: the SNMP read's summary for the Agents page
        // Only while SNMP is still on for the site, and only for its listed devices (a scan running while it was turned off
        // must not bring the data back).
        $snmpSettings = (new SnmpRepository($this->db))->find($siteId);
        $snmpTargets = $snmpSettings !== null && $snmpSettings['cred_state'] === 'held' ? SnmpRepository::targets($snmpSettings) : [];
        $hadDevices = (int) $this->db->query("SELECT COUNT(*) FROM devices WHERE source = 'agent' AND site_id = {$siteId}")->fetchColumn() > 0;
        $knownIps = $this->knownElsewhereIps($clientId);
        $new = [];
        $hosts = array_slice(array_values(array_filter((array) ($data['hosts'] ?? []), 'is_array')), 0, self::MAX_HOSTS);
        // One MAC on several addresses in this upload (a Wi-Fi extender's MAC-NAT, proxy ARP, a host with many
        // addresses; 1.50): that MAC identifies none of them, so each is kept by its address instead of one record
        // flipping between them.
        $macIps = [];
        foreach ($hosts as $h) {
            $m = self::mac((string) ($h['mac'] ?? ''));
            if ($m !== '') {
                // Keyed by the address as PHP reads it, so written variants of one address count once (1.50.1).
                $ip = trim((string) ($h['ip'] ?? ''));
                $bin = @inet_pton($ip);
                $macIps[$m][$bin !== false ? inet_ntop($bin) : $ip] = true;
            }
        }
        foreach ($hosts as &$h) {
            $h['_shared_mac'] = count($macIps[self::mac((string) ($h['mac'] ?? ''))] ?? []) > 1;
        }
        unset($h);
        foreach (array_chunk($hosts, self::BATCH) as $batch) {
            $this->db->beginTransaction();
            try {
                foreach ($batch as $h) {
                    $ip = self::canonicalIp($h['ip'] ?? null);
                    if ($ip === null || !InternalRanges::allWithin([$ip], $ranges)) {
                        $stats['rejected']++; // never store anything outside the signed authorisation
                        continue;
                    }
                    $scanned = $full && ($h['scanned'] ?? false) === true && is_array($h['ports'] ?? null);
                    [$deviceId, $isNew] = $this->upsertDevice($clientId, $siteId, $ip, $h, $scanned);
                    $scanned = $scanned && !$this->unanswered($deviceId, ($h['silent'] ?? false) === true);
                    if ($isNew) {
                        $new[] = ['ip' => $ip, 'hostname' => self::hostname($h['hostname'] ?? ''), 'mac' => self::mac((string) ($h['mac'] ?? ''))];
                    }
                    if ($scanned) {
                        $this->savePorts($deviceId, $h['ports']); // only a finished host scan replaces what was known
                        $snmp = is_array($h['snmp'] ?? null) ? ['snmp_public' => $h['snmp']['public'] ?? null, 'snmp_private' => $h['snmp']['private'] ?? null] : [];
                        $prev = $this->db->prepare('SELECT checks FROM devices WHERE id = :id');
                        $prev->execute(['id' => $deviceId]);
                        // An undecided (or skipped) check keeps the earlier answer: no answer is not evidence of a fix.
                        $this->db->prepare('UPDATE devices SET checks = :c WHERE id = :id')->execute(['c' => self::checks($snmp, ['snmp_public', 'snmp_private'], (string) $prev->fetchColumn()), 'id' => $deviceId]);
                        $this->saveOsGuess($deviceId, is_array($h['ntlm'] ?? null) ? $h['ntlm'] : null);
                        if ($snmpTargets !== [] && InternalRanges::allWithin([$ip], $snmpTargets)) {
                            $snmpSeen = $this->saveSnmp($deviceId, $h['snmp_info'] ?? null, $snmpSeen);
                        }
                    }
                    $stats['accepted']++;
                }
                $this->db->commit();
            } catch (\Throwable $ex) {
                $this->db->rollBack();
                throw $ex;
            }
        }
        if ($full && $status === 'done') {
            $this->db->prepare("UPDATE devices SET removed_at = UTC_TIMESTAMP() WHERE source = 'agent' AND site_id = :s AND removed_at IS NULL
                                AND COALESCE(last_full_seen, first_seen) < UTC_TIMESTAMP() - INTERVAL " . self::REMOVE_AFTER_DAYS . ' DAY
                                AND last_seen < :sent')->execute(['s' => $siteId, 'sent' => (string) ($job['sent_at'] ?? $job['created_at'])]); // not one this very scan found (1.85.2)
        }
        $this->inventory->refreshMerges($clientId); // machines the inventory source knows show as one device (1.38)
        $remaining = [];
        if ($full && $status !== 'done') {
            foreach (array_slice((array) ($data['unscanned'] ?? []), 0, self::MAX_RESUME) as $ip) {
                $ip = self::canonicalIp($ip);
                if ($ip !== null && InternalRanges::allWithin([$ip], $ranges)) {
                    $remaining[] = $ip;
                }
            }
        }
        if ($full && $snmpSeen['ok'] + $snmpSeen['failed'] > 0) {
            (new SnmpRepository($this->db))->saveReadResult($siteId, $snmpSeen['failed'] === 0
                ? __('{n} device(s) answered.', ['n' => $snmpSeen['ok']])
                : __('{n} device(s) answered, {f} did not (first reason: {e}).', ['n' => $snmpSeen['ok'], 'f' => $snmpSeen['failed'], 'e' => $snmpSeen['error']]));
        }
        if ($full) {
            $this->ingestDirectory($siteId, $data['directory'] ?? null);
            $this->ingestNames($siteId, $data['names'] ?? null, $ranges);
            $this->ingestSsh($siteId, $clientId, $data['ssh'] ?? null, $ranges, (array) (json_decode((string) ($job['ssh_sent'] ?? ''), true) ?: []));
            $this->ingestWinRm($siteId, $clientId, $data['winrm'] ?? null, $ranges, (array) (json_decode((string) ($job['winrm_sent'] ?? ''), true) ?: []));
        }
        $stats['new_devices'] = count($new);
        $summary = ['hosts' => $stats['accepted'], 'rejected' => $stats['rejected'], 'new_devices' => count($new), 'messages' => $messages];
        if ($remaining !== []) {
            $summary['remaining'] = $remaining;
            $summary['messages'][] = __('{n} device(s) not scanned yet; the scan continues in the next scan window.', ['n' => count($remaining)]);
        }
        if (!$hadDevices && $new !== []) {
            $summary['messages'][] = __('First scan of this site: {n} device(s) recorded as the starting point (no new-device alerts).', ['n' => count($new)]);
        }
        $this->agents->finishJob((int) $job['id'], $status, $summary);
        if ($full && $this->matcher !== null) {
            try {
                // No NVD lookups while an agent waits for its answer (one product can take a minute, 1.85.4): the feeds job does
                // them, asked to start within minutes, at most once an hour.
                if ($this->matcher->matchSoftware($this->inventory, $clientId, 0)['pending'] > 0) {
                    (new \Sentinel\Vulns\FeedSchedule(\Sentinel\Core\App::settings()))->requestIfIdle();
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] agent software matching failed: ' . $ex->getMessage());
            }
        }
        if ($this->findings !== null) {
            try {
                $result = $this->findings->refreshClient($clientId);
                $this->alerts?->findingsChanged($clientId, $result, $full);
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] findings refresh after agent results failed: ' . $ex->getMessage());
            }
        }
        // New devices: alert, except on a site's very first scan (the baseline) and for addresses NinjaOne already knows.
        // Device-supplied names (certificate CNs) are never used to silence an alert.
        if ($hadDevices && $new !== []) {
            $unknown = array_values(array_filter($new, static fn (array $d): bool => !isset($knownIps[$d['ip']])));
            if ($unknown !== []) {
                $this->alerts?->newDevices($clientId, (string) $agent['site_name'], $unknown);
            }
        }
        return $stats;
    }

    /**
     * Save the Active Directory part of a full scan's results (untrusted: every field is checked and shortened). The
     * certificate the agent saw is always recorded (an admin trusts it on the Agents page); the directory results only
     * replace the earlier ones after a successful sign-in, and the LDAP signing answer only when there was one.
     */
    private function ingestDirectory(int $siteId, mixed $d): void
    {
        if ($this->directory === null || !is_array($d)) {
            return;
        }
        $site = $this->directory->find($siteId);
        if ($site === null) {
            return; // turned off since the job was signed
        }
        $cert = is_array($d['cert'] ?? null) ? $d['cert'] : [];
        $sha = is_string($cert['sha256'] ?? null) && preg_match('/^[0-9a-f]{64}$/', $cert['sha256']) === 1 ? $cert['sha256'] : '';
        $subject = InventoryRepository::clean($cert['subject'] ?? '', 255) . (isset($cert['not_after']) ? ' · ' . __('valid until {d}', ['d' => InventoryRepository::clean($cert['not_after'], 10)]) : '');
        $signing = is_bool($d['signing_required'] ?? null) ? $d['signing_required'] : null;
        $bind = in_array($d['bind'] ?? '', ['ok', 'untrusted_certificate', 'no_password', 'refused', 'failed'], true) ? (string) $d['bind'] : 'failed';
        $previous = json_decode((string) ($site['results'] ?? ''), true);
        $results = is_array($previous) ? $previous : null;
        if ($bind === 'ok' && is_array($d['checks'] ?? null)) {
            $earlierSigning = $results['signing_required'] ?? null;
            $results = self::directoryChecks($d['checks']);
            if ($signing === null && is_bool($earlierSigning)) {
                $results['signing_required'] = $earlierSigning; // an undecided probe is no evidence either way
            }
        }
        if ($signing !== null) {
            $results = ($results ?? []) + ['signing_required' => $signing];
            $results['signing_required'] = $signing;
        }
        $error = $bind === 'ok' ? '' : InventoryRepository::clean($d['error'] ?? '', 300);
        $this->directory->saveResults($siteId, $results, $error, $sha, $sha !== '' ? $subject : '');
        // Change tracking (1.70): Domain Admins members, only from a fresh, complete list (the agent read every member).
        $da = $bind === 'ok' && is_array($d['checks'] ?? null) ? ($results['domain_admins'] ?? null) : null;
        if (is_array($da) && (int) $da['count'] === count($da['names'])) {
            try {
                $clientId = (int) $this->db->query('SELECT client_id FROM sites WHERE id = ' . $siteId)->fetchColumn();
                $members = [];
                foreach ($da['names'] as $n) {
                    $members[mb_strtolower((string) $n)] = (string) $n;
                }
                // One history per directory domain, so two sites reading the same domain don't report each change twice.
                $domain = mb_strtolower(trim((string) ($site['domain'] ?? '')));
                if ($clientId > 0 && $domain !== '') {
                    $tracker = \Sentinel\Core\App::changes();
                    $tracker->alert($clientId, $tracker->observe($clientId, 'domain_admins', 'ad:' . $domain, $members));
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] change tracking (Domain Admins) failed for site ' . $siteId . ': ' . $ex->getMessage());
            }
        }
    }

    /**
     * The directory checks, validated: lists as {count, names (cleaned, at most 200)}, numbers in range.
     *
     * @param array<string,mixed> $c
     * @return array<string,mixed>
     */
    public static function directoryChecks(array $c): array
    {
        $list = static function (mixed $l): ?array {
            if (!is_array($l) || !is_int($l['count'] ?? null) || $l['count'] < 0 || $l['count'] > 10000000) {
                return null;
            }
            $names = array_slice(array_values(array_filter(array_map(static fn ($n): string => InventoryRepository::clean($n, 100), (array) ($l['names'] ?? [])), static fn (string $n): bool => $n !== '')), 0, 200);
            return ['count' => max($l['count'], count($names)), 'names' => $names];
        };
        $out = [];
        foreach (['asrep', 'kerberoast_admin', 'kerberoast', 'admin_never_expires', 'stale_admins', 'domain_admins', 'unconstrained'] as $k) {
            if (($v = $list($c[$k] ?? null)) !== null) {
                $out[$k] = $v;
            }
        }
        foreach (['users', 'computers', 'krbtgt_age_days'] as $k) {
            if (is_int($c[$k] ?? null) && $c[$k] >= 0 && $c[$k] <= 10000000) {
                $out[$k] = $c[$k];
            }
        }
        if (is_array($c['laps'] ?? null) && is_bool($c['laps']['deployed'] ?? null) && ($l = $list($c['laps'])) !== null) {
            $out['laps'] = $l + ['deployed' => $c['laps']['deployed'], 'eligible' => is_int($c['laps']['eligible'] ?? null) ? max(0, min(10000000, $c['laps']['eligible'])) : 0];
        }
        return $out;
    }

    /**
     * Take in the SSH reads of a full scan (1.78): per listed server, its status, first host key, OS and packages.
     * Untrusted (the agent's report): at most MAX_TARGETS entries, each only for a server listed for this site and inside
     * the signed ranges (SshRepository::saveResult validates every field). A changed host key blocks that server and
     * alerts the client's admins once per new key. Only servers the job was handed out with count ($sent).
     *
     * @param list<string> $ranges
     * @param array<mixed> $sent agent_jobs.ssh_sent decoded: "ip|port" => SHA-256 of the pin sent (Sentinel's own record)
     */
    private function ingestSsh(int $siteId, int $clientId, mixed $list, array $ranges, array $sent): void
    {
        if (!is_array($list) || $list === []) {
            return;
        }
        $repo = new SshRepository($this->db);
        foreach (array_slice(array_values(array_filter($list, 'is_array')), 0, SshRepository::MAX_TARGETS) as $r) {
            $ip = self::canonicalIp($r['ip'] ?? null);
            if ($ip === null || !InternalRanges::allWithin([$ip], $ranges)) {
                continue;
            }
            $r['ip'] = $ip;
            $outcome = $repo->saveResult($siteId, $r, array_filter($sent, 'is_string'));
            if ($outcome === 'key_changed') {
                $port = is_int($r['port'] ?? null) ? $r['port'] : 22;
                \Sentinel\Core\App::audit()->log('ssh.host_key_changed', null, null, 'site', $siteId, ['client_id' => $clientId, 'ip' => $ip, 'port' => $port]);
                $this->alerts?->notifyUsers('ssh_key_changed', 'fail', __('SSH host key changed: {ip}', ['ip' => $ip]),
                    __('The server at {ip} (port {port}) presented a different SSH host key than the one pinned. Sentinel stopped signing in to it. If the server was rebuilt, compare the new fingerprint with the server and accept it on the Agents page; otherwise, find out why.', ['ip' => $ip, 'port' => $port]),
                    '/clients/' . $clientId . '/agents#ssh-' . $siteId, 'directory.manage', $clientId);
            }
        }
        // Match the servers' packages against their distribution's security data now (the findings refresh after this
        // ingest picks the result up). A release seen for the first time has no data yet: ask the feeds job to run soon.
        $distro = \Sentinel\Core\App::distroFeed();
        $needFeeds = false;
        foreach ($repo->targets($siteId) as $t) {
            if ($t['read_at'] === null) {
                continue;
            }
            $rel = \Sentinel\Vulns\DistroFeed::release((string) $t['os_id'], (string) $t['os_version']);
            if ($rel !== null && !$distro->hasData($rel['key'])) {
                $needFeeds = true;
            }
            $distro->matchTarget((int) $t['id']);
        }
        if ($needFeeds) {
            (new \Sentinel\Vulns\FeedSchedule(\Sentinel\Core\App::settings()))->request();
        }
    }

    /**
     * Take in the WinRM reads of a full scan (1.79): per listed server, its status, certificate pin, Windows version and
     * build, programs and updates. Untrusted (the agent's report): at most MAX_TARGETS entries, each only for a server
     * listed for this site, inside the signed ranges and handed out with this job ($sent; WinRmRepository::saveResult
     * validates every field). A changed certificate key blocks that server and alerts the client's admins once.
     *
     * @param list<string> $ranges
     * @param array<mixed> $sent agent_jobs.winrm_sent decoded: "ip|port" => SHA-256 of the pin sent (Sentinel's own record)
     */
    private function ingestWinRm(int $siteId, int $clientId, mixed $list, array $ranges, array $sent): void
    {
        if (!is_array($list) || $list === []) {
            return;
        }
        $repo = new WinRmRepository($this->db);
        foreach (array_slice(array_values(array_filter($list, 'is_array')), 0, WinRmRepository::MAX_TARGETS) as $r) {
            $ip = self::canonicalIp($r['ip'] ?? null);
            if ($ip === null || !InternalRanges::allWithin([$ip], $ranges)) {
                continue;
            }
            $r['ip'] = $ip;
            $outcome = $repo->saveResult($siteId, $r, array_filter($sent, 'is_string'));
            if ($outcome !== 'ignored' && ($r['status'] ?? null) === 'ok') {
                // The programs of a fresh read go to the server's device, where they are matched like an RMM's software list.
                foreach ($repo->targets($siteId) as $t) {
                    if ((string) $t['ip'] === $ip && (int) $t['port'] === ($r['port'] ?? 0) && $t['status'] === 'ok' && $t['device_id'] !== null) {
                        $this->inventory->replaceSoftware((int) $t['device_id'], $repo->programs((int) $t['id']));
                    }
                }
            }
            if ($outcome === 'cert_changed') {
                $port = is_int($r['port'] ?? null) ? $r['port'] : 5986;
                \Sentinel\Core\App::audit()->log('winrm.cert_changed', null, null, 'site', $siteId, ['client_id' => $clientId, 'ip' => $ip, 'port' => $port]);
                $this->alerts?->notifyUsers('winrm_cert_changed', 'fail', __('Windows server certificate changed: {ip}', ['ip' => $ip]),
                    __('The Windows server at {ip} (port {port}) presented a different WinRM certificate key than the one pinned. Sentinel stopped signing in to it, so the account\'s password is not sent there. If the certificate was replaced, compare the new key with the server and accept it on the Agents page; otherwise, find out why.', ['ip' => $ip, 'port' => $port]),
                    '/clients/' . $clientId . '/agents#winrm-' . $siteId, 'directory.manage', $clientId);
            }
        }
        // Compare the servers' builds with Microsoft's security update data now (the findings refresh after this ingest
        // picks the result up). Before any data was fetched: ask the feeds job to run soon.
        $msrc = \Sentinel\Core\App::msrcFeed();
        foreach ($repo->targets($siteId) as $t) {
            if ($t['read_at'] !== null) {
                $msrc->matchTarget((int) $t['id']);
            }
        }
        if (!$msrc->hasData()) {
            (new \Sentinel\Vulns\FeedSchedule(\Sentinel\Core\App::settings()))->request();
        }
    }

    /**
     * Save what the agent heard while listening for name requests (only addresses inside the signed ranges). A protocol
     * the agent couldn't listen to doesn't count as quiet: with neither, nothing changes. Devices only send these
     * requests now and then, so a site where devices were heard counts as quiet only after QUIET_LISTENS quiet
     * listens in a row (the finding doesn't flap with each weekly scan).
     *
     * @param list<string> $ranges
     */
    private function ingestNames(int $siteId, mixed $n, array $ranges): void
    {
        if (!is_array($n) || (($n['llmnr'] ?? false) !== true && ($n['nbns'] ?? false) !== true)) {
            return;
        }
        $sources = [];
        foreach (array_slice(array_values(array_filter((array) ($n['sources'] ?? []), 'is_array')), 0, 500) as $s) {
            $ip = self::canonicalIp($s['ip'] ?? null);
            if ($ip === null || !InternalRanges::allWithin([$ip], $ranges)) {
                continue;
            }
            $sources[] = ['ip' => $ip, 'protocols' => array_values(array_intersect(['llmnr', 'nbns'], (array) ($s['protocols'] ?? []))),
                          'names' => array_slice(array_values(array_filter(array_map(static fn ($x): string => InventoryRepository::clean($x, 64), (array) ($s['names'] ?? [])))), 0, 10)];
        }
        $saved = ['seconds' => is_int($n['seconds'] ?? null) ? max(0, min(600, $n['seconds'])) : 0, 'llmnr' => ($n['llmnr'] ?? false) === true, 'nbns' => ($n['nbns'] ?? false) === true, 'sources' => $sources, 'quiet_runs' => 0];
        if ($sources === []) {
            $prev = $this->db->prepare('SELECT llmnr_results FROM sites WHERE id = :s');
            $prev->execute(['s' => $siteId]);
            $before = json_decode((string) $prev->fetchColumn(), true);
            $quiet = (int) ($before['quiet_runs'] ?? 0) + 1;
            if (is_array($before) && ($before['sources'] ?? []) !== [] && $quiet < self::QUIET_LISTENS) {
                $saved['sources'] = $before['sources']; // not yet: keep what was heard before
                $saved['quiet_runs'] = $quiet;
            }
        }
        $this->db->prepare('UPDATE sites SET llmnr_results = :r, llmnr_checked_at = UTC_TIMESTAMP() WHERE id = :s')
            ->execute(['r' => json_encode($saved, JSON_UNESCAPED_SLASHES), 's' => $siteId]);
    }

    /**
     * Insert or update one device. The same MAC address at the same site is the same device even when its address
     * changed (DHCP), so it is not announced as new.
     *
     * An address alone identifies a device only when the MACs don't contradict it (1.49): if the device last seen at
     * this address has another known MAC, DHCP gave the address to a different machine, which gets its own record
     * (keyed by its MAC). Before, the new machine took over the old one's record, name and findings.
     *
     * @return array{0:int, 1:bool} device ID, and true if this device was never seen at this site before.
     */
    private function upsertDevice(int $clientId, int $siteId, string $ip, array $h, bool $scanned): array
    {
        $mac = self::mac((string) ($h['mac'] ?? ''));
        $hostname = self::hostname($h['hostname'] ?? '');
        $existing = null;
        // A private ("locally administered") MAC, as phones and laptops rotate per network (1.49.1), identifies
        // nothing for long: such hosts are matched by address, as before, so each rotation isn't a new device.
        $idMac = self::randomMac($mac) || ($h['_shared_mac'] ?? false) === true ? '' : $mac;
        if ($idMac !== '') {
            $byMac = $this->db->prepare("SELECT id FROM devices WHERE source = 'agent' AND site_id = :s AND mac = :m ORDER BY last_seen DESC LIMIT 1");
            $byMac->execute(['s' => $siteId, 'm' => $idMac]);
            $existing = $byMac->fetchColumn() ?: null;
        }
        if ($existing === null) {
            // The device now at this address (or first seen here), unless its MAC says it is another machine.
            $byIp = $this->db->prepare("SELECT id, mac FROM devices WHERE source = 'agent' AND site_id = :s AND (ip_addresses = :ip OR source_id = :sid)
                                        ORDER BY ip_addresses = :ip2 DESC, last_seen DESC");
            $byIp->execute(['s' => $siteId, 'ip' => $ip, 'sid' => $siteId . ':' . $ip, 'ip2' => $ip]);
            foreach ($byIp->fetchAll() as $row) {
                $known = self::randomMac((string) $row['mac']) ? '' : (string) $row['mac'];
                if ($idMac === '' || $known === '' || $known === $idMac) {
                    $existing = (int) $row['id'];
                    break;
                }
            }
        }
        if ($existing !== null) {
            // A device without a name is stored under its address: any address counts as "no name" (1.85.3). After it moved, the
            // old address stayed as its name, and it was never recognized as the computer the RMM knows.
            $this->db->prepare("UPDATE devices SET client_id = :c, site_id = :site, name = IF(:dns <> '', :n, IF(name = '' OR IS_IPV4(name) OR IS_IPV6(name) OR name REGEXP '" . self::LOOPBACK_SQL . "', :ip2, name)), ip_addresses = :ip,
                                dns_name = IF(:dns2 <> '', :dns3, IF(dns_name REGEXP '" . self::LOOPBACK_SQL . "', '', dns_name)), mac = IF(:mac <> '', :mac2, mac), last_contact = UTC_TIMESTAMP(), last_seen = UTC_TIMESTAMP(),
                                last_full_seen = IF(:full = 1, UTC_TIMESTAMP(), last_full_seen), removed_at = NULL WHERE id = :id")
                ->execute(['c' => $clientId, 'site' => $siteId, 'ip' => $ip, 'dns' => $hostname, 'n' => $hostname, 'ip2' => $ip, 'dns2' => $hostname, 'dns3' => $hostname,
                           'mac' => $mac, 'mac2' => $mac, 'full' => $scanned ? 1 : 0, 'id' => (int) $existing]);
            return [(int) $existing, false];
        }
        // A new machine: keyed by address, or by its MAC when another device was first seen at this address.
        $sid = $siteId . ':' . $ip;
        $taken = $this->db->prepare("SELECT COUNT(*) FROM devices WHERE source = 'agent' AND source_id = :sid");
        $taken->execute(['sid' => $sid]);
        if ((int) $taken->fetchColumn() > 0) {
            $sid = $siteId . ':mac:' . ($idMac !== '' ? $idMac : bin2hex(random_bytes(6)));
        }
        $this->db->prepare(
            "INSERT INTO devices (client_id, site_id, source, source_id, name, dns_name, device_class, ip_addresses, mac, last_contact, first_seen, last_seen, last_full_seen, removed_at)
             VALUES (:c, :site, 'agent', :sid, :n, :dns, 'other', :ip, :mac, UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP(), :full, NULL)"
        )->execute(['c' => $clientId, 'site' => $siteId, 'sid' => $sid, 'n' => $hostname !== '' ? $hostname : $ip, 'dns' => $hostname, 'ip' => $ip, 'mac' => $mac,
                    'full' => $scanned ? gmdate('Y-m-d H:i:s') : null]);
        return [(int) $this->db->lastInsertId(), true];
    }

    /** True for a locally administered (private, randomized) MAC address: bit 1 of the first byte is set. */
    private static function randomMac(string $mac): bool
    {
        return $mac !== '' && ctype_xdigit($mac[1] ?? '') && (hexdec($mac[1]) & 2) === 2;
    }

    /**
     * Take in an engagement job's results: evidence only (engagement_results), never the device inventory. Every host
     * must be inside the signed authorisation, the engagement's ranges for this site and not excluded; values from the
     * hosts are untrusted (cleaned and length-limited).
     *
     * @param array<string,mixed> $job
     * @param array<string,mixed> $data
     * @param list<string> $ranges the authorisation's ranges
     * @return array{accepted:int, rejected:int, new_devices:int, status:string}
     */
    private function ingestEngagement(array $job, array $data, string $status, array $ranges): array
    {
        $engagements = new \Sentinel\Engagements\EngagementRepository($this->db);
        $e = $engagements->find((int) ($job['engagement_id'] ?? 0));
        $stats = ['accepted' => 0, 'rejected' => 0, 'new_devices' => 0, 'status' => $status];
        if ($e === null || (int) $e['client_id'] !== (int) $job['client_id']) {
            $this->agents->finishJob((int) $job['id'], 'failed', ['messages' => [__('Results ignored: the engagement does not exist.')]]);
            return ['status' => 'failed'] + $stats;
        }
        $clean = static fn (mixed $v, int $max): string => InventoryRepository::clean(is_scalar($v) ? (string) $v : '', $max);
        $scripts = static function (mixed $list) use ($clean): array {
            $out = [];
            foreach (array_slice(array_values(array_filter((array) $list, 'is_array')), 0, 40) as $sc) {
                $id = (string) ($sc['id'] ?? '');
                if (preg_match('/^[a-z0-9][a-z0-9-]{0,60}$/', $id) === 1) {
                    // Keep line breaks of script output (evidence), drop other control characters.
                    $text = mb_convert_encoding(is_string($sc['output'] ?? null) ? $sc['output'] : '', 'UTF-8', 'UTF-8');
                    $out[] = ['id' => $id, 'output' => mb_substr(trim((string) preg_replace('/[\x00-\x08\x0B-\x1F\x7F]/u', ' ', $text)), 0, 4000)];
                }
            }
            return $out;
        };
        foreach (array_slice(array_values(array_filter((array) ($data['hosts'] ?? []), 'is_array')), 0, self::MAX_HOSTS) as $h) {
            $ip = self::canonicalIp($h['ip'] ?? null);
            if ($ip === null || !InternalRanges::allWithin([$ip], $ranges) || !\Sentinel\Engagements\EngagementRepository::internalAllows($e['targets'], (int) $job['site_id'], $ip)) {
                $stats['rejected']++; // never store anything outside the authorisation or the engagement, or excluded
                continue;
            }
            $ports = [];
            foreach (array_slice(array_values(array_filter((array) ($h['ports'] ?? []), 'is_array')), 0, 1000) as $p) {
                $num = (int) ($p['port'] ?? 0);
                if ($num < 1 || $num > 65535) {
                    continue;
                }
                $ports[] = ['port' => $num, 'service' => $clean($p['service'] ?? '', 100), 'product' => $clean($p['product'] ?? '', 200), 'version' => $clean($p['version'] ?? '', 100),
                    'extra' => $clean($p['extra'] ?? '', 200), 'cpe' => $clean($p['cpe'] ?? '', 255), 'scripts' => $scripts($p['scripts'] ?? [])];
            }
            $checks = ['hostscripts' => $scripts($h['hostscripts'] ?? []), 'mac' => self::mac((string) ($h['mac'] ?? ''))];
            if (($h['silent'] ?? false) === true && ($h['scanned'] ?? false) !== true) {
                $checks['silent'] = true;
            }
            if (is_array($h['udp'] ?? null)) {
                $checks['udp'] = array_slice(array_map(static fn ($v): string => is_scalar($v) ? mb_substr((string) $v, 0, 500) : '', $h['udp']), 0, 20, true);
            }
            // Open file shares (only with the anonymous access test): fixed values, share names, counts.
            if (is_array($h['smb_shares'] ?? null) && in_array('anon_access', $e['tests_list'], true)) {
                $checks['smb_shares'] = \Sentinel\Scanning\SmbShares::cleanResults($h['smb_shares']);
            }
            // Default-credential results (only when the engagement has that test): fixed values only; the username and the
            // masked password as text, never anything longer (the agent never sends the password itself).
            if (in_array('default_creds', $e['tests_list'], true)) {
                $plan = $engagements->credsPlan($e);
                $done = $plan['done'][$ip] ?? null;
                if ($done !== null) {
                    $checks['creds'] = $done; // tested earlier in this engagement: the earlier result stands
                    $checks['creds_complete'] = !isset($plan['incomplete'][$ip]);
                } elseif (is_array($h['creds'] ?? null)) {
                    $checks['creds'] = \Sentinel\Scanning\DefaultCredentials::cleanResults($h['creds']);
                    $checks['creds_complete'] = ($h['creds_complete'] ?? true) === true; // agents before 1.85.2 don't say
                }
            }
            // Check templates (1.76, only when the engagement has that test): only templates Sentinel's own pack knows,
            // with their name, severity and fix from that pack (Engine::cleanResults), never from the agent.
            if (in_array('templates', $e['tests_list'], true) && is_array($h['templates'] ?? null)) {
                $checks['templates'] = \Sentinel\Checks\Engine::cleanResults($h['templates'], \Sentinel\Core\App::checkPack()->templates(), $ip);
                $checks['templates_complete'] = ($h['templates_complete'] ?? false) === true;
            }
            $engagements->addResult((int) $e['id'], 'internal', (int) $job['site_id'], 'agent:' . (int) $job['id'], $ip, [self::hostname($h['hostname'] ?? '')],
                $ports, $checks, ($h['scanned'] ?? false) === true);
            $stats['accepted']++;
        }
        $messages = array_slice(array_map(static fn ($m): string => InventoryRepository::clean($m, 300), (array) ($data['messages'] ?? [])), 0, 10);
        $this->agents->finishJob((int) $job['id'], $status, ['messages' => $messages, 'hosts' => $stats['accepted'], 'rejected' => $stats['rejected']]);
        // The pen-test findings it confirms become findings (1.39).
        if ($this->findings !== null) {
            try {
                $this->alerts?->findingsChanged((int) $job['client_id'], $this->findings->refreshClient((int) $job['client_id']), true);
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] findings refresh after engagement results failed: ' . $ex->getMessage());
            }
        }
        return $stats;
    }

    /** Hours between two scans without any answer before a device's services count as closed (as for the external scans). */
    private const SILENT_HOURS = 20;

    /**
     * Whether a finished scan in which a device answered nothing at all must not replace its known services yet (1.85.2): the
     * device may just have left the network, or something blocked the agent. A second scan at least SILENT_HOURS later that
     * finds the same is believed (a firewall was turned on). $silent is the agent's word; it can only delay a change.
     */
    private function unanswered(int $deviceId, bool $silent): bool
    {
        if (!$silent) {
            $this->db->prepare('UPDATE devices SET silent_since = NULL WHERE id = :id AND silent_since IS NOT NULL')->execute(['id' => $deviceId]);
            return false;
        }
        $stmt = $this->db->prepare('SELECT EXISTS (SELECT 1 FROM device_ports p WHERE p.device_id = d.id) AS known,
                                           d.silent_since IS NOT NULL AND d.silent_since <= UTC_TIMESTAMP() - INTERVAL ' . self::SILENT_HOURS . ' HOUR AS twice FROM devices d WHERE d.id = :id');
        $stmt->execute(['id' => $deviceId]);
        $d = $stmt->fetch();
        if ($d === false || (int) $d['known'] === 0 || (int) $d['twice'] === 1) {
            return false;
        }
        $this->db->prepare('UPDATE devices SET silent_since = COALESCE(silent_since, UTC_TIMESTAMP()) WHERE id = :id')->execute(['id' => $deviceId]);
        return true;
    }

    /**
     * Replace a device's open ports (a finished host scan), with certificate and web page summaries,
     * and its "software" rows for vulnerability matching (service CPEs reported by nmap).
     *
     * @param list<mixed> $ports
     */
    private function savePorts(int $deviceId, array $ports): void
    {
        $up = $this->db->prepare(
            'INSERT INTO device_ports (device_id, port, service, product, version, extra_info, tls, web, checks, first_seen, last_seen)
             VALUES (:d, :p, :s, :pr, :v, :x, :tls, :web, :chk, UTC_TIMESTAMP(), UTC_TIMESTAMP())
             ON DUPLICATE KEY UPDATE tls = IF(VALUES(tls) IS NULL AND :istls = 1 AND service = VALUES(service) AND product = VALUES(product), tls, VALUES(tls)),
                web = IF(VALUES(web) IS NULL AND :isweb = 1 AND service = VALUES(service) AND product = VALUES(product), web, VALUES(web)),
                service = VALUES(service), product = VALUES(product), version = VALUES(version), extra_info = VALUES(extra_info), checks = VALUES(checks), last_seen = UTC_TIMESTAMP()'
        );
        $keep = [];
        $software = [];
        $prevStmt = $this->db->prepare('SELECT port, checks FROM device_ports WHERE device_id = :d');
        $prevStmt->execute(['d' => $deviceId]);
        $previous = $prevStmt->fetchAll(PDO::FETCH_KEY_PAIR);
        foreach (array_slice(array_values(array_filter($ports, 'is_array')), 0, self::MAX_PORTS_PER_HOST) as $p) {
            $port = (int) ($p['port'] ?? 0);
            if ($port < 1 || $port > 65535 || isset($keep[$port])) {
                continue;
            }
            $product = InventoryRepository::clean($p['product'] ?? '', 120);
            $version = InventoryRepository::clean($p['version'] ?? '', 80);
            $extra = InventoryRepository::clean($p['extra'] ?? '', 200);
            // A certificate or web page check that failed or was skipped keeps the last result while the same service and
            // product answer there (1.85.2): no answer is not evidence that an expired certificate was replaced. MariaDB sets
            // columns left to right, so tls and web are compared before service and product change.
            $service = InventoryRepository::clean($p['service'] ?? '', 60);
            $up->execute(['istls' => \Sentinel\Scanning\EndpointRepository::isTls($port, $service) ? 1 : 0, 'isweb' => \Sentinel\Scanning\EndpointRepository::isWeb($port, $service) ? 1 : 0, 'd' => $deviceId, 'p' => $port, 's' => InventoryRepository::clean($p['service'] ?? '', 60), 'pr' => $product, 'v' => $version, 'x' => $extra,
                          'tls' => self::tls($p['tls'] ?? null), 'web' => self::web($p['web'] ?? null), 'chk' => self::checks($p['checks'] ?? null, ['smb1', 'signing_required', 'nla_required'], (string) ($previous[$port] ?? ''))]);
            $keep[$port] = true;
            $cpe = \Sentinel\Vulns\Cpe::parse(is_string($p['cpe'] ?? null) ? $p['cpe'] : '');
            if ($cpe !== null && $cpe['part'] === 'a') {
                $software[] = ['name' => trim(($product !== '' ? $product : $cpe['product']) . ' (port ' . $port . ')'), 'version' => $version,
                               'cpe' => 'cpe:/a:' . $cpe['vendor'] . ':' . $cpe['product'] . ($cpe['version'] !== '' ? ':' . $cpe['version'] : ''),
                               'distro' => preg_match('/\b(ubuntu|debian|deb\d+u\d+|el\d+|centos|rhel|red ?hat|rocky|alma(linux)?|suse|sles|amzn|fedora|raspbian)\b|~deb\d|\+deb\d/i', $product . ' ' . $version . ' ' . $extra) === 1];
            }
        }
        $this->db->prepare('DELETE FROM device_ports WHERE device_id = ?' . ($keep === [] ? '' : ' AND port NOT IN (' . implode(',', array_keys($keep)) . ')'))->execute([$deviceId]);
        // Services as "software" rows, so installed-software matching (and its findings) covers them.
        $sw = $this->db->prepare('INSERT INTO device_software (device_id, name, publisher, version, product, cpe, distro, name_hash, match_pending, first_seen, last_seen)
                                  VALUES (:d, :n, \'\', :v, :pr, :cpe, :dist, :h, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP())
                                  ON DUPLICATE KEY UPDATE match_pending = IF(cpe <> VALUES(cpe), 1, match_pending), cpe = VALUES(cpe), product = VALUES(product),
                                     distro = VALUES(distro), last_seen = UTC_TIMESTAMP(), id = LAST_INSERT_ID(id)');
        $ids = [];
        foreach ($software as $s) {
            $n = mb_substr($s['name'], 0, 255);
            $v = mb_substr($s['version'], 0, 100);
            $sw->execute(['d' => $deviceId, 'n' => $n, 'v' => $v, 'pr' => mb_substr($s['name'], 0, 80), 'cpe' => $s['cpe'], 'dist' => $s['distro'] ? 1 : 0, 'h' => hash('sha256', $n . "\0" . $v)]);
            $ids[] = (int) $this->db->lastInsertId();
        }
        // The firmware row from the SNMP read (1.72) isn't a port: it stays until the device reports other firmware.
        $this->db->prepare('DELETE FROM device_software WHERE device_id = ? AND name_hash <> ?' . ($ids === [] ? '' : ' AND id NOT IN (' . implode(',', $ids) . ')'))
            ->execute([$deviceId, InventoryRepository::FIRMWARE_HASH]);
    }

    /**
     * Addresses that inventory sources (NinjaOne) report for the client's current devices, loaded once per upload.
     *
     * @return array<string,true>
     */
    private function knownElsewhereIps(int $clientId): array
    {
        $stmt = $this->db->prepare("SELECT ip_addresses FROM devices WHERE client_id = :c AND source <> 'agent' AND removed_at IS NULL AND ip_addresses <> ''");
        $stmt->execute(['c' => $clientId]);
        $out = [];
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $list) {
            foreach (explode(',', (string) $list) as $ip) {
                $c = self::canonicalIp($ip);
                if ($c !== null) {
                    $out[$c] = true;
                }
            }
        }
        return $out;
    }

    /**
     * The OS and device type of an agent device after a finished host scan (1.38): from the NTLM answer the agent
     * read over SMB and the banners of its open ports (OsGuess). An unknown result keeps what was known (no answer is
     * not evidence). The NTLM names fill an empty device name and DNS name.
     *
     * @param array<string,mixed>|null $ntlm untrusted (from the agent): numbers range-checked, names cleaned
     */
    private function saveOsGuess(int $deviceId, ?array $ntlm): void
    {
        $n = null;
        if ($ntlm !== null) {
            $int = static fn (mixed $v, int $max): int => is_int($v) && $v >= 0 && $v <= $max ? $v : 0;
            $n = ['major' => $int($ntlm['major'] ?? 0, 255), 'minor' => $int($ntlm['minor'] ?? 0, 255), 'build' => $int($ntlm['build'] ?? 0, 65535)];
        }
        $ports = $this->db->prepare('SELECT port, product, version, extra_info, web FROM device_ports WHERE device_id = :d');
        $ports->execute(['d' => $deviceId]);
        $rows = array_map(static fn (array $r): array => array_merge($r, ['web' => json_decode((string) ($r['web'] ?? ''), true)]), $ports->fetchAll());
        // 1.73: the network card's maker (IEEE registry) is one clue for Macs and Linux desktops.
        $mac = (string) $this->db->query('SELECT mac FROM devices WHERE id = ' . $deviceId)->fetchColumn();
        $g = \Sentinel\Inventory\OsGuess::guess($n, $rows, (new \Sentinel\Inventory\MacVendors($this->db))->lookup($mac));
        // A guess without a build (banners only, e.g. one scan where the NTLM answer timed out) never replaces one with
        // a build (from NTLM): the weaker guess would flip the name back and forth between scans (1.39).
        if ($g !== null) {
            $this->db->prepare("UPDATE devices SET os_name = :o, os_build = :b, device_class = :c, os_reason = :r WHERE id = :id AND (:b2 <> '' OR os_build = '' OR os_build IS NULL)")
                ->execute(['o' => mb_substr($g['os_name'], 0, 255), 'b' => $g['os_build'], 'b2' => $g['os_build'], 'c' => $g['device_class'], 'r' => mb_substr($g['reason'], 0, 255), 'id' => $deviceId]);
        }
        // 1.57.3: the SMB answer's names go through hostname() too (a box whose own name is localhost answers "LOCALHOST"),
        // or they would bring "localhost" back after every full scan.
        $nb = mb_substr(self::hostname($ntlm['netbios_name'] ?? ''), 0, 64);
        $dns = self::hostname($ntlm['dns_name'] ?? '');
        if ($nb !== '' || $dns !== '') {
            // The agent stores the address as the name when it had no host name: that counts as empty (1.39), and so
            // does a loopback name stored before 1.57.2.
            $this->db->prepare("UPDATE devices SET name = IF(name = '' OR IS_IPV4(name) OR IS_IPV6(name) OR name REGEXP '" . self::LOOPBACK_SQL . "', :n, name),
                                dns_name = IF(dns_name = '' OR dns_name REGEXP '" . self::LOOPBACK_SQL . "', :d, dns_name) WHERE id = :id")
                ->execute(['n' => $nb !== '' ? $nb : $dns, 'd' => strtolower($dns), 'id' => $deviceId]);
        }
    }

    /** A canonical IP address, or null. */
    private static function canonicalIp(mixed $ip): ?string
    {
        if (!is_string($ip) || filter_var(trim($ip), FILTER_VALIDATE_IP) === false) {
            return null;
        }
        return inet_ntop((string) inet_pton(trim($ip)));
    }

    public static function internalTlsIssues(array $tls): array
    {
        $out = [];
        foreach (\Sentinel\Scanning\ExposureRules::tlsIssues($tls + ['not_after' => null, 'not_before' => null, 'key_type' => '', 'signature_alg' => '', 'sni' => '']) as $i) {
            if (isset(self::INTERNAL_TLS[$i['code']])) {
                $out[] = ['code' => $i['code'], 'severity' => self::INTERNAL_TLS[$i['code']], 'text' => $i['text']];
            }
        }
        return $out;
    }

    /**
     * Loopback names (1.57.2; localhost6 since 1.57.3): never a device's name. One pattern for MariaDB's REGEXP and PCRE
     * (hostname() and the agent's Runner use it too). Written in code, not input.
     */
    public const LOOPBACK_SQL = '^(localhost6?|ip6-localhost|ip6-loopback)([.]|$)';

    /**
     * A host name the agent reported, cleaned, or '' when it names no machine (1.57.2): some devices (a NAS, a Linux
     * box whose own name maps to 127.0.1.1) answer "localhost", which would name the device and its findings
     * "localhost" instead of its address. Untrusted: the agent's report.
     */
    public static function hostname(mixed $name): string
    {
        $clean = InventoryRepository::clean($name, 255);
        return preg_match('/' . self::LOOPBACK_SQL . '/i', $clean) === 1 ? '' : $clean;
    }

    /** A MAC address in canonical form (aa:bb:cc:dd:ee:ff), or ''. */
    private static function mac(string $mac): string
    {
        $mac = strtolower(str_replace('-', ':', trim($mac)));
        return preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $mac) === 1 ? $mac : '';
    }

    /** Certificate summary from agent data: known keys only, typed and shortened (JSON), or null. */
    private static function tls(mixed $t): ?string
    {
        if (!is_array($t) || ($t['ok'] ?? false) !== true) {
            return null;
        }
        $date = static fn ($v): ?string => is_string($v) && preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $v) ? $v : null;
        return json_encode([
            'subject_cn' => InventoryRepository::clean((string) ($t['subject_cn'] ?? ''), 255), 'issuer' => InventoryRepository::clean((string) ($t['issuer'] ?? ''), 255),
            'not_before' => $date($t['not_before'] ?? null), 'not_after' => $date($t['not_after'] ?? null),
            'self_signed' => ($t['self_signed'] ?? 0) ? 1 : 0, 'chain_trusted' => ($t['chain_trusted'] ?? 0) ? 1 : 0,
            'key_type' => in_array($t['key_type'] ?? '', ['RSA', 'EC', 'DSA', 'Ed25519', ''], true) ? (string) ($t['key_type'] ?? '') : '',
            'key_bits' => max(0, min(16384, (int) ($t['key_bits'] ?? 0))), 'signature_alg' => InventoryRepository::clean((string) ($t['signature_alg'] ?? ''), 60),
            'accepts_tls10' => ($t['accepts_tls10'] ?? 0) ? 1 : 0, 'accepts_tls11' => ($t['accepts_tls11'] ?? 0) ? 1 : 0,
        ], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    }

    /**
     * Protocol check results from agent data: only the given keys, each true, false or null (JSON). Where the new
     * result is undecided (null or missing), the previous answer is kept.
     *
     * @param list<string> $keys
     */
    private static function checks(mixed $c, array $keys, string $previous = ''): ?string
    {
        $prev = json_decode($previous, true);
        $prev = is_array($prev) ? $prev : [];
        $c = is_array($c) ? $c : [];
        $out = [];
        foreach ($keys as $k) {
            $out[$k] = is_bool($c[$k] ?? null) ? $c[$k] : (is_bool($prev[$k] ?? null) ? $prev[$k] : null);
        }
        return array_filter($out, 'is_bool') === [] ? null : json_encode($out);
    }

    /** Web page summary from agent data: status, title and category only (JSON), or null. */
    private static function web(mixed $w): ?string
    {
        if (!is_array($w) || ($w['ok'] ?? false) !== true) {
            return null;
        }
        $categories = ['firewall_admin', 'device_admin', 'hypervisor_admin', 'oob_admin', 'nas_admin', 'vpn_portal', 'remote_desktop_web', 'login_page', 'other'];
        return json_encode([
            'status' => max(0, min(999, (int) ($w['status'] ?? 0))), 'title' => InventoryRepository::clean((string) ($w['title'] ?? ''), 200),
            'category' => in_array($w['category'] ?? '', $categories, true) ? (string) $w['category'] : 'other', 'scheme' => ($w['scheme'] ?? '') === 'https' ? 'https' : 'http',
            'login_over_http' => ($w['login_over_http'] ?? false) === true && ($w['scheme'] ?? '') !== 'https',
        ], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    }

    /**
     * What one device reported over SNMP (1.71), made readable (NetworkDevices::identify) and stored with the time.
     * A device that didn't answer keeps what it reported before (no answer is no evidence: a timeout, a device that
     * isn't a network device at all). Returns the scan's running summary.
     *
     * Untrusted: everything in $info (from the agent and the device): types checked, values cleaned and cut short.
     *
     * @param array{ok:int, failed:int, error:string} $seen
     * @return array{ok:int, failed:int, error:string}
     */
    private function saveSnmp(int $deviceId, mixed $info, array $seen): array
    {
        if (!is_array($info)) {
            return $seen;
        }
        if (($info['ok'] ?? false) !== true || !is_array($info['values'] ?? null)) {
            $seen['failed']++;
            if ($seen['error'] === '') {
                $seen['error'] = InventoryRepository::clean($info['error'] ?? '', 200);
            }
            return $seen;
        }
        $values = [];
        foreach (array_slice($info['values'], 0, 20, true) as $k => $v) {
            if (is_string($k) && (isset(\Sentinel\Snmp\SnmpClient::OIDS[$k]) || $k === 'engine_time') && (is_string($v) || is_int($v))) {
                $values[$k] = mb_substr((string) $v, 0, 255);
            }
        }
        $device = NetworkDevices::identify($values, (string) ($info['version'] ?? ''));
        $this->db->prepare('UPDATE devices SET snmp = :s, snmp_seen_at = UTC_TIMESTAMP() WHERE id = :id')
            ->execute(['s' => json_encode($device, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), 'id' => $deviceId]);
        // 1.72: matched against the vulnerability feeds. A read without the firmware value (a restricted SNMP view, a
        // timeout on one OID) keeps the row: missing data is no evidence of a fix.
        $fw = NetworkDevices::firmware($device);
        if ($fw !== null) {
            $this->inventory->setFirmware($deviceId, $fw);
        }
        $seen['ok']++;
        return $seen;
    }
}
