<?php

declare(strict_types=1);

namespace Sentinel\Scanning;

use PDO;
use Sentinel\Alerts\AlertService;
use Sentinel\Alerts\Outbox;
use Sentinel\Api\EventPublisher;
use Sentinel\System\Housekeeping;
use Sentinel\Web\EmailChecker;
use Sentinel\Web\WebsiteChecker;
use Sentinel\Web\WebsiteRepository;
use Sentinel\Reports\ReportService;
use Sentinel\Reports\StatsRecorder;
use Sentinel\Clients\ClientRepository;
use Sentinel\Discovery\DnsClient;
use Sentinel\Findings\FindingsEngine;
use Sentinel\Findings\FixWorkflow;
use Sentinel\Findings\VerifyOutcome;
use Sentinel\Discovery\DnsException;
use Sentinel\Discovery\DnsMessage;
use Sentinel\Scope\AuthorisationRepository;
use Sentinel\Scope\ScopeService;
use Sentinel\Vulns\VulnMatcher;

/**
 * The scan worker: queues weekly scheduled jobs, then runs at most one job per call.
 * Started by bin/worker.php from cron every minute.
 *
 * For each target address, in order, the worker:
 *  1. stops if the job was cancelled, scanning was paused (globally or for the
 *     client), the client was archived, or the window closed (unless an admin
 *     overrode the window);
 *  2. asks ScopeService::isInScope() right before scanning. If the answer is no,
 *     the address is skipped and the skip is logged;
 *  3. runs nmap on that ONE address (NmapRunner), polling the same stop
 *     conditions every second while it runs;
 *  4. stores open services and writes the outcome to the append-only scan log.
 *
 * Hostnames in scope are resolved at run time, but each resolved address is
 * only scanned if it is ITSELF in scope. A client's DNS record can't point
 * the scanner at a third party.
 *
 * Security assumptions: one worker at a time (a database lock per install),
 * fail closed on any doubt, and every decision about a host is logged.
 */
final class ScanWorker
{
    public const SCHEDULE_DAYS = 7;
    private const MAX_TARGETS = 2048;
    /** Longest the daily DNS checks may run within one job (seconds); the rest waits for the next job. */
    private const DNS_BUDGET = 600;

    /** @param callable(string):void $log Progress lines (CLI output). */
    public function __construct(
        private readonly PDO $db,
        private readonly ClientRepository $clients,
        private readonly AuthorisationRepository $authorisations,
        private readonly ScanRepository $scans,
        private readonly ScopeService $scope,
        private readonly NmapRunner $nmap,
        private readonly ?DnsClient $dns,
        private $log = null,
        private readonly ?TlsChecker $tls = null,
        private readonly ?HttpProbe $http = null,
        private readonly ?EndpointRepository $endpoints = null,
        private readonly ?VulnMatcher $matcher = null,
        private readonly ?FindingsEngine $findings = null,
        private readonly ?AlertService $alerts = null,
        private readonly ?Outbox $outbox = null,
        private readonly ?ReportService $reports = null,
        private readonly ?StatsRecorder $stats = null,
        private readonly ?EventPublisher $events = null,
        private readonly ?Housekeeping $housekeeping = null,
        private readonly ?WebsiteChecker $website = null,
        private readonly ?WebsiteRepository $websiteStore = null,
        private readonly ?EmailChecker $email = null,
        private readonly ?FixWorkflow $workflow = null,
        private readonly ?\Sentinel\Inventory\InventorySync $inventory = null,
        private readonly ?\Sentinel\Agent\AgentService $agentService = null,
        private readonly ?ProtocolProbes $probes = null,
        private readonly ?\Sentinel\Web\DomainChecker $domains = null,
        private readonly ?DefaultCredentials $creds = null,
        private readonly ?SmbShares $smb = null,
        /** 1.76: makes the check-template engine for a pace ('gentle' or 'normal'). */
        private readonly ?\Closure $checkEngine = null,
        /**
         * 1.77: makes the engine for the small daily edge-device set (Sentinel's own curated "daily" checks: about 26
         * GET requests per web service, no login, no exploit). Null leaves the daily scan without them.
         */
        private readonly ?\Closure $edgeEngine = null,
        /** 1.85.2: whether Sentinel itself is online, asked only when a host doesn't answer at all. */
        private readonly ?Connectivity $connectivity = null,
    ) {
        $this->log ??= static function (string $line): void {
        };
    }

    /**
     * One worker cycle: schedule due jobs, then run the next runnable job.
     *
     * @param bool     $schedule  Queue weekly jobs first (false: only run what is queued).
     * @param int|null $onlyJobId Run only this queued job (it must still pass the window and pause checks).
     * @return string Short description of what happened.
     */
    public function tick(bool $schedule = true, ?int $onlyJobId = null): string
    {
        // Heartbeat (proves cron runs, even while a long scan holds the worker lock); daily update check and retention.
        $this->housekeeping?->tick();
        $lock = $this->db->quote('msp_sentinel_worker_' . substr(hash('sha256', (string) $this->db->query('SELECT DATABASE()')->fetchColumn()), 0, 16));
        if ((int) $this->db->query("SELECT GET_LOCK({$lock}, 0)")->fetchColumn() !== 1) {
            // A long scan holds the worker lock for hours: alerts (and test messages) still go out meanwhile, under
            // the outbox's own lock (1.34 audit). Deliveries are claimed row by row, so two senders never send one twice.
            return 'Another worker is running.' . $this->flushOutboxAlone();
        }
        try {
            // We hold the only worker lock, so any job still "running" belongs to a worker that died.
            $died = $this->db->query("SELECT id, client_id, job_type FROM scan_jobs WHERE status = 'running'")->fetchAll();
            $this->db->exec("UPDATE scan_jobs SET status = 'failed', finished_at = UTC_TIMESTAMP(),
                             summary = '{\"messages\":[\"The worker stopped unexpectedly during this job.\"]}' WHERE status = 'running'");
            $this->db->exec("UPDATE scan_log SET result = 'interrupted', finished_at = UTC_TIMESTAMP() WHERE result = 'running' AND finished_at IS NULL");
            foreach ($died as $d) {
                if ($d['job_type'] === 'verify') {
                    // A recheck someone is waiting for: tell them, instead of a scan-failure alert to admins.
                    VerifyOutcome::recordAborted($this->db, $this->scans->find((int) $d['id']) ?? [], __('the worker stopped unexpectedly. Try again.'));
                    continue;
                }
                $this->alerts?->scanFailed((int) $d['client_id'], (int) $d['id'], 'The worker stopped unexpectedly during this job.');
            }
            $queued = $schedule ? $this->scheduleDue() : 0;
            $job = $this->nextRunnable($onlyJobId);
            $result = $job === null ? "Scheduled {$queued} job(s). Nothing to run now." : "Scheduled {$queued} job(s). " . $this->runJob($job);
            // Daily trend counts and due monthly reports (their emails go out in the flush below).
            try {
                $this->stats?->recordToday();
                $monthly = $this->reports?->runMonthly() ?? 0;
                if ($monthly > 0) {
                    $result .= " Monthly reports: {$monthly} client(s).";
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] reports failed: ' . $ex->getMessage());
            }
            // On-premises agents: queue due weekly full scans and daily light sweeps (the agents fetch them).
            try {
                $agentJobs = $this->agentService?->scheduleDue() ?? 0;
                if ($agentJobs > 0) {
                    $result .= " Agent jobs queued: {$agentJobs}.";
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] agent scheduling failed: ' . $ex->getMessage());
            }
            // 1.83: patch quick check first, so a client with new installs is synced in this same tick.
            try {
                $patched = $this->inventory?->patchCheck() ?? 0;
                if ($patched > 0) {
                    $result .= " Patch check: {$patched} client(s) to re-sync.";
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] patch check failed: ' . $ex->getMessage());
            }
            // Internal devices from inventory sources (NinjaOne): a few due clients per tick.
            try {
                $synced = $this->inventory?->syncDue() ?? 0;
                if ($synced > 0) {
                    $result .= " Inventory: {$synced} client(s) synced.";
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] inventory sync failed: ' . $ex->getMessage());
            }
            // 1.83: expired triage rules reopen the risks they accepted, and findings a rule decided that became known
            // exploited reopen (both cheap when there is nothing to do).
            try {
                $reopened = \Sentinel\Core\App::triageRules()->expire() + \Sentinel\Core\App::triageRules()->reviewKnownExploited();
                if ($reopened > 0) {
                    $result .= " Triage rules: {$reopened} finding(s) reopened.";
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] triage rule expiry failed: ' . $ex->getMessage());
            }
            // 1.84: reminders 30 and 7 days before a client's authorization to scan ends, once a day.
            try {
                if ($this->alerts !== null) {
                    $reminders = new \Sentinel\Scope\AuthorisationReminders($this->db, $this->alerts);
                    if ($reminders->claimDaily(\Sentinel\Core\App::settings()) && ($n = $reminders->run()) > 0) {
                        $result .= " Authorization reminders: {$n}.";
                    }
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] authorization reminders failed: ' . $ex->getMessage());
            }
            // Daily fix reminders (overdue and due-soon findings) once a day.
            try {
                if ($this->workflow !== null && $this->alerts !== null && $this->workflow->claimDailyReminders()) {
                    $r = $this->alerts->fixReminders($this->workflow->dueItems());
                    $result .= " Fix reminders: {$r['assignees']} assignee(s).";
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] fix reminders failed: ' . $ex->getMessage());
            }
            // Send queued alerts (also when no job ran, so retries and test messages go out).
            if ($this->outbox !== null) {
                try {
                    $sent = $this->outbox->flush();
                    $this->outbox->prune();
                    if ($sent['sent'] + $sent['failed'] > 0) {
                        $result .= " Alerts: {$sent['sent']} sent, {$sent['failed']} failed.";
                    }
                } catch (\Throwable $ex) {
                    error_log('[msp-sentinel] sending alerts failed: ' . $ex->getMessage());
                }
            }
            $this->housekeeping?->finished();
            return $result;
        } finally {
            $this->db->query("SELECT RELEASE_LOCK({$lock})");
        }
    }

    /** Send queued alerts while another worker holds the worker lock; '' or a short note for the tick result. */
    private function flushOutboxAlone(): string
    {
        if ($this->outbox === null) {
            return '';
        }
        $lock = $this->db->quote('msp_sentinel_outbox_' . substr(hash('sha256', (string) $this->db->query('SELECT DATABASE()')->fetchColumn()), 0, 16));
        if ((int) $this->db->query("SELECT GET_LOCK({$lock}, 0)")->fetchColumn() !== 1) {
            return '';
        }
        try {
            $sent = $this->outbox->flush();
            return $sent['sent'] + $sent['failed'] > 0 ? " Alerts: {$sent['sent']} sent, {$sent['failed']} failed." : '';
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] sending alerts failed: ' . $ex->getMessage());
            return '';
        } finally {
            $this->db->query("SELECT RELEASE_LOCK({$lock})");
        }
    }

    /**
     * Queue a weekly scan for each eligible client whose last scheduled scan was SCHEDULE_DAYS or more ago.
     *
     * @return int Number of jobs queued.
     */
    public function scheduleDue(): int
    {
        // Without nmap every scan would fail at once, and be queued again every minute (1.85.3). The health check says so.
        if (!$this->nmap->available()) {
            ($this->log)('nmap was not found: no scans are scheduled. Install it, or set scanner.nmap_path.');
            return 0;
        }
        if ($this->scope->globallyPaused()) {
            return 0;
        }
        $count = 0;
        foreach ($this->clients->all(false) as $client) {
            $id = (int) $client['id'];
            if ((int) $client['scanning_paused'] === 1 || (int) ($client['is_demo'] ?? 0) === 1 || $this->scans->openJob($id) !== null) {
                continue;
            }
            $last = $this->scans->lastScheduledAt($id);
            if ($last !== null && strtotime($last . ' UTC') > time() - self::SCHEDULE_DAYS * 86400) {
                // No port scan due: queue the daily certificate and web page re-check if it's due.
                try {
                    $lastTls = $this->scans->lastScheduledAt($id, 'tls');
                    $recent = max(strtotime($last . ' UTC'), $lastTls === null ? 0 : (int) strtotime($lastTls . ' UTC'));
                    // Only queue it while the window is open (so it never sits in the queue blocking a manual scan)
                    // and while the client still has an active scope.
                    if ($this->endpoints !== null && $recent <= time() - 86400 && ScanWindow::isOpen($client) && $this->payloadFor($client) !== null
                        && ($endpoints = $this->endpoints->checkableEndpoints($id)) !== []) {
                        $this->scans->queue($id, 'scheduled', null, false, null, ['endpoints' => $endpoints], 'tls');
                        $count++;
                    }
                } catch (\Throwable $ex) {
                    ($this->log)("Could not schedule the certificate check for client {$id}: " . $ex->getMessage());
                }
                continue;
            }
            try {
                $payload = $this->payloadFor($client);
                if ($payload === null) {
                    continue;
                }
                $this->scans->queue($id, 'scheduled', null, false, null, $payload);
                $count++;
                continue; // the port scan re-checks certificates too, so no TLS job is needed this time
            } catch (\Throwable $ex) {
                // One client's problem must never stop every other client from being scanned.
                ($this->log)("Could not schedule client {$id}: " . $ex->getMessage());
                error_log('[msp-sentinel] scheduling client ' . $id . ' failed: ' . $ex->getMessage());
            }
        }
        return $count;
    }

    /**
     * Targets and ports for a client from its CURRENT active scope, or null if there is nothing to scan.
     *
     * @param array<string,mixed> $client
     * @return array{ips:list<string>,hostnames:list<string>,ports:list<int>,truncated?:bool}|null
     */
    public function payloadFor(array $client): ?array
    {
        $entries = $this->authorisations->activeEntries((int) $client['id'], ScopeService::today((string) $client['timezone']));
        $ips = [];
        $hosts = [];
        $truncated = false;
        foreach ($entries as $e) {
            if ($e['entry_type'] === 'ip' || $e['entry_type'] === 'cidr') {
                $range = $e['entry_type'] === 'ip' ? [(string) $e['value']] : self::expand((string) $e['range_start'], (string) $e['range_end']);
                foreach ($range as $ip) {
                    if (count($ips) >= self::MAX_TARGETS) {
                        $truncated = true; // stop collecting addresses, but keep collecting hostnames
                        break;
                    }
                    $ips[$ip] = true;
                }
            } elseif ($e['entry_type'] === 'domain' && !str_starts_with((string) $e['value'], '*.')) {
                $hosts[(string) $e['value']] = true; // wildcards can't be enumerated; discovery suggests their names
            }
        }
        $ports = PortProfile::forClient($client);
        if (($ips === [] && $hosts === []) || $ports === []) {
            return null;
        }
        return ['ips' => array_keys($ips), 'hostnames' => array_keys($hosts), 'ports' => $ports] + ($truncated ? ['truncated' => true] : []);
    }

    /**
     * The oldest queued job that may run now (its client's window is open, or an admin overrode it).
     * Jobs for paused or archived clients are cancelled.
     *
     * @return array<string,mixed>|null
     */
    private function nextRunnable(?int $onlyJobId = null): ?array
    {
        $verify = null;
        $regular = null;
        foreach ($this->scans->queuedJobs() as $job) {
            if ($onlyJobId !== null && (int) $job['id'] !== $onlyJobId) {
                continue;
            }
            $client = $this->clients->find((int) $job['client_id']);
            // Demo clients are refused here too (1.79.1), not only where jobs are created: a job queued by any future path
            // never runs against made-up data.
            if ($client === null || (int) $client['is_archived'] === 1 || (int) ($client['is_demo'] ?? 0) === 1 || (int) $client['scanning_paused'] === 1 || $this->scope->globallyPaused()) {
                $this->scans->cancel((int) $job['id']);
                $this->scans->finish((int) $job['id'], 'cancelled', ['message' => (int) ($client['is_demo'] ?? 0) === 1
                    ? __('Canceled: demo clients are never scanned.') : __('Canceled because scanning was paused or the client was archived.')]);
                VerifyOutcome::recordAborted($this->db, $job, __('scanning was paused or the client was archived.'));
                continue;
            }
            if ((int) $job['outside_window'] === 1 || ScanWindow::isOpen($client)) {
                if ($job['job_type'] === 'verify') {
                    $verify ??= $job;
                } else {
                    $regular ??= $job;
                }
                if ($verify !== null && $regular !== null) {
                    break;
                }
            }
        }
        // Rechecks go first (someone is waiting), but never more than 3 in a row while a scan is waiting,
        // so a burst of rechecks can't push a scan out of its window.
        if ($verify !== null && $regular !== null) {
            $recent = $this->db->query("SELECT job_type FROM scan_jobs WHERE started_at IS NOT NULL ORDER BY started_at DESC, id DESC LIMIT 3")->fetchAll(PDO::FETCH_COLUMN);
            return count($recent) === 3 && array_unique($recent) === ['verify'] ? $regular : $verify;
        }
        return $verify ?? $regular;
    }

    /**
     * Run one job to the end (or until it must stop).
     *
     * @param array<string,mixed> $job
     */
    public function runJob(array $job): string
    {
        $jobId = (int) $job['id'];
        $clientId = (int) $job['client_id'];
        if (!$this->scans->claim($jobId)) {
            return "Job {$jobId} was taken or canceled.";
        }
        if (($job['job_type'] ?? 'ports') === 'tls') {
            return $this->runTlsJob($job);
        }
        if (($job['job_type'] ?? 'ports') === 'engagement') {
            return $this->runEngagementJob($job);
        }
        if (($job['job_type'] ?? 'ports') === 'verify' && isset($job['payload']['email_domain'])) {
            return $this->runEmailVerify($job);
        }
        // A "verify fix" recheck of one address and port runs like a port scan of just that port,
        // with the host names already known for the address (for certificates and Host headers).
        $isVerify = ($job['job_type'] ?? 'ports') === 'verify';
        $ports = array_values(array_filter((array) ($job['payload']['ports'] ?? []), 'is_int'));
        if ($isVerify) {
            // The port must still be in the client's scan profile when the recheck runs (it may have changed while queued).
            $client = $this->clients->find($clientId);
            $ports = $client === null ? [] : array_values(array_intersect($ports, PortProfile::forClient($client)));
        }
        $portText = PortProfile::toNmapArg($ports);
        $overrideWindow = (int) $job['outside_window'] === 1;
        $summary = ['hosts_scanned' => 0, 'hosts_skipped' => 0, 'hosts_failed' => 0, 'open_ports' => 0, 'messages' => []];
        if ($isVerify) {
            $summary['verify_probe'] = []; // what this recheck proved, per "ip:port" (see VerifyOutcome)
            if ($ports === []) {
                $summary['messages'][] = __('This port is no longer in the client\'s scan profile.');
                $this->refreshFindings($clientId, $summary);
                $this->recordVerification($job, 'partial', $summary);
                $this->scans->finish($jobId, 'partial', $summary);
                return "Verify job {$jobId} partial: port not in profile.";
            }
        }
        $siteId = null;
        foreach ($this->clients->sites($clientId) as $site) {
            if ((int) $site['is_default'] === 1) {
                $siteId = (int) $site['id'];
            }
        }

        // Targets: listed IPs, plus the addresses of in-scope hostnames resolved now.
        $targets = [];
        foreach ((array) ($job['payload']['ips'] ?? []) as $ip) {
            $canonical = ScopeService::canonicalTarget((string) $ip);
            if ($canonical !== null && filter_var($canonical, FILTER_VALIDATE_IP) !== false) {
                $targets[$canonical] ??= array_values(array_filter((array) ($job['payload']['names'][$canonical] ?? []), 'is_string'));
            }
        }
        foreach ((array) ($job['payload']['hostnames'] ?? []) as $host) {
            foreach ($this->resolve((string) $host, $summary) as $ip) {
                $targets[$ip][] = (string) $host;
            }
        }
        if (count($targets) > self::MAX_TARGETS || !empty($job['payload']['truncated'])) {
            $summary['messages'][] = __('This client has more than {n} addresses in scope. Only the first {n} were scanned in this job.', ['n' => self::MAX_TARGETS]);
        }
        $targets = array_slice($targets, 0, self::MAX_TARGETS, true);
        ($this->log)("Job {$jobId}: " . count($targets) . " address(es), ports {$portText}");

        $status = 'done';
        $stopReason = null;     // stops the whole job (cancel, pause, window)
        $hostOutOfScope = false; // stops only the current host
        $shouldStop = function (?string $ip = null) use ($jobId, $clientId, $overrideWindow, &$stopReason, &$hostOutOfScope): bool {
            $stopReason = $this->stopReason($jobId, $clientId, $overrideWindow);
            if ($stopReason !== null) {
                return true;
            }
            if ($ip !== null && !$this->scope->isInScope($clientId, $ip)) {
                $hostOutOfScope = true;
                return true;
            }
            return false;
        };

        $remaining = array_keys($targets);
        foreach ($targets as $ip => $hostnames) {
            $hostLabel = $hostnames === [] ? null : mb_substr(implode(',', array_unique($hostnames)), 0, 260);
            if ($shouldStop()) {
                break;
            }
            array_shift($remaining);
            $hostOutOfScope = false;
            if (!$this->scope->isInScope($clientId, (string) $ip)) {
                $why = $hostnames === []
                    ? __('Not in an active authorization.')
                    : __('Address of {host}, but this address is not in an active authorization. Add it to the scope if the client owns it.', ['host' => $hostLabel]);
                $this->scans->logStart($jobId, $clientId, (string) $ip, $hostLabel, $portText, 'skipped_out_of_scope', $why);
                $summary['hosts_skipped']++;
                continue;
            }
            $logId = $this->scans->logStart($jobId, $clientId, (string) $ip, $hostLabel, $portText, 'running');
            try {
                $result = $this->nmap->scan((string) $ip, $ports, fn (): bool => $shouldStop((string) $ip));
            } catch (\Throwable $ex) {
                $this->scans->logFinish($logId, 'error', mb_substr($ex->getMessage(), 0, 300));
                $summary['hosts_failed']++;
                $summary['messages'][] = __('Could not run nmap: {e}', ['e' => $ex->getMessage()]);
                $status = 'failed';
                break;
            }
            if ($result['stopped'] && $hostOutOfScope && $stopReason === null) {
                // This address left the scope while it was being scanned (authorisation revoked or changed).
                $this->scans->logFinish($logId, 'stopped', __('Stopped because this address is no longer in scope.'));
                $summary['hosts_skipped']++;
                continue;
            }
            if ($result['stopped']) {
                $this->scans->logFinish($logId, 'stopped', (string) ($stopReason ?? __('Stopped.')));
                array_unshift($remaining, (string) $ip); // not finished: part of the resumed job
                break;
            }
            if ($result['overflow']) {
                $this->scans->logFinish($logId, 'error', __('nmap produced far too much output for one host and was stopped.'));
                $summary['hosts_failed']++;
                continue;
            }
            if ($result['timed_out']) {
                $this->scans->logFinish($logId, 'timeout', __('The host took too long and was stopped.'));
                $summary['hosts_failed']++;
                continue;
            }
            try {
                $parsed = NmapXmlParser::parse($result['xml'], (string) $ip);
            } catch (\RuntimeException $ex) {
                $firstLine = strtok($result['stderr'], "\n") ?: '';
                $this->scans->logFinish($logId, 'error', trim($ex->getMessage() . ' ' . mb_substr($firstLine, 0, 200)) . ' (exit ' . $result['exit'] . ')');
                $summary['hosts_failed']++;
                continue;
            }
            $conclusive = $parsed['complete'] && $result['exit'] === 0;
            // Known open ports that gave no answer this time are held: not closed, not "fixed" (see held()).
            [$held, $why] = $conclusive ? $this->held($clientId, (string) $ip, $parsed, $ports, isset($summary['verify_probe'])) : [[], ''];
            $judged = array_values(array_diff($ports, $held));
            if ($held !== []) {
                $summary['hosts_held'] = ($summary['hosts_held'] ?? 0) + 1;
            }
            $this->scans->recordHost($clientId, $siteId, (string) $ip, array_values(array_unique($hostnames)), $judged, $parsed['open'], $conclusive, $jobId);
            $this->trackPorts($clientId, (string) $ip, $conclusive ? $judged : []);
            if (isset($summary['verify_probe'])) {
                $openPorts = array_column($parsed['open'], 'port');
                foreach ($ports as $p) {
                    // Only a complete scan proves a port open or no longer reachable.
                    $summary['verify_probe'][$ip . ':' . $p] = ['state' => $conclusive && !in_array($p, $held, true) ? (in_array($p, $openPorts, true) ? 'open' : 'closed') : 'unknown'];
                }
            }
            $this->scans->logFinish($logId, 'scanned', mb_substr(__('{n} open port(s)', ['n' => count($parsed['open'])]) . ($parsed['complete'] ? '' : ' ' . __('(incomplete)'))
                . ($why !== '' ? '. ' . $why : ''), 0, 300));
            $summary['hosts_scanned']++;
            $summary['open_ports'] += count($parsed['open']);
            // Certificates and web pages on the open ports just found (same scope and stop rules).
            $services = array_map(static fn (array $s): array => ['port' => $s['port'], 'service' => $s['service']], $parsed['open']);
            $this->checkEndpoints($jobId, $clientId, (string) $ip, array_values(array_unique($hostnames)), $services, $shouldStop, $summary);
        }

        if (($summary['hosts_held'] ?? 0) > 0) {
            $summary['messages'][] = __('On {n} address(es), ports known to be open did not answer this time. They were not closed or marked fixed yet (see the scan log).', ['n' => $summary['hosts_held']]);
        }
        if ($stopReason !== null) {
            $status = $this->scans->cancelRequested($jobId) ? 'cancelled' : 'partial';
            $summary['messages'][] = $stopReason;
            if ($stopReason === self::windowClosedMessage() && $remaining !== []) {
                // Resume in the next window: queue a follow-up job with the addresses not scanned yet.
                // (They are checked against the live scope again when it runs.)
                $followUp = $this->scans->queue($clientId, (string) $job['trigger_type'], $job['requested_by'] === null ? null : (int) $job['requested_by'], false, null,
                    ['ips' => $remaining, 'hostnames' => [], 'ports' => $ports, 'resumes' => $jobId]);
                $summary['messages'][] = __('{n} address(es) not scanned yet will be scanned in the next window (scan #{id}).', ['n' => count($remaining), 'id' => $followUp]);
            }
        } elseif ($status === 'done' && $summary['hosts_failed'] > 0) {
            $status = 'partial';
        }
        // Match what was found against vulnerability data (cached; up to 3 new products fetched now).
        if ($this->matcher !== null && $summary['hosts_scanned'] > 0) {
            try {
                // A few new products, at most ~20 seconds; everything else is left to the daily feeds job.
                $m = $this->matcher->matchClient($clientId, 3, 20.0);
                $summary['vulnerability_matches_for_client'] = $m['matches'];
                if ($this->websiteStore !== null) {
                    $wm = $this->matcher->matchComponents($this->websiteStore, $clientId, 2);
                    $m['pending'] += $wm['pending'];
                }
                $summary['vuln_pending'] = (int) $m['pending'];
                if ($m['pending'] > 0) {
                    $summary['messages'][] = __('{n} product(s) are waiting for vulnerability data; the daily feeds job will fetch it.', ['n' => $m['pending']]);
                }
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] vulnerability matching failed for client ' . $clientId . ': ' . $ex->getMessage());
            }
        }
        if (!$isVerify) {
            // Not after a cancel, the kill switch or the end of the scan window, and stopping as soon as one comes (1.85.3).
            if (!$shouldStop()) {
                $this->checkEmail($clientId, $summary, null, $shouldStop);
                $this->checkDomains($clientId, $summary, $shouldStop);
            }
        }
        $this->refreshFindings($clientId, $summary);
        if ($isVerify) {
            $this->recordVerification($job, $status, $summary);
        }
        $this->scans->finish($jobId, $status, $summary);
        $this->publishFinished($jobId, $clientId, $isVerify ? 'verify' : 'ports', $status);
        if ($status === 'failed') {
            try {
                $this->alerts?->scanFailed($clientId, $jobId, implode(' ', array_slice((array) $summary['messages'], 0, 3)));
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] scan failure alert failed: ' . $ex->getMessage());
            }
        }
        return "Job {$jobId} {$status}: {$summary['hosts_scanned']} scanned, {$summary['hosts_skipped']} skipped, {$summary['hosts_failed']} failed.";
    }

    /**
     * A pen-test engagement's external tests (job type 'engagement', payload {engagement_id, ips?}): deeper scans of
     * the engagement's external targets: all TCP ports or the usual list, nmap's safe scripts and anonymous-access
     * scripts, at the engagement's intensity. Results go to engagement_results only (evidence for the report): the
     * client's day-to-day services, certificates and findings are not changed.
     *
     * Every host, right before and while it is scanned (polled every second): the engagement is ACTIVE (approved, in
     * its window, not stopped: EngagementRepository::isActive), the address is one of its targets and not excluded,
     * and it is in the client's live authorised scope (ScopeService::isInScope). Names are resolved now; each address
     * they give is checked the same way. The client's daily scan window does not apply (the engagement's does).
     * After 20 minutes the job ends when the host being tested is done and queues the rest as a new job, so other
     * clients' scans are not held up for long. If nmap can't run, the job fails (no continuation).
     *
     * @param array<string,mixed> $job Already claimed.
     */
    private function runEngagementJob(array $job): string
    {
        $jobId = (int) $job['id'];
        $clientId = (int) $job['client_id'];
        $engagements = new \Sentinel\Engagements\EngagementRepository($this->db);
        $eid = (int) ($job['payload']['engagement_id'] ?? 0);
        $e = $engagements->find($eid);
        $summary = ['hosts_scanned' => 0, 'hosts_skipped' => 0, 'hosts_failed' => 0, 'open_ports' => 0, 'messages' => [], 'engagement_id' => $eid];
        if ($e === null || (int) $e['client_id'] !== $clientId || !$engagements->isActive($eid)) {
            $summary['messages'][] = __('The engagement is not active (not approved, outside its window, or stopped).');
            $this->scans->finish($jobId, 'cancelled', $summary);
            return "Engagement job {$jobId} canceled: engagement not active.";
        }
        $tests = $e['tests_list'];
        $ports = in_array('tcp_full', $tests, true) ? null : PortProfile::forClient($this->clients->find($clientId) ?? []);
        $scripts = array_values(array_filter([in_array('nse_safe', $tests, true) ? NmapRunner::SAFE_SCRIPTS : null,
            in_array('anon_access', $tests, true) ? NmapRunner::ANON_SCRIPTS : null]));
        $nmap = $this->nmap->withProfile($e['intensity'] === 'normal' ? 'normal' : 'gentle');

        // Targets: listed addresses (a continuation), or the engagement's external entries: addresses and ranges
        // expanded, names resolved now. Each must pass the engagement's own target check (exclusions included).
        $targets = [];
        if (is_array($job['payload']['ips'] ?? null)) {
            foreach ($job['payload']['ips'] as $ip => $names) {
                $c = ScopeService::canonicalTarget((string) $ip);
                if ($c !== null && filter_var($c, FILTER_VALIDATE_IP) !== false) {
                    $targets[$c] = array_values(array_filter((array) $names, 'is_string'));
                }
            }
        } else {
            foreach ($e['targets'] as $t) {
                if ($t['kind'] !== 'external') {
                    continue;
                }
                if ($t['entry_type'] === 'domain') {
                    if (!str_starts_with((string) $t['value'], '*.')) {
                        foreach ($this->resolve((string) $t['value'], $summary) as $ip) {
                            $targets[$ip][] = (string) $t['value'];
                        }
                    }
                    continue;
                }
                foreach (self::expand((string) $t['range_start'], (string) $t['range_end']) as $ip) {
                    $targets[$ip] ??= [];
                }
            }
        }
        $allowed = static function (string $ip, array $names) use ($e): bool {
            // The address itself is a target, or it is the address of a target name; and neither is excluded.
            $excluded = array_values(array_filter($e['targets'], static fn (array $t): bool => $t['kind'] === 'exclude'));
            if (ScopeService::matches($excluded, $ip)) {
                return false;
            }
            foreach ($names as $n) {
                if (ScopeService::matches($excluded, $n)) {
                    return false;
                }
            }
            if (\Sentinel\Engagements\EngagementRepository::externalAllows($e['targets'], $ip)) {
                return true;
            }
            foreach ($names as $n) {
                if (\Sentinel\Engagements\EngagementRepository::externalAllows($e['targets'], $n)) {
                    return true;
                }
            }
            return false;
        };
        $targets = array_slice($targets, 0, self::MAX_TARGETS, true);
        $portText = $ports === null ? '1-65535' : PortProfile::toNmapArg($ports);
        ($this->log)("Engagement job {$jobId} (engagement {$eid}): " . count($targets) . " address(es), ports {$portText}");

        $stopReason = null;
        $hostOut = false;
        $shouldStop = function (?string $ip = null) use ($jobId, $clientId, $eid, $engagements, &$stopReason, &$hostOut): bool {
            $stopReason = $this->stopReason($jobId, $clientId, true);
            if ($stopReason === null && !$engagements->isActive($eid)) {
                $stopReason = __('Stopped: the engagement is no longer active (stopped, or its window ended).');
            }
            if ($stopReason !== null) {
                return true;
            }
            if ($ip !== null && !$this->scope->isInScope($clientId, $ip)) {
                $hostOut = true;
                return true;
            }
            return false;
        };
        $started = microtime(true);
        $failed = false;
        $remaining = $targets;
        foreach ($targets as $ip => $names) {
            $ip = (string) $ip;
            if ($shouldStop()) {
                break;
            }
            if (microtime(true) - $started > 1200) {
                break; // the rest in a new job (below)
            }
            unset($remaining[$ip]);
            $label = $names === [] ? null : mb_substr(implode(',', array_unique($names)), 0, 260);
            if (!$allowed($ip, $names) || !$this->scope->isInScope($clientId, $ip)) {
                $this->scans->logStart($jobId, $clientId, $ip, $label, $portText, 'skipped_out_of_scope', __('Not an engagement target, excluded, or not in an active authorization.'));
                $summary['hosts_skipped']++;
                continue;
            }
            $hostOut = false;
            $logId = $this->scans->logStart($jobId, $clientId, $ip, $label, $portText, 'running', __('Engagement #{id}', ['id' => $eid]));
            try {
                $result = $nmap->deepScan($ip, $ports, $scripts, fn (): bool => $shouldStop($ip));
            } catch (\Throwable $ex) {
                $this->scans->logFinish($logId, 'error', mb_substr($ex->getMessage(), 0, 300));
                $summary['hosts_failed']++;
                $summary['messages'][] = __('Could not run nmap: {e}', ['e' => $ex->getMessage()]);
                $failed = true; // no continuation: it would fail the same way
                break;
            }
            if ($result['stopped']) {
                $this->scans->logFinish($logId, 'stopped', (string) ($stopReason ?? __('Stopped because this address is no longer in scope.')));
                if ($stopReason !== null) {
                    break;
                }
                $summary['hosts_skipped']++;
                continue;
            }
            if ($result['overflow'] || $result['timed_out']) {
                $this->scans->logFinish($logId, $result['timed_out'] ? 'timeout' : 'error', $result['timed_out'] ? __('The host took too long and was stopped.') : __('nmap produced far too much output for one host and was stopped.'));
                $summary['hosts_failed']++;
                continue;
            }
            try {
                $parsed = NmapXmlParser::parse($result['xml'], $ip, 20_000_000);
            } catch (\RuntimeException $ex) {
                $this->scans->logFinish($logId, 'error', mb_substr($ex->getMessage(), 0, 300) . ' (exit ' . $result['exit'] . ')');
                $summary['hosts_failed']++;
                continue;
            }
            // No answer at all (blocked, or gone), or ports that failed while Sentinel is offline, prove nothing: not counted as
            // tested (1.85.2), so a retest letter never says "fixed" because the client's firewall blocked Sentinel.
            $offline = ($parsed['silent'] || $parsed['no_route']) && $this->connectivity !== null && !$this->connectivity->online();
            $complete = $parsed['complete'] && $result['exit'] === 0 && !$parsed['silent'] && !$offline;
            if ($offline || $parsed['silent']) {
                $summary['messages'][] = $offline ? __('{ip}: Sentinel seems to be offline; not counted as tested.', ['ip' => $ip])
                    : __('{ip}: no answer on any port; not counted as tested. Check that nothing blocks Sentinel.', ['ip' => $ip]);
            }
            $checks = ['hostscripts' => $parsed['hostscripts']];
            if ($parsed['silent'] && !$offline && $parsed['complete'] && $result['exit'] === 0) {
                $checks['silent'] = true; // the scan itself was fine: a second one like it closes the findings (pentestIssues)
            }
            if (in_array('udp_common', $tests, true) && $this->probes !== null && !$shouldStop($ip)) {
                $checks['udp'] = $this->probes->udpChecks($ip);
            }
            // Open file shares (anonymous access test, 1.30): an anonymous session only, read-only, top folders only.
            if (in_array('anon_access', $tests, true) && $this->smb !== null && in_array(445, array_column($parsed['open'], 'port'), true) && !$shouldStop($ip)) {
                $checks['smb_shares'] = $this->smb->check($ip, fn (): bool => $shouldStop($ip) || !$allowed($ip, $names));
            }
            // Vendor default passwords (signed test, explicit authorisation): the open services nmap identified; the stop
            // callback re-checks the engagement and this host's scope before every attempt.
            if (in_array('default_creds', $tests, true) && $this->creds !== null && !$shouldStop($ip)) {
                $plan = $engagements->credsPlan($e); // re-read: another run may have finished meanwhile
                if (isset($plan['done'][$ip])) {
                    $checks['creds'] = $plan['done'][$ip]; // already tested in this engagement: never again
                    $checks['creds_complete'] = !isset($plan['incomplete'][$ip]);
                } else {
                    // Each account is written down before it is tried (1.85.3): if this run dies, the next one leaves it out.
                    $checks['creds'] = $this->creds->check($ip, $parsed['open'], fn (): bool => $shouldStop($ip) || !$allowed($ip, $names),
                        $plan['retest'] === null ? null : ($plan['retest'][$ip] ?? []), skip: $plan['tried'][$ip] ?? [],
                        before: fn (string $user) => $engagements->recordCredAttempt($eid, $ip, $user));
                    $checks['creds_complete'] = $this->creds->complete;
                }
            }
            // Check templates (1.76): read-only detection checks against this host's web services and named ports; the
            // stop callback re-checks the engagement and this host's scope before every request. A host with no open port
            // isn't tested (as on the agent): it proves nothing, so earlier template findings stay as they are.
            if (in_array('templates', $tests, true) && $this->checkEngine !== null && $parsed['open'] !== [] && !$shouldStop($ip)) {
                $run = ($this->checkEngine)($e['intensity'] === 'normal' ? 'normal' : 'gentle')->run($ip, $parsed['open'], fn (): bool => $shouldStop($ip) || !$allowed($ip, $names));
                $checks['templates'] = $run['matches'];
                $checks['templates_complete'] = $run['complete'];
                $checks['templates_requests'] = $run['requests'];
            }
            $engagements->addResult($eid, 'external', null, 'scan:' . $jobId, $ip, array_values(array_unique($names)), $parsed['open'], $checks, $complete);
            $this->scans->logFinish($logId, 'scanned', __('{n} open port(s)', ['n' => count($parsed['open'])]) . ($complete ? '' : ' ' . __('(incomplete)')));
            $summary['hosts_scanned']++;
            $summary['open_ports'] += count($parsed['open']);
        }
        $status = $failed ? 'failed' : 'done';
        if ($stopReason !== null) {
            $status = $this->scans->cancelRequested($jobId) ? 'cancelled' : 'partial';
            $summary['messages'][] = $stopReason;
        } elseif ($remaining !== [] && !$failed) {
            $next = $this->scans->queue($clientId, 'manual', $job['requested_by'] === null ? null : (int) $job['requested_by'], true, __('Engagement window'),
                ['engagement_id' => $eid, 'ips' => $remaining], 'engagement');
            $summary['messages'][] = __('{n} address(es) continue in scan #{id}.', ['n' => count($remaining), 'id' => $next]);
        } elseif ($summary['hosts_failed'] > 0) {
            $status = 'partial';
        }
        if (count($targets) >= self::MAX_TARGETS) {
            $summary['messages'][] = __('Only the first {n} addresses are tested per run.', ['n' => self::MAX_TARGETS]);
        }
        // Evidence (engagement_results): the client's day-to-day services and certificates are untouched; the pen-test
        // findings it confirms become findings (1.39, FindingsEngine::pentestIssues).
        $this->refreshFindings($clientId, $summary);
        $this->scans->finish($jobId, $status, $summary);
        $this->publishFinished($jobId, $clientId, 'ports', $status);
        return "Engagement job {$jobId} {$status}: {$summary['hosts_scanned']} scanned, {$summary['hosts_skipped']} skipped, {$summary['hosts_failed']} failed.";
    }

    /**
     * "Verify fix" for an email finding: check that one domain's records again (DNS only), if it is still in scope.
     *
     * @param array<string,mixed> $job Already claimed.
     */
    private function runEmailVerify(array $job): string
    {
        $jobId = (int) $job['id'];
        $clientId = (int) $job['client_id'];
        $domain = strtolower((string) $job['payload']['email_domain']);
        $summary = ['hosts_scanned' => 0, 'hosts_skipped' => 0, 'hosts_failed' => 0, 'open_ports' => 0, 'messages' => []];
        $status = 'done';
        $stop = $this->stopReason($jobId, $clientId, true);
        if ($stop !== null) {
            $status = $this->scans->cancelRequested($jobId) ? 'cancelled' : 'partial';
            $summary['messages'][] = $stop;
        } elseif (!$this->scope->isInScope($clientId, $domain)) {
            $this->scans->logStart($jobId, $clientId, 'dns', mb_substr($domain, 0, 260), '', 'skipped_out_of_scope', __('Not in an active authorization.'));
            $summary['hosts_skipped']++;
            $status = 'partial';
            $summary['messages'][] = __('{domain} is no longer in an active authorization.', ['domain' => $domain]);
        } else {
            $logId = $this->scans->logStart($jobId, $clientId, 'dns', mb_substr($domain, 0, 260), '', 'running');
            $this->checkEmail($clientId, $summary, $domain);
            $ok = (int) ($summary['email_domains_checked'] ?? 0) === 1 && !isset($summary['email_error']);
            $this->scans->logFinish($logId, $ok ? 'checked' : 'error', $ok ? __('Email records checked (DNS only).') : __('The DNS lookups failed: {e}', ['e' => (string) ($summary['email_error'] ?? '?')]));
            $summary['hosts_scanned'] = $ok ? 1 : 0;
            $summary['verify_probe'] = ['email' => $ok ? 'ok' : 'failed'];
            $summary['hosts_failed'] = $ok ? 0 : 1;
            $status = $ok ? 'done' : 'partial';
        }
        $this->refreshFindings($clientId, $summary);
        $this->recordVerification($job, $status, $summary);
        $this->scans->finish($jobId, $status, $summary);
        $this->publishFinished($jobId, $clientId, 'verify', $status);
        return "Verify job {$jobId} {$status}.";
    }

    /**
     * Record the honest outcome of a "verify fix" recheck (VerifyOutcome) on the finding and tell the person who asked.
     *
     * @param array<string,mixed> $job
     * @param array<string,mixed> $summary Gets verify_result.
     */
    private function recordVerification(array $job, string $status, array &$summary): void
    {
        $findingId = (int) ($job['payload']['finding_id'] ?? 0);
        try {
            $stmt = $this->db->prepare('SELECT f.finding_key, f.status, f.resolved_at, j.started_at FROM findings f JOIN scan_jobs j ON j.id = :j WHERE f.id = :id AND f.client_id = :c');
            $stmt->execute(['j' => (int) $job['id'], 'id' => $findingId, 'c' => (int) $job['client_id']]);
            $f = $stmt->fetch();
            if ($f === false) {
                return;
            }
            $outcome = VerifyOutcome::decide($f, $status, $f['started_at'] === null ? null : (string) $f['started_at'], $summary);
            $summary['verify_result'] = $outcome['result'];
            VerifyOutcome::record($this->db, $findingId, $job['requested_by'] === null ? null : (int) $job['requested_by'], $outcome['result'], $outcome['note']);
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] recording verification failed for finding ' . $findingId . ': ' . $ex->getMessage());
        }
    }

    /**
     * Daily re-check of known TLS endpoints and web pages (no port scan).
     *
     * @param array<string,mixed> $job Already claimed.
     */
    private function runTlsJob(array $job): string
    {
        $jobId = (int) $job['id'];
        $clientId = (int) $job['client_id'];
        $overrideWindow = (int) $job['outside_window'] === 1;
        $summary = ['hosts_scanned' => 0, 'hosts_skipped' => 0, 'hosts_failed' => 0, 'open_ports' => 0, 'endpoints_checked' => 0, 'messages' => []];
        $stopReason = null;
        $shouldStop = function (?string $ip = null) use ($jobId, $clientId, $overrideWindow, &$stopReason): bool {
            $stopReason = $this->stopReason($jobId, $clientId, $overrideWindow);
            return $stopReason !== null || ($ip !== null && !$this->scope->isInScope($clientId, $ip));
        };
        $byIp = [];
        foreach ((array) ($job['payload']['endpoints'] ?? []) as $ep) {
            $ip = ScopeService::canonicalTarget((string) ($ep['ip'] ?? ''));
            if ($ip === null || filter_var($ip, FILTER_VALIDATE_IP) === false || !is_int($ep['port'] ?? null)) {
                continue;
            }
            $byIp[$ip]['services'][] = ['port' => $ep['port'], 'service' => (string) ($ep['service'] ?? '')];
            $byIp[$ip]['hostnames'] = (array) ($ep['hostnames'] ?? []);
        }
        foreach ($byIp as $ip => $data) {
            if ($shouldStop()) {
                break;
            }
            if (!$this->scope->isInScope($clientId, (string) $ip)) {
                $this->scans->logStart($jobId, $clientId, (string) $ip, null, '', 'skipped_out_of_scope', __('Not in an active authorization.'));
                $summary['hosts_skipped']++;
                continue;
            }
            $this->checkEndpoints($jobId, $clientId, (string) $ip, $data['hostnames'], $data['services'], $shouldStop, $summary);
            $summary['hosts_scanned']++;
        }
        $status = $stopReason !== null ? ($this->scans->cancelRequested($jobId) ? 'cancelled' : 'partial') : 'done';
        if ($stopReason !== null) {
            $summary['messages'][] = $stopReason;
        }
        if (!$shouldStop()) { // not after a stop (1.85.3), as in the port scan job
            $this->checkEmail($clientId, $summary, null, $shouldStop);
            $this->checkDomains($clientId, $summary, $shouldStop);
        }
        $this->refreshFindings($clientId, $summary);
        $this->scans->finish($jobId, $status, $summary);
        $this->publishFinished($jobId, $clientId, 'tls', $status);
        return "TLS job {$jobId} {$status}: {$summary['endpoints_checked']} endpoint(s) checked.";
    }

    /**
     * Check certificates and web pages on one host's open ports.
     * Logs one scan-log row for the host's endpoint checks.
     *
     * @param list<string>                            $hostnames Names that resolved to this IP (only in-scope ones are used).
     * @param list<array{port:int,service:string}>    $services
     * @param callable(?string):bool                  $shouldStop
     * @param array<string,mixed>                     $summary
     */
    private function checkEndpoints(int $jobId, int $clientId, string $ip, array $hostnames, array $services, callable $shouldStop, array &$summary): void
    {
        if ($this->tls === null || $this->http === null || $this->endpoints === null) {
            return;
        }
        $assetId = $this->endpoints->assetId($clientId, $ip);
        if ($assetId === null) {
            return;
        }
        // The same names in every job (port scan, resumed scan, daily check): this job's names plus
        // the names stored on the asset, in-scope only, sorted, at most 3. Otherwise certificate rows
        // and findings would flip between "with name" and "without name".
        $all = array_unique(array_merge($hostnames, $this->endpoints->assetHostnames($assetId)));
        sort($all);
        $names = array_values(array_slice(array_filter($all, fn (string $h): bool => $h !== '' && $this->scope->isInScope($clientId, $h)), 0, 3));
        $checked = ['tls' => 0, 'web' => 0];
        $edgeRuns = 0; // edge-device runs on this host (at most MAX_EDGE_SERVICES)
        $logId = null;
        $portList = implode(',', array_map(static fn (array $s): string => (string) $s['port'], array_filter($services,
            static fn (array $s): bool => EndpointRepository::isTls((int) $s['port'], (string) $s['service']) || EndpointRepository::isWeb((int) $s['port'], (string) $s['service']))));
        try {
        foreach ($services as $svc) {
            $port = (int) $svc['port'];
            $isTls = EndpointRepository::isTls($port, (string) $svc['service']);
            $isWeb = EndpointRepository::isWeb($port, (string) $svc['service']);
            if (!$isTls && !$isWeb) {
                continue;
            }
            $logId ??= $this->scans->logStart($jobId, $clientId, $ip, $names === [] ? null : implode(',', $names), $portList, 'running', __('Certificate and web page checks'));
            if ($isTls) {
                $snis = $names === [] ? [null] : $names;
                $allOk = true;
                foreach ($snis as $i => $sni) {
                    if ($shouldStop($ip)) {
                        $this->scans->logFinish($logId, 'stopped', __('Stopped during certificate checks.'));
                        return;
                    }
                    $result = $this->tls->check($ip, $port, $sni, fn (): bool => $shouldStop($ip));
                    if (!empty($result['stopped'])) {
                        $this->scans->logFinish($logId, 'stopped', __('Stopped during certificate checks.'));
                        return;
                    }
                    if ($i === 0 && $result['ok']) {
                        if ($shouldStop($ip)) {
                            $this->scans->logFinish($logId, 'stopped', __('Stopped during certificate checks.'));
                            return;
                        }
                        $result += $this->tls->probeProtocols($ip, $port, $sni);
                    }
                    $this->endpoints->saveTls($assetId, $port, (string) $sni, $result);
                    $allOk = $allOk && $result['ok'];
                    $checked['tls']++;
                }
                // Remove rows for names no longer used, but only when every check succeeded:
                // a failed check must never make an old certificate (and its findings) disappear.
                if ($allOk) {
                    $this->endpoints->pruneTls($assetId, $port, array_map(static fn (?string $n): string => (string) $n, $snis));
                }
                if (isset($summary['verify_probe'])) {
                    $summary['verify_probe'][$ip . ':' . $port]['tls_ok'] = $allOk;
                    $summary['verify_probe'][$ip . ':' . $port]['snis'] = array_map(static fn (?string $n): string => (string) $n, $snis);
                }
            }
            if ($isWeb) {
                if ($shouldStop($ip)) {
                    $this->scans->logFinish($logId, 'stopped', __('Stopped during web page checks.'));
                    return;
                }
                $scheme = $isTls ? 'https' : 'http';
                $page = $this->http->fetch($ip, $port, $scheme, $names[0] ?? null);
                $this->endpoints->saveWeb($assetId, $port, $page);
                $checked['web']++;
                if (isset($summary['verify_probe'])) {
                    $summary['verify_probe'][$ip . ':' . $port]['web_ok'] = !empty($page['ok']);
                    $summary['verify_probe'][$ip . ':' . $port]['site_complete'] = false;
                }
                // Website checks: headers, cookies, components from the page just fetched, then the short
                // fixed list of exposed-file requests (each one re-checks scope, window and kill switch).
                if ($this->website !== null && $this->websiteStore !== null && !empty($page['ok']) && isset($page['_response'])) {
                    $checks = WebsiteChecker::analyse($page['_response'], $scheme);
                    $exposed = $this->website->exposedFiles($ip, $port, $scheme, $names[0] ?? null, fn (): bool => $shouldStop($ip));
                    // A partial run (stopped, or a request without answer) keeps earlier results only for files
                    // without a conclusive answer this time: a file that now answers "not there" is fixed.
                    $kept = $exposed['complete'] ? [] : array_diff((array) ($this->websiteStore->previousChecks($assetId, $port)['exposed'] ?? []), $exposed['checked']);
                    $checks['exposed'] = array_values(array_unique(array_merge($exposed['codes'], $kept)));
                    if ($this->edgeEngine !== null) {
                        // Over the per-host cap, or stopped: the earlier results are kept (edgeChecks with $run false).
                        $run = $edgeRuns < self::MAX_EDGE_SERVICES && !$shouldStop($ip);
                        $edgeRuns += $run ? 1 : 0;
                        $checks = $this->edgeChecks($checks, $ip, $port, $scheme, $assetId, fn (): bool => $shouldStop($ip), $run);
                    }
                    $this->websiteStore->saveChecks($assetId, $port, $checks);
                    if (isset($summary['verify_probe'])) {
                        $summary['verify_probe'][$ip . ':' . $port]['site_complete'] = $exposed['complete'];
                    }
                }
            }
        }
        } catch (\Throwable $ex) {
            // A problem with one host's checks (e.g. a database hiccup while saving) must not abort the whole job.
            error_log('[msp-sentinel] endpoint checks failed for ' . $ip . ': ' . $ex->getMessage());
            if ($logId !== null) {
                $this->scans->logFinish($logId, 'error', __('Certificate and web page checks failed: {e}', ['e' => mb_substr($ex->getMessage(), 0, 200)]));
            }
            $summary['hosts_failed']++;
            return;
        }
        if ($logId !== null) {
            $this->scans->logFinish($logId, 'checked', __('{t} certificate check(s), {w} web page(s)', ['t' => $checked['tls'], 'w' => $checked['web']]));
        }
        $summary['endpoints_checked'] = ($summary['endpoints_checked'] ?? 0) + $checked['tls'] + $checked['web'];
    }

    /** Most web services per host that get the daily edge-device checks in one scan (about 27 requests each). */
    private const MAX_EDGE_SERVICES = 8;

    /**
     * The daily edge-device and admin-page checks (1.77) on one web service: adds 'edge' (what was recognized:
     * template id, product, kind, version) and, for each product with a version and a CPE, a component, so the
     * usual vulnerability matching (VulnMatcher::matchComponents) finds known-exploited versions.
     *
     * Untrusted: everything the service answers. The curated templates were compiled under the pack's safety rules
     * (GET requests on the target only, content proof required) and the engine drops a match that a random path
     * would match too (a site answering every address alike). Product, kind and CPE come from Sentinel's own template;
     * only a version-shaped extracted value is kept (Engine::versionOf).
     *
     * Never resolves on doubt: when the run is skipped ($run false: stopped, or over the per-host cap), stopped, or any
     * request went unanswered, earlier entries not seen this time are kept; and an entry seen without a version keeps
     * the version read earlier for the same check, so a timeout on the version file can't drop known vulnerabilities.
     *
     * @param array<string,mixed> $checks the website checks so far
     * @return array<string,mixed>
     */
    private function edgeChecks(array $checks, string $ip, int $port, string $scheme, int $assetId, callable $stop, bool $run = true): array
    {
        $previous = [];
        foreach ((array) ($this->websiteStore->previousChecks($assetId, $port)['edge'] ?? []) as $old) {
            if (is_array($old) && is_string($old['id'] ?? null) && is_string($old['product'] ?? null) && is_string($old['kind'] ?? null)) {
                $previous[$old['id']] = ['id' => $old['id'], 'product' => $old['product'], 'kind' => $old['kind'], 'cpe' => (string) ($old['cpe'] ?? ''),
                    'version' => \Sentinel\Checks\Engine::versionOf($old['version'] ?? ''), 'severity' => (string) ($old['severity'] ?? '')];
            }
        }
        $edge = [];
        $complete = false;
        if ($run) {
            $result = ($this->edgeEngine)()->run($ip, [['port' => $port, 'scheme' => $scheme]], $stop);
            // Conclusive only if every request got an answer: a timeout on one device page proves nothing about it.
            $complete = $result['complete'] && $result['answered'] === $result['requests'];
            foreach ($result['matches'] as $m) {
                $meta = $m['sentinel'] ?? null;
                if (!is_array($meta)) {
                    continue;
                }
                $key = (string) $m['id'];
                if (isset($edge[$key]) && ($edge[$key]['version'] !== '' || (string) ($m['version'] ?? '') === '')) {
                    continue; // one entry per check, preferring one with a version
                }
                $edge[$key] = ['id' => $key, 'product' => (string) $meta['product'], 'kind' => (string) $meta['kind'], 'cpe' => (string) $meta['cpe'],
                    'version' => (string) ($m['version'] ?? ''), 'severity' => (string) $m['severity']];
            }
        }
        foreach ($edge as $id => $e) {
            if ($e['version'] === '' && ($previous[$id]['version'] ?? '') !== '') {
                $edge[$id]['version'] = $previous[$id]['version'];
            }
        }
        if (!$complete) {
            $edge += $previous;
        }
        // A version read by one check (e.g. the Exchange build from OWA) belongs to every check of the same product.
        $versions = [];
        foreach ($edge as $e) {
            if ($e['version'] !== '') {
                $versions[$e['product']] ??= $e['version'];
            }
        }
        ksort($edge);
        $checks['edge'] = array_values($edge);
        $seen = [];
        foreach ($edge as $e) {
            $v = $e['version'] !== '' ? $e['version'] : ($versions[$e['product']] ?? '');
            if ($v === '' || $e['cpe'] === '' || isset($seen[$e['cpe']])) {
                continue;
            }
            $seen[$e['cpe']] = true;
            $checks['components'][] = ['kind' => 'edge', 'name' => $e['product'], 'version' => $v, 'cpe' => $e['cpe']];
        }
        return $checks;
    }

    /**
     * Update the client's findings after a job (errors are logged, never fatal to the job).
     *
     * @param array<string,mixed> $summary Receives the new and resolved counts.
     */
    private function refreshFindings(int $clientId, array &$summary): void
    {
        if ($this->findings === null) {
            return;
        }
        try {
            $f = $this->findings->refreshClient($clientId);
            $summary['refresh_ok'] = true;
            $summary['findings_opened'] = $f['opened'] + $f['reopened'];
            $summary['findings_resolved'] = $f['resolved'];
            $this->alerts?->findingsChanged($clientId, $f, true);
        } catch (\Throwable $ex) {
            $summary['refresh_ok'] ??= false; // alerts failing after a good refresh doesn't undo the refresh
            error_log('[msp-sentinel] findings refresh or alerts failed for client ' . $clientId . ': ' . $ex->getMessage());
        }
    }

    /** The message used when the window closes (also used to recognise that case). */
    private static function windowClosedMessage(): string
    {
        return __('Stopped because the scan window closed.');
    }

    /** Why the whole job must stop now (cancel, pause, archive, window), or null to carry on. */
    private function stopReason(int $jobId, int $clientId, bool $overrideWindow): ?string
    {
        if ($this->scans->cancelRequested($jobId)) {
            return __('Canceled by a user.');
        }
        $client = $this->clients->find($clientId);
        if ($client === null || (int) $client['is_archived'] === 1 || (int) $client['scanning_paused'] === 1 || $this->scope->globallyPaused()) {
            return __('Stopped because scanning was paused.');
        }
        if (!$overrideWindow && !ScanWindow::isOpen($client)) {
            return self::windowClosedMessage();
        }
        return null;
    }

    /**
     * Resolve an in-scope hostname to canonical addresses (A and AAAA).
     *
     * @param array<string,mixed> $summary Messages are added for lookup failures.
     * @return list<string>
     */
    private function resolve(string $host, array &$summary): array
    {
        if ($this->dns === null || ScopeService::canonicalTarget($host) !== $host) {
            return [];
        }
        $ips = [];
        foreach ([DnsMessage::A, DnsMessage::AAAA] as $type) {
            try {
                foreach ($this->dns->query($host, $type) as $answer) {
                    if ($answer['type'] === $type && ($c = ScopeService::canonicalTarget($answer['data'])) !== null) {
                        $ips[$c] = true;
                    }
                }
            } catch (DnsException $ex) {
                $summary['messages'][] = __('Could not resolve {host}: {e}', ['host' => $host, 'e' => $ex->getMessage()]);
            }
        }
        return array_keys($ips);
    }

    /**
     * All addresses in a range (packed start/end, at most 256 by scope rules).
     *
     * @return list<string>
     */
    private static function expand(string $start, string $end): array
    {
        $out = [];
        $cur = $start;
        for ($i = 0; $i < 4096; $i++) {
            $out[] = (string) inet_ntop($cur);
            if ($cur === $end) {
                break;
            }
            // increment the packed address by one (big-endian)
            for ($b = strlen($cur) - 1; $b >= 0; $b--) {
                $byte = (ord($cur[$b]) + 1) & 0xff;
                $cur[$b] = chr($byte);
                if ($byte !== 0) {
                    break;
                }
            }
        }
        return $out;
    }

    /** Queue a scan.finished event (never lets an event problem affect the scan). */
    private function publishFinished(int $jobId, int $clientId, string $type, string $status): void
    {
        $this->flushChanges($clientId);
        try {
            $this->events?->publish('scan.finished', ['scan_id' => $jobId, 'client_id' => $clientId, 'job_type' => $type, 'status' => $status]);
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] event failed: ' . $ex->getMessage());
        }
    }

    /**
     * DNS checks of the client's authorised names, at most once every 20 hours per name (1.28): zone transfers for each
     * authorised domain (one AXFR request to each of its listed nameservers) and subdomain takeover for each authorised
     * host name (the client's own exact names, and names seen on its scanned addresses that are in scope).
     *
     * Security: every name is checked against the live scope (isInScope: authorisation, pause switches, archive)
     * right before it is checked, so a pause or a revoked authorisation stops the step within one name. Demo clients
     * are never checked. The whole step stops after DNS_BUDGET seconds (the rest waits for the next job), so it never
     * holds a scan job for long. Names are taken in a fixed order, so the caps always pick the same names and findings
     * don't flap. A check that couldn't decide (DNS or web failure) keeps the earlier result. Never fatal to the job.
     *
     * @param array<string,mixed> $summary
     */
    private function checkDomains(int $clientId, array &$summary, callable $shouldStop): void
    {
        if ($this->domains === null || $this->websiteStore === null) {
            return;
        }
        try {
            $client = $this->clients->find($clientId);
            if ($client === null || (int) $client['scanning_paused'] === 1 || (int) $client['is_archived'] === 1 || (int) ($client['is_demo'] ?? 0) === 1
                || $this->scope->globallyPaused()) {
                return;
            }
            $zones = [];
            $hosts = [];
            foreach ($this->authorisations->activeEntries($clientId, ScopeService::today((string) $client['timezone'])) as $e) {
                if ($e['entry_type'] !== 'domain') {
                    continue;
                }
                // "*.client.example" does not authorise client.example itself: isInScope decides for every name.
                $d = (string) preg_replace('/^\*\./', '', strtolower((string) $e['value']));
                if ($this->scope->isInScope($clientId, $d)) {
                    $zones[$d] = true;
                    $hosts[$d] = true;
                }
            }
            // Names seen on the client's scanned addresses (certificates, earlier lookups), when they are in scope too.
            $stmt = $this->db->prepare('SELECT hostnames FROM assets WHERE client_id = :c AND hostnames <> \'\' ORDER BY id');
            $stmt->execute(['c' => $clientId]);
            $seen = [];
            foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $list) {
                foreach (explode(',', (string) $list) as $h) {
                    $h = strtolower(trim($h));
                    if ($h !== '' && !isset($hosts[$h]) && ScopeService::canonicalTarget($h) === $h && filter_var($h, FILTER_VALIDATE_IP) === false && $this->scope->isInScope($clientId, $h)) {
                        $seen[$h] = true;
                    }
                }
            }
            $zones = array_keys($zones);
            $hosts = array_keys($hosts);
            sort($zones);
            sort($hosts);
            $seen = array_keys($seen);
            sort($seen);
            // The client's own authorised names first, then names seen on its addresses.
            $zones = array_slice($zones, 0, 20);
            $hosts = array_slice(array_merge($hosts, $seen), 0, 50);
            $deadline = microtime(true) + self::DNS_BUDGET;
            foreach (['zone' => $zones, 'takeover' => $hosts] as $kind => $names) {
                $times = $this->websiteStore->domainCheckedTimes($clientId, $kind);
                $results = [];
                foreach ($names as $n) {
                    if (isset($times[$n]) && strtotime($times[$n] . ' UTC') > time() - 20 * 3600) {
                        continue;
                    }
                    if (microtime(true) > $deadline) {
                        break; // the rest waits for the next job
                    }
                    if ($shouldStop() || !$this->scope->isInScope($clientId, $n)) {
                        break; // canceled, window closed, paused, archived or authorisation ended while checking: stop here
                    }
                    if ($kind === 'zone') {
                        $r = $this->domains->zoneTransfer($n);
                        $results[$n] = $r['error'] === '' ? $r : null;
                    } else {
                        $t = $this->domains->takeover($n);
                        $results[$n] = $t['state'] === 'unknown' ? null : ['finding' => $t['finding']];
                    }
                }
                $this->websiteStore->saveDomainChecks($clientId, $kind, $results, $names);
                $summary['dns_checked_' . $kind] = count(array_filter($results, static fn ($r): bool => $r !== null));
            }
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] DNS checks failed for client ' . $clientId . ': ' . $ex->getMessage());
        }
    }

    /**
     * Email security records (SPF, DMARC, DKIM) for the client's in-scope domains. Each domain is
     * checked at most every 20 hours; new domains and domains whose DNS failed are checked on the next
     * job, and domains that left the scope are removed on every job. DNS lookups only: nothing is sent
     * to the client's servers. Never fatal to the job.
     *
     * @param string|null $force Check only this domain, now ("verify fix"); nothing if it isn't in scope.
     *
     * @param array<string,mixed> $summary
     */
    private function checkEmail(int $clientId, array &$summary, ?string $force = null, ?callable $shouldStop = null): void
    {
        if ($this->email === null || $this->websiteStore === null) {
            return;
        }
        try {
            $client = $this->clients->find($clientId);
            if ($client === null || (int) $client['scanning_paused'] === 1 || (int) $client['is_archived'] === 1 || $this->scope->globallyPaused()) {
                return; // paused means paused, even for DNS-only checks
            }
            $domains = [];
            foreach ($this->authorisations->activeEntries($clientId, ScopeService::today((string) $client['timezone'])) as $e) {
                if ($e['entry_type'] !== 'domain') {
                    continue;
                }
                $value = strtolower((string) $e['value']);
                $d = (string) preg_replace('/^\*\./', '', $value);
                // "*.client.example" does not authorise client.example itself: only check names in scope.
                if ($d === $value || $this->scope->isInScope($clientId, $d)) {
                    $domains[$d] = true;
                }
                if (str_starts_with($d, 'www.') && $this->scope->isInScope($clientId, substr($d, 4))) {
                    $domains[substr($d, 4)] = true;
                }
            }
            $inScope = array_slice(array_keys($domains), 0, 20);
            $times = $this->websiteStore->emailCheckedTimes($clientId);
            $results = [];
            foreach ($inScope as $d) {
                if ($force !== null ? $d !== $force : (isset($times[$d]) && strtotime($times[$d] . ' UTC') > time() - 20 * 3600)) {
                    continue; // checked recently (or a "verify fix" of another domain)
                }
                if ($shouldStop !== null && $shouldStop()) {
                    break;
                }
                // Receivers fall back to the organisational domain's DMARC record; only looked up when that domain is in scope too.
                $parent = substr($d, (int) strpos($d, '.') + 1);
                $org = str_contains($parent, '.') && $this->scope->isInScope($clientId, $parent) ? $parent : null;
                $results[] = $r = $this->email->check($d, $org);
                if ($r['error'] !== '') {
                    $summary['email_error'] = $r['error'];
                }
            }
            $this->websiteStore->saveEmail($clientId, $results, $inScope);
            $this->trackEmail($clientId, $results);
            $summary['email_domains_checked'] = count($results);
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] email checks failed for client ' . $clientId . ': ' . $ex->getMessage());
        }
    }

    /**
     * Change tracking for one external address (1.70): its open TCP ports as stored after this scan. recordHost only
     * closes ports a complete scan proved closed, so the stored list is always the whole truth (a partial scan can't
     * report a port as closed). $coveredPorts: the ports this scan covered completely ([] when it wasn't complete); only
     * a port covered before can count as opened. The changes are alerted once per job (flushChanges). Never breaks the scan.
     *
     * @param list<int|string> $coveredPorts
     */
    private function trackPorts(int $clientId, string $ip, array $coveredPorts): void
    {
        try {
            $stmt = $this->db->prepare("SELECT s.port, s.service_name, s.product, s.version FROM services s JOIN assets a ON a.id = s.asset_id
                                        WHERE a.client_id = :c AND a.ip = :ip AND s.is_open = 1 AND s.protocol = 'tcp' ORDER BY s.port");
            $stmt->execute(['c' => $clientId, 'ip' => $ip]);
            $items = [];
            foreach ($stmt->fetchAll() as $r) {
                $items[(string) $r['port']] = trim($r['port'] . '/tcp ' . trim($r['service_name'] . ' ' . $r['product'] . ' ' . $r['version']));
            }
            $this->changeBuffer[$clientId] = array_merge($this->changeBuffer[$clientId] ?? [],
                \Sentinel\Core\App::changes()->observe($clientId, 'ports', $ip, $items, true, array_map('strval', $coveredPorts)));
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] change tracking (ports) failed for client ' . $clientId . ': ' . $ex->getMessage());
        }
    }

    /** Hours between two scans without an answer before a port that was open counts as closed. */
    private const SILENT_HOURS = 20;

    /**
     * Known open ports of a finished scan that must not be closed yet, with the scan-log text saying why (1.85.2). A port
     * that refuses is closed at once. One that gives no answer may have been closed at the firewall (a fix), but looks the
     * same when Sentinel loses its connection or the client's firewall starts blocking Sentinel, even halfway through a
     * host. So a port without an answer is held:
     * - always while Sentinel is offline ("network unreachable" alone doesn't say so: a router at the far side answers that
     *   too, for an address that was given up);
     * - otherwise until a scan at least SILENT_HOURS later finds the same. "Verify fix" is believed at once: someone says it
     *   was closed. Seeing the port open again clears the mark (ScanRepository::recordHost).
     *
     * @param array<string,mixed> $parsed NmapXmlParser::parse()
     * @param list<int>           $ports  the ports scanned
     * @return array{0:list<int>, 1:string}
     */
    private function held(int $clientId, string $ip, array $parsed, array $ports, bool $verify): array
    {
        $stmt = $this->db->prepare("SELECT s.id, s.port, s.silent_since IS NOT NULL AND s.silent_since <= UTC_TIMESTAMP() - INTERVAL " . self::SILENT_HOURS . " HOUR AS twice
                                    FROM services s JOIN assets a ON a.id = s.asset_id WHERE a.client_id = :c AND a.ip = :ip AND s.is_open = 1 AND s.protocol = 'tcp'");
        $stmt->execute(['c' => $clientId, 'ip' => $ip]);
        $quiet = [];
        foreach ($stmt->fetchAll() as $s) {
            $reason = in_array((int) $s['port'], $ports, true) ? NmapXmlParser::unanswered($parsed, (int) $s['port']) : '';
            if ($reason !== '') {
                $quiet[(int) $s['port']] = $s;
            }
        }
        if ($quiet === []) {
            return [[], ''];
        }
        if ($this->connectivity !== null && !$this->connectivity->online()) {
            return [array_keys($quiet), __('No answer from ports known to be open, and Sentinel itself seems to be offline: earlier results are kept.')];
        }
        $held = $verify ? [] : array_filter($quiet, static fn (array $s): bool => (int) $s['twice'] !== 1);
        if ($held === []) {
            return [[], ''];
        }
        $this->db->exec('UPDATE services SET silent_since = COALESCE(silent_since, UTC_TIMESTAMP()) WHERE id IN (' . implode(',', array_map(static fn (array $s): int => (int) $s['id'], $held)) . ')');
        return [array_keys($held), __('Port(s) {list} known to be open gave no answer: kept until a later scan finds the same.', ['list' => implode(', ', array_slice(array_keys($held), 0, 10))])];
    }

    /**
     * Change tracking for email records (1.70): SPF, DMARC record and policy, DKIM selectors of each domain checked
     * without a DNS error (a failed lookup is no evidence of a change). Never breaks the scan.
     *
     * @param list<array<string,mixed>> $results EmailChecker::check() results
     */
    private function trackEmail(int $clientId, array $results): void
    {
        try {
            foreach ($results as $r) {
                // A failed lookup, or a domain with no mail servers (the checker then reads no records), is no evidence.
                if (($r['error'] ?? '') !== '' || ($r['has_mx'] ?? false) !== true) {
                    continue;
                }
                $items = array_filter([
                    'SPF record' => (string) ($r['spf'] ?? ''),
                    'DMARC record' => (string) ($r['dmarc'] ?? ''),
                    'DMARC policy' => (string) ($r['dmarc_policy'] ?? ''),
                    'DKIM selectors' => implode(', ', (array) ($r['dkim'] ?? [])),
                ], static fn (string $v): bool => $v !== '');
                // Values that aren't firm only add: DMARC borrowed from the parent domain (it comes and goes with the parent's
                // scope), and SPF when there are two records (DNS returns them in any order).
                $firm = !isset($r['dmarc_from']) && !in_array('spf_multiple', (array) ($r['issues'] ?? []), true);
                $this->changeBuffer[$clientId] = array_merge($this->changeBuffer[$clientId] ?? [],
                    \Sentinel\Core\App::changes()->observe($clientId, 'email', (string) $r['domain'], $items, $firm));
            }
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] change tracking (email) failed for client ' . $clientId . ': ' . $ex->getMessage());
        }
    }

    /** Changes seen during the current job, per client, alerted once when it finishes (1.70). @var array<int,list<array<string,mixed>>> */
    private array $changeBuffer = [];

    /** One change alert per client per job (risky changes not alerted in the last day). Never breaks the scan. */
    private function flushChanges(int $clientId): void
    {
        $changes = $this->changeBuffer[$clientId] ?? [];
        unset($this->changeBuffer[$clientId]);
        if ($changes !== []) {
            \Sentinel\Core\App::changes()->alert($clientId, $changes);
        }
    }
}
