<?php

declare(strict_types=1);

namespace Sentinel\Inventory;

use PDO;
use Sentinel\Alerts\AlertService;
use Sentinel\Findings\FindingsEngine;
use Sentinel\Vulns\VulnMatcher;

/**
 * Syncs internal devices from inventory sources: for each linked client, read
 * the organisation's snapshot from the source, save it, match installed
 * software to known vulnerabilities, refresh the client's findings and send
 * the usual alerts. Read-only towards the source and never touches devices.
 *
 * Runs from the worker (every SYNC_HOURS per client, a few clients per tick)
 * and for "Sync now" (which only marks the link as due). One sync per client
 * at a time (named lock). Archived clients are skipped.
 *
 * Security assumptions: the source is only asked about the organisation an
 * admin linked to this client; everything it returns is untrusted and
 * cleaned by InventoryRepository. Error messages from sources contain no
 * secrets (InventoryException).
 */
final class InventorySync
{
    /** Hours between syncs of one client. */
    public const SYNC_HOURS = 6;
    /** Most clients synced in one worker tick, and the most time spent starting new syncs. */
    public const PER_TICK = 3;
    public const TICK_SECONDS = 120;

    /** @param array<string,InventorySource> $sources Configured sources by name. */
    public function __construct(
        private readonly PDO $db,
        private readonly InventoryRepository $repo,
        private readonly array $sources,
        private readonly ?VulnMatcher $matcher,
        private readonly ?FindingsEngine $findings,
        private readonly ?AlertService $alerts,
    ) {
    }

    /** Minutes between patch quick checks of one client (1.83). */
    public const PATCH_CHECK_MINUTES = 30;
    /** A client is re-synced by the patch check at most once in this many minutes, so the check never turns the 6-hourly
     *  sync into a half-hourly one. */
    public const PATCH_RESYNC_MINUTES = 120;
    /** Each check looks this many minutes before the previous one, so an install NinjaOne reports late is not missed. */
    private const PATCH_OVERLAP_MINUTES = 15;

    /**
     * Patch quick check (1.83, worker): for linked clients with open update or vulnerability findings on their devices,
     * not checked for PATCH_CHECK_MINUTES and not fully synced in the last PATCH_RESYNC_MINUTES, ask the source which
     * devices installed patches since the last check (with a PATCH_OVERLAP_MINUTES overlap). A client where such a device
     * has open update or vulnerability findings is made due for a full sync now (the same as "Sync now"), so those are
     * re-judged within minutes instead of at the next 6-hourly sync. Nothing is scanned; a failing check is logged and
     * retried next time (the regular sync is unaffected).
     *
     * @return int clients made due
     */
    public function patchCheck(): int
    {
        $due = 0;
        $started = microtime(true);
        foreach ($this->sources as $name => $source) {
            if (!$source instanceof PatchInstallSource) {
                continue;
            }
            foreach ($this->repo->linksForPatchCheck($name, self::PATCH_CHECK_MINUTES, self::PATCH_RESYNC_MINUTES, 10) as $link) {
                if (microtime(true) - $started > self::TICK_SECONDS / 2) {
                    return $due;
                }
                $clientId = (int) $link['client_id'];
                // From the last check (first time: the last full sync, at most a day back): nothing is missed between checks.
                $since = $link['patch_checked_at'] ?? $link['last_sync_at'];
                $sinceTs = ($since !== null ? (int) strtotime($since . ' UTC') : time() - 86400) - self::PATCH_OVERLAP_MINUTES * 60;
                $now = gmdate('Y-m-d H:i:s');
                try {
                    $devices = $source->installedSince((string) $link['org_id'], max($sinceTs, time() - 86400));
                } catch (\Throwable $ex) {
                    error_log('[msp-sentinel] patch check of client ' . $clientId . ' (' . $name . ') failed: ' . mb_substr($ex->getMessage(), 0, 300));
                    $this->repo->markPatchChecked($clientId, $name, $now); // try again next time, not every tick
                    continue;
                }
                $this->repo->markPatchChecked($clientId, $name, $now);
                if ($devices !== [] && $this->repo->hasOpenDeviceFindings($clientId, $name, $devices)) {
                    $this->repo->requestSync($clientId, $name);
                    $due++;
                }
            }
        }
        return $due;
    }

    /**
     * 1.85: the public addresses the client's computers reach the internet from (as the source reports them) become
     * scope suggestions on the client's Discovery page, so a new client's authorization can be drafted from them. Only
     * an address a server uses or two or more computers share (a lone laptop's is often someone else's network), only
     * public ones (the same check as typed scope entries), in canonical form, and none already in the active scope; nothing is
     * looked up or scanned, and a suggestion grants nothing until an authorization is recorded. Dismissed ones stay
     * dismissed. Demo clients get none. A failure here is logged and never fails the sync.
     *
     * @param list<array<string,mixed>> $devices the snapshot's devices ('public_ip' untrusted)
     */
    private function suggestPublicAddresses(int $clientId, string $label, array $devices): void
    {
        try {
            $count = [];
            $server = [];
            foreach ($devices as $d) {
                $ip = \Sentinel\Scope\ScopeService::canonicalTarget(trim((string) ($d['public_ip'] ?? '')));
                if ($ip !== null && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                    $count[$ip] = ($count[$ip] ?? 0) + 1;
                    $server[$ip] = ($server[$ip] ?? false) || ($d['device_class'] ?? '') === 'server';
                }
            }
            // Only an office connection: an address a server uses, or one several computers share. A single laptop's
            // address is often a home, hotel or cafe connection (someone else's network), so it is never suggested.
            $count = array_filter($count, static fn (int $n, string $ip): bool => $n >= 2 || $server[$ip], ARRAY_FILTER_USE_BOTH);
            arsort($count);
            if ($count === [] || (int) $this->db->query('SELECT is_demo FROM clients WHERE id = ' . $clientId)->fetchColumn() === 1) {
                return;
            }
            $client = \Sentinel\Core\App::clients()->find($clientId);
            $entries = \Sentinel\Core\App::authorisations()->activeEntries($clientId, \Sentinel\Scope\ScopeService::today((string) ($client['timezone'] ?? 'UTC')));
            $parser = \Sentinel\Core\App::scopeParser();
            $suggestions = \Sentinel\Core\App::suggestions();
            foreach (array_slice($count, 0, 50, true) as $ip => $n) {
                if (\Sentinel\Scope\ScopeService::matches($entries, (string) $ip) || is_string($parser->parse((string) $ip))) {
                    continue; // already in scope, or not a public address
                }
                $suggestions->upsert($clientId, 'ip', (string) $ip, 'rmm', __('public address of {n} computer(s) in {source}', ['n' => $n, 'source' => $label]), false);
            }
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] scope suggestions from ' . $label . ' for client ' . $clientId . ' failed: ' . $ex->getMessage());
        }
    }

    /**
     * Sync the clients that are due (worker).
     *
     * @return int Clients synced (successfully or not).
     */
    public function syncDue(): int
    {
        $done = 0;
        $started = microtime(true);
        foreach ($this->sources as $name => $source) {
            foreach ($this->repo->linksDue($name, self::SYNC_HOURS, self::PER_TICK - $done) as $link) {
                if (microtime(true) - $started > self::TICK_SECONDS) {
                    return $done; // don't hold the worker (and the scans behind it) for long
                }
                // syncClient never throws; one broken client can't stop the others.
                $this->syncClient((int) $link['client_id'], $name);
                $done++;
            }
            if ($done >= self::PER_TICK) {
                break;
            }
        }
        return $done;
    }

    /**
     * Unlink a client from a source under the client's sync lock (so a running sync can't bring its devices back),
     * then resolve the source's open findings with a note saying why. Not evidence of a fix: the note says so.
     */
    public function unlink(int $clientId, string $sourceName, int $userId): void
    {
        $lock = $this->lockName($clientId);
        $this->db->query("SELECT GET_LOCK({$lock}, 30)");
        try {
            $this->repo->unlink($clientId, $sourceName);
            $ids = $this->db->prepare("SELECT id FROM findings WHERE client_id = :c AND source = :s AND status <> 'resolved'");
            $ids->execute(['c' => $clientId, 's' => $sourceName]);
            $resolved = array_map('intval', $ids->fetchAll(PDO::FETCH_COLUMN));
            $res = $this->db->prepare("UPDATE findings SET resolved_from = status, status = 'resolved', resolved_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP(), resolved_reason = 'unlinked' WHERE id = :id");
            $ev = $this->db->prepare("INSERT INTO finding_events (finding_id, event, user_id, note, created_at) VALUES (:f, 'resolved', :u, :n, UTC_TIMESTAMP())");
            foreach ($resolved as $id) {
                $res->execute(['id' => $id]);
                $ev->execute(['f' => $id, 'u' => $userId, 'n' => __('Closed because the client was unlinked from the inventory source (not a confirmed fix).')]);
            }
            if ($resolved !== []) {
                $this->alerts?->findingsChanged($clientId, ['opened_ids' => [], 'reopened_ids' => [], 'resolved_ids' => $resolved, 'escalated_ids' => []], false);
            }
        } finally {
            $this->db->query("SELECT RELEASE_LOCK({$lock})");
        }
    }

    /** The named lock for one client's syncs. */
    private function lockName(int $clientId): string
    {
        return $this->db->quote('msp_sentinel_inventory_' . substr(hash('sha256', (string) $this->db->query('SELECT DATABASE()')->fetchColumn()), 0, 16) . '_' . $clientId);
    }

    /**
     * Sync one client from one source now.
     *
     * @return array{status:string, message:string}
     */
    public function syncClient(int $clientId, string $sourceName): array
    {
        $source = $this->sources[$sourceName] ?? null;
        $link = $this->repo->link($clientId, $sourceName);
        if ($source === null || $link === null) {
            return ['status' => 'error', 'message' => __('This source is not configured or the client is not linked.')];
        }
        $archived = $this->db->prepare('SELECT is_archived FROM clients WHERE id = :c');
        $archived->execute(['c' => $clientId]);
        if ((int) $archived->fetchColumn() === 1) {
            return ['status' => 'skipped', 'message' => __('The client is archived.')];
        }
        $lock = $this->lockName($clientId);
        if ((int) $this->db->query("SELECT GET_LOCK({$lock}, 0)")->fetchColumn() !== 1) {
            return ['status' => 'skipped', 'message' => __('A sync for this client is already running.')];
        }
        try {
            try {
                $snapshot = $source->snapshot((string) $link['org_id']);
            } catch (\Throwable $ex) {
                if (!$ex instanceof InventoryException) {
                    error_log('[msp-sentinel] inventory source ' . $sourceName . ' failed for client ' . $clientId . ': ' . get_class($ex) . ': ' . $ex->getMessage());
                }
                $msg = $ex instanceof InventoryException
                    ? __('{source} sync failed: {e}', ['source' => $source->label(), 'e' => mb_substr($ex->getMessage(), 0, 300)])
                    : __('{source} sync failed with an internal error. It has been logged for the administrator.', ['source' => $source->label()]);
                $this->repo->recordSync($clientId, $sourceName, 'error', $msg);
                return ['status' => 'error', 'message' => $msg];
            }
            try {
                $stats = $this->repo->saveSnapshot($clientId, $sourceName, $snapshot);
                $this->suggestPublicAddresses($clientId, $source->label(), $snapshot['devices'] ?? []);
                $this->repo->refreshMerges($clientId); // the agent's copies of these machines show as one (1.38)
            } catch (\Throwable $ex) {
                // Anything unexpected (bad data, a database error): record it on the link so it shows, and move on.
                error_log('[msp-sentinel] inventory sync for client ' . $clientId . ' failed: ' . get_class($ex) . ': ' . $ex->getMessage());
                $msg = __('{source} sync failed with an internal error. It has been logged for the administrator.', ['source' => $source->label()]);
                $this->repo->recordSync($clientId, $sourceName, 'error', $msg);
                return ['status' => 'error', 'message' => $msg];
            }
            if (!$stats['linked']) {
                return ['status' => 'skipped', 'message' => __('The client was unlinked while syncing.')];
            }
            $pending = 0;
            if ($this->matcher !== null) {
                try {
                    $pending = $this->matcher->matchSoftware($this->repo, $clientId, 3)['pending'];
                } catch (\Throwable $ex) {
                    error_log('[msp-sentinel] software matching failed for client ' . $clientId . ': ' . $ex->getMessage());
                }
            }
            if ($this->findings !== null) {
                try {
                    $result = $this->findings->refreshClient($clientId);
                    $this->alerts?->findingsChanged($clientId, $result, true);
                } catch (\Throwable $ex) {
                    error_log('[msp-sentinel] findings refresh after inventory sync failed for client ' . $clientId . ': ' . $ex->getMessage());
                }
            }
            $msg = __('{d} device(s), {s} program(s), {p} missing update(s)', ['d' => $stats['devices'], 's' => $stats['software'], 'p' => $stats['patches']])
                . ($stats['removed'] > 0 ? ' ' . __('{n} device(s) no longer reported.', ['n' => $stats['removed']]) : '')
                . ($stats['complete'] ? '' : ' ' . ($stats['warning'] !== '' ? $stats['warning'] : __('The source returned partial data; devices not in it were kept.')))
                . (($stats['note'] ?? '') !== '' ? ' ' . $stats['note'] : '')
                . ($pending > 0 ? ' ' . __('{n} product(s) are waiting for vulnerability data.', ['n' => $pending]) : '');
            $this->repo->recordSync($clientId, $sourceName, $stats['complete'] ? 'ok' : 'partial', $msg);
            return ['status' => 'ok', 'message' => $msg];
        } finally {
            $this->db->query("SELECT RELEASE_LOCK({$lock})");
        }
    }
}
