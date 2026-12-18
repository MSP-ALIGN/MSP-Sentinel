<?php

declare(strict_types=1);

namespace Sentinel\Scope;

use PDO;
use Sentinel\Alerts\AlertService;

/**
 * Reminders before a client's authorization to scan ends (1.84).
 *
 * For each client (external scanning) and each site (internal scanning through agents), Sentinel follows the
 * authorizations (not revoked) that cover today without a gap and takes the day that chain ends: when that is
 * STAGES days away or less (in the client's time zone), the users who can manage authorizations and see that client
 * get one reminder per stage (AlertService::authorisationEnding: in-app and email). Recording a renewal that starts
 * by the day after extends the chain, so no further reminder; one that starts later leaves a gap, which the reminder
 * names. Archived and demo clients get none.
 *
 * Each reminder is recorded in authorisation_reminders (kind, authorization, stage) before it is sent, so it goes out
 * once even if two workers run. Runs once a day (claimDaily()).
 *
 * Untrusted input: none. Client and site names come from the database and only reach the alert text (escaped where
 * shown). Every query uses bound values or integers from the database.
 */
final class AuthorisationReminders
{
    /** Days before the end on which a reminder goes out (largest first). */
    public const STAGES = [30, 7];

    /** Works on the given connection; sends through the alert service. */
    public function __construct(private readonly PDO $db, private readonly AlertService $alerts)
    {
    }

    /**
     * Send the reminders that are due now. One authorization that fails to send is logged and doesn't stop the others.
     *
     * @return int reminders sent
     */
    public function run(): int
    {
        $sent = 0;
        // External: every current or future authorization, grouped per client.
        $ext = $this->db->query("SELECT a.id, a.client_id, a.valid_from, a.valid_until, c.name, c.timezone FROM scan_authorisations a
                                 JOIN clients c ON c.id = a.client_id AND c.is_archived = 0 AND c.is_demo = 0
                                 WHERE a.revoked_at IS NULL AND a.valid_until >= UTC_DATE() - INTERVAL 1 DAY
                                 ORDER BY a.client_id, a.valid_from, a.id")->fetchAll();
        foreach ($this->group($ext, 'client_id') as $rows) {
            $sent += $this->remindChain('external', $rows, '');
        }
        // Internal: the same per site.
        $int = $this->db->query("SELECT a.id, a.client_id, a.site_id, a.valid_from, a.valid_until, c.name, c.timezone, s.name AS site_name FROM internal_authorisations a
                                 JOIN clients c ON c.id = a.client_id AND c.is_archived = 0 AND c.is_demo = 0 JOIN sites s ON s.id = a.site_id
                                 WHERE a.revoked_at IS NULL AND a.valid_until >= UTC_DATE() - INTERVAL 1 DAY
                                 ORDER BY a.site_id, a.valid_from, a.id")->fetchAll();
        foreach ($this->group($int, 'site_id') as $rows) {
            $sent += $this->remindChain('internal', $rows, (string) $rows[0]['site_name']);
        }
        return $sent;
    }

    /** True once per UTC day (and then records the day), so run() is daily. */
    public function claimDaily(\Sentinel\Core\Settings $settings): bool
    {
        $today = gmdate('Y-m-d');
        if ($settings->fresh('auth_reminders_last_run') === $today) {
            return false;
        }
        $settings->set('auth_reminders_last_run', $today);
        return true;
    }

    /**
     * Rows grouped by a column, keeping their order (valid_from ascending).
     *
     * @param list<array<string,mixed>> $rows
     * @return list<list<array<string,mixed>>>
     */
    private function group(array $rows, string $column): array
    {
        $out = [];
        foreach ($rows as $r) {
            $out[(string) $r[$column]][] = $r;
        }
        return array_values($out);
    }

    /**
     * Follow the authorizations that cover today without a gap (one starting at most the day after the previous ends)
     * and remind about the one that closes the chain: the day scanning would stop. A later authorization that starts
     * after a gap doesn't count as a renewal; the reminder names its start. Nothing covers today: no reminder (the
     * dashboard and the client's page already show it). Errors are logged; the others go on.
     *
     * @param list<array<string,mixed>> $rows one client's (or site's) authorizations, valid_from ascending
     */
    private function remindChain(string $kind, array $rows, string $site): int
    {
        try {
            $today = ScopeService::today((string) $rows[0]['timezone']);
            $end = null;
            $last = null;
            $next = null;
            foreach ($rows as $r) {
                $from = (string) $r['valid_from'];
                $until = (string) $r['valid_until'];
                if ($end === null) {
                    if ($from <= $today && $until >= $today) {
                        [$end, $last] = [$until, $r];
                    }
                    continue;
                }
                if ($from <= gmdate('Y-m-d', (int) strtotime($end . ' UTC') + 86400)) {
                    if ($until > $end) {
                        [$end, $last] = [$until, $r];
                    }
                } elseif ($next === null) {
                    $next = $from; // the first authorization after a gap
                }
            }
            return $last === null ? 0 : $this->remind($kind, $last, $site, $today, $next);
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] authorization reminder for client ' . (int) $rows[0]['client_id'] . ' failed: ' . $ex->getMessage());
            return 0;
        }
    }

    /**
     * Send the due stage's reminder for one authorization, once. Returns 1 when one was sent.
     *
     * @param array<string,mixed> $a
     */
    private function remind(string $kind, array $a, string $site, string $today, ?string $next): int
    {
        $days = (int) floor((strtotime((string) $a['valid_until'] . ' UTC') - strtotime($today . ' UTC')) / 86400);
        if ($days < 0) {
            return 0; // already over: the dashboard and the client's page say so
        }
        $stage = null;
        foreach (self::STAGES as $s) {
            if ($days <= $s) {
                $stage = $s; // the smallest stage reached (7 rather than 30 when both apply)
            }
        }
        if ($stage === null) {
            return 0;
        }
        // Recorded first (the key makes it once); a smaller stage also covers the larger ones not sent yet.
        $ins = $this->db->prepare('INSERT IGNORE INTO authorisation_reminders (kind, authorisation_id, stage, sent_at) VALUES (:k, :a, :s, UTC_TIMESTAMP())');
        $ins->execute(['k' => $kind, 'a' => (int) $a['id'], 's' => $stage]);
        if ($ins->rowCount() === 0) {
            return 0;
        }
        foreach (self::STAGES as $s) {
            if ($s > $stage) {
                $ins->execute(['k' => $kind, 'a' => (int) $a['id'], 's' => $s]);
            }
        }
        $client = (string) $a['name'];
        $when = $days === 0 ? __('today') : __('in {n} day(s)', ['n' => $days]);
        $title = $kind === 'external'
            ? __('Authorization to scan {client} ends {when}', ['client' => $client, 'when' => $when])
            : __('Internal scanning authorization for {client} ({site}) ends {when}', ['client' => $client, 'site' => $site, 'when' => $when]);
        $what = $kind === 'external' ? $client : __('{site} at {client}', ['site' => $site, 'client' => $client]);
        $body = $next !== null
            ? __('It ends on {date}, and the next one recorded only starts on {next}: Sentinel stops scanning {what} in between. Record an authorization that covers the gap.',
                ['date' => (string) $a['valid_until'], 'next' => $next, 'what' => $what])
            : __('It ends on {date}. Record a new authorization before then, or Sentinel stops scanning {what} after that day.', ['date' => (string) $a['valid_until'], 'what' => $what]);
        // Internal authorizations are recorded per site on the client's Agents page.
        $link = '/clients/' . (int) $a['client_id'] . ($kind === 'external' ? '/authorisations' : '/agents');
        try {
            $this->alerts->authorisationEnding((int) $a['client_id'], $title, $body, $link);
        } catch (\Throwable $ex) {
            // Not sent: forget the marks, so the next run tries again.
            $this->db->prepare('DELETE FROM authorisation_reminders WHERE kind = :k AND authorisation_id = :a AND sent_at >= UTC_TIMESTAMP() - INTERVAL 1 MINUTE')
                ->execute(['k' => $kind, 'a' => (int) $a['id']]);
            throw $ex;
        }
        return 1;
    }
}
