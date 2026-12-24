<?php

declare(strict_types=1);

namespace Sentinel\Itflow;

use PDO;
use Sentinel\Core\Audit;
use Sentinel\Core\Settings;
use Sentinel\Reports\Guidance;

/**
 * Opens ITFlow tickets from findings (phase 2 of docs/ROADMAP-itflow.md):
 *
 * - Each open Fail finding, and anything known-exploited, gets its own ticket (priority High, or the one priority chosen
 *   on the Integrations page since 1.56; Urgent when known
 *   exploited), with what was found, where, the evidence, why it matters, how to fix it, the due date and a link to
 *   the finding in Sentinel.
 * - A finding never gets two tickets (unique key in itflow_tickets). A finding that becomes known-exploited after its
 *   ticket was opened gets an internal note.
 * - Warnings are grouped: one ticket per client, at most once a week, and only when there are Warnings that weren't
 *   in the last weekly ticket (it lists all open Warnings, the new ones marked). Since 1.81 this weekly ticket can be
 *   turned off (tickets_weekly_enabled); Warnings then get no ticket.
 * - Only clients linked to ITFlow (synced), not archived, not demo. Only findings opened since tickets were turned on
 *   (so turning it on doesn't flood the board), unless an admin asks for the existing ones too.
 * - At most MAX_PER_RUN tickets per run; the rest follow on the next run (every 5 minutes).
 *
 * Tickets are internal (no ticket_notify), so ITFlow doesn't email the client.
 *
 * One ticket per issue (1.32): a finding with the same issue as a finding whose ticket is open (same client, type and
 * CVE or title: FindingRepository::GROUP_KEY_SQL) doesn't get a ticket of its own. It becomes a member of that ticket
 * (an itflow_tickets row of kind 'member', parent_id = the leading row) and the ticket gets an internal note "also
 * found on <target>". The ticket then follows ALL its targets: a target fixed or decided in Sentinel gets a note while
 * others are open; the ticket is resolved only when every target is fixed or decided; closed in ITFlow, every open
 * target is rechecked, and the ticket is reopened (or replaced, with the targets still open) if any is still there.
 * Tickets opened before 1.32 are leaders too, so new targets of their issue join them. Weekly Warnings tickets don't
 * change.
 *
 * One ticket per product (1.85.4): CVE findings of the same product at one client share a ticket, whatever the CVE and the
 * address (ticketProduct()), because one update fixes them. It lists them all; later ones are added with one note. What the
 * first complete CVE lookup found (findings.first_run) opens no ticket unless it is known exploited, but does join the
 * ticket of its product.
 *
 * Two-way status (phase 3), for finding tickets, in twoWay():
 * - Fixed in Sentinel (a later check no longer sees it), or marked accepted risk / false positive there: an internal
 *   note saying so, and the ticket is resolved in ITFlow.
 * - Resolved or closed in ITFlow while the finding is still open: Sentinel checks again. A finding that can be
 *   rechecked on its own gets a "verify fix" recheck straight away; a device finding waits for the device's next
 *   data (NinjaOne sync or agent scan). Fixed: done (with a note while the ticket can still take one). Still there:
 *   a resolved ticket is reopened with a note; a closed one is reopened too when the PSA can, and otherwise (ITFlow)
 *   replaced by a new ticket
 *   that names the old one. No conclusive answer within UNCONFIRMED_DAYS: Sentinel stops waiting and says so.
 * - A finding that comes back after Sentinel resolved its ticket: the ticket is reopened (or replaced, if closed).
 * - Weekly Warnings tickets are informational and are not followed.
 * Ticket statuses are read from ITFlow (it has no webhooks): at most STATUS_PER_RUN tickets per run, the least
 * recently checked first.
 *
 * Untrusted input: finding titles, targets, details and evidence come from scans and outside systems; every value is
 * escaped (htmlspecialchars) before it goes into the ticket's HTML. Texts written here (Guidance) are trusted.
 */
final class ItflowTickets
{
    /** Minutes between runs. */
    public const INTERVAL_MINUTES = 5;
    /** Tickets opened in one run at most. */
    public const MAX_PER_RUN = 20;
    /** Days between weekly Warnings tickets of one client. */
    public const WEEKLY_DAYS = 7;
    /** Ticket statuses read from ITFlow per run at most. */
    public const STATUS_PER_RUN = 50;
    /** Days to wait for a conclusive check after a ticket was closed in ITFlow. */
    public const UNCONFIRMED_DAYS = 10;
    /** Runs a pending ticket is looked for before it is opened again. */
    public const PENDING_TRIES = 12;
    /** Days a ticket Sentinel resolved is followed (for the problem coming back) while ITFlow doesn't close it. */
    public const RESOLVED_FOLLOW_DAYS = 30;
    /** Rechecks waiting at most, per client and overall (the same caps as the finding page's button). */
    private const VERIFY_MAX_QUEUED = 10;
    private const VERIFY_MAX_QUEUED_TOTAL = 50;

    public function __construct(private readonly PDO $db, private readonly Settings $settings, private readonly Audit $audit,
        private readonly ?\Sentinel\Psa\TicketingProvider $psa, private readonly string $publicUrl)
    {
    }

    /** Run when due (worker). Returns the summary, or null when nothing ran. */
    public function runIfDue(): ?string
    {
        if ($this->psa === null || $this->settings->fresh('tickets_enabled') !== '1') {
            return null;
        }
        $last = $this->settings->fresh('tickets_last_run');
        if ($last !== '' && strtotime($last . ' UTC') > time() - self::INTERVAL_MINUTES * 60) {
            return null;
        }
        return $this->run();
    }

    /**
     * Open what is due now. Returns a one-line summary; failures are recorded and returned, never thrown.
     *
     * One item that ITFlow refuses (a deleted client, a closed ticket, no access) is recorded on its row and skipped;
     * only a refused key or an unreachable PSA stops the run (PsaException::stopsRun).
     */
    public function run(): string
    {
        if ($this->psa === null) {
            return 'ITFlow is not connected.';
        }
        $lock = $this->db->quote('msp_sentinel_itflow_tickets_' . substr(hash('sha256', (string) $this->db->query('SELECT DATABASE()')->fetchColumn()), 0, 16));
        if ((int) $this->db->query("SELECT GET_LOCK({$lock}, 0)")->fetchColumn() !== 1) {
            return 'Another ticket run is going.';
        }
        try {
            $this->settings->set('tickets_last_run', gmdate('Y-m-d H:i:s'));
            $this->n = ['tickets' => 0, 'weekly' => 0, 'notes' => 0, 'resolved' => 0, 'reopened' => 0, 'replaced' => 0, 'rechecks' => 0, 'confirmed' => 0, 'skipped' => 0, 'decided' => 0];
            $this->lastSkip = '';
            $this->boardId = false;
            $this->boardNote = '';
            $this->budget = self::MAX_PER_RUN;
            $error = '';
            try {
                $this->settlePending();
                $this->releaseOrphans();
                $this->twoWay();
                $this->archivedClients();
                $this->kevNotes();
                $this->findingTickets();
                $this->weeklyTickets();
            } catch (\Sentinel\Psa\PsaException $ex) {
                $error = $ex->getMessage();
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] ITFlow tickets: ' . $ex->getMessage());
                $error = 'an unexpected error (see the PHP error log)';
            }
            $n = $this->n;
            $summary = sprintf('%d finding ticket(s), %d weekly Warnings ticket(s), %d note(s); %d resolved as fixed, %d recheck(s) after closing in ITFlow, %d confirmed fixed, %d reopened, %d replaced.',
                    $n['tickets'], $n['weekly'], $n['notes'], $n['resolved'], $n['rechecks'], $n['confirmed'], $n['reopened'], $n['replaced'])
                . ($n['decided'] > 0 ? sprintf(' %d finding(s) decided from ITFlow.', $n['decided']) : '')
                . ($n['skipped'] > 0 ? sprintf(' %d refused by ITFlow (retried later), last: %s', $n['skipped'], $this->lastSkip) : '')
                . ($this->boardNote !== '' ? ' Board: ' . $this->boardNote . '.' : '')
                . ($error !== '' ? ' Stopped: ' . $error : '');
            $this->settings->set('tickets_last_result', mb_substr($summary, 0, 500));
            $this->settings->set('tickets_last_ok', $error === '' && $n['skipped'] === 0 && $this->boardNote === '' ? '1' : '0');
            return $summary;
        } finally {
            $this->db->query("SELECT RELEASE_LOCK({$lock})");
        }
    }

    /** @var array<string,int> counters of the current run */
    private array $n = [];
    /** Tickets this run may still open. */
    private int $budget = 0;
    private string $lastSkip = '';

    /** Count an item ITFlow refused; rethrow what should stop the run. */
    private function skip(\Sentinel\Psa\PsaException $ex): void
    {
        if ($ex->stopsRun()) {
            throw $ex;
        }
        $this->n['skipped']++;
        $this->lastSkip = mb_substr($ex->getMessage(), 0, 200);
    }

    /**
     * Open a ticket for a row that is written first ('pending'), so a create call that times out is found again by
     * its marker (settlePending) instead of opened twice. ITFlow refusing it marks the row 'failed' with a growing
     * retry delay; an unreachable ITFlow leaves it pending and stops the run.
     *
     * @return array{id:int, reference:string}|null the ticket, or null when ITFlow refused it
     */
    private function openTicket(int $rowId, int|string $itflowClient, string $subject, string $html, string $priority): ?array
    {
        $marker = 'sentinel-' . $rowId . '-' . bin2hex(random_bytes(4));
        $this->setRow($rowId, ['state' => 'pending', 'marker' => $marker, 'marker_at' => $this->dbNow()]);
        try {
            $ticket = $this->psa->createTicket($itflowClient, self::oneLine($subject, 200), $html, $priority, $marker);
        } catch (\Sentinel\Psa\PsaException $ex) {
            if ($ex->stopsRun()) {
                throw $ex; // unknown whether ITFlow opened it: settlePending finds out next run
            }
            $this->failRow($rowId, $ex);
            $this->skip($ex);
            return null;
        }
        $this->setRow($rowId, ['state' => 'open', 'itflow_ticket_id' => $ticket['id'], 'reference' => $ticket['reference'], 'attempts' => 0, 'retry_at' => null, 'last_error' => '']);
        $this->syncMembers($rowId, (int) $ticket['id'], (string) $ticket['reference']);
        $this->placeOnBoard($itflowClient, (int) $ticket['id']);
        $this->budget--;
        return $ticket;
    }

    /**
     * Put a new ticket on the chosen service board (1.44; ITFlow builds with boards only). Setting itflow_board: ''
     * (the default) = the board named "Alerts" when there is one, '0' = leave it on ITFlow's default board, else a
     * board ID. A move that fails never undoes the ticket: it stays on ITFlow's default board and the run says so.
     */
    private function placeOnBoard(int|string $itflowClient, int $ticketId, bool $unassign = true): void
    {
        if ($this->boardId === false) {
            $this->boardId = null;
            $choice = $this->settings->get('itflow_board');
            // Boards are optional (1.53): only a PSA that has them (TicketBoards) moves tickets.
            if ($choice !== '0' && $this->psa instanceof \Sentinel\Psa\TicketBoards) {
                $failed = false;
                try {
                    $boards = $this->psa->refreshBoards($this->settings);
                } catch (\Sentinel\Psa\PsaException $ex) {
                    $boards = null;
                    $failed = true;
                    $this->boardNote = 'boards could not be read: ' . mb_substr($ex->getMessage(), 0, 120);
                }
                if ($choice === '') {
                    $this->boardId = $this->psa->defaultBoard($boards ?? [])['id'] ?? null;
                } else {
                    foreach ($boards ?? [] as $b) {
                        if ($b['id'] === (int) $choice) {
                            $this->boardId = $b['id'];
                        }
                    }
                    if (!$failed && $this->boardId === null) {
                        $this->boardNote = $boards === null ? 'this ITFlow lists no boards now, so tickets stay on its default board' : 'the chosen board no longer exists';
                    }
                }
            }
        }
        if ($this->boardId === null || !$this->psa instanceof \Sentinel\Psa\TicketBoards) {
            return;
        }
        try {
            $this->psa->moveTicket($itflowClient, $ticketId, $this->boardId, $unassign);
        } catch (\Sentinel\Psa\PsaException $ex) {
            $this->boardNote = 'ticket #' . $ticketId . ' stayed on the default board: ' . mb_substr($ex->getMessage(), 0, 120);
        }
    }

    /** Minutes since a database time (UTC), using the database clock. */
    private function dbAgeMinutes(string $at): int
    {
        $stmt = $this->db->prepare('SELECT TIMESTAMPDIFF(MINUTE, :t, UTC_TIMESTAMP())');
        $stmt->execute(['t' => $at === '' ? '1970-01-01 00:00:00' : $at]);
        return (int) $stmt->fetchColumn();
    }

    /** The board for this run's new tickets: false = not looked up yet, null = none. */
    private int|false|null $boardId = false;
    /** Why tickets didn't reach the chosen board this run ('' = fine). */
    private string $boardNote = '';

    /** Mark a row's ticket as refused by ITFlow; retried after 1, 2, 4 ... hours (at most a day). */
    private function failRow(int $rowId, \Sentinel\Psa\PsaException $ex): void
    {
        // retry_at first: MariaDB applies SET left to right, so it uses the attempts before this one.
        $this->db->prepare("UPDATE itflow_tickets SET retry_at = UTC_TIMESTAMP() + INTERVAL LEAST(1440, 60 * POW(2, LEAST(attempts, 5))) MINUTE,
                            state = 'failed', attempts = attempts + 1, last_error = :e WHERE id = :id")
            ->execute(['e' => mb_substr($ex->getMessage(), 0, 255), 'id' => $rowId]);
    }

    /**
     * Rows left 'pending' by a run that couldn't tell whether ITFlow opened the ticket: look for the ticket by its
     * marker. Found: adopted. Not found twice (runs apart, since ITFlow answers "No resource" for its own errors too):
     * opened again. A row that can't be settled (lookups refused, too many tickets to search, client unlinked) is,
     * after PENDING_TRIES runs, opened again with a warning on the finding to check ITFlow for a duplicate, so it
     * never blocks the finding or the client's weekly ticket for good.
     */
    private function settlePending(): void
    {
        // A row a run created but never got as far as opening (no marker yet: killed, deadlock, an error building the
        // text; 1.49) can't be looked up in ITFlow, because nothing was sent: retry it like a refused ticket, so it
        // doesn't block its finding, its issue group or the client's weekly ticket for good.
        $this->db->exec("UPDATE itflow_tickets SET state = 'failed', retry_at = UTC_TIMESTAMP(), attempts = attempts + 1,
                         last_error = 'Interrupted before the ticket was opened; retrying.'
                         WHERE state = 'pending' AND marker = '' AND created_at < UTC_TIMESTAMP() - INTERVAL 15 MINUTE");
        $rows = $this->db->query("SELECT t.*, pl.external_id AS itflow_client_id FROM itflow_tickets t JOIN clients c ON c.id = t.client_id AND c.itflow_sync_off = 0
                                  LEFT JOIN psa_client_links pl ON pl.client_id = c.id AND pl.provider = 'itflow'
                                  WHERE t.state = 'pending' AND t.marker <> '' ORDER BY t.attempts, t.id LIMIT 20")->fetchAll();
        foreach ($rows as $r) {
            $rowId = (int) $r['id'];
            $giveUp = static fn (string $why): array => ['state' => 'failed', 'retry_at' => gmdate('Y-m-d H:i:s'), 'attempts' => 0, 'last_error' => mb_substr($why, 0, 255)];
            if ($r['itflow_client_id'] === null) {
                $this->setRow($rowId, $giveUp('The client is no longer linked to ITFlow.'));
                continue;
            }
            if (!$this->psa->capabilities()['markers']) {
                // A PSA that can't find a ticket by its marker (1.53): open it again, and say a duplicate is possible.
                $why = 'Could not confirm whether the ticket was opened (this ticketing system can\'t look it up); opening it again. Check for a duplicate.';
                $this->setRow($rowId, $giveUp($why));
                if ($r['finding_id'] !== null) {
                    $this->event((int) $r['finding_id'], $why); // on the finding too, where a technician sees it (1.53.1)
                }
                continue;
            }
            try {
                $found = $this->psa->findByMarker((string) $r['itflow_client_id'], (string) $r['marker'], (string) $r['marker_at']);
            } catch (\Sentinel\Psa\PsaException $ex) {
                if ($ex->kind !== \Sentinel\Psa\PsaException::KIND_REFUSED) {
                    throw $ex;
                }
                $this->n['skipped']++;
                $this->lastSkip = mb_substr($ex->getMessage(), 0, 200);
                $this->setRow($rowId, (int) $r['attempts'] + 1 >= self::PENDING_TRIES
                    ? $giveUp('Could not confirm whether ITFlow opened this ticket (' . $ex->getMessage() . '); opening it again. Check ITFlow for a duplicate.')
                    : ['attempts' => (int) $r['attempts'] + 1, 'last_error' => mb_substr($ex->getMessage(), 0, 255)]);
                continue;
            }
            if ($found === null) {
                $this->setRow($rowId, (int) $r['attempts'] >= 1 ? $giveUp('Not found in ITFlow after an unclear answer; opening it again.')
                    : ['attempts' => (int) $r['attempts'] + 1, 'last_error' => 'Not found in ITFlow yet; checking again next run.']);
                continue;
            }
            $this->setRow($rowId, ['state' => 'open', 'itflow_ticket_id' => $found['id'], 'reference' => $found['reference'], 'attempts' => 0, 'retry_at' => null, 'last_error' => '']);
            $this->syncMembers($rowId, (int) $found['id'], (string) $found['reference']);
            // Found again after an unclear answer: moved only if it is still new (within 15 minutes of opening it), and
            // then never unassigned, so a ticket a tech already took or moved stays as they left it (1.44.1).
            if ($this->dbAgeMinutes((string) $r['marker_at']) <= 15) {
                $this->placeOnBoard((string) $r['itflow_client_id'], (int) $found['id'], false);
            }
            if ($r['finding_id'] !== null) {
                $this->event((int) $r['finding_id'], 'ITFlow ticket ' . ($found['reference'] !== '' ? $found['reference'] : '#' . $found['id']) . ' opened.');
            }
            $this->n[$r['kind'] === 'weekly' ? 'weekly' : 'tickets']++;
        }
    }

    /** A member of ticket row t whose finding is open (SQL, for the queries below). */
    private const OPEN_MEMBER_SQL = "EXISTS (SELECT 1 FROM itflow_tickets m JOIN findings mf ON mf.id = m.finding_id
        WHERE m.kind = 'member' AND m.parent_id = t.id AND m.state = 'open' AND mf.status = 'open')";

    /**
     * Release members whose ticket can no longer carry them, so each open one gets a ticket again (findingTickets
     * handles 'gone' rows): the leading row was replaced or is gone, lost its finding (retention deleted it), or failed
     * for good with its finding no longer open (its retry would never run). Their findings' history keeps the old ticket.
     */
    private function releaseOrphans(): void
    {
        $this->db->exec(
            "UPDATE itflow_tickets m LEFT JOIN itflow_tickets p ON p.id = m.parent_id LEFT JOIN findings pf ON pf.id = p.finding_id
             SET m.state = 'gone'
             WHERE m.kind = 'member' AND m.state = 'open'
               AND (p.id IS NULL OR p.state IN ('replaced', 'gone') OR p.finding_id IS NULL OR (p.state = 'failed' AND pf.status <> 'open'))"
        );
    }

    /** Follow the finding tickets both ways (see the class notes). */
    private function twoWay(): void
    {
        $rows = $this->db->query(
            "SELECT t.*, t.id AS row_id, f.status AS f_status, f.resolved_at AS f_resolved_at, f.resolved_reason AS f_reason, f.triage_note, f.verify_result, f.verify_result_at,
                    f.verify_requested_at, f.last_seen AS f_last_seen, f.title, f.target, f.evidence, f.finding_key,
                    (f.first_run = 1 AND NOT EXISTS (SELECT 1 FROM kev_catalog kv WHERE kv.cve_id = f.cve_id AND f.evidence NOT LIKE 'unverified|%')) AS f_quiet, pl.external_id AS itflow_client_id,
                    vj.created_at AS vj_created_at, vj.status AS vj_status,
                    IF(d.source = 'agent', d.last_full_seen, d.last_seen) AS d_seen
             FROM itflow_tickets t JOIN findings f ON f.id = t.finding_id
             JOIN clients c ON c.id = t.client_id AND c.is_archived = 0 AND c.is_demo = 0 AND c.itflow_sync_off = 0
             JOIN psa_client_links pl ON pl.client_id = c.id AND pl.provider = 'itflow'
             LEFT JOIN scan_jobs vj ON vj.id = f.verify_job_id
             LEFT JOIN devices d ON d.id = f.device_id
             WHERE t.kind = 'finding' AND (t.state IN ('open', 'sentinel_resolved', 'awaiting_check')
                   OR (t.state = 'done' AND (f.status = 'open' OR " . self::OPEN_MEMBER_SQL . "))         -- done = fixed or decided: open again = came back
                   OR (t.state = 'unconfirmed' AND f.status <> 'open' AND NOT " . self::OPEN_MEMBER_SQL . ")) -- fixed later: resolve the ticket after all
             ORDER BY t.status_checked_at IS NOT NULL, t.status_checked_at, t.id LIMIT " . self::STATUS_PER_RUN
        )->fetchAll();
        foreach ($rows as $r) {
            try {
                $this->follow($r);
            } catch (\Sentinel\Psa\PsaException $ex) {
                $this->setRow((int) $r['row_id'], ['last_error' => mb_substr($ex->getMessage(), 0, 255)]);
                $this->skip($ex);
            }
        }
    }

    /**
     * One finding ticket's two-way step, for all its targets: its own finding and its members (the same issue on other
     * targets). "Fixed in Sentinel" means every target is fixed or decided.
     *
     * @param array<string,mixed> $r
     */
    private function follow(array $r): void
    {
        $rowId = (int) $r['row_id'];
        $itflowClient = (string) $r['itflow_client_id'];
        $ticket = (int) $r['itflow_ticket_id'];
        $ref = $r['reference'] !== '' ? $r['reference'] : '#' . $ticket;
        $members = $this->members($rowId);
        $group = array_merge([$r], $members);
        $open = array_values(array_filter($group, static fn (array $g): bool => $g['f_status'] === 'open'));
        $fixedInSentinel = $open === [];
        $status = $this->psa->ticketStatus($ticket);
        $now = $this->dbNow(); // the database's clock, like findings.last_seen and scan_jobs.created_at
        $this->setRow($rowId, ['itflow_status' => $status, 'status_checked_at' => $now, 'last_error' => '']);
        if ($status === 'gone') {
            // ITFlow answers "No resource" for its own query errors too: give up only on a second answer an hour later.
            if ($r['gone_seen_at'] === null || strtotime($r['gone_seen_at'] . ' UTC') > strtotime($now . ' UTC') - 3600) {
                if ($r['gone_seen_at'] === null) {
                    $this->setRow($rowId, ['gone_seen_at' => $now]);
                }
                return;
            }
            $this->setRow($rowId, ['state' => 'gone']);
            // Members follow their ticket: each open one gets a ticket again (findingTickets), like the leading finding.
            $this->db->prepare("UPDATE itflow_tickets SET state = 'gone' WHERE kind = 'member' AND parent_id = :p AND state = 'open'")->execute(['p' => $rowId]);
            $this->eventAll($group, 'ITFlow ticket ' . $ref . ' is gone from ITFlow (deleted, or the API key can no longer see it). Sentinel stops following it'
                . ($fixedInSentinel ? '.' : ' and opens a new ticket while the problem is open.'));
            return;
        }
        if ($r['gone_seen_at'] !== null) {
            $this->setRow($rowId, ['gone_seen_at' => null]);
        }
        // Targets fixed or decided (or back again) while others are still open: a note per target, once.
        if ($members !== [] && $status === 'open' && !$fixedInSentinel) {
            $this->targetNotes($group);
        }
        switch ($r['state']) {
            case 'open':
                // Decided in ITFlow (1.68): the ticket sits in a status chosen for a decision, or was resolved with a tag.
                if (!$fixedInSentinel && ($decision = $this->ticketDecision($ticket, $status)) !== null) {
                    $this->applyDecision($r, $group, $open, $status, $decision);
                    return;
                }
                if ($fixedInSentinel && $status === 'open' && array_filter($group, [self::class, 'notFixed']) !== []) {
                    // Closed in Sentinel without a fix (device gone, client unlinked; 1.49): say so, leave the ticket open.
                    $this->fixedNoteOnce($r, $group);
                    $this->setRow($rowId, ['state' => 'done', 'last_note_at' => $now]);
                    $this->eventAll($group, 'ITFlow ticket ' . $ref . ' left open with a note: Sentinel stopped tracking this without confirming a fix.');
                    return;
                }
                if ($fixedInSentinel) {
                    // Every target fixed (or decided) in Sentinel: say so and resolve the ticket.
                    if ($status === 'open') {
                        $this->fixedNoteOnce($r, $group);
                        $this->psa->resolveTicket($itflowClient, $ticket);
                        $this->n['resolved']++;
                        $this->eventAll($group, 'ITFlow ticket ' . $ref . ' resolved: ' . (count($group) > 1 ? 'every target is fixed or decided in Sentinel.'
                            : ($r['f_status'] === 'resolved' ? 'no longer seen by Sentinel.' : 'decided in Sentinel.')));
                    }
                    $this->setRow($rowId, ['state' => $status === 'closed' ? 'done' : 'sentinel_resolved', 'last_note_at' => $now]);
                } elseif ($status !== 'open') {
                    // Resolved or closed in ITFlow, still open here: check every open target again.
                    $verify = $this->requestVerifyAll($open, null);
                    if ($verify === 'later') {
                        $this->setRow($rowId, ['status_checked_at' => null]); // recheck limits reached: try again next run
                        return;
                    }
                    $this->setRow($rowId, ['state' => 'awaiting_check', 'closed_seen_at' => $now]);
                    $this->n['rechecks'] += $verify === 'queued' ? 1 : 0;
                    $this->eventAll($open, 'ITFlow ticket ' . $ref . ' was ' . $status . ' in ITFlow; '
                        . ($verify === 'queued' ? 'Sentinel is rechecking it (in the client\'s scan window).' : 'Sentinel checks again with its next scan or device data.'));
                }
                return;
            case 'awaiting_check':
                // A tagged reply written after the close still decides (1.68 review), instead of waiting for a recheck.
                if (!$fixedInSentinel && $status !== 'open' && ($decision = $this->ticketDecision($ticket, $status)) !== null) {
                    $this->applyDecision($r, $group, $open, $status, $decision);
                    return;
                }
                if ($fixedInSentinel) {
                    if ($status === 'resolved') {
                        $this->fixedNoteOnce($r, $group);
                    }
                    $this->setRow($rowId, ['state' => 'done']);
                    $this->eventAll($group, self::groupNotFixed($group) ? 'Sentinel stopped tracking this after ITFlow ticket ' . $ref . ' was closed (not a confirmed fix).'
                        : 'Confirmed fixed by Sentinel after ITFlow ticket ' . $ref . ' was closed.');
                    $this->n['confirmed'] += self::groupNotFixed($group) ? 0 : 1;
                    return;
                }
                if ($status === 'open') {
                    $this->setRow($rowId, ['state' => 'open', 'closed_seen_at' => null]); // reopened in ITFlow by someone
                    return;
                }
                // Targets not rechecked since the close yet (a large group can't all wait at once): queue more as the limits allow.
                $this->requestVerifyAll($open, (string) $r['closed_seen_at']);
                if ($this->stillThereAny($open, (string) $r['closed_seen_at'])) {
                    $this->stillOpen($r, $group, $status, 'ITFlow ticket ' . $ref . ' was closed, but Sentinel still sees this problem.');
                    return;
                }
                if (strtotime($r['closed_seen_at'] . ' UTC') < time() - self::UNCONFIRMED_DAYS * 86400) {
                    $this->setRow($rowId, ['state' => 'unconfirmed']);
                    $this->eventAll($open, 'ITFlow ticket ' . $ref . ' was closed, and Sentinel could not confirm the fix within ' . self::UNCONFIRMED_DAYS . ' days. The finding stays open here.');
                }
                return;
            case 'unconfirmed':
                // Fixed in Sentinel after all (selected only then): say so, and resolve the ticket if it was reopened.
                if ($status !== 'closed') {
                    $this->fixedNoteOnce($r, $group);
                }
                if ($status === 'open' && array_filter($group, [self::class, 'notFixed']) === []) { // not for a non-fix (1.49)
                    $this->psa->resolveTicket($itflowClient, $ticket);
                }
                $this->setRow($rowId, ['state' => 'done']);
                $this->eventAll($group, self::groupNotFixed($group) ? 'Sentinel stopped tracking this after ITFlow ticket ' . $ref . ' was closed (not a confirmed fix).'
                    : 'Confirmed fixed by Sentinel after ITFlow ticket ' . $ref . ' was closed.');
                $this->n['confirmed'] += self::groupNotFixed($group) ? 0 : 1;
                return;
            default:
                // sentinel_resolved (or done with a target open again): the problem came back.
                if (!$fixedInSentinel && array_filter($open, static fn (array $g): bool => (int) $g['f_quiet'] === 0) === []) {
                    // Back only through the first complete CVE lookup, and not known exploited: stays quiet (1.85.4). Behind the
                    // other tickets for a day, so many of these don't use up the status reads of a run.
                    $this->setRow($rowId, ['status_checked_at' => gmdate('Y-m-d H:i:s', strtotime($now . ' UTC') + 86400)]);
                    return;
                }
                if (!$fixedInSentinel) {
                    // A ticket left open after a non-fix (1.49.1) was never resolved: say "seen again", not "came back after resolved".
                    $this->stillOpen($r, $group, $status, $status === 'open' && $r['state'] === 'done'
                        ? 'Sentinel sees this problem again (ITFlow ticket ' . $ref . ' is still open).'
                        : 'This problem came back after ITFlow ticket ' . $ref . ' was resolved.');
                } elseif ($status === 'closed' || ($r['last_note_at'] !== null && strtotime($r['last_note_at'] . ' UTC') < time() - self::RESOLVED_FOLLOW_DAYS * 86400)) {
                    $this->setRow($rowId, ['state' => 'done']); // closed, or resolved long enough: stop reading it
                }
        }
    }

    /**
     * Tag at the start of a technician's resolving reply (1.68): "False positive: why" or "Accept risk: why", or the same
     * with a spaced dash ("False positive - why"). A dash without spaces never counts ("False positive-rate ...").
     */
    private const DECISION_TAG = '/^\s*(false[\s-]*positive|accept(?:ed)?[\s-]*(?:the[\s-]*)?risk|risk[\s-]*accepted)(?:\s*:|\s+[\x{2013}\x{2014}-]\s)\s*(.*)$/isu';

    /**
     * A decision made in ITFlow for a ticket (1.68), or null:
     * - an open ticket in the custom status an admin chose for "false positive" or "accept the risk" (names compared
     *   ignoring case and surrounding spaces; ITFlow's own statuses never count), or
     * - a resolved or closed ticket whose newest technician reply starts with a tag (only when reply tags are on).
     *
     * Untrusted: the status name and reply come from ITFlow. A client's emailed reply is never read
     * (TicketDecisions::latestStaffReply), so only ITFlow users can decide. The reason is stored as a note and escaped
     * wherever it is shown.
     *
     * @return array{status:string, how:string, reason:string}|null
     */
    private function ticketDecision(int $ticket, string $status): ?array
    {
        if (!$this->psa instanceof \Sentinel\Psa\TicketDecisions) {
            return null;
        }
        if ($status === 'open') {
            $fp = self::statusKey($this->settings->get('itflow_status_fp'));
            $accept = self::statusKey($this->settings->get('itflow_status_accept'));
            if ($fp === '' && $accept === '') {
                return null; // no ITFlow call when nothing is set
            }
            $name = $this->psa->ticketStatusName($ticket);
            $key = self::statusKey($name);
            if ($key === '') {
                return null;
            }
            $decided = $key === $fp ? 'false_positive' : ($key === $accept ? 'accepted' : null);
            return $decided === null ? null : ['status' => $decided, 'how' => 'status: ' . $name, 'reason' => ''];
        }
        if (!in_array($status, ['resolved', 'closed'], true) || $this->settings->get('itflow_reply_tags') !== '1') {
            return null;
        }
        if (preg_match(self::DECISION_TAG, $this->psa->latestStaffReply($ticket), $m) !== 1) {
            return null;
        }
        return ['status' => stripos($m[1], 'false') !== false ? 'false_positive' : 'accepted', 'how' => 'resolved with a "' . trim($m[1]) . ':" reply',
            'reason' => trim((string) preg_replace('/\s+/u', ' ', $m[2]))];
    }

    /** A status name as compared: trimmed, spaces collapsed, lower case. */
    public static function statusKey(string $name): string
    {
        return mb_strtolower(trim((string) preg_replace('/\s+/u', ' ', $name)));
    }

    /**
     * Record a decision made in ITFlow on every open target of the ticket, as a triage by the ITFlow integration (no
     * Sentinel user): history, audit and the usual finding.triaged event. Then the ticket is told and resolved (an open
     * ticket), told (a resolved one) or left alone (a closed one takes no notes), and followed like a ticket decided in
     * Sentinel, so a target that changes later (a false positive whose evidence changes) is handled as usual.
     *
     * @param array<string,mixed> $r
     * @param list<array<string,mixed>> $group the leading row first, then its members
     * @param list<array<string,mixed>> $open the open targets
     * @param array{status:string, how:string, reason:string} $decision
     */
    private function applyDecision(array $r, array $group, array $open, string $status, array $decision): void
    {
        $rowId = (int) $r['row_id'];
        $ref = $r['reference'] !== '' ? $r['reference'] : '#' . (int) $r['itflow_ticket_id'];
        $label = $decision['status'] === 'false_positive' ? 'false positive' : 'accepted risk';
        $note = mb_substr('Marked ' . $label . ' from ITFlow ticket ' . $ref . ' (' . $decision['how'] . ').'
            . ($decision['reason'] !== '' ? ' Reason: ' . $decision['reason'] : ''), 0, 2000);
        $repo = new \Sentinel\Findings\FindingRepository($this->db);
        $marked = [];
        foreach ($open as $g) {
            $fid = (int) $g['finding_id'];
            $previous = $repo->triage($fid, $decision['status'], $note, null);
            if ($previous === null) {
                continue; // resolved or decided meanwhile
            }
            $marked[] = $g;
            $this->audit->log('finding.triaged', null, 'itflow-tickets', 'finding', $fid,
                ['client_id' => (int) $g['client_id'], 'from' => $previous, 'to' => $decision['status'], 'note' => mb_substr($note, 0, 300), 'itflow_ticket_id' => (int) $r['itflow_ticket_id']]);
            try {
                $events = \Sentinel\Core\App::events();
                $events->publish('finding.triaged', ($events->finding($fid) ?? []) + ['previous_status' => $previous]);
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] finding.triaged event failed: ' . $ex->getMessage());
            }
        }
        if ($marked === []) {
            return; // every target was resolved or decided meanwhile: the usual steps tell and resolve the ticket
        }
        $this->n['decided'] += count($marked);
        if ($status !== 'closed') {
            $this->psa->addNote((string) $r['itflow_client_id'], (int) $r['itflow_ticket_id'], '<p><strong>Marked as ' . ($decision['status'] === 'false_positive' ? 'a false positive' : 'an accepted risk')
                . ' in Sentinel from this ticket</strong> (' . self::h($decision['how']) . ').</p>'
                . ($decision['reason'] !== '' ? '<p>Reason: ' . self::h($decision['reason']) . '</p>' : '')
                . self::namesHtml($marked));
            if ($status === 'open') {
                $this->psa->resolveTicket((string) $r['itflow_client_id'], (int) $r['itflow_ticket_id']);
                $this->n['resolved']++;
            }
        }
        $now = gmdate('Y-m-d H:i:s');
        $this->setRow($rowId, ['state' => $status === 'closed' ? 'done' : 'sentinel_resolved', 'fixed_noted_at' => $now, 'last_note_at' => $now]);
        foreach ($group as $g) {
            $this->setRow((int) $g['row_id'], ['target_noted' => 1]);
        }
        $this->eventAll($marked, 'ITFlow ticket ' . $ref . ': ' . $note);
    }

    /**
     * The members riding on a ticket row (the same issue on other targets), shaped like twoWay()'s rows.
     *
     * @return list<array<string,mixed>>
     */
    private function members(int $leaderRowId): array
    {
        $stmt = $this->db->prepare(
            "SELECT t.*, t.id AS row_id, f.status AS f_status, f.resolved_at AS f_resolved_at, f.resolved_reason AS f_reason, f.triage_note, f.verify_result, f.verify_result_at,
                    f.verify_requested_at, f.last_seen AS f_last_seen, f.title, f.target, f.evidence, f.finding_key,
                    (f.first_run = 1 AND NOT EXISTS (SELECT 1 FROM kev_catalog kv WHERE kv.cve_id = f.cve_id AND f.evidence NOT LIKE 'unverified|%')) AS f_quiet, pl.external_id AS itflow_client_id,
                    vj.created_at AS vj_created_at, vj.status AS vj_status,
                    IF(d.source = 'agent', d.last_full_seen, d.last_seen) AS d_seen
             FROM itflow_tickets t JOIN findings f ON f.id = t.finding_id JOIN clients c ON c.id = t.client_id
             LEFT JOIN psa_client_links pl ON pl.client_id = c.id AND pl.provider = 'itflow'
             LEFT JOIN scan_jobs vj ON vj.id = f.verify_job_id
             LEFT JOIN devices d ON d.id = f.device_id
             WHERE t.kind = 'member' AND t.parent_id = :p AND t.state = 'open' ORDER BY t.id LIMIT 500"
        );
        $stmt->execute(['p' => $leaderRowId]);
        return $stmt->fetchAll();
    }

    /**
     * While other targets are still open: a note for each target fixed or decided in Sentinel (once), and for each one
     * seen again after such a note.
     *
     * @param list<array<string,mixed>> $group the leading row first, then its members
     */
    private function targetNotes(array $group): void
    {
        if (self::ticketProduct($group[0]) !== null && $this->productNotes($group)) {
            return;
        }
        foreach ($group as $g) {
            $isOpen = $g['f_status'] === 'open';
            $noted = (int) ($g['target_noted'] ?? 0) === 1;
            if ($isOpen === !$noted) {
                continue; // nothing new for this target
            }
            $html = $isOpen
                ? '<p><strong>Seen again on ' . self::h($g['target']) . '.</strong></p>' . $this->evidenceHtml($g)
                // Every Sentinel note starts with fixed text, never a target name (1.68.1 review): a device named
                // "False-positive" must not be read back as a technician's decision tag.
                : '<p><strong>Target ' . self::h($g['target']) . ':</strong> ' . match ((string) $g['f_status']) {
                    'resolved' => self::notFixed($g) ? self::notFixedText($g) : 'verified fixed by Sentinel (no longer seen since ' . self::h($g['f_resolved_at']) . ' UTC).',
                    'accepted' => 'marked as an accepted risk in Sentinel.' . ((string) $g['triage_note'] !== '' ? ' Reason: ' . self::h($g['triage_note']) : ''),
                    'false_positive' => 'marked as a false positive in Sentinel.' . ((string) $g['triage_note'] !== '' ? ' Reason: ' . self::h($g['triage_note']) : ''),
                    default => 'closed in Sentinel.',
                } . ' Other targets of this ticket are still open.</p>';
            if ($this->budget <= 0) {
                return; // the rest next run (the notes depend on state, nothing is lost)
            }
            try {
                $this->psa->addNote((string) $g['itflow_client_id'], (int) $g['itflow_ticket_id'], $html);
            } catch (\Sentinel\Psa\PsaException $ex) {
                if ($ex->stopsRun()) {
                    throw $ex;
                }
                $this->skip($ex); // this note is retried next run; the ticket's other steps go on
                continue;
            }
            $this->setRow((int) $g['row_id'], ['target_noted' => $isOpen ? 0 : 1, 'last_note_at' => gmdate('Y-m-d H:i:s')]);
            $this->budget--;
            $this->n['notes']++;
        }
    }

    /**
     * targetNotes() for a product's ticket (1.85.4): several findings that changed the same way go into one note, naming each
     * CVE and address (an address alone says little when it has more CVEs). False when nothing changed.
     *
     * @param list<array<string,mixed>> $group
     */
    private function productNotes(array $group): bool
    {
        $changed = [];
        foreach ($group as $g) {
            $isOpen = $g['f_status'] === 'open';
            if ($isOpen === ((int) ($g['target_noted'] ?? 0) === 1)) {
                $how = match (true) {
                    $isOpen => 'Seen again:',
                    self::notFixed($g) => 'No longer tracked by Sentinel (not a confirmed fix):',
                    $g['f_status'] === 'resolved' => 'Verified fixed by Sentinel:',
                    $g['f_status'] === 'accepted' => 'Marked as an accepted risk in Sentinel:',
                    $g['f_status'] === 'false_positive' => 'Marked as a false positive in Sentinel:',
                    default => 'Closed in Sentinel:',
                };
                $changed[$how][] = $g;
            }
        }
        if (array_sum(array_map('count', $changed)) < 1) {
            return false;
        }
        $left = count(array_filter($group, static fn (array $g): bool => $g['f_status'] === 'open'));
        foreach ($changed as $how => $list) {
            if ($this->budget <= 0) {
                return true; // the rest next run
            }
            try {
                // Starts with fixed text, never a name (see targetNotes).
                $this->psa->addNote((string) $list[0]['itflow_client_id'], (int) $list[0]['itflow_ticket_id'],
                    '<p><strong>' . $how . '</strong></p>' . self::namesHtml($list) . '<p>' . $left . ' finding(s) of this ticket are still open.</p>');
            } catch (\Sentinel\Psa\PsaException $ex) {
                if ($ex->stopsRun()) {
                    throw $ex;
                }
                $this->skip($ex);
                continue;
            }
            foreach ($list as $g) {
                $this->setRow((int) $g['row_id'], ['target_noted' => $g['f_status'] === 'open' ? 0 : 1, 'last_note_at' => gmdate('Y-m-d H:i:s')]);
            }
            $this->budget--;
            $this->n['notes']++;
        }
        return true;
    }

    /** Findings as a list of names and addresses (at most 100; escaped). @param list<array<string,mixed>> $list */
    private static function namesHtml(array $list): string
    {
        return '<ul>' . implode('', array_map(static fn (array $g): string => '<li>' . (self::ticketProduct($g) !== null ? self::h($g['title']) . ' on ' : '') . self::h($g['target'])
            . (in_array($g['f_status'], ['accepted', 'false_positive'], true) && (string) ($g['triage_note'] ?? '') !== '' ? ' (reason: ' . self::h($g['triage_note']) . ')' : '') . '</li>', array_slice($list, 0, 100)))
            . (count($list) > 100 ? '<li>and ' . (count($list) - 100) . ' more</li>' : '') . '</ul>';
    }

    /**
     * Rechecks for the open targets of a ticket closed in ITFlow; with $since, only those without a recheck queued
     * since then (each target is rechecked once per close, as the limits allow, never in a loop).
     *
     * @param list<array<string,mixed>> $open
     * @return string 'queued' if any was queued (or is on its way), else 'later' if any must wait for the limits (try
     *                again next run), else 'no'
     */
    private function requestVerifyAll(array $open, ?string $since): string
    {
        $results = [];
        foreach ($open as $g) {
            if ($since !== null && $g['vj_created_at'] !== null && (string) $g['vj_created_at'] >= $since) {
                continue; // already rechecked (or being rechecked) since the close
            }
            $results[] = $this->requestVerify($g);
        }
        return in_array('queued', $results, true) ? 'queued' : (in_array('later', $results, true) ? 'later' : 'no');
    }

    /** Whether any open target was conclusively seen again since the ticket was closed (stillThere). @param list<array<string,mixed>> $open */
    private function stillThereAny(array $open, string $closedSeenAt): bool
    {
        foreach ($open as $g) {
            if ($this->stillThere(array_merge($g, ['closed_seen_at' => $closedSeenAt]))) {
                return true;
            }
        }
        return false;
    }

    /** A line in the history of every finding of the group. @param list<array<string,mixed>> $group */
    private function eventAll(array $group, string $note): void
    {
        foreach ($group as $g) {
            if ($g['finding_id'] !== null) {
                $this->event((int) $g['finding_id'], $note);
            }
        }
    }

    /** Copy a leading row's ticket number to its members once ITFlow has answered. */
    private function syncMembers(int $rowId, int $ticketId, string $reference): void
    {
        $this->db->prepare("UPDATE itflow_tickets SET itflow_ticket_id = :t, external_ticket_id = :x, reference = :r WHERE kind = 'member' AND parent_id = :p")
            ->execute(['t' => $ticketId, 'x' => self::textId($ticketId), 'r' => $reference, 'p' => $rowId]);
    }

    /**
     * The problem is (still or again) there while the ticket is resolved or closed: reopen a resolved ticket with a
     * note; replace a closed one when the PSA can't reopen those (ITFlow can't: capabilities() since 1.53). An open
     * ticket only needs following again.
     *
     * @param array<string,mixed> $r
     * @param list<array<string,mixed>> $group the leading row first, then its members (open ones are named in the note)
     */
    private function stillOpen(array $r, array $group, string $status, string $why): void
    {
        $open = array_values(array_filter($group, static fn (array $g): bool => $g['f_status'] === 'open'));
        $rowId = (int) $r['row_id'];
        if ($status === 'open') {
            $this->setRow($rowId, ['state' => 'open', 'closed_seen_at' => null]);
            return;
        }
        if ($status === 'resolved' || ($status === 'closed' && $this->psa->capabilities()['reopen_closed'])) {
            $this->psa->reopenTicket((string) $r['itflow_client_id'], (int) $r['itflow_ticket_id']);
            $this->psa->addNote((string) $r['itflow_client_id'], (int) $r['itflow_ticket_id'], '<p><strong>' . self::h($why) . '</strong> The ticket was reopened.</p>'
                . implode('', array_map(fn (array $g): string => $this->evidenceHtml($g), array_slice($open, 0, 50))));
            $this->setRow($rowId, ['state' => 'open', 'closed_seen_at' => null, 'fixed_noted_at' => null, 'last_note_at' => gmdate('Y-m-d H:i:s')]);
            foreach ($open as $g) {
                $this->setRow((int) $g['row_id'], ['target_noted' => 0]); // named in the reopen note: no "seen again" note too
            }
            $this->eventAll($open, $why . ' Ticket reopened.');
            $this->n['reopened']++;
            return;
        }
        if ($this->budget > 0) {
            $this->replace($r, $group, $why);
        } else {
            $this->setRow($rowId, ['status_checked_at' => null]); // first in line next run
        }
    }

    /**
     * Whether a check after the ticket was closed in ITFlow conclusively saw the problem again. Only new observations
     * count, never a findings refresh from stored data (which moves last_seen for every current issue):
     * - a "verify fix" recheck queued after the close that finished with "still present", or
     * - for a device finding: device data received after the close (the sync time of that device, or the agent's last
     *   full scan) that the findings engine has processed since (last_seen at or after it), with the finding still open.
     * Anything else (other finding types, a recheck that couldn't tell) waits, up to UNCONFIRMED_DAYS.
     *
     * @param array<string,mixed> $r
     */
    private function stillThere(array $r): bool
    {
        $since = (string) $r['closed_seen_at'];
        if ($r['verify_result'] === 'still_present' && $r['vj_created_at'] !== null && (string) $r['vj_created_at'] >= $since
            && $r['vj_status'] === 'done' && (string) $r['verify_result_at'] >= (string) $r['vj_created_at']) {
            return true;
        }
        return $r['d_seen'] !== null && (string) $r['d_seen'] > $since && (string) $r['f_last_seen'] >= (string) $r['d_seen'];
    }

    /**
     * Queue a "verify fix" recheck for a finding whose ticket was closed in ITFlow, with the finding page's rules: the
     * finding can be rechecked on its own, the client isn't paused, the target is in scope and the port in the
     * client's profile, at most one per finding every 10 minutes, and the same caps on waiting rechecks. Unlike the
     * button (a person asking), it waits for the client's scan window.
     *
     * @param array<string,mixed> $r
     * @return string 'queued' (or one already on its way), 'later' (limits reached: try again next run), or 'no'
     *                (this finding can't be rechecked on its own; its next scan or device data decides)
     */
    private function requestVerify(array $r): string
    {
        $target = \Sentinel\Findings\VerifyTarget::fromKey((string) $r['finding_key']);
        $client = \Sentinel\Core\App::clients()->find((int) $r['client_id']);
        if ($target === null || $client === null || (int) $client['scanning_paused'] === 1 || (int) $client['is_demo'] === 1 || \Sentinel\Core\App::scope()->globallyPaused()
            || !\Sentinel\Core\App::scope()->isInScope((int) $client['id'], $target['kind'] === 'email' ? $target['domain'] : $target['ip'])
            || ($target['kind'] === 'endpoint' && !in_array($target['port'], \Sentinel\Scanning\PortProfile::forClient($client), true))) {
            return 'no';
        }
        $id = (int) $r['finding_id'];
        if (in_array($r['vj_status'], ['queued', 'running'], true)) {
            return 'queued'; // one is already on its way
        }
        if ($r['verify_requested_at'] !== null && strtotime($r['verify_requested_at'] . ' UTC') > time() - 600) {
            return 'later';
        }
        $waiting = $this->db->prepare("SELECT SUM(client_id = :c), COUNT(*) FROM scan_jobs WHERE job_type = 'verify' AND status IN ('queued','running')");
        $waiting->execute(['c' => $client['id']]);
        [$forClient, $total] = array_map('intval', $waiting->fetch(PDO::FETCH_NUM));
        if ($forClient >= self::VERIFY_MAX_QUEUED || $total >= self::VERIFY_MAX_QUEUED_TOTAL) {
            return 'later';
        }
        if ($target['kind'] === 'email') {
            $payload = ['finding_id' => $id, 'email_domain' => $target['domain']];
        } else {
            $stmt = $this->db->prepare('SELECT hostnames FROM assets WHERE client_id = :c AND ip = :ip');
            $stmt->execute(['c' => $client['id'], 'ip' => $target['ip']]);
            $names = array_values(array_filter(explode(',', (string) $stmt->fetchColumn())));
            $payload = ['finding_id' => $id, 'ips' => [$target['ip']], 'hostnames' => [], 'ports' => [$target['port']], 'names' => [$target['ip'] => array_slice($names, 0, 20)]];
        }
        try {
            $jobId = \Sentinel\Core\App::scans()->queue((int) $client['id'], 'manual', null, false, 'Verify fix: ITFlow ticket closed (finding #' . $id . ')', $payload, 'verify');
        } catch (\DomainException) {
            return 'no';
        }
        $this->db->prepare('UPDATE findings SET verify_requested_at = UTC_TIMESTAMP(), verify_job_id = :j WHERE id = :id')->execute(['j' => $jobId, 'id' => $id]);
        $this->db->prepare("INSERT INTO finding_events (finding_id, event, user_id, note, created_at) VALUES (:f, 'verify_requested', NULL, :n, UTC_TIMESTAMP())")
            ->execute(['f' => $id, 'n' => 'Requested because its ITFlow ticket was closed.']);
        return 'queued';
    }

    /** The "verified fixed" (or decided) note, at most once until the ticket is reopened. @param array<string,mixed> $r */
    private function fixedNoteOnce(array $r, array $group = []): void
    {
        if ($r['fixed_noted_at'] !== null) {
            return;
        }
        $html = count($group) > 1
            ? '<p><strong>Every target of this ticket is fixed or decided in Sentinel.</strong></p>' . implode('', array_map(fn (array $g): string => '<p>' . (self::ticketProduct($g) !== null ? self::h($g['title']) . ' on ' : '') . self::h($g['target']) . ':</p>' . $this->fixedNote($g), array_slice($group, 0, 100)))
            : $this->fixedNote($r);
        $this->psa->addNote((string) $r['itflow_client_id'], (int) $r['itflow_ticket_id'], $html);
        $this->setRow((int) $r['row_id'], ['fixed_noted_at' => gmdate('Y-m-d H:i:s'), 'last_note_at' => gmdate('Y-m-d H:i:s')]);
        // Every target is in that note: no separate "fixed" note for any of them later.
        foreach ($group as $g) {
            $this->setRow((int) $g['row_id'], ['target_noted' => 1]);
        }
    }

    /** The database's current UTC time. */
    private function dbNow(): string
    {
        return (string) $this->db->query('SELECT UTC_TIMESTAMP()')->fetchColumn();
    }

    /**
     * A new ticket when the old one was closed while the problem is still there. It leads with the first open target
     * (the old leading finding if it is open, else the first open member); the other open targets move to it as members.
     * The old row keeps its finding in history_finding_id; fixed members stay with the old ticket ('done').
     *
     * @param array<string,mixed> $r
     * @param list<array<string,mixed>> $group the leading row first, then its members
     */
    private function replace(array $r, array $group, string $why): void
    {
        $open = array_values(array_filter($group, static fn (array $g): bool => $g['f_status'] === 'open'));
        if ($open === []) {
            return;
        }
        $lead = $open[0];
        $f = $this->findingForTicket((int) $lead['finding_id']);
        if ($f === null) {
            return;
        }
        $others = array_slice($open, 1);
        $this->db->beginTransaction();
        try {
            $this->db->prepare("UPDATE itflow_tickets SET state = 'replaced', history_finding_id = finding_id, finding_id = NULL WHERE id = :id")->execute(['id' => $r['row_id']]);
            if ((int) $lead['row_id'] !== (int) $r['row_id']) {
                // A member leads the new ticket: it gets a row of its own (kind 'finding').
                $this->db->prepare('DELETE FROM itflow_tickets WHERE id = :id')->execute(['id' => $lead['row_id']]);
            }
            $newRow = $this->newRow((int) $r['client_id'], 'finding', (int) $lead['finding_id'], (string) $f['severity'], (int) $f['in_kev'] === 1);
            foreach ($others as $o) {
                // Through setRow (1.55.1), so the text ID is cleared with the number.
                $this->setRow((int) $o['row_id'], ['parent_id' => $newRow, 'itflow_ticket_id' => 0, 'reference' => '', 'target_noted' => 0]);
            }
            // The fixed targets stay with the old ticket in their history, and are released: one that comes back gets a
            // ticket again (findingTickets handles 'gone' rows).
            $this->db->prepare("UPDATE itflow_tickets SET state = 'gone' WHERE kind = 'member' AND parent_id = :p AND state = 'open'")->execute(['p' => $r['row_id']]);
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        $also = implode('', array_map(fn (array $o): string => $this->alsoFoundHtml($o), array_slice($others, 0, 50)));
        $ticket = $this->openTicket($newRow, (string) $r['itflow_client_id'], $this->subject($f), '<p><strong>' . self::h($why) . '</strong></p>' . $this->findingHtml($f) . $also, $this->priority($f));
        if ($ticket === null) {
            return; // retried as a normal finding ticket; the members follow it
        }
        $this->eventAll($open, $why . ' New ITFlow ticket ' . ($ticket['reference'] !== '' ? $ticket['reference'] : '#' . $ticket['id']) . ' opened.');
        $this->audit->log('itflow.ticket_opened', null, 'itflow-tickets', 'finding', (int) $lead['finding_id'], ['itflow_ticket_id' => $ticket['id'], 'replaces' => (int) $r['itflow_ticket_id'], 'targets' => count($open)]);
        $this->n['replaced']++;
    }

    /** "Also found on" for a target joining a ticket (HTML; every value escaped). @param array<string,mixed> $f a finding, or a member row */
    private function alsoFoundHtml(array $f): string
    {
        $id = (int) ($f['finding_id'] ?? $f['id']);
        $link = $this->publicUrl !== '' ? rtrim($this->publicUrl, '/') . '/findings/' . $id : '';
        $also = self::ticketProduct($f) !== null ? 'Also found: ' . self::h($f['title']) . ' on ' . self::h($f['target']) . '</strong> (the same product at this client).'
            : 'Also found on ' . self::h($f['target']) . '</strong> (the same problem on another target of this client).';
        return '<p><strong>' . $also
            . ((string) ($f['evidence'] ?? '') !== '' ? '<br>Evidence: ' . self::h($f['evidence']) : '')
            . ($link !== '' ? '<br><a href="' . self::h($link) . '">' . self::h($link) . '</a>' : '') . '</p>';
    }

    /** A finding with what its ticket needs (client name, KEV), or null. @return array<string,mixed>|null */
    private function findingForTicket(int $id): ?array
    {
        $stmt = $this->db->prepare('SELECT f.*, c.name AS client_name, (k.cve_id IS NOT NULL AND f.evidence NOT LIKE \'unverified|%\') AS in_kev, k.required_action AS kev_action, k.due_date AS kev_due
                                    FROM findings f JOIN clients c ON c.id = f.client_id LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id WHERE f.id = :id');
        $stmt->execute(['id' => $id]);
        $f = $stmt->fetch();
        return $f === false ? null : $f;
    }

    /** Insert a pending row (itflow_ticket_id 0 until ITFlow answers). Returns its ID. */
    private function newRow(int $clientId, string $kind, ?int $findingId, string $severity, bool $kev): int
    {
        $this->db->prepare("INSERT INTO itflow_tickets (client_id, kind, finding_id, provider, itflow_ticket_id, severity_at_open, kev_noted, state, created_at)
                            VALUES (:c, :k, :f, :pr, 0, :s, :kev, 'pending', UTC_TIMESTAMP())")
            ->execute(['c' => $clientId, 'k' => $kind, 'f' => $findingId, 'pr' => $this->psa->name(), 's' => in_array($severity, ['fail', 'warn'], true) ? $severity : null, 'kev' => $kev ? 1 : 0]);
        return (int) $this->db->lastInsertId();
    }

    /**
     * The ticket's subject; for a product with several findings: how many, and the first (most serious) one's name.
     *
     * @param array<string,mixed>       $f
     * @param list<array<string,mixed>> $with the other findings the ticket covers
     */
    private function subject(array $f, array $with = []): string
    {
        $kev = (int) $f['in_kev'] === 1;
        $grade = '[Sentinel] ' . ($kev ? 'Known exploited: ' : ($f['severity'] === 'fail' ? 'Fail: ' : 'Warning: '));
        $title = (string) preg_replace('/^Known exploited: /', '', (string) $f['title']);
        if ($with === []) {
            return $grade . $title . ' - ' . $f['target'];
        }
        $targets = count(array_unique(array_column([$f, ...$with], 'target')));
        return $grade . $title . ' and ' . count($with) . ' more of the same product - ' . ($targets === 1 ? $f['target'] : $targets . ' places');
    }

    /** @param array<string,mixed> $f */
    private function priority(array $f): string
    {
        return $this->fixedPriority() ?? ((int) $f['in_kev'] === 1 ? 'Urgent' : 'High');
    }

    /** The one priority chosen for every Sentinel ticket (1.56), or null for automatic. */
    private function fixedPriority(): ?string
    {
        $p = $this->settings->get('tickets_priority');
        return in_array($p, ['Low', 'Medium', 'High', 'Urgent'], true) ? $p : null;
    }

    /** The note when Sentinel no longer sees the problem, or it was decided in Sentinel. @param array<string,mixed> $r */
    private function fixedNote(array $r): string
    {
        $reason = (string) $r['triage_note'] !== '' ? '<p>Reason: ' . self::h($r['triage_note']) . '</p>' : '';
        return match ((string) $r['f_status']) {
            'resolved' => self::notFixed($r) ? '<p><strong>Sentinel stopped tracking this; it was not confirmed fixed.</strong> ' . self::notFixedText($r) . '</p>'
                : '<p><strong>Verified fixed by Sentinel.</strong> Its checks no longer see this problem (since ' . self::h($r['f_resolved_at']) . ' UTC).</p>',
            'accepted' => '<p><strong>Marked as an accepted risk in Sentinel.</strong></p>' . $reason,
            'false_positive' => '<p><strong>Marked as a false positive in Sentinel.</strong></p>' . $reason,
            default => '<p>Closed in Sentinel.</p>',
        };
    }

    /**
     * Tickets of clients archived in Sentinel (1.50): each still-followed one gets one note saying Sentinel no longer
     * follows it (the client is archived, so it is not scanned), instead of being left without a word. The row and its
     * members are set to 'gone' (no longer followed); if the client is restored while the problem is still open,
     * findingTickets keeps the old row in the history and opens a new ticket, as for a ticket deleted in ITFlow.
     * Untrusted: ITFlow's answers (only compared with 'open'). Archived clients are never scanned or ticketed otherwise.
     * Only 'open' rows get the note (1.50.1): Sentinel already resolved the others, or is waiting on a closed ticket, so
     * they are set aside silently. The note is best effort: a refused note (ITFlow archived the client too) still sets
     * the row aside, so it isn't retried every run; only a refusal that stops the run (ITFlow down) leaves it for later.
     */
    private function archivedClients(): void
    {
        $rows = $this->db->query("SELECT t.id AS row_id, t.itflow_ticket_id, t.state, pl.external_id AS itflow_client_id FROM itflow_tickets t
                                  JOIN clients c ON c.id = t.client_id AND c.is_archived = 1 AND c.is_demo = 0 AND c.itflow_sync_off = 0
                                  JOIN psa_client_links pl ON pl.client_id = c.id AND pl.provider = 'itflow'
                                  WHERE t.kind = 'finding' AND t.itflow_ticket_id > 0 AND t.state IN ('open', 'sentinel_resolved', 'awaiting_check') ORDER BY t.id LIMIT 50")->fetchAll();
        foreach ($rows as $r) {
            if ($this->budget <= 0) {
                return;
            }
            try {
                if ($r['state'] === 'open' && $this->psa->ticketStatus((int) $r['itflow_ticket_id']) === 'open') {
                    $this->psa->addNote((string) $r['itflow_client_id'], (int) $r['itflow_ticket_id'],
                        '<p><strong>The client was archived in Sentinel</strong>, so it is no longer scanned and Sentinel no longer follows this ticket. Resolve it here when it is dealt with. If the client is restored, Sentinel opens a new ticket for anything still open.</p>');
                    $this->budget--;
                    $this->n['notes']++;
                }
            } catch (\Sentinel\Psa\PsaException $ex) {
                $this->setRow((int) $r['row_id'], ['last_error' => mb_substr($ex->getMessage(), 0, 255)]);
                $this->skip($ex); // rethrows when the run must stop: the row is left for the next run
            }
            $this->setRow((int) $r['row_id'], ['state' => 'gone', 'last_note_at' => $this->dbNow()]);
            $this->db->prepare("UPDATE itflow_tickets SET state = 'gone' WHERE kind = 'member' AND parent_id = :p AND state = 'open'")->execute(['p' => $r['row_id']]);
        }
    }

    /**
     * Resolved for a reason that is not a fix (1.49): its device is no longer reported by its source, or the client was
     * unlinked from the source, or (1.66) the computer was marked as not in the RMM by design. Such tickets get an honest note and are left open for a technician to decide.
     *
     * @param array<string,mixed> $r
     */
    private static function notFixed(array $r): bool
    {
        return (string) ($r['f_status'] ?? '') === 'resolved' && in_array((string) ($r['f_reason'] ?? ''), ['gone', 'unlinked', 'merged', 'exempt'], true);
    }

    /** True when any target of a ticket closed without a fix. @param list<array<string,mixed>> $group */
    private static function groupNotFixed(array $group): bool
    {
        return array_filter($group, [self::class, 'notFixed']) !== [];
    }

    /** @param array<string,mixed> $r */
    private static function notFixedText(array $r): string
    {
        return match ((string) ($r['f_reason'] ?? '')) {
            'unlinked' => 'The client was unlinked from its inventory source in Sentinel, so Sentinel no longer sees this device. Check it by hand, then resolve this ticket.',
            // 1.66: someone marked the computer as not in the RMM by design (with a note in Sentinel).
            'exempt' => 'This computer was marked in Sentinel as not in the RMM by design, so it is no longer reported as unmanaged. Nothing was fixed: confirm that decision, then resolve this ticket.',
            // 1.50.1: an upgrade combined two findings for one certificate; the other one carries on.
            'merged' => 'Sentinel combined this finding with another finding for the same certificate, which it follows from now on. Nothing was confirmed fixed: check the certificate, then resolve this ticket.',
            default => 'The device is no longer reported by its inventory source (removed, retired or moved), so Sentinel can\'t check it any more. Check it by hand, then resolve this ticket.',
        };
    }

    /** What Sentinel sees, for a note (every value escaped). @param array<string,mixed> $r */
    private function evidenceHtml(array $r): string
    {
        $link = $this->publicUrl !== '' ? rtrim($this->publicUrl, '/') . '/findings/' . (int) $r['finding_id'] : '';
        return '<p>' . self::h($r['title']) . ' - ' . self::h($r['target']) . ((string) $r['evidence'] !== '' ? '<br>Evidence: ' . self::h($r['evidence']) : '')
            . '<br>Last seen: ' . self::h($r['f_last_seen']) . ' UTC</p>'
            . ($link !== '' ? '<p><a href="' . self::h($link) . '">' . self::h($link) . '</a></p>' : '');
    }

    /** @param array<string,mixed> $fields column => value; the column names are this class's own, never input */
    private function setRow(int $id, array $fields): void
    {
        if (array_key_exists('itflow_ticket_id', $fields)) {
            $fields['external_ticket_id'] = self::textId($fields['itflow_ticket_id']); // kept in step (1.55)
        }
        $sets = implode(', ', array_map(static fn (string $k): string => "{$k} = :{$k}", array_keys($fields)));
        $this->db->prepare("UPDATE itflow_tickets SET {$sets} WHERE id = :id")->execute($fields + ['id' => $id]);
    }

    /** A ticket ID as stored in external_ticket_id (1.55): the PSA's ID as text, '' for none (0 or empty). */
    private static function textId(mixed $id): string
    {
        $text = trim((string) $id);
        return $text === '0' ? '' : mb_substr($text, 0, 64);
    }

    /** A line in the finding's history. */
    private function event(int $findingId, string $note): void
    {
        $this->db->prepare("INSERT INTO finding_events (finding_id, event, user_id, note, created_at) VALUES (:f, 'itflow_ticket', NULL, :n, UTC_TIMESTAMP())")
            ->execute(['f' => $findingId, 'n' => mb_substr($note, 0, 1000)]);
    }

    /**
     * Tickets for open Fail and known-exploited findings that have none yet (or whose ticket ITFlow refused and is
     * due a retry). Only findings opened since tickets were turned on, or added to the KEV list since then.
     */
    private function findingTickets(): void
    {
        if ($this->budget <= 0) {
            return;
        }
        $since = $this->settings->fresh('tickets_since');
        $since = $since !== '' ? $since : gmdate('Y-m-d H:i:s');
        $kevSql = "(k.cve_id IS NOT NULL AND f.evidence NOT LIKE 'unverified|%')";
        $stmt = $this->db->prepare(
            "SELECT f.id, f.client_id, f.finding_key, f.evidence, pl.external_id AS itflow_client_id, t.id AS row_id, (t.id IS NULL AND f.first_run = 1 AND NOT {$kevSql}) AS held
             FROM findings f JOIN clients c ON c.id = f.client_id AND c.is_archived = 0 AND c.is_demo = 0 AND c.itflow_sync_off = 0
             JOIN psa_client_links pl ON pl.client_id = c.id AND pl.provider = 'itflow'
             LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id
             LEFT JOIN itflow_tickets t ON t.kind IN ('finding', 'member') AND t.finding_id = f.id
             WHERE f.status = 'open' AND (t.id IS NULL OR t.state = 'gone' OR (t.state = 'failed' AND t.retry_at <= UTC_TIMESTAMP()))
               AND (f.severity = 'fail' OR {$kevSql} OR t.state = 'failed')
               AND (t.id IS NOT NULL OR COALESCE(f.opened_at, f.first_seen) >= :since OR k.date_added >= DATE(:since2))
               AND (t.id IS NOT NULL OR c.itflow_resumed_at IS NULL OR COALESCE(f.opened_at, f.first_seen) >= c.itflow_resumed_at)
             ORDER BY held, {$kevSql} DESC, f.id LIMIT 5000"
        );
        $stmt->execute(['since' => $since, 'since2' => $since]);
        $rows = $stmt->fetchAll();
        // CVE findings without a ticket yet, by client and product: the first one leads, the others go in with it.
        $byProduct = [];
        foreach ($rows as $row) {
            $product = $row['row_id'] === null ? self::ticketProduct($row) : null;
            if ($product !== null) {
                $byProduct[(int) $row['client_id'] . '|' . $product][] = (int) $row['id'];
            }
        }
        $done = [];
        $started = [];
        foreach ($rows as $row) {
            if ($this->budget <= 0) {
                return;
            }
            if (isset($done[(int) $row['id']])) {
                continue;
            }
            $f = $this->findingForTicket((int) $row['id']);
            if ($f === null) {
                continue;
            }
            $kev = (int) $f['in_kev'] === 1;
            $rowId = $row['row_id'] !== null ? (int) $row['row_id'] : null;
            if ($rowId !== null && $this->db->query('SELECT state FROM itflow_tickets WHERE id = ' . $rowId)->fetchColumn() === 'gone') {
                // The old ticket is gone from ITFlow: keep it in the history and open a new one.
                $this->db->prepare('UPDATE itflow_tickets SET history_finding_id = finding_id, finding_id = NULL WHERE id = :id')->execute(['id' => $rowId]);
                $rowId = null;
            }
            $with = [];
            if ($rowId === null) {
                $product = self::ticketProduct($row);
                $ids = $product === null ? [] : array_slice($byProduct[(int) $row['client_id'] . '|' . $product] ?? [], 0, /* none waiting: the old ticket was gone */ self::MAX_PER_TICKET_STEP);
                if ($product !== null) {
                    if (isset($started[(int) $row['client_id'] . '|' . $product])) {
                        continue; // over MAX_PER_TICKET_STEP findings: the rest follows at the next run
                    }
                    $started[(int) $row['client_id'] . '|' . $product] = true;
                }
                $done += array_fill_keys($ids, true);
                foreach (array_diff($ids, [(int) $f['id']]) as $id) { // the first row of a product is also the first of $ids
                    if (($m = $this->findingForTicket($id)) !== null) {
                        $with[] = $m;
                    }
                }
                // The same issue (or product) already has an open ticket for this client: join it instead of opening another.
                $leader = $this->openLeader($f);
                if ($leader !== null) {
                    if ($leader['state'] === 'open' && (int) $leader['itflow_ticket_id'] > 0) {
                        $this->addMembers($leader, [$f, ...$with], (string) $row['itflow_client_id'], true);
                    }
                    continue; // its ticket is still being opened: joins next run
                }
                if ((int) $row['held'] === 1) {
                    continue; // from the first complete CVE lookup and not known exploited: no ticket of its own
                }
            }
            $rowId ??= $this->newRow((int) $f['client_id'], 'finding', (int) $f['id'], (string) $f['severity'], $kev);
            $this->setRow($rowId, ['kev_noted' => $kev ? 1 : 0, 'severity_at_open' => $f['severity']]);
            // A retried replacement ticket names the targets that moved to it.
            $also = implode('', array_map(fn (array $m): string => $this->alsoFoundHtml($m), array_slice($this->members($rowId), 0, 50)));
            $ticket = $this->openTicket($rowId, (string) $row['itflow_client_id'], $this->subject($f, $with), $this->findingHtml($f) . $this->productHtml($f, $with) . $also, $this->priority($f));
            if ($ticket === null) {
                continue;
            }
            $this->event((int) $f['id'], 'ITFlow ticket ' . ($ticket['reference'] !== '' ? $ticket['reference'] : '#' . $ticket['id']) . ' opened.');
            $this->audit->log('itflow.ticket_opened', null, 'itflow-tickets', 'finding', (int) $f['id'], ['itflow_ticket_id' => $ticket['id'], 'reference' => $ticket['reference'], 'findings' => 1 + count($with)]);
            $this->n['tickets']++;
            if ($with !== []) {
                // Named in the ticket already, so without a note. (Stopped before this: the next run adds them with one.)
                $this->addMembers(['id' => $rowId, 'itflow_ticket_id' => $ticket['id'], 'reference' => $ticket['reference']], $with, (string) $row['itflow_client_id'], false);
            }
        }
    }

    /** Findings that go into one ticket (or one note) at once; more follow at the next run. */
    private const MAX_PER_TICKET_STEP = 200;

    /**
     * The product a CVE finding is about, as a key for one ticket per product and client (1.85.4), or null for any other
     * finding. Read from the evidence ("confirmed|cpe:2.3:o:fortinet:fortios:7.2.5", "confirmed|Google Chrome 130.0"), which
     * starts from scan and inventory data: untrusted, only compared as text here.
     *
     * @param array<string,mixed> $f
     */
    public static function ticketProduct(array $f): ?string
    {
        $what = strstr((string) $f['evidence'], '|');
        $kind = strstr((string) $f['finding_key'], ':', true);
        if ($what === false || !in_array($kind, ['vuln', 'webvuln', 'devvuln'], true)) {
            return null;
        }
        $what = strtolower(trim(substr($what, 1)));
        if ($kind === 'vuln') {
            return preg_match('~^cpe:(?:2\\.3:|/)([aoh]):([^:]+):([^:]+)~', $what, $m) === 1 ? "vuln|{$m[1]}:{$m[2]}:{$m[3]}" : null;
        }
        // Without the version (it can hold spaces: "9.6p1 Ubuntu 3") and the port of a service an agent found.
        $name = trim((string) preg_replace(['/ \(port \d+\)/', '/\s+v?\d.*$/'], '', $what));
        return $name !== '' ? $kind . '|' . $name : null;
    }

    /**
     * The open (or being opened) ticket row of the same issue for this client, if any. One ITFlow refused counts too: the
     * others wait for its retry instead of each trying a ticket of their own (1.85.4).
     *
     * @param array<string,mixed> $f
     * @return array<string,mixed>|null
     */
    private function openLeader(array $f): ?array
    {
        if (($product = self::ticketProduct($f)) !== null) {
            $stmt = $this->db->prepare("SELECT t.id, t.state, t.itflow_ticket_id, t.reference, f.finding_key, f.evidence FROM itflow_tickets t JOIN findings f ON f.id = t.finding_id
                WHERE t.kind = 'finding' AND t.client_id = :c AND (t.state IN ('open', 'pending') OR (t.state = 'failed' AND f.status = 'open'))
                  AND t.finding_id <> :fid AND f.finding_type = 'vuln' ORDER BY t.state = 'failed', t.id");
            $stmt->execute(['c' => (int) $f['client_id'], 'fid' => (int) $f['id']]);
            foreach ($stmt->fetchAll() as $row) {
                if (self::ticketProduct($row) === $product) {
                    return $row;
                }
            }
            return null;
        }
        $stmt = $this->db->prepare("SELECT t.id, t.state, t.itflow_ticket_id, t.reference FROM itflow_tickets t JOIN findings f ON f.id = t.finding_id
            WHERE t.kind = 'finding' AND t.client_id = :c AND (t.state IN ('open', 'pending') OR (t.state = 'failed' AND f.status = 'open')) AND t.finding_id <> :fid
              AND " . \Sentinel\Findings\FindingRepository::GROUP_KEY_SQL . " = :k ORDER BY t.state = 'failed', t.id LIMIT 1");
        $stmt->execute(['c' => (int) $f['client_id'], 'fid' => (int) $f['id'], 'k' => \Sentinel\Findings\FindingRepository::groupKey($f)]);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    /**
     * Add findings to an open ticket of the same issue or product: a member row each, then one "also found" note ($note). A
     * note ITFlow refuses removes the rows again, so they are retried next run.
     *
     * @param array<string,mixed>       $leader
     * @param list<array<string,mixed>> $findings
     */
    private function addMembers(array $leader, array $findings, int|string $itflowClient, bool $note): void
    {
        $insert = $this->db->prepare("INSERT INTO itflow_tickets (client_id, kind, finding_id, parent_id, provider, itflow_ticket_id, external_ticket_id, reference, severity_at_open, kev_noted, state, created_at)
                            VALUES (:c, 'member', :f, :p, :pr, :t, :x, :r, :s, :kev, 'open', UTC_TIMESTAMP())");
        $added = [];
        foreach ($findings as $f) {
            $insert->execute(['c' => (int) $f['client_id'], 'f' => (int) $f['id'], 'p' => (int) $leader['id'], 'pr' => $this->psa->name(), 't' => (int) $leader['itflow_ticket_id'],
                'x' => self::textId($leader['itflow_ticket_id']), 'r' => (string) $leader['reference'],
                's' => in_array($f['severity'], ['fail', 'warn'], true) ? $f['severity'] : null, 'kev' => (int) $f['in_kev'] === 1 ? 1 : 0]);
            $added[] = (int) $this->db->lastInsertId();
        }
        if ($note) {
            try {
                $this->psa->addNote($itflowClient, (int) $leader['itflow_ticket_id'], count($findings) === 1 ? $this->alsoFoundHtml($findings[0])
                    : '<p><strong>' . count($findings) . ' more vulnerabilities of the same product were found</strong> at this client:</p>' . $this->listHtml($findings));
            } catch (\Sentinel\Psa\PsaException $ex) {
                // Removed again so they are retried. (If ITFlow added the note but the answer was lost, the retry adds it a
                // second time: a harmless duplicate note, never a missed target.)
                $this->db->exec('DELETE FROM itflow_tickets WHERE id IN (' . implode(',', $added) . ')');
                if ($ex->stopsRun()) {
                    throw $ex;
                }
                $this->skip($ex);
                return;
            }
            $this->budget--;
            $this->n['notes']++;
        }
        $ref = (string) $leader['reference'] !== '' ? (string) $leader['reference'] : '#' . (int) $leader['itflow_ticket_id'];
        foreach ($findings as $f) {
            $this->event((int) $f['id'], self::ticketProduct($f) !== null ? 'Part of ITFlow ticket ' . $ref . ': one ticket covers this product at this client.'
                : 'Added to ITFlow ticket ' . $ref . ': the same problem is already ticketed for another target of this client.');
            $this->audit->log('itflow.ticket_target_added', null, 'itflow-tickets', 'finding', (int) $f['id'], ['itflow_ticket_id' => (int) $leader['itflow_ticket_id']]);
        }
    }

    /**
     * The other findings a product's new ticket covers, after the leading one's text; '' when there are none.
     *
     * @param array<string,mixed>       $f
     * @param list<array<string,mixed>> $with
     */
    private function productHtml(array $f, array $with): string
    {
        return $with === [] ? '' : '<p><strong>This ticket covers ' . (1 + count($with)) . ' findings of the same product</strong>; one update usually fixes them all. '
            . 'It is resolved when every one is fixed or decided. A decision made here (false positive, accepted risk) counts for all of them.</p>' . $this->listHtml([$f, ...$with]);
    }

    /** Findings as a table: what, where, how serious (at most 100 rows; every value escaped). @param list<array<string,mixed>> $findings */
    private function listHtml(array $findings): string
    {
        $html = '<table><tr><td><strong>Vulnerability</strong></td><td><strong>Where</strong></td><td><strong>Severity</strong></td></tr>';
        foreach (array_slice($findings, 0, 100) as $f) {
            $html .= '<tr><td>' . self::h($f['title']) . '</td><td>' . self::h($f['target']) . '</td><td>'
                . ((int) ($f['in_kev'] ?? 0) === 1 ? 'Known exploited' : ($f['severity'] === 'fail' ? 'Fail' : 'Warning')) . '</td></tr>';
        }
        return $html . '</table>' . (count($findings) > 100 ? '<p>And ' . (count($findings) - 100) . ' more: see Sentinel.</p>' : '');
    }

    /**
     * A note on open finding tickets whose finding has joined the KEV list since the ticket was opened. A ticket that
     * can't take the note (closed, gone) is marked kev_noted = 2 and not tried again.
     */
    private function kevNotes(): void
    {
        // Members too (1.85.4: a product's ticket holds several CVEs), unless the ticket was told about that CVE already.
        $rows = $this->db->query(
            "SELECT t.id AS row_id, t.itflow_ticket_id, f.cve_id, f.target, pl.external_id AS itflow_client_id, k.required_action AS kev_action, k.due_date AS kev_due
             FROM itflow_tickets t JOIN findings f ON f.id = t.finding_id AND f.status = 'open'
             LEFT JOIN itflow_tickets p ON p.id = t.parent_id
             JOIN clients c ON c.id = f.client_id AND c.is_archived = 0 AND c.is_demo = 0 AND c.itflow_sync_off = 0
             JOIN psa_client_links pl ON pl.client_id = c.id AND pl.provider = 'itflow'
             JOIN kev_catalog k ON k.cve_id = f.cve_id AND f.evidence NOT LIKE 'unverified|%'
             WHERE t.state = 'open' AND t.kev_noted = 0 AND (t.kind = 'finding' OR (t.kind = 'member' AND p.state = 'open'))
               AND NOT EXISTS (SELECT 1 FROM itflow_tickets o JOIN findings g ON g.id = o.finding_id WHERE o.itflow_ticket_id = t.itflow_ticket_id AND o.client_id = t.client_id AND o.kev_noted = 1 AND g.cve_id = f.cve_id)
             ORDER BY t.id LIMIT 500"
        )->fetchAll();
        $groups = [];
        foreach ($rows as $r) {
            $groups[$r['itflow_ticket_id'] . '|' . $r['cve_id']][] = $r;
        }
        foreach (array_slice($groups, 0, 50) as $group) {
            $r = $group[0];
            $ids = array_map('intval', array_column($group, 'row_id'));
            $html = '<p><strong>Sentinel: ' . self::h($r['cve_id']) . ' is now known to be exploited by attackers</strong> (CISA KEV list). Treat it as urgent.</p>'
                . '<p>Found on: ' . self::h(implode(', ', array_slice(array_unique(array_column($group, 'target')), 0, 30))) . '</p>'
                . ((string) $r['kev_action'] !== '' ? '<p>Required action: ' . self::h($r['kev_action']) . '</p>' : '')
                . ((string) $r['kev_due'] !== '' ? '<p>CISA due date: ' . self::h($r['kev_due']) . '</p>' : '');
            try {
                $this->psa->addNote((string) $r['itflow_client_id'], (int) $r['itflow_ticket_id'], $html);
            } catch (\Sentinel\Psa\PsaException $ex) {
                $this->skip($ex);
                foreach ($ids as $id) {
                    $this->setRow($id, ['kev_noted' => 2, 'last_error' => mb_substr($ex->getMessage(), 0, 255)]);
                }
                continue;
            }
            foreach ($ids as $id) {
                $this->setRow($id, ['kev_noted' => 1, 'last_note_at' => gmdate('Y-m-d H:i:s')]);
            }
            $this->n['notes']++;
        }
    }

    /**
     * One ticket per client for Warnings, at most weekly, when there are Warnings not in the last one. Weekly
     * tickets count from tickets_weekly_since (when tickets were turned on), which the "existing Fails"
     * button doesn't move.
     *
     * Off (tickets_weekly_enabled = '0', 1.81): nothing is opened and Warnings get no ticket; they stay in Sentinel. A
     * weekly row that failed earlier waits and is retried once the switch is on again. Turning it back on records
     * tickets_weekly_resumed, and the "new" cut is never earlier than that, so after a pause only Warnings found since
     * count as new (no burst of old ones). The ticket still lists every open Warning, the new ones marked.
     */
    private function weeklyTickets(): void
    {
        if ($this->settings->fresh('tickets_weekly_enabled') === '0') {
            return;
        }
        $since = $this->settings->fresh('tickets_weekly_since');
        if ($since === '') {
            $since = $this->settings->fresh('tickets_since');
            $since = $since !== '' && $since >= '2001' ? $since : gmdate('Y-m-d H:i:s');
            $this->settings->set('tickets_weekly_since', $since);
        }
        $resumed = $this->settings->fresh('tickets_weekly_resumed');
        $clients = $this->db->query(
            "SELECT c.id, c.name, pl.external_id AS itflow_client_id,
                    (SELECT MAX(t.created_at) FROM itflow_tickets t WHERE t.client_id = c.id AND t.kind = 'weekly' AND t.state NOT IN ('pending', 'failed')) AS last_weekly,
                    (SELECT MAX(t.id) FROM itflow_tickets t WHERE t.client_id = c.id AND t.kind = 'weekly' AND t.state = 'failed' AND t.retry_at <= UTC_TIMESTAMP()) AS retry_row
             FROM clients c JOIN psa_client_links pl ON pl.client_id = c.id AND pl.provider = 'itflow'
             WHERE c.is_archived = 0 AND c.is_demo = 0 AND c.itflow_sync_off = 0
               AND EXISTS (SELECT 1 FROM findings f WHERE f.client_id = c.id AND f.status = 'open' AND f.severity = 'warn' AND f.first_run = 0)
               AND NOT EXISTS (SELECT 1 FROM itflow_tickets t WHERE t.client_id = c.id AND t.kind = 'weekly'
                               AND (t.state = 'pending' OR (t.state = 'failed' AND t.retry_at > UTC_TIMESTAMP())))
             ORDER BY c.id"
        )->fetchAll();
        foreach ($clients as $c) {
            if ($this->budget <= 0) {
                return;
            }
            $last = $c['last_weekly'];
            if ($last !== null && strtotime($last . ' UTC') > time() - self::WEEKLY_DAYS * 86400) {
                continue;
            }
            $cut = $last ?? $since;
            // 1.81: never before the weekly switch was turned back on. Both are 'Y-m-d H:i:s' UTC, so comparing the
            // strings orders them.
            if ($resumed > $cut) {
                $cut = $resumed;
            }
            // The new ones first, so the list (at most 100) always holds them.
            $stmt = $this->db->prepare("SELECT f.* FROM findings f LEFT JOIN itflow_tickets t ON t.kind IN ('finding', 'member') AND t.finding_id = f.id
                                        WHERE f.client_id = :c AND f.status = 'open' AND f.severity = 'warn' AND t.id IS NULL AND f.first_run = 0
                                        ORDER BY COALESCE(f.opened_at, f.first_seen) >= :cut DESC, f.finding_type, f.id LIMIT 100");
            $stmt->execute(['c' => $c['id'], 'cut' => $cut]);
            $warnings = $stmt->fetchAll();
            $new = array_filter($warnings, static fn (array $f): bool => (string) ($f['opened_at'] ?? $f['first_seen']) >= $cut);
            if ($new === []) {
                continue; // nothing new since the last weekly ticket (or since tickets were turned on)
            }
            $rowId = $c['retry_row'] !== null ? (int) $c['retry_row'] : $this->newRow((int) $c['id'], 'weekly', null, 'warn', false);
            $ticket = $this->openTicket($rowId, (string) $c['itflow_client_id'], '[Sentinel] ' . count($new) . ' new security warning(s) this week - ' . $c['name'],
                $this->weeklyHtml((string) $c['name'], $warnings, $cut), $this->fixedPriority() ?? 'Medium');
            if ($ticket === null) {
                continue;
            }
            $this->db->prepare('UPDATE itflow_tickets SET created_at = UTC_TIMESTAMP() WHERE id = :id')->execute(['id' => $rowId]);
            $this->audit->log('itflow.ticket_opened', null, 'itflow-tickets', 'client', (int) $c['id'], ['itflow_ticket_id' => $ticket['id'], 'kind' => 'weekly', 'warnings' => count($warnings)]);
            $this->n['weekly']++;
        }
    }

    /** The ticket text for one finding (HTML; every value escaped). @param array<string,mixed> $f */
    private function findingHtml(array $f): string
    {
        $kev = (int) ($f['in_kev'] ?? 0) === 1;
        $g = Guidance::for($f, ['in_kev' => $kev ? 1 : 0, 'kev_action' => $f['kev_action'] ?? null]);
        $link = $this->publicUrl !== '' ? rtrim($this->publicUrl, '/') . '/findings/' . (int) $f['id'] : '';
        $rows = [
            'Client' => $f['client_name'], 'Severity' => $kev ? 'Fail - known exploited (CISA KEV)' : ($f['severity'] === 'fail' ? 'Fail' : 'Warning'),
            // Breached addresses are masked in tickets as in alerts (1.49): a ticket system is read by more people.
            'Where' => $f['target'], 'Found' => ($f['finding_type'] ?? '') === 'breach' ? \Sentinel\Breach\BreachMonitor::maskAll((string) $f['detail']) : $f['detail'],
            'Evidence' => $f['evidence'], 'CVE' => $f['cve_id'],
            'First seen' => ($f['first_seen'] ?? '') !== '' ? $f['first_seen'] . ' UTC' : '', 'Fix by' => ($f['due_at'] ?? '') !== '' && $f['due_at'] !== null ? substr((string) $f['due_at'], 0, 10) : '',
        ];
        $html = '<p><strong>' . self::h($f['title']) . '</strong></p><table>';
        foreach ($rows as $label => $value) {
            if ((string) $value !== '') {
                $html .= '<tr><td><strong>' . self::h($label) . '</strong></td><td>' . self::h($value) . '</td></tr>';
            }
        }
        $html .= '</table>';
        $html .= '<p><strong>Why it matters</strong><br>' . self::h($g['meaning']) . '</p>';
        $html .= '<p><strong>How to fix it</strong><br>' . nl2br(self::h($g['fix'])) . '</p>';
        if ($kev && (string) ($f['kev_action'] ?? '') !== '') {
            $html .= '<p><strong>CISA required action</strong><br>' . self::h($f['kev_action']) . ((string) ($f['kev_due'] ?? '') !== '' ? ' (CISA due date ' . self::h($f['kev_due']) . ')' : '') . '</p>';
        }
        if ($link !== '') {
            $html .= '<p>Open in Sentinel: <a href="' . self::h($link) . '">' . self::h($link) . '</a></p>';
        }
        return $html . '<p><em>Opened by MSP Sentinel. Sentinel checks again when its next scan runs.</em></p>';
    }

    /**
     * The weekly Warnings ticket (HTML; every value escaped).
     *
     * @param list<array<string,mixed>> $warnings
     */
    private function weeklyHtml(string $client, array $warnings, string $cut): string
    {
        $base = $this->publicUrl !== '' ? rtrim($this->publicUrl, '/') : '';
        $html = '<p><strong>Open security warnings for ' . self::h($client) . '</strong> (' . count($warnings) . '). Warnings are less urgent than Fails; plan them in.</p><ul>';
        foreach ($warnings as $f) {
            $isNew = (string) ($f['opened_at'] ?? $f['first_seen']) >= $cut;
            $g = Guidance::for($f);
            $html .= '<li>' . ($isNew ? '<strong>NEW</strong> ' : '') . self::h($f['title']) . ' - ' . self::h($f['target'])
                . '<br><em>Fix:</em> ' . self::h(self::oneLine($g['fix'], 400))
                . ($base !== '' ? '<br><a href="' . self::h($base . '/findings/' . (int) $f['id']) . '">' . self::h($base . '/findings/' . (int) $f['id']) . '</a>' : '') . '</li>';
        }
        return $html . '</ul><p><em>Opened by MSP Sentinel: one ticket a week while there are new warnings.</em></p>';
    }

    /** HTML-escape a value from anywhere. */
    private static function h(mixed $v): string
    {
        return htmlspecialchars(is_scalar($v) ? (string) $v : '', ENT_QUOTES | ENT_HTML5 | ENT_SUBSTITUTE, 'UTF-8');
    }

    /** Text on one line (no control characters), shortened. */
    private static function oneLine(string $s, int $max): string
    {
        return mb_substr(trim((string) preg_replace('/[\p{Cc}\p{Cf}\s]+/u', ' ', $s)), 0, $max);
    }
}
