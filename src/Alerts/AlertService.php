<?php

declare(strict_types=1);

namespace Sentinel\Alerts;

use PDO;
use Sentinel\Api\EventPublisher;
use Sentinel\Core\Settings;

/**
 * Turns events into alerts: in-app notifications, emails and webhook posts.
 * Emails and webhooks are only QUEUED here (deliveries table). The worker
 * sends them (Outbox), so a slow mail server never delays a scan.
 *
 * What triggers what:
 * - a NEW or REAPPEARED Fail finding, or an open Warning that became a Fail
 *   (for example its CVE was added to the known-exploited list): immediate
 *   alert (in-app for everyone; email to users who chose "immediate" or
 *   "both", plus the team addresses; webhook). A finding that already
 *   alerted in the last 24 hours doesn't alert again when it flaps
 *   (resolves and comes back), so an unstable service can't flood anyone;
 * - after each scan or certificate job, if anything changed: one digest per
 *   client (new warnings, new fails, resolved findings): in-app; email to users
 *   who chose "digest" or "both", plus the team addresses; webhook;
 * - a failed scan job: in-app for admins and an email to the team addresses;
 * - a failed feed refresh: in-app for admins only, at most once a day per feed;
 * - fix workflow: a finding assigned to someone (in-app and email to that
 *   person, unless they assigned it to themselves or chose no emails); once a
 *   day, each assignee's overdue and due-within-2-days findings (one in-app
 *   note and one email), and a team summary of overdue findings per client,
 *   including unassigned ones (team addresses and webhook).
 * Feed refreshes (bin/feeds.php) send immediate alerts only, no digest: new
 * warnings and resolved items from them show in the next scan's client page
 * and the findings list.
 *
 * Each email is a separate delivery per recipient, so one bad address can't
 * block the others, and recipients never see each other's addresses.
 * Accepted and false-positive findings never trigger alerts.
 *
 * Security assumptions: notification and email text comes from finding
 * titles (scan data, untrusted). It is plain text and escaped by the views.
 * Webhook payloads carry only summaries and links. Recipients are validated.
 */
final class AlertService
{
    private const MAX_IMMEDIATE = 20;

    /**
     * Immediate Fail alerts this service sends at most in 10 minutes, across clients (1.49): a feeds run touching many
     * clients can't send hundreds. Counted per instance (a feeds run, a worker) in a 10-minute window, so a long-running
     * worker is never silenced for good.
     */
    private const MAX_IMMEDIATE_PER_RUN = 60;
    private const RUN_WINDOW = 600;

    private int $immediateSent = 0;
    private int $windowStart = 0;
    private bool $runLimitNoticed = false;

    /** @param string $publicUrl Base URL for links (config app.public_url), or '' for no links. */
    public function __construct(private readonly PDO $db, private readonly Settings $settings, private readonly string $publicUrl, private readonly ?EventPublisher $events = null)
    {
    }

    /**
     * React to a findings refresh for one client.
     *
     * @param array{opened_ids:list<int>, reopened_ids:list<int>, resolved_ids:list<int>, escalated_ids?:list<int>} $result From FindingsEngine::refreshClient.
     * @param bool $digest Also send the change digest (after scan and certificate jobs; not after feed refreshes).
     */
    public function findingsChanged(int $clientId, array $result, bool $digest): void
    {
        if ($this->isDemo($clientId)) {
            return; // demo clients never alert anyone
        }
        $this->events?->findingsChanged($clientId, $result); // outbound events (all changes, including warnings)
        $client = (string) $this->db->query('SELECT name FROM clients WHERE id = ' . (int) $clientId)->fetchColumn();
        $newIds = array_merge($result['opened_ids'], $result['reopened_ids']);
        $new = $this->findings($newIds);
        $escalated = array_values(array_filter($this->findings(array_diff($result['escalated_ids'] ?? [], $newIds)),
            static fn (array $f): bool => $f['severity'] === 'fail' && $f['status'] === 'open'));
        $fails = array_merge(array_values(array_filter($new, static fn (array $f): bool => $f['severity'] === 'fail' && $f['status'] === 'open')), $escalated);
        $warns = array_values(array_filter($new, static fn (array $f): bool => $f['severity'] === 'warn' && $f['status'] === 'open'));
        $resolved = $this->findings($result['resolved_ids']);
        // 1.85.4: from the first complete CVE lookup, only known-exploited ones alert (bin/feeds.php sends one summary).
        $exploited = array_fill_keys($this->exploitedIds(array_merge($newIds, $result['escalated_ids'] ?? [])), true);
        $quiet = static fn (array $f): bool => (int) ($f['first_run'] ?? 0) === 1 && !isset($exploited[(int) $f['id']]);
        $fails = array_values(array_filter($fails, static fn (array $f): bool => !$quiet($f)));
        $warns = array_values(array_filter($warns, static fn (array $f): bool => !$quiet($f)));

        // Immediate alerts for new Fail findings (summarised if there are very many), skipping
        // findings that already alerted in the last 24 hours (flapping), within a limit per run across clients.
        $fresh = array_values(array_filter($fails, fn (array $f): bool => !$this->alertedRecently((int) $f['id'])));
        if (time() - $this->windowStart > self::RUN_WINDOW) {
            $this->windowStart = time();
            $this->immediateSent = 0;
            $this->runLimitNoticed = false;
        }
        $immediate = array_slice($fresh, 0, max(0, min(self::MAX_IMMEDIATE, self::MAX_IMMEDIATE_PER_RUN - $this->immediateSent)));
        $this->immediateSent += count($immediate);
        if (count($immediate) < count($fresh) && $this->immediateSent >= self::MAX_IMMEDIATE_PER_RUN && !$this->runLimitNoticed) {
            $this->runLimitNoticed = true;
            $title = __('Many new Fail findings at once: individual alerts paused for this run');
            $body = __('More than {n} new Fail findings appeared in one run (for example after new vulnerability data). The rest are listed on the Findings page (and in each client\'s summary after a scan).', ['n' => self::MAX_IMMEDIATE_PER_RUN]);
            $this->notifyUsers('finding_fail', 'fail', $title, $body, '/findings?severity=fail', null);
            $this->queueEmail($this->teamAddresses(), '[Sentinel] ' . $title, $title . "\n\n" . $body . "\n\n" . $this->absolute('/findings?severity=fail'));
        }
        foreach ($immediate as $f) {
            $this->markAlerted((int) $f['id']);
            $title = __('Fail: {title}', ['title' => $f['title']]);
            $text = __('{client}: {target}', ['client' => $client, 'target' => $f['target']]) . ((int) $f['reappeared'] === 1 ? ' ' . __('(reappeared)') : '');
            $link = '/findings/' . (int) $f['id'];
            $this->notifyUsers('finding_fail', 'fail', $title, $text . "\n" . $f['detail'], $link, null, $clientId);
            $this->queueEmail($this->emailRecipients(['immediate', 'both'], $clientId), '[' . $client . '] ' . $title,
                $title . "\n\n" . $text . "\n\n" . $f['detail'] . "\n\n" . $this->absolute($link)
                . ($this->absolute($link) === '' ? '' : "\n" . __('Assign to me: {url}', ['url' => $this->absolute($link . '?act=assign')]) . "\n" . __('Accept the risk: {url}', ['url' => $this->absolute($link . '?act=accept')])));
            // 1.84: buttons open the finding with the action ready (the user confirms in Sentinel).
            $this->queueWebhook(['title' => $title, 'text' => $text, 'severity' => 'fail', 'client' => $client, 'items' => [], 'link' => $this->absolute($link),
                'actions' => [['title' => __('Assign to me'), 'url' => $this->absolute($link . '?act=assign')], ['title' => __('Accept the risk'), 'url' => $this->absolute($link . '?act=accept')]]]);
        }
        if (count($fresh) > count($immediate)) {
            $more = count($fresh) - count($immediate);
            $this->notifyUsers('finding_fail', 'fail', __('{n} more new Fail findings for {client}', ['n' => $more, 'client' => $client]), '', '/findings?client=' . $clientId, null, $clientId);
        }

        if (!$digest || ($fails === [] && $warns === [] && $resolved === [])) {
            return;
        }
        $title = __('{client}: {f} new Fail, {w} new Warning, {r} resolved', ['client' => $client, 'f' => count($fails), 'w' => count($warns), 'r' => count($resolved)]);
        $items = [];
        foreach ($fails as $f) {
            $items[] = __('FAIL: {t} ({target})', ['t' => $f['title'], 'target' => $f['target']]);
        }
        foreach ($warns as $f) {
            $items[] = __('WARNING: {t} ({target})', ['t' => $f['title'], 'target' => $f['target']]);
        }
        foreach ($resolved as $f) {
            $items[] = __('RESOLVED: {t} ({target})', ['t' => $f['title'], 'target' => $f['target']]);
        }
        $link = '/clients/' . $clientId . '/findings';
        $this->notifyUsers('digest', $fails !== [] ? 'fail' : ($warns !== [] ? 'warn' : 'info'), $title, implode("\n", array_slice($items, 0, 30)), $link, null, $clientId);
        $this->queueEmail($this->emailRecipients(['digest', 'both'], $clientId), '[' . $client . '] ' . __('Scan summary'),
            $title . "\n\n" . implode("\n", array_slice($items, 0, 200)) . "\n\n" . $this->absolute($link));
        $this->queueWebhook(['title' => $title, 'text' => __('Changes after the latest checks.'), 'severity' => $fails !== [] ? 'fail' : ($warns !== [] ? 'warn' : 'info'),
                             'client' => $client, 'items' => $items, 'link' => $this->absolute($link),
                             'actions' => [['title' => __('Fix first'), 'url' => $this->absolute('/findings?fix=first&client=' . $clientId)]]]);
    }

    /** A scan job failed: tell admins (in-app) and the team addresses. */
    public function scanFailed(int $clientId, int $jobId, string $message): void
    {
        if ($this->isDemo($clientId)) {
            return; // demo clients never alert anyone
        }
        // The same failure for the same client at most once a day (1.85.3): a broken server must not send one per attempt.
        $seen = $this->db->prepare("SELECT COUNT(*) FROM notifications WHERE kind = 'scan_failed' AND link = :l AND body = :b AND created_at > UTC_TIMESTAMP() - INTERVAL 20 HOUR");
        $seen->execute(['l' => '/clients/' . $clientId . '/scans', 'b' => mb_substr($message, 0, 2000)]);
        if ((int) $seen->fetchColumn() > 0) {
            return;
        }
        $client = (string) $this->db->query('SELECT name FROM clients WHERE id = ' . (int) $clientId)->fetchColumn();
        $title = __('Scan #{id} for {client} failed', ['id' => $jobId, 'client' => $client]);
        $this->notifyUsers('scan_failed', 'warn', $title, $message, '/clients/' . $clientId . '/scans', 'system.manage', $clientId);
        $this->queueEmail($this->teamAddresses(), '[Sentinel] ' . $title, $title . "\n\n" . $message . "\n\n" . $this->absolute('/clients/' . $clientId . '/scans'));
    }

    /** Backups failed or are stale (1.37): admins in-app and the team by email, at most once a day. */
    public function backupProblem(string $message): void
    {
        $title = __('Sentinel backups need attention');
        if ((int) $this->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'backup' AND created_at > UTC_TIMESTAMP() - INTERVAL 20 HOUR")->fetchColumn() > 0) {
            return;
        }
        $this->notifyUsers('backup', 'warn', $title, $message, '/admin/system#backups', 'system.manage');
        $this->queueEmail($this->teamAddresses(), '[Sentinel] ' . $title, $title . "\n\n" . $message . "\n\n" . $this->absolute('/admin/system#backups'));
    }

    /**
     * The Sign in with Microsoft client secret runs out soon (1.46; made by Connect to Microsoft 365 since 1.63): tell the users who manage
     * integrations, in-app and by email, once at 30 days, again at 7 days and once when it has expired.
     */
    public function ssoSecretExpiring(Settings $settings): void
    {
        $days = \Sentinel\Auth\SsoSetup::secretDaysLeft();
        if ($days === null || $days > 30 || $settings->getSecret('sso_entra_secret') === '') {
            return;
        }
        $stage = $settings->get('sso_entra_secret_expires') . '|' . ($days < 0 ? 'expired' : ($days <= 7 ? '7' : '30'));
        if ($settings->get('sso_secret_warned') === $stage) {
            return;
        }
        $settings->set('sso_secret_warned', $stage);
        $date = substr($settings->get('sso_entra_secret_expires'), 0, 10);
        $title = $days < 0 ? __('Sign in with Microsoft stopped working: its client secret expired') : __('Sign in with Microsoft: the client secret expires on {date}', ['date' => $date]);
        $body = __('Renew it under Administration → Integrations → Sign in with Microsoft: click "Connect to Microsoft 365" and sign in again. It adds a new secret and removes the old one. Password sign-in keeps working meanwhile.');
        $this->notifyUsers('sso_secret', 'warn', $title, $body, '/admin/integrations/sso', 'integrations.manage');
        $this->queueEmail($this->teamAddresses(), '[Sentinel] ' . $title, $title . "\n\n" . $body . "\n\n" . $this->absolute('/admin/integrations/sso'));
    }

    /** A threat feed refresh failed: tell admins in-app (at most once a day per feed). */
    public function feedFailed(string $feed, string $message): void
    {
        $title = match ($feed) {
            'oui' => __('The network-card maker list (IEEE) could not be refreshed'),
            'eol' => __('The firmware end-of-life feed could not be refreshed'),
            'osv' => __('The Linux distribution security data could not be refreshed'),
            'job' => __('The vulnerability data job is not running'),
            'msrc' => __('Microsoft\'s security update data could not be refreshed'),
            default => __('The {feed} vulnerability feed could not be refreshed', ['feed' => strtoupper($feed)]),
        };
        $stmt = $this->db->prepare("SELECT COUNT(*) FROM notifications WHERE kind = 'feed_failed' AND title = :t AND created_at > UTC_TIMESTAMP() - INTERVAL 20 HOUR");
        $stmt->execute(['t' => $title]);
        if ((int) $stmt->fetchColumn() > 0) {
            return;
        }
        $this->notifyUsers('feed_failed', 'warn', $title, $message, '/admin/settings#feeds', 'settings.manage');
    }

    /**
     * A finding was assigned: tell the assignee (in-app; email unless they chose no emails).
     * Nothing when people assign findings to themselves.
     */
    public function findingAssigned(int $findingId, int $assigneeId, int $byUserId, int $alsoAssigned = 0): void
    {
        if ($assigneeId === $byUserId || $this->isDemo((int) $this->db->query('SELECT client_id FROM findings WHERE id = ' . $findingId)->fetchColumn())) {
            return;
        }
        $stmt = $this->db->prepare('SELECT f.id, f.title, f.target, f.severity, f.due_at, c.name AS client_name, u.email, u.alert_email, u.is_active, b.username AS by_name
                                    FROM findings f JOIN clients c ON c.id = f.client_id JOIN users u ON u.id = :u LEFT JOIN users b ON b.id = :b WHERE f.id = :f');
        $stmt->execute(['u' => $assigneeId, 'b' => $byUserId, 'f' => $findingId]);
        $f = $stmt->fetch();
        if ($f === false || (int) $f['is_active'] !== 1) {
            return;
        }
        $title = __('Assigned to you: {title}', ['title' => $f['title']]) . ($alsoAssigned > 0 ? ' ' . __('(and {n} more)', ['n' => $alsoAssigned]) : '');
        $text = __('{client}: {target}', ['client' => $f['client_name'], 'target' => $f['target']]) . "\n"
            . __('Assigned by {user}. Due {date} UTC.', ['user' => $f['by_name'] ?? '?', 'date' => $f['due_at'] !== null ? substr((string) $f['due_at'], 0, 10) : '-']);
        $link = $alsoAssigned > 0 ? '/findings?view=flat&assignee=' . $assigneeId : '/findings/' . (int) $f['id'];
        $this->notifyUser($assigneeId, 'assigned', (string) $f['severity'], $title, $text, $link);
        if ((string) $f['alert_email'] !== 'none') {
            $this->queueEmail([(string) $f['email']], '[' . $f['client_name'] . '] ' . $title, $title . "\n\n" . $text . "\n\n" . $this->absolute($link));
        }
    }

    /**
     * Daily fix reminders: each active assignee gets one note and one email listing their overdue findings and
     * the ones due within 2 days; the team gets a summary of overdue findings per client (assigned or not).
     *
     * @param list<array<string,mixed>> $items From FixWorkflow::dueItems() (open findings of active clients).
     * @return array{assignees:int, team:bool}
     */
    public function fixReminders(array $items): array
    {
        $byUser = [];
        $overdueByClient = [];
        // Who may own findings (1.40: by permission, as the assignment list): others get no reminder. An owner who no
        // longer sees the finding's client (1.41) doesn't either.
        $owners = array_flip(array_column((new \Sentinel\Auth\RoleRepository($this->db))->usersWith('findings.triage'), 'id'));
        $sees = [];
        $isOwner = function (array $f) use ($owners, &$sees): bool {
            if ($f['assigned_to'] === null || !isset($owners[(int) $f['assigned_to']])) {
                return false;
            }
            $cid = (int) $f['client_id'];
            $sees[$cid] ??= array_flip($this->usersSeeing($cid));
            return isset($sees[$cid][(int) $f['assigned_to']]);
        };
        foreach ($items as $f) {
            $overdue = (int) $f['overdue'] === 1;
            if ($overdue) {
                $c = (string) $f['client_name'];
                $overdueByClient[$c] ??= ['total' => 0, 'unassigned' => 0];
                $overdueByClient[$c]['total']++;
                // An owner who left (inactive) or can't own findings any more (their role changed) gets no reminder: count it as unassigned.
                if (!$isOwner($f)) {
                    $overdueByClient[$c]['unassigned']++;
                }
            }
            if ($isOwner($f)) {
                $byUser[(int) $f['assigned_to']]['user'] = $f;
                $byUser[(int) $f['assigned_to']][$overdue ? 'overdue' : 'soon'][] = $f;
            }
        }
        foreach ($byUser as $uid => $data) {
            $overdue = $data['overdue'] ?? [];
            $soon = $data['soon'] ?? [];
            $title = __('Your findings: {o} overdue, {s} due within {d} days', ['o' => count($overdue), 's' => count($soon), 'd' => \Sentinel\Findings\FixWorkflow::DUE_SOON_DAYS]);
            $lines = [];
            foreach ($overdue as $f) {
                $lines[] = __('OVERDUE since {date}: [{client}] {title} ({target})', ['date' => substr((string) $f['due_at'], 0, 10), 'client' => $f['client_name'], 'title' => $f['title'], 'target' => $f['target']]);
            }
            foreach ($soon as $f) {
                $lines[] = __('Due {date}: [{client}] {title} ({target})', ['date' => substr((string) $f['due_at'], 0, 10), 'client' => $f['client_name'], 'title' => $f['title'], 'target' => $f['target']]);
            }
            $this->notifyUser($uid, 'due', $overdue !== [] ? 'fail' : 'warn', $title, implode("\n", array_slice($lines, 0, 30)), '/findings?assignee=me&due=' . ($overdue !== [] ? 'overdue' : 'soon'));
            $u = $data['user'];
            if ((string) $u['alert_email'] !== 'none') {
                $this->queueEmail([(string) $u['email']], '[Sentinel] ' . $title, $title . "\n\n" . implode("\n", array_slice($lines, 0, 200)) . "\n\n" . $this->absolute('/findings?assignee=me'));
            }
        }
        $team = false;
        if ($overdueByClient !== []) {
            ksort($overdueByClient);
            $total = array_sum(array_column($overdueByClient, 'total'));
            $title = __('{n} overdue finding(s) across {c} client(s)', ['n' => $total, 'c' => count($overdueByClient)]);
            $lines = [];
            foreach ($overdueByClient as $client => $n) {
                $lines[] = __('{client}: {total} overdue ({unassigned} without an active owner)', ['client' => $client, 'total' => $n['total'], 'unassigned' => $n['unassigned']]);
            }
            $this->queueEmail($this->teamAddresses(), '[Sentinel] ' . $title, $title . "\n\n" . implode("\n", $lines) . "\n\n" . $this->absolute('/findings?due=overdue'));
            $this->queueWebhook(['title' => $title, 'text' => __('Findings past their due date.'), 'severity' => 'warn', 'client' => '', 'items' => $lines, 'link' => $this->absolute('/findings?due=overdue')]);
            $team = true;
        }
        return ['assignees' => count($byUser), 'team' => $team];
    }

    /**
     * New devices found by an on-premises agent (not known to an inventory source): in-app for everyone, email to
     * users who chose immediate alerts plus the team addresses, and the webhook. One summary per scan.
     *
     * @param list<array{ip:string, hostname:string, mac:string}> $devices
     */
    public function newDevices(int $clientId, string $site, array $devices): void
    {
        if ($this->isDemo($clientId)) {
            return; // demo clients never alert anyone
        }
        $client = (string) $this->db->query('SELECT name FROM clients WHERE id = ' . (int) $clientId)->fetchColumn();
        $title = __('{n} new device(s) on the {site} network of {client}', ['n' => count($devices), 'site' => $site, 'client' => $client]);
        $items = array_map(static fn (array $d): string => trim($d['ip'] . ' ' . ($d['hostname'] !== '' ? '(' . $d['hostname'] . ')' : '') . ($d['mac'] !== '' ? ' ' . $d['mac'] : '')), array_slice($devices, 0, 50));
        $link = '/clients/' . $clientId . '/devices';
        $this->notifyUsers('new_device', 'warn', $title, implode("\n", array_slice($items, 0, 20)), $link, null, $clientId);
        $this->queueEmail($this->emailRecipients(['immediate', 'both'], $clientId), '[' . $client . '] ' . $title,
            $title . "\n\n" . implode("\n", $items) . "\n\n" . __('If you don\'t recognize a device, find out what it is and who connected it.') . "\n\n" . $this->absolute($link));
        $this->queueWebhook(['title' => $title, 'text' => __('Devices not seen on this network before.'), 'severity' => 'warn', 'client' => $client, 'items' => $items, 'link' => $this->absolute($link)]);
    }

    /**
     * Risky configuration changes of one client (1.70): a new exposed port, a weakened email record, a new Domain Admin.
     * One in-app notification for the users who see the client, an email (immediate or both) and the webhook.
     * Demo clients never alert. Untrusted: the change texts (from scans, DNS and the agent) are plain text here.
     *
     * @param list<array<string,mixed>> $changes ChangeTracker rows (risky ones)
     */
    public function changes(int $clientId, array $changes): void
    {
        if ($changes === [] || $this->isDemo($clientId)) {
            return;
        }
        $client = (string) $this->db->query('SELECT name FROM clients WHERE id = ' . (int) $clientId)->fetchColumn();
        $title = __('{n} risky change(s) at {client}', ['n' => count($changes), 'client' => $client]);
        $items = array_map(static fn (array $c): string => \Sentinel\Changes\ChangeRepository::describe($c), array_slice($changes, 0, 50));
        $link = '/clients/' . $clientId . '/changes';
        $this->notifyUsers('change', 'warn', $title, implode("\n", array_slice($items, 0, 20)), $link, null, $clientId);
        $this->queueEmail($this->emailRecipients(['immediate', 'both'], $clientId), '[' . $client . '] ' . $title,
            $title . "\n\n" . implode("\n", $items) . "\n\n" . __('If a change wasn\'t expected, find out who made it. If it was, mark it expected in Sentinel.') . "\n\n" . $this->absolute($link));
        $this->queueWebhook(['title' => $title, 'text' => __('Changes Sentinel noticed since its last look.'), 'severity' => 'warn', 'client' => $client, 'items' => $items, 'link' => $this->absolute($link)]);
    }

    /**
     * 1.84: a client's authorization to scan ends soon. An in-app notification and an email (unless they chose no
     * emails) for the users who can manage authorizations and see this client. Never for demo clients.
     */
    public function authorisationEnding(int $clientId, string $title, string $body, string $link): void
    {
        if ($this->isDemo($clientId)) {
            return;
        }
        $this->notifyUsers('authorisation_ending', 'warn', $title, $body, $link, 'authorisations.manage', $clientId);
        $ids = array_map(static fn (array $u): int => (int) $u['id'], (new \Sentinel\Auth\RoleRepository($this->db))->usersWith('authorisations.manage', $clientId));
        if ($ids !== []) {
            $emails = $this->db->query("SELECT email FROM users WHERE is_active = 1 AND email <> '' AND alert_email <> 'none' AND id IN (" . implode(',', $ids) . ')')->fetchAll(PDO::FETCH_COLUMN);
            $this->queueEmail(array_map('strval', $emails), '[Sentinel] ' . $title, $title . "\n\n" . $body . "\n\n" . $this->absolute($link));
        }
    }

    /**
     * An in-app notification for every active user whose role holds $permission, whatever clients they see (1.47.1:
     * a rule that changes what each of them may do, so nobody is left out).
     */
    public function notifyAllWith(string $permission, string $kind, string $severity, string $title, string $body, string $link): void
    {
        foreach ((new \Sentinel\Auth\RoleRepository($this->db))->usersWith($permission) as $u) {
            $this->notifyUser((int) $u['id'], $kind, $severity, $title, $body, $link);
        }
    }

    /** One in-app notification for one user. */
    private function notifyUser(int $userId, string $kind, string $severity, string $title, string $body, string $link): void
    {
        $this->db->prepare('INSERT INTO notifications (user_id, kind, severity, title, body, link, created_at) VALUES (:u, :k, :s, :t, :b, :l, UTC_TIMESTAMP())')
            ->execute(['u' => $userId, 'k' => $kind, 's' => in_array($severity, ['fail', 'warn', 'info'], true) ? $severity : 'info',
                       't' => mb_substr($title, 0, 300), 'b' => mb_substr($body, 0, 2000), 'l' => mb_substr($link, 0, 300)]);
    }

    /**
     * Create an in-app notification for every active user, or only those whose role holds $permission (1.40; before,
     * 'admin' meant admins only), and (about a client) only those who see that client (1.41).
     *
     * @param string|null $permission a Sentinel\Auth\Permissions name, or null for everyone
     * @param int|null    $clientId   the client it is about, or null for a system-wide notice
     */
    public function notifyUsers(string $kind, string $severity, string $title, string $body, string $link, ?string $permission, ?int $clientId = null): void
    {
        $users = $permission === null ? array_map('intval', $this->db->query('SELECT id FROM users WHERE is_active = 1')->fetchAll(PDO::FETCH_COLUMN))
            : array_column((new \Sentinel\Auth\RoleRepository($this->db))->usersWith($permission), 'id');
        if ($clientId !== null) {
            $seeing = array_flip($this->usersSeeing($clientId));
            $users = array_values(array_filter($users, static fn (int $u): bool => isset($seeing[$u])));
        } elseif ($permission !== null) {
            // An org-wide notice (backups, feeds) only for users who see every client: its page is org-wide (1.42.2).
            $all = array_flip(array_map('intval', $this->db->query('SELECT id FROM users WHERE all_clients = 1')->fetchAll(PDO::FETCH_COLUMN)));
            $users = array_values(array_filter($users, static fn (int $u): bool => isset($all[$u])));
        }
        $stmt = $this->db->prepare('INSERT INTO notifications (user_id, kind, severity, title, body, link, created_at) VALUES (:u, :k, :s, :t, :b, :l, UTC_TIMESTAMP())');
        foreach ($users as $uid) {
            $stmt->execute(['u' => $uid, 'k' => $kind, 's' => $severity, 't' => mb_substr($title, 0, 300), 'b' => mb_substr($body, 0, 2000), 'l' => mb_substr($link, 0, 300)]);
        }
    }

    /**
     * Queue the email once per recipient (nothing if email is off or there is no recipient).
     *
     * @param list<string> $recipients
     * @param string $reportIds Comma-separated report IDs to attach (monthly reports).
     */
    public function queueEmail(array $recipients, string $subject, string $body, string $reportIds = ''): void
    {
        $recipients = array_values(array_unique(array_filter($recipients, [SmtpMailer::class, 'validAddress'])));
        if ($recipients === [] || $this->settings->get('email_enabled') !== '1') {
            return;
        }
        $body .= "\n\n-- \n" . __('Sent by MSP Sentinel. Choose which emails you get on your profile page.');
        foreach ($recipients as $to) {
            $this->queue('email', $to, $subject, $body, $reportIds);
        }
    }

    /**
     * Queue a webhook post (nothing if the webhook is off).
     *
     * @param array{title:string,text:string,severity:string,client:string,items:list<string>,link:string,actions?:list<array{title:string,url:string}>} $alert
     */
    public function queueWebhook(array $alert): void
    {
        if ($this->settings->get('webhook_enabled') !== '1') {
            return;
        }
        $format = in_array($this->settings->get('webhook_format'), WebhookSender::FORMATS, true) ? $this->settings->get('webhook_format') : 'json';
        $this->queue('webhook', $format, mb_substr($alert['title'], 0, 300),
            json_encode(WebhookSender::format($format, $alert), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE));
    }

    /**
     * Email addresses of active users whose preference is one of $prefs, plus the team addresses.
     *
     * @param list<string> $prefs
     * @return list<string>
     */
    private function emailRecipients(array $prefs, ?int $clientId = null): array
    {
        $in = implode(',', array_map(fn (string $p): string => $this->db->quote($p), $prefs));
        $rows = $this->db->query("SELECT id, email FROM users WHERE is_active = 1 AND email <> '' AND alert_email IN ({$in})")->fetchAll();
        // About a client: only users who see it (1.41). The team addresses are the MSP's own and always get it.
        $seeing = $clientId === null ? null : array_flip($this->usersSeeing($clientId));
        $users = array_values(array_map(static fn (array $r): string => (string) $r['email'],
            array_filter($rows, static fn (array $r): bool => $seeing === null || isset($seeing[(int) $r['id']]))));
        return array_merge($users, $this->teamAddresses());
    }

    /**
     * IDs of the users (active or not) who see a client: every client, or a list that includes it (1.41).
     *
     * @return list<int>
     */
    private function usersSeeing(int $clientId): array
    {
        $stmt = $this->db->prepare('SELECT u.id FROM users u WHERE u.all_clients = 1 OR EXISTS (SELECT 1 FROM user_clients uc WHERE uc.user_id = u.id AND uc.client_id = :c)');
        $stmt->execute(['c' => $clientId]);
        return array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
    }

    /** @return list<string> Valid team addresses from settings. */
    private function teamAddresses(): array
    {
        return array_values(array_filter(array_map('trim', explode(',', $this->settings->get('team_addresses'))), [SmtpMailer::class, 'validAddress']));
    }

    /**
     * Which of these findings are about a known-exploited CVE (and not unverified).
     *
     * @param array<int> $ids
     * @return list<int>
     */
    private function exploitedIds(array $ids): array
    {
        $ids = array_values(array_unique(array_map('intval', $ids)));
        return $ids === [] ? [] : array_map('intval', $this->db->query('SELECT f.id FROM findings f JOIN kev_catalog k ON k.cve_id = f.cve_id WHERE '
            . \Sentinel\Findings\Confidence::kevSql() . ' AND f.id IN (' . implode(',', $ids) . ')')->fetchAll(PDO::FETCH_COLUMN));
    }

    /**
     * The first complete CVE lookup is done (1.85.4): one message to the team instead of one per finding.
     *
     * @param array{findings:int, exploited:int} $n
     */
    public function cveFirstRunDone(array $n): void
    {
        if ($n['findings'] === 0) {
            return;
        }
        $title = __('The first complete CVE lookup found {n} finding(s)', ['n' => $n['findings']]);
        $body = __('Earlier versions of Sentinel missed most CVEs that give their affected versions as a range. These findings are real, but most are not new. {k} of them are known to be exploited: those alerted and opened tickets as usual. The others have no ticket: start with "Fix first" on the Findings page.', ['k' => $n['exploited']]);
        $this->notifyUsers('finding_fail', 'warn', $title, $body, '/findings?fix=first', null);
        $this->queueEmail($this->teamAddresses(), '[Sentinel] ' . $title, $title . "\n\n" . $body . "\n\n" . $this->absolute('/findings?fix=first'));
    }

    /**
     * Findings by ID.
     *
     * @param list<int> $ids
     * @return list<array<string,mixed>>
     */
    private function findings(array $ids): array
    {
        $ids = array_values(array_unique(array_map('intval', $ids)));
        if ($ids === []) {
            return [];
        }
        $stmt = $this->db->prepare('SELECT * FROM findings WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ') ORDER BY severity = \'fail\' DESC, id');
        $stmt->execute($ids);
        // Alerts (in-app, email, chat) never carry a breached address in full (1.42.2): only the finding page does,
        // for those allowed to see it.
        return array_map(static fn (array $f): array => $f['finding_type'] === 'breach'
            ? array_merge($f, ['detail' => \Sentinel\Breach\BreachMonitor::maskAll((string) $f['detail'])]) : $f, $stmt->fetchAll());
    }

    /** True if this finding sent an immediate alert in the last 24 hours. */
    private function alertedRecently(int $findingId): bool
    {
        $stmt = $this->db->prepare("SELECT COUNT(*) FROM finding_events WHERE finding_id = :id AND event = 'alerted' AND created_at > UTC_TIMESTAMP() - INTERVAL 24 HOUR");
        $stmt->execute(['id' => $findingId]);
        return (int) $stmt->fetchColumn() > 0;
    }

    /** Record in the finding's history that an immediate alert went out. */
    private function markAlerted(int $findingId): void
    {
        $this->db->prepare("INSERT INTO finding_events (finding_id, event, user_id, note, created_at) VALUES (:id, 'alerted', NULL, :n, UTC_TIMESTAMP())")
            ->execute(['id' => $findingId, 'n' => __('Immediate alert sent.')]);
    }

    /** Absolute link for emails and webhooks ('' when no public URL is configured). */
    private function absolute(string $path): string
    {
        return $this->publicUrl === '' ? '' : rtrim($this->publicUrl, '/') . $path;
    }

    /** Insert a pending delivery. */
    private function queue(string $channel, string $recipient, string $subject, string $body, string $reportIds = ''): void
    {
        $reportIds = implode(',', array_filter(array_map('intval', explode(',', $reportIds))));
        $this->db->prepare("INSERT INTO deliveries (channel, recipient, subject, body, status, next_attempt_at, created_at, report_ids) VALUES (:c, :r, :s, :b, 'pending', UTC_TIMESTAMP(), UTC_TIMESTAMP(), :ri)")
            ->execute(['c' => $channel, 'r' => $recipient, 's' => mb_substr($subject, 0, 300), 'b' => $body, 'ri' => $reportIds]);
    }

    /** Whether a client is a demo client (made-up data: no notifications, emails, webhooks or events). */
    private function isDemo(int $clientId): bool
    {
        $stmt = $this->db->prepare('SELECT is_demo FROM clients WHERE id = :c');
        $stmt->execute(['c' => $clientId]);
        return (int) $stmt->fetchColumn() === 1;
    }
}
