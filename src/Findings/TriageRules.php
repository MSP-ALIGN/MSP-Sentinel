<?php

declare(strict_types=1);

namespace Sentinel\Findings;

use PDO;
use Sentinel\Auth\ClientAccess;

/**
 * Triage rules (1.83): decide one issue once for many clients.
 *
 * A rule matches an issue as findings are grouped (FindingRepository::GROUP_KEY_SQL: the same finding type and the same
 * CVE, or, without a CVE, the same title), and also the same kind of check (the first part of the finding key, such as
 * "port", "vuln" or "email"), so a rule made on one CVE never reaches a different kind of finding that happens to name
 * that CVE. It holds the decision (accepted risk or false positive), a note, the grade it was made on, and the clients
 * it covers (chosen ones, or every client including future ones). It decides:
 * - the matching open findings when it is made (and when an expired rule is renewed), and
 * - matching findings that are new or come back later (FindingsEngine calls applyToNew() after each refresh), so they
 *   raise no alert or ticket; each such decision is published as a finding.triaged event,
 * until it expires (EXPIRY_MONTHS, renewable). When it expires, the risks it accepted reopen so someone looks at them
 * again (also ones resolved or of archived clients at that moment: they come back open); false positives stay as they
 * are (they are facts, not risks). Deleting a rule stops it deciding new findings; what it already decided stays
 * decided, like any decision (the delete prompt says so).
 *
 * Never decided by a rule:
 * - known-exploited findings (CISA KEV); one that becomes known-exploited after a rule decided it is reopened
 *   (reviewKnownExploited(), worker);
 * - findings of another grade than the rule's (a Warning that became a Fail needs a look);
 * - bundles of many vulnerabilities in one finding (missing updates on a Linux or Windows server, an installed program
 *   with several CVEs): their CVE is only the worst of many, and they change as updates come out (isBundle());
 * - a false positive the engine reopened because its evidence changed (that safety always wins);
 * - resolved findings and findings of archived clients.
 * Every decision goes through FindingRepository::triage(), so it is in the finding's history with the rule's number and
 * note; creating, renewing and deleting rules are audited by the controller.
 *
 * Untrusted input: the note (checked by the controller: 1-500 characters), the decision (whitelisted here again) and
 * client IDs (each checked against the caller's clients by the controller; only integers reach SQL). The matched type,
 * kind, CVE and title are copied from a finding the caller may see, never typed in.
 *
 * Security assumptions: rules and their clients are read with bound values only. A user limited to some clients only
 * ever sees, renews or deletes rules whose clients are all theirs (forClients(), canManage()); "every client" rules need
 * a user who sees every client. Counts shown to a user only include their clients (spread()).
 */
final class TriageRules
{
    /** How long a rule lasts before it must be renewed. */
    public const EXPIRY_MONTHS = 12;
    /** Rules expiring within this many days are flagged on the rules page. */
    public const EXPIRING_SOON_DAYS = 30;
    public const DECISIONS = ['accepted', 'false_positive'];

    /** Works on the given connection and the findings store (every decision goes through its triage()). */
    public function __construct(private readonly PDO $db, private readonly FindingRepository $findings)
    {
    }

    /** The kind of check a finding came from: the first part of its key ("port", "vuln", "email", ...). */
    public static function kind(array $finding): string
    {
        return substr((string) strtok((string) ($finding['finding_key'] ?? ''), ':'), 0, 20);
    }

    /**
     * Whether a finding bundles many vulnerabilities (missing updates on a signed-in Linux or Windows server, an
     * installed program with several CVEs): never decided by a rule.
     *
     * @param array<string,mixed> $finding
     */
    public static function isBundle(array $finding): bool
    {
        $kind = self::kind($finding);
        return $kind === 'devvuln' || (in_array($kind, ['linux', 'windows'], true) && ($finding['finding_type'] ?? '') === 'vuln');
    }

    /**
     * Make a rule from one finding's issue and decide the matching open findings of the covered clients now.
     *
     * @param array<string,mixed> $finding a finding the caller may see (FindingRepository::find())
     * @param list<int>|null $clientIds the covered clients (already checked against the caller's clients); null: every client
     * @return array{id:int, decided:int}
     */
    public function create(array $finding, string $decision, string $note, ?array $clientIds, int $userId): array
    {
        if (!in_array($decision, self::DECISIONS, true) || self::isBundle($finding)) {
            throw new \InvalidArgumentException('Invalid decision or finding.');
        }
        $cve = (string) ($finding['cve_id'] ?? '');
        $this->db->beginTransaction();
        try {
            $this->db->prepare('INSERT INTO triage_rules (finding_type, finding_kind, cve_id, title, severity, decision, note, all_clients, created_by, created_at, expires_at)
                                VALUES (:t, :k, :cve, :ti, :s, :d, :n, :all, :u, UTC_TIMESTAMP(), UTC_TIMESTAMP() + INTERVAL ' . self::EXPIRY_MONTHS . ' MONTH)')
                ->execute(['t' => (string) $finding['finding_type'], 'k' => self::kind($finding), 'cve' => $cve, 'ti' => $cve === '' ? mb_substr((string) $finding['title'], 0, 300) : '',
                    's' => (string) $finding['severity'] === 'fail' ? 'fail' : 'warn', 'd' => $decision, 'n' => $note, 'all' => $clientIds === null ? 1 : 0, 'u' => $userId]);
            $id = (int) $this->db->lastInsertId();
            $ins = $this->db->prepare('INSERT INTO triage_rule_clients (rule_id, client_id) VALUES (:r, :c)');
            foreach (array_unique(array_map('intval', $clientIds ?? [])) as $cid) {
                $ins->execute(['r' => $id, 'c' => $cid]);
            }
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        return ['id' => $id, 'decided' => $this->decideAllOpen($this->get($id) ?? [], $userId)];
    }

    /**
     * After a findings refresh: let active rules decide the client's findings that were just opened or reopened. A false
     * positive the engine reopened because its evidence changed is left open (that safety always wins). Returns the IDs
     * decided (the caller drops them from its alert lists).
     *
     * @param list<int> $findingIds new or reopened findings of this client
     * @param list<int> $evidenceChanged findings reopened because their evidence changed (never decided again here)
     * @return list<int>
     */
    public function applyToNew(int $clientId, array $findingIds, array $evidenceChanged = []): array
    {
        $findingIds = array_values(array_diff($findingIds, $evidenceChanged));
        if ($findingIds === []) {
            return [];
        }
        $rules = $this->activeFor($clientId);
        if ($rules === []) {
            return [];
        }
        $decided = [];
        foreach ($rules as $rule) {
            foreach ($this->matchingOpen($rule, $clientId, $findingIds) as $fid) {
                if (!in_array($fid, $decided, true) && $this->decide($fid, $rule, null)) {
                    $decided[] = $fid;
                }
            }
        }
        return $decided;
    }

    /**
     * Rules whose expiry has passed and wasn't handled yet: reopen the risks each accepted (false positives stay), once.
     * Accepted risks of the rule that are resolved right now lose the decision too (they come back open), and archived
     * clients are included. Worker; cheap when there is nothing to do.
     *
     * @return int findings reopened
     */
    public function expire(): int
    {
        $reopened = 0;
        $rules = $this->db->query('SELECT * FROM triage_rules WHERE expired_handled = 0 AND expires_at <= UTC_TIMESTAMP() ORDER BY id LIMIT 100')->fetchAll();
        foreach ($rules as $rule) {
            $rid = (int) $rule['id'];
            if ($rule['decision'] === 'accepted') {
                $stmt = $this->db->prepare("SELECT id, client_id FROM findings WHERE triage_rule_id = :r AND status = 'accepted'");
                $stmt->execute(['r' => $rid]);
                $clients = [];
                foreach ($stmt->fetchAll() as $f) {
                    if ($this->reopen((int) $f['id'], __('Triage rule #{id} expired, so this accepted risk needs a look again. The rule said: {note}', ['id' => $rid, 'note' => (string) $rule['note']]))) {
                        $reopened++;
                        $clients[(int) $f['client_id']] = true;
                    }
                }
                // Resolved right now: when it comes back it is open, not accepted again (the engine restores resolved_from).
                $this->db->prepare("UPDATE findings SET resolved_from = 'open', triage_rule_id = NULL WHERE triage_rule_id = :r AND status = 'resolved' AND resolved_from = 'accepted'")
                    ->execute(['r' => $rid]);
                foreach (array_keys($clients) as $cid) {
                    \Sentinel\Core\App::fixWorkflow()->recomputeDue($cid); // reopened risks are due again
                }
            }
            // Marked handled last: a failure half-way is simply picked up again next time (reopening is idempotent).
            $this->db->prepare('UPDATE triage_rules SET expired_handled = 1 WHERE id = :id')->execute(['id' => $rid]);
        }
        return $reopened;
    }

    /**
     * Findings a rule decided whose CVE has since become known-exploited: reopen them (rules never decide those). Worker.
     *
     * @return int findings reopened
     */
    public function reviewKnownExploited(): int
    {
        $rows = $this->db->query("SELECT f.id, f.client_id, f.triage_rule_id FROM findings f JOIN kev_catalog k ON k.cve_id = f.cve_id
                                  WHERE f.triage_rule_id IS NOT NULL AND f.status IN ('accepted', 'false_positive') LIMIT 500")->fetchAll();
        $n = 0;
        $clients = [];
        foreach ($rows as $f) {
            if ($this->reopen((int) $f['id'], __('Reopened: this vulnerability is now known to be exploited (CISA KEV), and triage rule #{id} never decides those.', ['id' => (int) $f['triage_rule_id']]))) {
                $n++;
                $clients[(int) $f['client_id']] = true;
            }
        }
        foreach (array_keys($clients) as $cid) {
            \Sentinel\Core\App::fixWorkflow()->recomputeDue($cid);
        }
        return $n;
    }

    /**
     * One rule with its client IDs ('clients': list<int>; empty with all_clients = 1), or null.
     *
     * @return array<string,mixed>|null
     */
    public function get(int $id): ?array
    {
        $stmt = $this->db->prepare('SELECT r.*, u.username AS created_by_name FROM triage_rules r LEFT JOIN users u ON u.id = r.created_by WHERE r.id = :id');
        $stmt->execute(['id' => $id]);
        $rule = $stmt->fetch();
        if ($rule === false) {
            return null;
        }
        $c = $this->db->prepare('SELECT client_id FROM triage_rule_clients WHERE rule_id = :id ORDER BY client_id');
        $c->execute(['id' => $id]);
        $rule['clients'] = array_map('intval', $c->fetchAll(PDO::FETCH_COLUMN));
        return $rule;
    }

    /**
     * The rules a user may see: every rule for users who see every client; otherwise only rules whose clients are all
     * theirs (never "every client" rules: they reach clients the user can't see), chosen in SQL so none is cut off by
     * the page limit. Newest first, with client names.
     *
     * @param list<int>|null $clientIds the user's clients (ClientAccess)
     * @return list<array<string,mixed>>
     */
    public function forClients(?array $clientIds): array
    {
        $where = '1 = 1';
        if ($clientIds !== null) {
            $in = $clientIds === [] ? '0' : implode(',', array_map('intval', $clientIds));
            $where = "r.all_clients = 0 AND EXISTS (SELECT 1 FROM triage_rule_clients x WHERE x.rule_id = r.id)
                      AND NOT EXISTS (SELECT 1 FROM triage_rule_clients x WHERE x.rule_id = r.id AND x.client_id NOT IN ({$in}))";
        }
        $rows = $this->db->query("SELECT r.*, u.username AS created_by_name,
                                         (SELECT COUNT(*) FROM findings f WHERE f.triage_rule_id = r.id AND f.status IN ('accepted', 'false_positive')) AS decided
                                  FROM triage_rules r LEFT JOIN users u ON u.id = r.created_by WHERE {$where} ORDER BY r.id DESC LIMIT 500")->fetchAll();
        if ($rows === []) {
            return [];
        }
        $ids = implode(',', array_map(static fn (array $r): int => (int) $r['id'], $rows));
        $names = $this->db->query("SELECT rc.rule_id, rc.client_id, c.name FROM triage_rule_clients rc JOIN clients c ON c.id = rc.client_id WHERE rc.rule_id IN ({$ids}) ORDER BY c.name")->fetchAll();
        $byRule = [];
        foreach ($names as $n) {
            $byRule[(int) $n['rule_id']][(int) $n['client_id']] = (string) $n['name'];
        }
        $out = [];
        foreach ($rows as $r) {
            $r['clients'] = $byRule[(int) $r['id']] ?? [];
            if ($this->canManage($r, $clientIds)) { // the same check as renew and delete, kept as a second guard
                $out[] = $r;
            }
        }
        return $out;
    }

    /**
     * Whether a user with these clients may see, renew or delete this rule: users who see every client may manage any;
     * others only rules covering their own clients alone.
     *
     * @param array<string,mixed> $rule with 'clients' (IDs as keys or values)
     * @param list<int>|null $clientIds
     */
    public function canManage(array $rule, ?array $clientIds): bool
    {
        if ($clientIds === null) {
            return true;
        }
        if ((int) $rule['all_clients'] === 1) {
            return false;
        }
        $ids = array_is_list($rule['clients']) ? $rule['clients'] : array_keys($rule['clients']);
        if ($ids === []) {
            return false; // every client it covered was deleted: only users who see all clients tidy it up
        }
        foreach ($ids as $cid) {
            if (!ClientAccess::allows($clientIds, (int) $cid)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Renew a rule for another EXPIRY_MONTHS from now. A rule that had already expired also decides the matching open
     * findings again (the ones its expiry reopened included).
     *
     * @return int findings decided again (0 for a rule that had not expired)
     */
    public function renew(int $id, int $userId): int
    {
        $rule = $this->get($id);
        if ($rule === null) {
            return 0;
        }
        $wasExpired = strtotime($rule['expires_at'] . ' UTC') <= time();
        $this->db->prepare('UPDATE triage_rules SET expires_at = UTC_TIMESTAMP() + INTERVAL ' . self::EXPIRY_MONTHS . ' MONTH, renewed_at = UTC_TIMESTAMP(), expired_handled = 0 WHERE id = :id')
            ->execute(['id' => $id]);
        return $wasExpired ? $this->decideAllOpen($rule, $userId) : 0;
    }

    /** Delete a rule. What it decided stays decided (the findings keep the rule number in their history). */
    public function delete(int $id): void
    {
        $this->db->prepare('UPDATE findings SET triage_rule_id = NULL WHERE triage_rule_id = :id')->execute(['id' => $id]);
        $this->db->prepare('DELETE FROM triage_rules WHERE id = :id')->execute(['id' => $id]);
    }

    /**
     * Where a finding's issue is open among the user's clients, as a rule made from it would match (for the finding page).
     *
     * @param array<string,mixed> $finding
     * @param list<int>|null $clientIds the user's clients
     * @return array{findings:int, clients:int}
     */
    public function spread(array $finding, ?array $clientIds): array
    {
        [$where, $params] = $this->matchWhere(['finding_type' => $finding['finding_type'], 'finding_kind' => self::kind($finding), 'cve_id' => (string) ($finding['cve_id'] ?? ''),
            'title' => (string) $finding['title'], 'severity' => $finding['severity'] === 'fail' ? 'fail' : 'warn', 'all_clients' => 1, 'id' => 0]);
        $stmt = $this->db->prepare('SELECT COUNT(*) AS n, COUNT(DISTINCT f.client_id) AS c FROM findings f JOIN clients c ON c.id = f.client_id WHERE '
            . $where . ClientAccess::sql('f.client_id', $clientIds));
        $stmt->execute($params);
        $r = $stmt->fetch() ?: ['n' => 0, 'c' => 0];
        return ['findings' => (int) $r['n'], 'clients' => (int) $r['c']];
    }

    /**
     * The open findings a rule would decide: same issue and kind, same grade, covered and not archived clients, not
     * known exploited, not a bundle. Optionally one client and only some findings.
     *
     * @param array<string,mixed> $rule
     * @param list<int>|null $onlyIds
     * @return list<int>
     */
    public function matchingOpen(array $rule, ?int $clientId, ?array $onlyIds = null): array
    {
        if ($rule === [] || ($onlyIds !== null && $onlyIds === [])) {
            return [];
        }
        [$where, $params] = $this->matchWhere($rule);
        if ($clientId !== null) {
            $where .= ' AND f.client_id = :client';
            $params['client'] = $clientId;
        }
        if ($onlyIds !== null) {
            $where .= ' AND f.id IN (' . implode(',', array_map('intval', $onlyIds)) . ')'; // integers from the engine
        }
        $stmt = $this->db->prepare('SELECT f.id FROM findings f JOIN clients c ON c.id = f.client_id WHERE ' . $where . ' ORDER BY f.id');
        $stmt->execute($params);
        return array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
    }

    /**
     * The WHERE (and bound values) matching a rule's open findings.
     *
     * @param array<string,mixed> $rule
     * @return array{0:string, 1:array<string,int|string>}
     */
    private function matchWhere(array $rule): array
    {
        $where = ["f.status = 'open'", 'c.is_archived = 0', 'f.finding_type = :t', 'f.severity = :s',
            // The same kind of check (the first part of the key), so a CVE rule never reaches another kind of finding.
            "SUBSTRING_INDEX(f.finding_key, ':', 1) = :k",
            // Never a bundle of many vulnerabilities (see isBundle()).
            "SUBSTRING_INDEX(f.finding_key, ':', 1) <> 'devvuln'",
            "NOT (SUBSTRING_INDEX(f.finding_key, ':', 1) IN ('linux', 'windows') AND f.finding_type = 'vuln')",
            // Never a known-exploited finding.
            "NOT (f.cve_id IS NOT NULL AND f.cve_id <> '' AND EXISTS (SELECT 1 FROM kev_catalog k WHERE k.cve_id = f.cve_id))"];
        $params = ['t' => (string) $rule['finding_type'], 's' => (string) $rule['severity'], 'k' => (string) $rule['finding_kind']];
        // The same issue as the findings list groups it: the CVE, or (without one) the title.
        if ((string) $rule['cve_id'] !== '') {
            $where[] = 'f.cve_id = :cve';
            $params['cve'] = (string) $rule['cve_id'];
        } else {
            $where[] = "(f.cve_id IS NULL OR f.cve_id = '') AND f.title = :ti";
            $params['ti'] = (string) $rule['title'];
        }
        if ((int) $rule['all_clients'] !== 1) {
            $where[] = 'EXISTS (SELECT 1 FROM triage_rule_clients rc WHERE rc.rule_id = :rid AND rc.client_id = f.client_id)';
            $params['rid'] = (int) $rule['id'];
        }
        return [implode(' AND ', $where), $params];
    }

    /**
     * Active (not expired) rules covering a client.
     *
     * @return list<array<string,mixed>>
     */
    private function activeFor(int $clientId): array
    {
        $stmt = $this->db->prepare('SELECT r.* FROM triage_rules r WHERE r.expires_at > UTC_TIMESTAMP()
                                    AND (r.all_clients = 1 OR EXISTS (SELECT 1 FROM triage_rule_clients rc WHERE rc.rule_id = r.id AND rc.client_id = :c))
                                    ORDER BY r.id');
        $stmt->execute(['c' => $clientId]);
        return $stmt->fetchAll();
    }

    /**
     * Decide every open finding a rule matches now.
     *
     * @param array<string,mixed> $rule
     */
    private function decideAllOpen(array $rule, ?int $userId): int
    {
        $n = 0;
        foreach ($this->matchingOpen($rule, null) as $fid) {
            $n += $this->decide($fid, $rule, $userId) ? 1 : 0;
        }
        return $n;
    }

    /**
     * Decide one finding by a rule (FindingRepository::triage, so it is in the history) and publish it as finding.triaged.
     * $userId: who made or renewed the rule when it acts now; null when the rule decides a new finding later.
     *
     * @param array<string,mixed> $rule
     */
    private function decide(int $findingId, array $rule, ?int $userId): bool
    {
        $note = __('Decided by triage rule #{id}: {note}', ['id' => (int) $rule['id'], 'note' => (string) $rule['note']]);
        $previous = $this->findings->triage($findingId, (string) $rule['decision'], mb_substr($note, 0, 2000), $userId, (int) $rule['id']);
        if ($previous === null) {
            return false;
        }
        $this->publish($findingId, $previous, (int) $rule['id']);
        return true;
    }

    /** Reopen a finding a rule decided (with a note in its history) and publish it. */
    private function reopen(int $findingId, string $note): bool
    {
        $previous = $this->findings->triage($findingId, 'open', mb_substr($note, 0, 2000), null);
        if ($previous === null) {
            return false;
        }
        $this->publish($findingId, $previous, null);
        return true;
    }

    /** The finding.triaged outbound event, as for a person's decision, with the rule that made it (null: reopened). */
    private function publish(int $findingId, string $previous, ?int $ruleId): void
    {
        try {
            $events = \Sentinel\Core\App::events();
            $events->publish('finding.triaged', ($events->finding($findingId) ?? []) + ['previous_status' => $previous, 'triage_rule_id' => $ruleId]);
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] triage rule event failed: ' . $ex->getMessage()); // an event never blocks a decision
        }
    }
}
