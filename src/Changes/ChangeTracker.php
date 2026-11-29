<?php

declare(strict_types=1);

namespace Sentinel\Changes;

use PDO;

/**
 * Configuration change tracking (1.70): compares what Sentinel sees now with what it saw last time, per client, kind and
 * subject, and records each difference in the change log (table changes). Risky changes alert.
 *
 * Kinds:
 * - ports: open TCP ports of one external address (subject: the IP), from the regular scans. A port missing from a
 *   scan only counts as closed when the scan of that address was complete; a partial scan only adds.
 * - email: SPF, DMARC (record and policy) and DKIM selectors of one domain (subject: the domain), from the email checks.
 *   A failed DNS lookup is never observed (the caller skips it).
 * - domain_admins: the members of Domain Admins at one site (subject: "site:<id>"), from the agent's directory checks,
 *   only when the agent read the whole list.
 *
 * Quiet baseline: the first time a kind is observed for a client starts its tracking (a '*' row in change_state); for
 * BASELINE_HOURS after that, anything seen for the first time is recorded silently as the starting state, so turning
 * the feature on (or the first scans of a new client) never floods the log or alerts. After that, a new subject (a new
 * address with open ports, a new domain) is a change like any other.
 *
 * Untrusted: every label comes from scans, DNS or the agent; labels are cut to 500 characters and escaped wherever shown.
 * Security assumptions: callers pass a client ID they already hold; observe() never throws on bad data (it is cleaned)
 * and callers wrap it so change tracking can never break a scan.
 */
final class ChangeTracker
{
    /** Hours after tracking starts during which first sightings are the baseline. */
    public const BASELINE_HOURS = 24;
    /** Kinds where a changed value (not only added or removed) is a change. */
    private const VALUE_KINDS = ['email'];

    public function __construct(private readonly PDO $db, private readonly ?\Sentinel\Alerts\AlertService $alerts = null)
    {
    }

    /**
     * Compare a new observation with the last one and record the differences.
     *
     * @param array<string,string> $items key => label (what is there now)
     * @param bool $complete false: the observation may be missing items (only additions count)
     * @return list<array<string,mixed>> the changes recorded
     */
    public function observe(int $clientId, string $kind, string $subject, array $items, bool $complete = true): array
    {
        $subject = mb_substr($subject, 0, 255);
        $clean = [];
        foreach ($items as $k => $v) {
            $clean[mb_substr((string) $k, 0, 255)] = mb_substr((string) $v, 0, 500);
        }
        ksort($clean, SORT_NATURAL);
        $prev = $this->state($clientId, $kind, $subject);
        $quiet = $prev === null && $this->inBaseline($clientId, $kind);
        $before = $prev ?? [];
        $changes = [];
        if (!$quiet) {
            foreach ($clean as $k => $label) {
                if (!array_key_exists($k, $before)) {
                    $changes[] = ['change_type' => 'added', 'item' => (string) $k, 'before_text' => '', 'after_text' => $label];
                } elseif (in_array($kind, self::VALUE_KINDS, true) && $before[$k] !== $label) {
                    $changes[] = ['change_type' => 'changed', 'item' => (string) $k, 'before_text' => $before[$k], 'after_text' => $label];
                }
            }
            if ($complete) {
                foreach ($before as $k => $label) {
                    if (!array_key_exists($k, $clean)) {
                        $changes[] = ['change_type' => 'removed', 'item' => (string) $k, 'before_text' => $label, 'after_text' => ''];
                    }
                }
            }
        }
        $new = $complete ? $clean : array_replace($before, $clean);
        if ($prev === null || $new !== $prev) {
            $this->db->prepare('INSERT INTO change_state (client_id, kind, subject, state, created_at, updated_at) VALUES (:c, :k, :s, :st, UTC_TIMESTAMP(), UTC_TIMESTAMP())
                                ON DUPLICATE KEY UPDATE state = VALUES(state), updated_at = UTC_TIMESTAMP()')
                ->execute(['c' => $clientId, 'k' => $kind, 's' => $subject, 'st' => json_encode($new, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)]);
        }
        if ($changes === []) {
            return [];
        }
        $ins = $this->db->prepare('INSERT INTO changes (client_id, kind, subject, change_type, item, before_text, after_text, risky, created_at)
                                   VALUES (:c, :k, :s, :t, :i, :b, :a, :r, UTC_TIMESTAMP())');
        foreach ($changes as &$ch) {
            $ch += ['client_id' => $clientId, 'kind' => $kind, 'subject' => $subject];
            $ch['risky'] = self::risky($kind, $ch);
            $ins->execute(['c' => $clientId, 'k' => $kind, 's' => $subject, 't' => $ch['change_type'], 'i' => $ch['item'],
                'b' => $ch['before_text'], 'a' => $ch['after_text'], 'r' => $ch['risky'] ? 1 : 0]);
        }
        unset($ch);
        $risky = array_values(array_filter($changes, static fn (array $c): bool => $c['risky']));
        if ($risky !== [] && $this->alerts !== null) {
            try {
                $this->alerts->changes($clientId, $risky);
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] change alert failed: ' . $ex->getMessage());
            }
        }
        return $changes;
    }

    /**
     * Whether a change is risky enough to alert:
     * - ports: a newly exposed port (closing one is good news);
     * - email: SPF or DMARC removed, a DMARC policy weakened, an SPF record that now allows every sender ("+all");
     * - domain_admins: someone added to Domain Admins.
     *
     * @param array<string,mixed> $c
     */
    public static function risky(string $kind, array $c): bool
    {
        $t = $c['change_type'];
        return match ($kind) {
            'ports', 'domain_admins' => $t === 'added',
            'email' => match ((string) $c['item']) {
                'SPF record' => $t === 'removed' || ($t !== 'removed' && preg_match('/(^|\s)\+?all(\s|$)/i', (string) $c['after_text']) === 1 && preg_match('/(^|\s)[-~?]all(\s|$)/i', (string) $c['after_text']) !== 1),
                'DMARC record' => $t === 'removed',
                'DMARC policy' => $t === 'removed' || ($t === 'changed' && self::policyRank((string) $c['after_text']) < self::policyRank((string) $c['before_text'])),
                default => false,
            },
            default => false,
        };
    }

    private static function policyRank(string $p): int
    {
        return ['reject' => 3, 'quarantine' => 2, 'none' => 1][strtolower($p)] ?? 0;
    }

    /** @return array<string,string>|null */
    private function state(int $clientId, string $kind, string $subject): ?array
    {
        $stmt = $this->db->prepare('SELECT state FROM change_state WHERE client_id = :c AND kind = :k AND subject = :s');
        $stmt->execute(['c' => $clientId, 'k' => $kind, 's' => $subject]);
        $raw = $stmt->fetchColumn();
        if ($raw === false) {
            return null;
        }
        $s = json_decode((string) $raw, true);
        return is_array($s) ? array_map('strval', $s) : [];
    }

    /** True while tracking of this kind is in its first BASELINE_HOURS for the client (started now if never). */
    private function inBaseline(int $clientId, string $kind): bool
    {
        $stmt = $this->db->prepare("SELECT created_at > UTC_TIMESTAMP() - INTERVAL " . self::BASELINE_HOURS . " HOUR FROM change_state WHERE client_id = :c AND kind = :k AND subject = '*'");
        $stmt->execute(['c' => $clientId, 'k' => $kind]);
        $v = $stmt->fetchColumn();
        if ($v === false) {
            $this->db->prepare("INSERT IGNORE INTO change_state (client_id, kind, subject, state, created_at, updated_at) VALUES (:c, :k, '*', '{}', UTC_TIMESTAMP(), UTC_TIMESTAMP())")
                ->execute(['c' => $clientId, 'k' => $kind]);
            return true;
        }
        return (int) $v === 1;
    }
}
