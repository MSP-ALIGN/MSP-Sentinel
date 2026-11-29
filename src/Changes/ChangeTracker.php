<?php

declare(strict_types=1);

namespace Sentinel\Changes;

use PDO;

/**
 * Configuration change tracking (1.70): compares what Sentinel sees now with what it saw last time, per client, kind and
 * subject, and records each difference in the change log (table changes). Risky changes alert, once per client per
 * scan (the caller gathers them and calls alert()).
 *
 * Kinds:
 * - ports: open TCP ports of one external address (subject: the IP), as stored after a scan (ScanRepository only
 *   closes a port a complete scan proved closed). A port only counts as "opened" if it was among the ports covered by
 *   an earlier complete scan of that address ($covered), so growing the port profile never reports long-open ports.
 * - email: SPF, DMARC (record and policy) and DKIM selectors of one domain (subject: the domain). The caller skips
 *   failed lookups, domains without mail, and observes only additions when the values aren't firm (see ScanWorker).
 * - domain_admins: the members of Domain Admins of one Active Directory domain (subject: "ad:<domain>", so several
 *   sites reading the same domain share one history), only when the agent read the whole list.
 *
 * Quiet first sighting: the first time a subject is observed (a new address, domain or directory) its state is recorded
 * as the starting point, with no change and no alert; only later differences are changes. So turning the feature on,
 * new scope, a moved address or a new site never floods the log.
 *
 * Untrusted: every key and label comes from scans, DNS or the agent; they are scrubbed to valid UTF-8, cut short and
 * escaped wherever shown. Security assumptions: callers pass a client ID they already hold; callers wrap observe() so
 * change tracking can never break a scan. The state row is locked while it is compared and written, so two jobs
 * observing the same subject at once can't both record the same change.
 */
final class ChangeTracker
{
    /** Kinds where a changed value (not only added or removed) is a change. */
    private const VALUE_KINDS = ['email'];
    /** A risky change already alerted for the same item within this many hours is recorded but not alerted again. */
    public const REALERT_HOURS = 24;

    public function __construct(private readonly PDO $db, private readonly ?\Sentinel\Alerts\AlertService $alerts = null)
    {
    }

    /**
     * Compare a new observation with the last one and record the differences.
     *
     * @param array<string,string> $items key => label (what is there now)
     * @param bool $complete false: the observation may be missing items (only additions count)
     * @param list<string>|null $covered keys this observation could have seen (ports scanned completely); null: any key
     * @return list<array<string,mixed>> the changes recorded, each with 'risky' and 'alert' (risky and not alerted lately)
     */
    public function observe(int $clientId, string $kind, string $subject, array $items, bool $complete = true, ?array $covered = null): array
    {
        $subject = self::text($subject, 255);
        $clean = [];
        foreach ($items as $k => $v) {
            $clean[self::text((string) $k, 255)] = self::text((string) $v, 500);
        }
        ksort($clean, SORT_STRING);
        $coveredNow = $covered === null ? null : array_map(static fn ($k): string => self::text((string) $k, 255), $covered);
        $this->db->beginTransaction();
        try {
            $stmt = $this->db->prepare('SELECT state, watched FROM change_state WHERE client_id = :c AND kind = :k AND subject = :s FOR UPDATE');
            $stmt->execute(['c' => $clientId, 'k' => $kind, 's' => $subject]);
            $row = $stmt->fetch();
            $prev = $row === false ? null : self::decodeMap((string) $row['state']);
            $prevWatched = $row === false || $row['watched'] === null ? null : self::decodeList((string) $row['watched']);
            $changes = [];
            if ($prev !== null) {
                foreach ($clean as $k => $label) {
                    if (!array_key_exists($k, $prev)) {
                        // Ports: only one an earlier complete scan covered can have "opened" (else it is just newly looked at).
                        if ($prevWatched === null || in_array((string) $k, $prevWatched, true)) {
                            $changes[] = ['change_type' => 'added', 'item' => (string) $k, 'before_text' => '', 'after_text' => $label];
                        }
                    } elseif (in_array($kind, self::VALUE_KINDS, true) && $prev[$k] !== $label) {
                        $changes[] = ['change_type' => 'changed', 'item' => (string) $k, 'before_text' => $prev[$k], 'after_text' => $label];
                    }
                }
                if ($complete) {
                    foreach ($prev as $k => $label) {
                        if (!array_key_exists($k, $clean)) {
                            $changes[] = ['change_type' => 'removed', 'item' => (string) $k, 'before_text' => $label, 'after_text' => ''];
                        }
                    }
                }
            }
            $new = $complete || $prev === null ? $clean : array_replace($prev, $clean);
            ksort($new, SORT_STRING);
            $watched = $coveredNow === null ? null : array_values(array_unique(array_merge($prevWatched ?? [], $coveredNow)));
            if ($watched !== null) {
                sort($watched, SORT_STRING);
            }
            $this->db->prepare('INSERT INTO change_state (client_id, kind, subject, state, watched, created_at, updated_at) VALUES (:c, :k, :s, :st, :w, UTC_TIMESTAMP(), UTC_TIMESTAMP())
                                ON DUPLICATE KEY UPDATE state = VALUES(state), watched = VALUES(watched), updated_at = UTC_TIMESTAMP()')
                ->execute(['c' => $clientId, 'k' => $kind, 's' => $subject, 'st' => self::json($new), 'w' => $watched === null ? null : self::json($watched)]);
            $recent = $this->db->prepare('SELECT COUNT(*) FROM changes WHERE client_id = :c AND kind = :k AND subject = :s AND item = :i AND change_type = :t AND risky = 1
                                          AND created_at > UTC_TIMESTAMP() - INTERVAL ' . self::REALERT_HOURS . ' HOUR');
            $ins = $this->db->prepare('INSERT INTO changes (client_id, kind, subject, change_type, item, before_text, after_text, risky, created_at)
                                       VALUES (:c, :k, :s, :t, :i, :b, :a, :r, UTC_TIMESTAMP())');
            foreach ($changes as &$ch) {
                $ch += ['client_id' => $clientId, 'kind' => $kind, 'subject' => $subject];
                $ch['risky'] = self::risky($kind, $ch);
                $ch['alert'] = false;
                if ($ch['risky']) {
                    // A port flapping between scans alerts once a day, not every time it reopens.
                    $recent->execute(['c' => $clientId, 'k' => $kind, 's' => $subject, 'i' => $ch['item'], 't' => $ch['change_type']]);
                    $ch['alert'] = (int) $recent->fetchColumn() === 0;
                }
                $ins->execute(['c' => $clientId, 'k' => $kind, 's' => $subject, 't' => $ch['change_type'], 'i' => $ch['item'],
                    'b' => $ch['before_text'], 'a' => $ch['after_text'], 'r' => $ch['risky'] ? 1 : 0]);
            }
            unset($ch);
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        return $changes;
    }

    /**
     * Send one alert for the changes of one client that call for it (risky, not alerted in the last day). Callers gather
     * a whole scan's changes first, so a scan never sends more than one change alert per client.
     *
     * @param list<array<string,mixed>> $changes observe() results
     */
    public function alert(int $clientId, array $changes): void
    {
        $due = array_values(array_filter($changes, static fn (array $c): bool => ($c['alert'] ?? false) === true));
        if ($due === [] || $this->alerts === null) {
            return;
        }
        try {
            $this->alerts->changes($clientId, $due);
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] change alert failed: ' . $ex->getMessage());
        }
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
                'SPF record' => $t === 'removed' || preg_match('/(^|\s)\+?all(\s|$)/i', (string) $c['after_text']) === 1,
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

    /** Valid UTF-8 without control characters, cut to $max characters (so stored and compared text are the same). */
    private static function text(string $s, int $max): string
    {
        return mb_substr((string) preg_replace('/[\x00-\x1f\x7f]/u', ' ', mb_scrub($s, 'UTF-8')), 0, $max);
    }

    private static function json(array $v): string
    {
        return (string) json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /** @return array<string,string> */
    private static function decodeMap(string $raw): array
    {
        $s = json_decode($raw, true);
        $out = [];
        foreach (is_array($s) ? $s : [] as $k => $v) {
            $out[(string) $k] = (string) $v;
        }
        return $out;
    }

    /** @return list<string> */
    private static function decodeList(string $raw): array
    {
        $s = json_decode($raw, true);
        return is_array($s) ? array_values(array_map('strval', $s)) : [];
    }
}
