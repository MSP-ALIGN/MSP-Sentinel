<?php

declare(strict_types=1);

namespace Sentinel\Prospects;

use PDO;

/**
 * Stored prospect scans (1.69, table prospect_scans). Each is kept for KEEP_DAYS and then removed by Retention.
 *
 * Untrusted: the company name and domain were typed by a user (validated by the controller); the result came from
 * DNS, public logs and the prospect's website (ProspectScanner). Everything is escaped wherever it is shown.
 * Security assumptions: callers check the prospects.scan permission; every query here is parameterized.
 */
final class ProspectRepository
{
    /** Days a scan is kept. */
    public const KEEP_DAYS = 90;
    /** Scans one user may run per hour (keeps it a sales tool, not a mass scanner). */
    public const PER_HOUR = 20;
    /** Prospect scans running at once on this Sentinel at most. */
    public const SLOTS = 3;

    public function __construct(private readonly PDO $db)
    {
    }

    /** Store a finished scan. Returns its ID. @param array<string,mixed> $result ProspectScanner::scan() */
    public function create(string $company, array $result, int $userId): int
    {
        $this->db->prepare('INSERT INTO prospect_scans (company, domain, grade, score, result, created_by, created_at, expires_at)
                            VALUES (:c, :d, :g, :s, :r, :u, UTC_TIMESTAMP(), UTC_TIMESTAMP() + INTERVAL ' . self::KEEP_DAYS . ' DAY)')
            ->execute(['c' => $company, 'd' => $result['domain'], 'g' => $result['grade'], 's' => $result['score'],
                'r' => json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), 'u' => $userId]);
        return (int) $this->db->lastInsertId();
    }

    /** Newest first, with who ran each (not the results). @return list<array<string,mixed>> */
    public function recent(int $limit = 200): array
    {
        return $this->db->query('SELECT p.id, p.company, p.domain, p.grade, p.score, p.created_at, p.expires_at, u.username
                                 FROM prospect_scans p LEFT JOIN users u ON u.id = p.created_by
                                 WHERE p.expires_at > UTC_TIMESTAMP() ORDER BY p.id DESC LIMIT ' . max(1, min(500, $limit)))->fetchAll();
    }

    /** One scan with its decoded result, or null (unknown or expired). @return array<string,mixed>|null */
    public function find(int $id): ?array
    {
        $stmt = $this->db->prepare('SELECT p.*, u.username FROM prospect_scans p LEFT JOIN users u ON u.id = p.created_by WHERE p.id = :id AND p.expires_at > UTC_TIMESTAMP()');
        $stmt->execute(['id' => $id]);
        $row = $stmt->fetch();
        if ($row === false) {
            return null;
        }
        $result = json_decode((string) $row['result'], true);
        if (!is_array($result) || !is_array($result['checks'] ?? null)) {
            return null; // unreadable: treated as gone rather than shown as an empty grade
        }
        $row['result'] = $result;
        return $row;
    }

    public function delete(int $id): bool
    {
        $stmt = $this->db->prepare('DELETE FROM prospect_scans WHERE id = :id');
        $stmt->execute(['id' => $id]);
        return $stmt->rowCount() > 0;
    }

    /**
     * Scans this user started in the last hour, counted from the audit log (1.69 review), so deleting scans never resets
     * the limit. Each scan is audited as 'prospect.started' before it runs.
     */
    public function lastHour(int $userId): int
    {
        $stmt = $this->db->prepare("SELECT COUNT(*) FROM audit_log WHERE user_id = :u AND action = 'prospect.started' AND created_at > UTC_TIMESTAMP() - INTERVAL 1 HOUR");
        $stmt->execute(['u' => $userId]);
        return (int) $stmt->fetchColumn();
    }

    /**
     * Take a scan slot (1.69 review): one scan at a time per user, and at most SLOTS at a time on this Sentinel, so a few
     * people can't tie up every PHP worker. Database locks, released by release() or when the connection ends.
     *
     * @return list<string>|string The lock names to release, or 'busy_user' / 'busy'.
     */
    public function acquire(int $userId): array|string
    {
        $db = $this->db->quote('msp_sentinel_prospect_user_' . $userId . '_' . $this->dbTag());
        if ((int) $this->db->query("SELECT GET_LOCK({$db}, 0)")->fetchColumn() !== 1) {
            return 'busy_user';
        }
        for ($i = 1; $i <= self::SLOTS; $i++) {
            $slot = $this->db->quote('msp_sentinel_prospect_slot_' . $i . '_' . $this->dbTag());
            if ((int) $this->db->query("SELECT GET_LOCK({$slot}, 0)")->fetchColumn() === 1) {
                return [$db, $slot];
            }
        }
        $this->db->query("SELECT RELEASE_LOCK({$db})");
        return 'busy';
    }

    /** Release what acquire() took. @param list<string> $locks */
    public function release(array $locks): void
    {
        foreach ($locks as $l) {
            $this->db->query("SELECT RELEASE_LOCK({$l})");
        }
    }

    /** A short tag of this database, so two Sentinels on one database server don't share locks. */
    private function dbTag(): string
    {
        return substr(hash('sha256', (string) $this->db->query('SELECT DATABASE()')->fetchColumn()), 0, 12);
    }

    /** Remove expired scans. Returns how many. */
    public function purgeExpired(): int
    {
        return (int) $this->db->exec('DELETE FROM prospect_scans WHERE expires_at <= UTC_TIMESTAMP()');
    }
}
