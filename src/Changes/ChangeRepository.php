<?php

declare(strict_types=1);

namespace Sentinel\Changes;

use PDO;

/**
 * The change log (1.70, table changes): listing, marking a change expected, and removing old entries.
 *
 * Untrusted: subjects, items and before/after texts came from scans, DNS and the agent (escaped wherever shown); the
 * expected-note was typed by a user (validated by the controller). Security assumptions: callers check the user's
 * permission and clients (the client list passed in, or a client ID from an access-checked route); every query here
 * is parameterized.
 */
final class ChangeRepository
{
    /** Days changes are kept. */
    public const KEEP_DAYS = 365;

    public function __construct(private readonly PDO $db)
    {
    }

    /**
     * Newest first, for one client, or for the given clients (null: all), with the client name and who marked it.
     *
     * @param list<int>|null $clientIds
     * @return list<array<string,mixed>>
     */
    public function recent(?int $clientId, ?array $clientIds, string $filter = 'all', int $limit = 300): array
    {
        $where = ['1=1'];
        $args = [];
        if ($clientId !== null) {
            $where[] = 'ch.client_id = ?';
            $args[] = $clientId;
        } elseif ($clientIds !== null) {
            if ($clientIds === []) {
                return [];
            }
            $where[] = 'ch.client_id IN (' . implode(',', array_fill(0, count($clientIds), '?')) . ')';
            array_push($args, ...$clientIds);
        }
        if ($filter === 'risky') {
            $where[] = 'ch.risky = 1 AND ch.expected_at IS NULL';
        }
        $stmt = $this->db->prepare('SELECT ch.*, c.name AS client_name, u.username AS expected_by_name FROM changes ch JOIN clients c ON c.id = ch.client_id
                                    LEFT JOIN users u ON u.id = ch.expected_by WHERE ' . implode(' AND ', $where) . ' ORDER BY ch.created_at DESC, ch.id DESC LIMIT ' . max(1, min(1000, $limit)));
        $stmt->execute($args);
        return $stmt->fetchAll();
    }

    /** Unreviewed risky changes of one client (for its menu and overview). */
    public function riskyOpen(int $clientId): int
    {
        $stmt = $this->db->prepare('SELECT COUNT(*) FROM changes WHERE client_id = :c AND risky = 1 AND expected_at IS NULL');
        $stmt->execute(['c' => $clientId]);
        return (int) $stmt->fetchColumn();
    }

    /** One change of one client, or null. @return array<string,mixed>|null */
    public function find(int $clientId, int $id): ?array
    {
        $stmt = $this->db->prepare('SELECT * FROM changes WHERE id = :id AND client_id = :c');
        $stmt->execute(['id' => $id, 'c' => $clientId]);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    /** Mark a change expected (once). Returns false if it was already marked. */
    public function markExpected(int $clientId, int $id, int $userId, string $note): bool
    {
        $stmt = $this->db->prepare('UPDATE changes SET expected_at = UTC_TIMESTAMP(), expected_by = :u, expected_note = :n WHERE id = :id AND client_id = :c AND expected_at IS NULL');
        $stmt->execute(['u' => $userId, 'n' => $note, 'id' => $id, 'c' => $clientId]);
        return $stmt->rowCount() > 0;
    }

    /**
     * Remove changes older than KEEP_DAYS, and the last-seen state of anything not observed for as long (an address or
     * domain that left scope): if it comes back, its first sighting is quiet again. Returns how many changes went.
     */
    public function purgeOld(): int
    {
        $this->db->exec('DELETE FROM change_state WHERE updated_at < UTC_TIMESTAMP() - INTERVAL ' . self::KEEP_DAYS . ' DAY');
        return (int) $this->db->exec('DELETE FROM changes WHERE created_at < UTC_TIMESTAMP() - INTERVAL ' . self::KEEP_DAYS . ' DAY');
    }

    /** The words for a kind. */
    public static function kindLabel(string $kind): string
    {
        return match ($kind) {
            'ports' => __('Exposed ports'),
            'email' => __('Email records'),
            'domain_admins' => __('Domain Admins'),
            default => $kind,
        };
    }

    /**
     * One change as a sentence, e.g. "Port 3389 opened on 203.0.113.5" (all parts are escaped by the view).
     *
     * @param array<string,mixed> $c
     */
    public static function describe(array $c, string $siteName = ''): string
    {
        $subject = (string) $c['subject'];
        if (str_starts_with($subject, 'ad:')) {
            $siteName = substr($subject, 3); // the directory domain
        }
        return match ($c['kind'] . ':' . $c['change_type']) {
            'ports:added' => __('Port {p} opened on {ip}', ['p' => $c['item'], 'ip' => $subject]),
            'ports:removed' => __('Port {p} closed on {ip}', ['p' => $c['item'], 'ip' => $subject]),
            'domain_admins:added' => __('{u} added to Domain Admins', ['u' => $c['after_text']]) . ($siteName !== '' ? ' (' . $siteName . ')' : ''),
            'domain_admins:removed' => __('{u} removed from Domain Admins', ['u' => $c['before_text']]) . ($siteName !== '' ? ' (' . $siteName . ')' : ''),
            'email:added' => __('{what} added for {d}', ['what' => $c['item'], 'd' => $subject]),
            'email:removed' => __('{what} removed for {d}', ['what' => $c['item'], 'd' => $subject]),
            'email:changed' => __('{what} changed for {d}', ['what' => $c['item'], 'd' => $subject]),
            default => (string) $c['item'],
        };
    }
}
