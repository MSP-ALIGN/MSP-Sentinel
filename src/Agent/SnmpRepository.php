<?php

declare(strict_types=1);

namespace Sentinel\Agent;

use PDO;

/**
 * SNMP settings per site (1.71, table site_snmp): the version, the SNMPv3 user name and protocols, and the state of
 * the sealed credentials on their way to the site's agent (the drop relay of DirectoryRepository, purpose 'snmp').
 * The secrets themselves (community string, authentication and privacy passwords) are never stored or seen here: an
 * admin's browser seals them to the agent's key (agent-seal.js) and Sentinel only relays the box.
 *
 * Untrusted: the settings (validated by the controller against fixed lists) and the read summaries the agent sends
 * (cut short by the caller). Security assumptions: callers check the permission and that the site belongs to the
 * client; every query is parameterized.
 */
final class SnmpRepository
{
    /** SNMPv3 authentication protocols offered (HMAC-SHA-96 and HMAC-SHA-256-192). */
    public const AUTH = ['SHA' => 'SHA-1', 'SHA256' => 'SHA-256'];
    /** SNMPv3 privacy protocols offered. */
    public const PRIV = ['AES' => 'AES-128', 'NONE' => 'None'];
    /** The first agent version that keeps SNMP credentials (older ones ignore the box). */
    public const AGENT_SINCE = '1.71.0';
    /** Device addresses or ranges per site at most. */
    public const MAX_TARGETS = 64;

    public function __construct(private readonly PDO $db)
    {
    }

    /** @return array<string,mixed>|null */
    public function find(int $siteId): ?array
    {
        $stmt = $this->db->prepare('SELECT * FROM site_snmp WHERE site_id = :s');
        $stmt->execute(['s' => $siteId]);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    /**
     * Save the settings. Returns what changed (names only). A changed version or user name makes the credentials the
     * agent holds stale: the caller requires new ones then.
     *
     * @return list<string>
     */
    public function saveSettings(int $siteId, int $clientId, string $version, string $username, string $auth, string $priv, string $targets, int $userId): array
    {
        $old = $this->find($siteId);
        if ($old === null) {
            $this->db->prepare("INSERT INTO site_snmp (site_id, client_id, version, username, targets, auth, priv, updated_by, updated_at) VALUES (:s, :c, :v, :u, :t, :a, :p, :by, UTC_TIMESTAMP())")
                ->execute(['s' => $siteId, 'c' => $clientId, 'v' => $version, 'u' => $username, 't' => $targets, 'a' => $auth, 'p' => $priv, 'by' => $userId]);
            return ['version', 'username', 'targets', 'auth', 'priv'];
        }
        $changed = array_keys(array_filter(['version' => $version, 'username' => $username, 'targets' => $targets, 'auth' => $auth, 'priv' => $priv],
            static fn ($v, $k): bool => (string) $old[$k] !== $v, ARRAY_FILTER_USE_BOTH));
        if ($changed !== []) {
            $this->db->prepare('UPDATE site_snmp SET version = :v, username = :u, targets = :t, auth = :a, priv = :p, updated_by = :by, updated_at = UTC_TIMESTAMP() WHERE site_id = :s')
                ->execute(['s' => $siteId, 'v' => $version, 'u' => $username, 't' => $targets, 'a' => $auth, 'p' => $priv, 'by' => $userId]);
        }
        return $changed;
    }

    /** The device addresses to read (canonical CIDRs, one per line), or [] when none are set. @return list<string> */
    public static function targets(?array $row): array
    {
        return $row === null ? [] : array_values(array_filter(explode("\n", (string) ($row['targets'] ?? '')), static fn (string $l): bool => $l !== ''));
    }

    /** Turn SNMP reads off for a site (the agent is told to delete what it holds). */
    public function remove(int $siteId): void
    {
        $this->db->prepare("DELETE FROM agent_secret_drops WHERE site_id = :s AND purpose = 'snmp'")->execute(['s' => $siteId]);
        $this->db->prepare('DELETE FROM site_snmp WHERE site_id = :s')->execute(['s' => $siteId]);
        // What the devices reported goes too, so its findings close (nothing reads them any more).
        $this->db->prepare('UPDATE devices SET snmp = NULL, snmp_seen_at = NULL WHERE site_id = :s')->execute(['s' => $siteId]);
        $this->db->prepare('DELETE s FROM device_software s JOIN devices d ON d.id = s.device_id WHERE d.site_id = :s AND s.name_hash = :h')
            ->execute(['s' => $siteId, 'h' => \Sentinel\Inventory\InventoryRepository::FIRMWARE_HASH]);
    }

    /**
     * Whether this agent should delete the SNMP credentials it holds: its site has no SNMP settings any more, they are
     * for another user name than the site's, or another agent holds the site's. $heldUser: the name the agent says its
     * box is bound to.
     */
    public function shouldForget(int $agentId, int $siteId, ?string $heldUser): bool
    {
        $row = $this->find($siteId);
        if ($row === null || $row['cred_state'] === 'none') {
            return true;
        }
        if ($heldUser !== null && $heldUser !== self::bindName((string) $row['version'], (string) $row['username'])) {
            return true;
        }
        return $row['cred_state'] === 'held' && (int) $row['cred_agent_id'] !== $agentId;
    }

    /** Whether the site's agent holds working credentials (a full scan then reads its devices). */
    public function ready(int $siteId, int $agentId): bool
    {
        $row = $this->find($siteId);
        return $row !== null && $row['cred_state'] === 'held' && (int) $row['cred_agent_id'] === $agentId;
    }

    /** The summary of the last read (how many devices answered, the first refusal). */
    public function saveReadResult(int $siteId, string $summary): void
    {
        $this->db->prepare('UPDATE site_snmp SET last_result = :r, last_read_at = UTC_TIMESTAMP() WHERE site_id = :s')
            ->execute(['r' => mb_substr($summary, 0, 500), 's' => $siteId]);
    }

    /**
     * The name a sealed box is bound to (with the agent's ID and a nonce): the SNMPv3 user name, or "v2c" for a
     * community string. Must match agent-seal.js.
     */
    public static function bindName(string $version, string $username): string
    {
        return $version === '3' ? $username : 'v2c';
    }
}
