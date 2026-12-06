<?php

declare(strict_types=1);

namespace Sentinel\Agent;

use PDO;
use Sentinel\AgentClient\SshInventory;

/**
 * Signed-in Linux inventory over SSH (1.78): the servers an admin listed per site (ssh_targets), their pinned host
 * keys, the optional SSH password's relay state (site_ssh; the password itself is sealed in the browser to the agent
 * and never seen here, purpose 'ssh' of DirectoryRepository's drop relay), and the packages each server reported.
 *
 * Host keys: the first successful contact pins the keys the server presented (the agent read them with ssh-keyscan and
 * then signed in with strict checking against exactly those). After that, a different key stops sign-in to that server
 * (it is left out of the signed job) until an admin compares and accepts the new fingerprint.
 *
 * Untrusted: what the agent reports (statuses, keys, OS fields, package lists): validated and cut short here, and only
 * for servers listed for the agent's own site. Admin input (addresses, user names) is validated by the controller and
 * again here. Security assumptions: callers check the permission and that the site belongs to the client; every query
 * is parameterized; the agent is the site's active agent (AgentKernel authenticated it).
 */
final class SshRepository
{
    /** The first agent version that signs in over SSH (older ones ignore the targets). */
    public const AGENT_SINCE = '1.78.0';
    /** Servers per site at most (the agent accepts 64 per job). */
    public const MAX_TARGETS = 64;
    /** Statuses an agent may report (SshInventory::collect). */
    public const STATUSES = ['ok', 'host_key_changed', 'auth_failed', 'unreachable', 'no_package_manager', 'not_ready', 'error'];
    /** Package managers the agent reads. */
    public const MANAGERS = ['dpkg', 'rpm', 'apk'];

    public function __construct(private readonly PDO $db)
    {
    }

    /** The site's SSH password settings (user name and relay state), or null when no password was ever set. @return array<string,mixed>|null */
    public function settings(int $siteId): ?array
    {
        $stmt = $this->db->prepare('SELECT * FROM site_ssh WHERE site_id = :s');
        $stmt->execute(['s' => $siteId]);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    /**
     * The listed servers of a site, in address order.
     *
     * @return list<array<string,mixed>>
     */
    public function targets(int $siteId): array
    {
        $stmt = $this->db->prepare('SELECT * FROM ssh_targets WHERE site_id = :s ORDER BY INET6_ATON(ip), port');
        $stmt->execute(['s' => $siteId]);
        return $stmt->fetchAll();
    }

    /** One listed server of a site (null when it is not that site's). @return array<string,mixed>|null */
    public function target(int $siteId, int $targetId): ?array
    {
        $stmt = $this->db->prepare('SELECT * FROM ssh_targets WHERE id = :id AND site_id = :s');
        $stmt->execute(['id' => $targetId, 's' => $siteId]);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    /**
     * List a server. The caller validated the address (one private address inside the site's authorization), the port
     * and the user name; they are checked again here. Returns false when it is already listed or the site is full.
     */
    public function addTarget(int $siteId, int $clientId, string $ip, int $port, string $username, string $auth, int $userId): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false || $port < 1 || $port > 65535 || !SshInventory::validUser($username) || !in_array($auth, ['key', 'password'], true)) {
            throw new \InvalidArgumentException('Invalid SSH target.');
        }
        $count = $this->db->prepare('SELECT COUNT(*) FROM ssh_targets WHERE site_id = :s');
        $count->execute(['s' => $siteId]);
        if ((int) $count->fetchColumn() >= self::MAX_TARGETS) {
            return false;
        }
        $stmt = $this->db->prepare('INSERT IGNORE INTO ssh_targets (site_id, client_id, ip, port, username, auth, created_by, created_at)
                                    VALUES (:s, :c, :ip, :p, :u, :a, :by, UTC_TIMESTAMP())');
        $stmt->execute(['s' => $siteId, 'c' => $clientId, 'ip' => inet_ntop((string) inet_pton($ip)), 'p' => $port, 'u' => $username, 'a' => $auth, 'by' => $userId]);
        return $stmt->rowCount() === 1;
    }

    /** Remove a listed server (its pinned key and packages go with it). Returns whether it was this site's. */
    public function removeTarget(int $siteId, int $targetId): bool
    {
        $stmt = $this->db->prepare('DELETE FROM ssh_targets WHERE id = :id AND site_id = :s');
        $stmt->execute(['id' => $targetId, 's' => $siteId]);
        return $stmt->rowCount() === 1;
    }

    /**
     * Accept a server's new host key, but only the exact keys an admin was shown ($fingerprint: the SHA-256 of the
     * pending keys, see fingerprint()). Returns false when the pending key changed since the page was loaded.
     */
    public function acceptKey(int $siteId, int $targetId, string $fingerprint): bool
    {
        $t = $this->target($siteId, $targetId);
        $expected = $t === null ? '' : self::fingerprint((string) $t['pending_key']);
        if ($expected === '' || !hash_equals($expected, $fingerprint)) {
            // No pending key, or none could be read ('-'): nothing to accept (the admin can reset the pin instead).
            return false;
        }
        $stmt = $this->db->prepare("UPDATE ssh_targets SET host_key = pending_key, pending_key = NULL, key_pinned_at = UTC_TIMESTAMP(), key_changed_at = NULL,
                                    status = 'new', error = '' WHERE id = :id AND site_id = :s AND pending_key = :k");
        $stmt->execute(['id' => $targetId, 's' => $siteId, 'k' => (string) $t['pending_key']]);
        return $stmt->rowCount() === 1;
    }

    /** Forget a server's pinned key so the next contact pins again (an admin rebuilt the server and asked for it). */
    public function resetKey(int $siteId, int $targetId): bool
    {
        $stmt = $this->db->prepare("UPDATE ssh_targets SET host_key = NULL, pending_key = NULL, key_pinned_at = NULL, key_changed_at = NULL, status = 'new', error = ''
                                    WHERE id = :id AND site_id = :s");
        $stmt->execute(['id' => $targetId, 's' => $siteId]);
        return $stmt->rowCount() === 1;
    }

    /**
     * Save the user name the site's SSH password is for. A changed name makes a held password stale (the agent's box
     * is bound to the old name): returns true then, and the caller requires a new password.
     */
    public function savePasswordUser(int $siteId, int $clientId, string $username, int $userId): bool
    {
        $old = $this->settings($siteId);
        if ($old === null) {
            $this->db->prepare('INSERT INTO site_ssh (site_id, client_id, username, updated_by, updated_at) VALUES (:s, :c, :u, :by, UTC_TIMESTAMP())')
                ->execute(['s' => $siteId, 'c' => $clientId, 'u' => $username, 'by' => $userId]);
            return true;
        }
        if ((string) $old['username'] === $username) {
            return false;
        }
        $this->db->prepare("UPDATE site_ssh SET username = :u, cred_state = 'none', cred_agent_id = NULL, cred_confirmed_at = NULL, cred_error = '',
                            updated_by = :by, updated_at = UTC_TIMESTAMP() WHERE site_id = :s")->execute(['s' => $siteId, 'u' => $username, 'by' => $userId]);
        return true;
    }

    /** Remove the site's SSH password (the agent is told to delete it; password sign-ins stop). */
    public function removePassword(int $siteId): void
    {
        $this->db->prepare("DELETE FROM agent_secret_drops WHERE site_id = :s AND purpose = 'ssh'")->execute(['s' => $siteId]);
        $this->db->prepare('DELETE FROM site_ssh WHERE site_id = :s')->execute(['s' => $siteId]);
    }

    /**
     * Whether this agent should delete the SSH password it holds: the site has none any more, it is for another user
     * name, or another agent holds the site's. $heldUser: the name the agent says its box is bound to.
     */
    public function shouldForget(int $agentId, int $siteId, ?string $heldUser): bool
    {
        $row = $this->settings($siteId);
        if ($row === null || $row['cred_state'] === 'none') {
            return true;
        }
        if ($heldUser !== null && $heldUser !== (string) $row['username']) {
            return true;
        }
        return $row['cred_state'] === 'held' && (int) $row['cred_agent_id'] !== $agentId;
    }

    /**
     * The servers for a signed full-scan job: inside the authorization's ranges, not blocked by a changed host key, and
     * (password sign-in) only once this agent holds the password for that same user name. Each carries its pin ('' before
     * the first contact).
     *
     * @param list<string> $ranges the authorization's ranges (canonical CIDRs)
     * @return list<array{ip:string, port:int, user:string, host_key:string, auth:string}>
     */
    public function jobTargets(int $siteId, int $agentId, array $ranges): array
    {
        $pw = $this->settings($siteId);
        $passwordUser = $pw !== null && $pw['cred_state'] === 'held' && (int) $pw['cred_agent_id'] === $agentId ? (string) $pw['username'] : null;
        $out = [];
        foreach ($this->targets($siteId) as $t) {
            if ((string) $t['pending_key'] !== '' || !InternalRanges::allWithin([(string) $t['ip']], $ranges) || !SshInventory::validUser((string) $t['username'])) {
                continue; // a changed key waits for an admin; an address outside the authorization is never contacted
            }
            if ($t['auth'] === 'password' && $passwordUser !== (string) $t['username']) {
                continue;
            }
            $out[] = ['ip' => (string) $t['ip'], 'port' => (int) $t['port'], 'user' => (string) $t['username'],
                      'host_key' => implode("\n", SshInventory::hostKeys((string) $t['host_key'])), 'auth' => (string) $t['auth']];
            if (count($out) >= self::MAX_TARGETS) {
                break;
            }
        }
        return $out;
    }

    /**
     * What a job carries, for checking its results later: "ip|port" => SHA-256 of the pin sent ('' pin: first contact).
     *
     * @param list<mixed> $jobTargets the 'ssh' list of a signed job (built by jobTargets(), read back from the payload)
     * @return array<string,string>
     */
    public static function sentMap(array $jobTargets): array
    {
        $map = [];
        foreach ($jobTargets as $t) {
            if (is_array($t) && is_string($t['ip'] ?? null) && is_int($t['port'] ?? null)) {
                $map[$t['ip'] . '|' . $t['port']] = self::pinHash((string) ($t['host_key'] ?? ''));
            }
        }
        return $map;
    }

    /** A pin's hash, the same for the stored column and the job's copy (keys normalized as jobTargets() sends them). */
    public static function pinHash(string $hostKey): string
    {
        return hash('sha256', implode("\n", SshInventory::hostKeys($hostKey)));
    }

    /**
     * Take in what the agent read from one server (a full scan's 'ssh' results). Only servers listed for this site are
     * updated. Returns 'key_changed' when the server presented another host key than the pinned one (the caller alerts),
     * 'pinned' when this contact pinned the first key, 'ignored' for a server not listed or not in this job, else 'saved'.
     *
     * Only servers the job was handed out with count, and only while their pin is still the one sent ($sent, from
     * agent_jobs.ssh_sent, built by Sentinel at hand-out): a stale job can't undo an admin's accept or reset, and an
     * agent can't report on a server it wasn't asked to read (a changed key waiting for an admin, a password server
     * whose password it doesn't hold).
     *
     * @param array<string,mixed> $r one entry of the results' 'ssh' list (untrusted)
     * @param array<string,string> $sent "ip|port" => SHA-256 of the pin sent (see sentMap())
     */
    public function saveResult(int $siteId, array $r, array $sent): string
    {
        $ip = is_string($r['ip'] ?? null) && filter_var($r['ip'], FILTER_VALIDATE_IP) !== false ? inet_ntop((string) inet_pton($r['ip'])) : '';
        $port = is_int($r['port'] ?? null) ? $r['port'] : 0;
        $stmt = $this->db->prepare('SELECT * FROM ssh_targets WHERE site_id = :s AND ip = :ip AND port = :p');
        $stmt->execute(['s' => $siteId, 'ip' => $ip, 'p' => $port]);
        $t = $stmt->fetch();
        if ($ip === '' || $t === false || !hash_equals((string) ($sent[$ip . '|' . $port] ?? ''), self::pinHash((string) $t['host_key']))
            || (string) $t['pending_key'] !== '') {
            return 'ignored';
        }
        $status = in_array($r['status'] ?? null, self::STATUSES, true) ? (string) $r['status'] : 'error';
        $error = self::clean($r['error'] ?? '', 255);
        // One key at most, the strongest (the agent sends only that one; see SshInventory::strongestKey()).
        $keys = SshInventory::strongestKey(SshInventory::hostKeys(is_array($r['host_keys'] ?? null) ? implode("\n", array_filter($r['host_keys'], 'is_string')) : ''));
        $id = (int) $t['id'];
        if ($status === 'host_key_changed') {
            if ((string) $t['host_key'] === '') {
                // Nothing was pinned, so nothing can have changed: a confused or stale report. Keep the server as it was.
                $this->db->prepare("UPDATE ssh_targets SET status = 'error', error = :e, checked_at = UTC_TIMESTAMP() WHERE id = :id")
                    ->execute(['e' => 'unexpected host key report', 'id' => $id]);
                return 'saved';
            }
            $pending = implode("\n", $keys);
            $new = $pending !== (string) $t['pending_key'];
            // Blocked until an admin accepts: pending_key not empty keeps it out of the job. With no key read, a placeholder
            // still blocks (the admin can reset the pin once they know why).
            $this->db->prepare("UPDATE ssh_targets SET status = 'host_key_changed', error = :e, pending_key = :k, key_changed_at = COALESCE(key_changed_at, UTC_TIMESTAMP()),
                                checked_at = UTC_TIMESTAMP() WHERE id = :id")
                ->execute(['e' => $error !== '' ? $error : 'the server\'s host key is not the pinned one', 'k' => $pending !== '' ? $pending : '-', 'id' => $id]);
            return $new ? 'key_changed' : 'saved';
        }
        $result = 'saved';
        // First contact: the agent read the keys without signing in, then signed in with strict checking against exactly
        // those. A sign-in attempt that got past the host-key check (ok, refused sign-in, no package manager) proves the
        // server presented them: pin.
        if ((string) $t['host_key'] === '' && $keys !== [] && in_array($status, ['ok', 'auth_failed', 'no_package_manager'], true)) {
            $this->db->prepare('UPDATE ssh_targets SET host_key = :k, key_pinned_at = UTC_TIMESTAMP() WHERE id = :id AND host_key IS NULL')
                ->execute(['k' => implode("\n", $keys), 'id' => $id]);
            $result = 'pinned';
        }
        if ($status !== 'ok') {
            // No answer is not evidence of a fix: the packages from the last good read stay.
            $this->db->prepare('UPDATE ssh_targets SET status = :st, error = :e, checked_at = UTC_TIMESTAMP() WHERE id = :id')
                ->execute(['st' => $status, 'e' => $error, 'id' => $id]);
            return $result;
        }
        $os = is_array($r['os'] ?? null) ? $r['os'] : [];
        $manager = in_array($r['manager'] ?? null, self::MANAGERS, true) ? (string) $r['manager'] : '';
        $packages = [];
        foreach (array_slice(is_array($r['packages'] ?? null) ? $r['packages'] : [], 0, SshInventory::MAX_PACKAGES) as $p) {
            if (!is_array($p) || !is_string($p['name'] ?? null) || !is_string($p['version'] ?? null) || !SshInventory::validName($p['name']) || !SshInventory::validVersion($p['version'])) {
                continue;
            }
            $source = is_string($p['source'] ?? null) && SshInventory::validName($p['source']) ? $p['source'] : $p['name'];
            $sourceVersion = is_string($p['source_version'] ?? null) && SshInventory::validVersion($p['source_version']) ? $p['source_version'] : $p['version'];
            // Several versions of one package can be installed at once (kernels): each is kept.
            $packages[$p['name'] . "\0" . self::clean($p['arch'] ?? '', 20) . "\0" . $p['version']] = [$p['name'], $p['version'], $source, $sourceVersion, self::clean($p['arch'] ?? '', 20)];
        }
        $this->db->beginTransaction();
        try {
            $this->db->prepare('DELETE FROM ssh_packages WHERE target_id = :id')->execute(['id' => $id]);
            foreach (array_chunk(array_values($packages), 500) as $chunk) {
                $sql = 'INSERT INTO ssh_packages (target_id, name, version, source, source_version, arch) VALUES '
                    . implode(',', array_fill(0, count($chunk), '(?, ?, ?, ?, ?, ?)'));
                $this->db->prepare($sql)->execute(array_merge(...array_map(static fn (array $row): array => array_merge([$id], $row), $chunk)));
            }
            $this->db->prepare("UPDATE ssh_targets SET status = 'ok', error = '', checked_at = UTC_TIMESTAMP(), read_at = UTC_TIMESTAMP(),
                                os_id = :oid, os_like = :like, os_version = :ver, os_codename = :code, os_name = :name, kernel = :k, manager = :m, package_count = :n,
                                device_id = (SELECT d.id FROM devices d WHERE d.source = 'agent' AND d.site_id = :s AND d.ip_addresses = :ip AND d.removed_at IS NULL ORDER BY d.last_seen DESC LIMIT 1)
                                WHERE id = :id")
                ->execute(['oid' => self::osToken($os['id'] ?? '', 40), 'like' => self::clean($os['id_like'] ?? '', 100), 'ver' => self::osToken($os['version_id'] ?? '', 40),
                           'code' => self::osToken($os['version_codename'] ?? '', 40), 'name' => self::clean($os['pretty_name'] ?? ($os['name'] ?? ''), 100),
                           'k' => self::clean($r['kernel'] ?? '', 100), 'm' => $manager, 'n' => count($packages), 's' => $siteId, 'ip' => $ip, 'id' => $id]);
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        return $result;
    }

    /**
     * The packages a server reported at its last good read.
     *
     * @return list<array{name:string, version:string, source:string, source_version:string, arch:string}>
     */
    public function packages(int $targetId): array
    {
        $stmt = $this->db->prepare('SELECT name, version, source, source_version, arch FROM ssh_packages WHERE target_id = :id ORDER BY name, arch');
        $stmt->execute(['id' => $targetId]);
        return $stmt->fetchAll();
    }

    /**
     * The fingerprint an admin compares (like ssh-keygen -lf): "SHA256:" and the unpadded base64 of the SHA-256 of the
     * first key's blob, for each key, joined by ", ". '' for no valid key.
     */
    public static function fingerprint(string $keys): string
    {
        $out = [];
        foreach (SshInventory::hostKeys($keys) as $k) {
            [$type, $blob] = explode(' ', $k, 2);
            $raw = base64_decode($blob, true);
            if ($raw !== false) {
                $out[] = $type . ' SHA256:' . rtrim(base64_encode(hash('sha256', $raw, true)), '=');
            }
        }
        return implode(', ', $out);
    }

    /**
     * The line an admin adds to the server account's authorized_keys: the agent's public key, limited to the one fixed
     * read-only command (whatever the agent asks to run) with no terminal or forwarding ("restrict"). '' without a key.
     * OpenSSH unescapes only \" inside command="..." (other backslashes stay as written), so only quotes are escaped.
     */
    public static function authorizedKeysLine(string $publicKey): string
    {
        if (preg_match('~^ssh-ed25519 [A-Za-z0-9+/]{60,100}={0,2}( [\w.@-]{1,64})?$~', $publicKey) !== 1) {
            return '';
        }
        return 'restrict,command="' . str_replace('"', '\\"', SshInventory::COMMAND) . '" ' . $publicKey;
    }

    /** What a status means, for the Agents page. */
    public static function statusLabel(string $status): string
    {
        return match ($status) {
            'new' => __('not read yet (at the next full scan)'),
            'ok' => __('read'),
            'host_key_changed' => __('host key changed: sign-in stopped'),
            'auth_failed' => __('sign-in refused'),
            'unreachable' => __('not reachable'),
            'no_package_manager' => __('signed in, but no dpkg, rpm or apk found'),
            'not_ready' => __('waiting (no key or password on the agent yet)'),
            default => __('read failed'),
        };
    }

    /** A line of untrusted text: printable, single-line, cut short. */
    private static function clean(mixed $v, int $max): string
    {
        return is_string($v) ? mb_substr(trim((string) preg_replace('/[\x00-\x1f\x7f]+/u', ' ', $v)), 0, $max) : '';
    }

    /** An os-release token (ID, VERSION_ID, codename): lower-case letters, digits and . _ - only. */
    private static function osToken(mixed $v, int $max): string
    {
        return is_string($v) && preg_match('/^[A-Za-z0-9._-]{1,' . $max . '}$/', $v) === 1 ? strtolower($v) : '';
    }
}
