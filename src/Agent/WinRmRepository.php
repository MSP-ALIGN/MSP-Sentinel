<?php

declare(strict_types=1);

namespace Sentinel\Agent;

use PDO;
use Sentinel\AgentClient\WinRmInventory;

/**
 * Signed-in Windows inventory over WinRM (1.79): the Windows servers an admin listed per site (winrm_targets), their
 * pinned certificate keys, the site's sign-in account and its relay state (site_winrm; the password is sealed in the
 * browser to the agent and never seen here, purpose 'winrm' of DirectoryRepository's drop relay), and the version,
 * programs and updates each server reported.
 *
 * Certificate keys: at the first contact the agent reads the server's certificate without signing in and signs in only
 * to that key; the key is pinned when that sign-in got past TLS. After that, a different key stops sign-in to that server
 * (it is left out of the signed job, so the password is never sent to it) until an admin compares and accepts the new key.
 *
 * Untrusted: what the agent reports (statuses, pins, OS fields, program and update lists): validated and cut short here,
 * and only for servers listed for the agent's own site and handed out in that job. Admin input (addresses, user names)
 * is validated by the controller and again here. Security assumptions: callers check the permission and that the site
 * belongs to the client; every query is parameterized; the agent is the site's active agent (AgentKernel authenticated it).
 */
final class WinRmRepository
{
    /** The first agent version that signs in over WinRM (older ones ignore the targets). */
    public const AGENT_SINCE = '1.79.0';
    /** Servers per site at most (the agent accepts 64 per job). */
    public const MAX_TARGETS = 64;
    /** Statuses an agent may report (WinRmInventory::collect). */
    public const STATUSES = ['ok', 'cert_changed', 'auth_failed', 'unreachable', 'not_ready', 'error'];

    /** @param PDO $db Sentinel's database (every query below is parameterized) */
    public function __construct(private readonly PDO $db)
    {
    }

    /** The site's sign-in account (user name and relay state), or null when none was ever set. @return array<string,mixed>|null */
    public function settings(int $siteId): ?array
    {
        $stmt = $this->db->prepare('SELECT * FROM site_winrm WHERE site_id = :s');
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
        $stmt = $this->db->prepare('SELECT * FROM winrm_targets WHERE site_id = :s ORDER BY INET6_ATON(ip), port');
        $stmt->execute(['s' => $siteId]);
        return $stmt->fetchAll();
    }

    /** One listed server of a site (null when it is not that site's). @return array<string,mixed>|null */
    public function target(int $siteId, int $targetId): ?array
    {
        $stmt = $this->db->prepare('SELECT * FROM winrm_targets WHERE id = :id AND site_id = :s');
        $stmt->execute(['id' => $targetId, 's' => $siteId]);
        $row = $stmt->fetch();
        return $row === false ? null : $row;
    }

    /**
     * List a server. The caller validated the address (one private address inside the site's authorization) and the
     * port; they are checked again here. Returns false when it is already listed or the site is full.
     */
    public function addTarget(int $siteId, int $clientId, string $ip, int $port, int $userId): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false || $port < 1 || $port > 65535) {
            throw new \InvalidArgumentException('Invalid WinRM target.');
        }
        $count = $this->db->prepare('SELECT COUNT(*) FROM winrm_targets WHERE site_id = :s');
        $count->execute(['s' => $siteId]);
        if ((int) $count->fetchColumn() >= self::MAX_TARGETS) {
            return false;
        }
        $stmt = $this->db->prepare('INSERT IGNORE INTO winrm_targets (site_id, client_id, ip, port, created_by, created_at) VALUES (:s, :c, :ip, :p, :by, UTC_TIMESTAMP())');
        $stmt->execute(['s' => $siteId, 'c' => $clientId, 'ip' => inet_ntop((string) inet_pton($ip)), 'p' => $port, 'by' => $userId]);
        return $stmt->rowCount() === 1;
    }

    /** Remove a listed server (its pin, programs and updates go with it). Returns whether it was this site's. */
    public function removeTarget(int $siteId, int $targetId): bool
    {
        $stmt = $this->db->prepare('DELETE FROM winrm_targets WHERE id = :id AND site_id = :s');
        $stmt->execute(['id' => $targetId, 's' => $siteId]);
        return $stmt->rowCount() === 1;
    }

    /**
     * Accept a server's new certificate key, but only the exact key an admin was shown ($pin, posted back from the page).
     * Returns false when the pending key changed since the page was loaded, or none could be read.
     */
    public function acceptPin(int $siteId, int $targetId, string $pin): bool
    {
        $t = $this->target($siteId, $targetId);
        $pending = $t === null ? '' : (string) $t['pending_pin'];
        if (!WinRmInventory::validPin($pending) || !hash_equals($pending, $pin)) {
            return false;
        }
        $stmt = $this->db->prepare("UPDATE winrm_targets SET cert_pin = pending_pin, cert_thumbprint = pending_thumbprint, pending_pin = NULL, pending_thumbprint = '',
                                    pin_at = UTC_TIMESTAMP(), pin_changed_at = NULL,
                                    status = 'new', error = '' WHERE id = :id AND site_id = :s AND pending_pin = :p");
        $stmt->execute(['id' => $targetId, 's' => $siteId, 'p' => $pending]);
        return $stmt->rowCount() === 1;
    }

    /** Forget a server's pinned key so the next contact pins again (an admin replaced the certificate and asked for it). */
    public function resetPin(int $siteId, int $targetId): bool
    {
        $stmt = $this->db->prepare("UPDATE winrm_targets SET cert_pin = NULL, cert_thumbprint = '', pending_pin = NULL, pending_thumbprint = '', pin_at = NULL, pin_changed_at = NULL,
                                    status = 'new', error = ''
                                    WHERE id = :id AND site_id = :s");
        $stmt->execute(['id' => $targetId, 's' => $siteId]);
        return $stmt->rowCount() === 1;
    }

    /**
     * Save the account name the site's password is for. A changed name makes a held password stale (the agent's box is
     * bound to the old name): returns true then, and the caller requires a new password.
     */
    public function saveAccount(int $siteId, int $clientId, string $username, int $userId): bool
    {
        if (!WinRmInventory::validUser($username)) {
            throw new \InvalidArgumentException('Invalid account name.');
        }
        $old = $this->settings($siteId);
        if ($old === null) {
            $this->db->prepare('INSERT INTO site_winrm (site_id, client_id, username, updated_by, updated_at) VALUES (:s, :c, :u, :by, UTC_TIMESTAMP())')
                ->execute(['s' => $siteId, 'c' => $clientId, 'u' => $username, 'by' => $userId]);
            return true;
        }
        if ((string) $old['username'] === $username) {
            return false;
        }
        $this->db->prepare("UPDATE site_winrm SET username = :u, cred_state = 'none', cred_agent_id = NULL, cred_confirmed_at = NULL, cred_error = '',
                            updated_by = :by, updated_at = UTC_TIMESTAMP() WHERE site_id = :s")->execute(['s' => $siteId, 'u' => $username, 'by' => $userId]);
        return true;
    }

    /** Remove the site's account (the agent is told to delete it; Windows reads stop). */
    public function removeAccount(int $siteId): void
    {
        $this->db->prepare("DELETE FROM agent_secret_drops WHERE site_id = :s AND purpose = 'winrm'")->execute(['s' => $siteId]);
        $this->db->prepare('DELETE FROM site_winrm WHERE site_id = :s')->execute(['s' => $siteId]);
    }

    /**
     * Whether this agent should delete the Windows account it holds: the site has none any more, it is for another
     * account name, or another agent holds the site's. $heldUser: the name the agent says its box is bound to.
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
     * The servers for a signed full-scan job: only once this agent holds the site's account (the password is never
     * offered otherwise), inside the authorization's ranges, and not blocked by a changed certificate key. Each carries
     * its pin ('' before the first contact).
     *
     * @param list<string> $ranges the authorization's ranges (canonical CIDRs)
     * @return list<array{ip:string, port:int, cert_pin:string}>
     */
    public function jobTargets(int $siteId, int $agentId, array $ranges): array
    {
        $acct = $this->settings($siteId);
        if ($acct === null || $acct['cred_state'] !== 'held' || (int) $acct['cred_agent_id'] !== $agentId) {
            return [];
        }
        $out = [];
        foreach ($this->targets($siteId) as $t) {
            $pin = (string) $t['cert_pin'];
            if ((string) $t['pending_pin'] !== '' || ($pin !== '' && !WinRmInventory::validPin($pin)) || !InternalRanges::allWithin([(string) $t['ip']], $ranges)) {
                continue; // a changed key waits for an admin; an address outside the authorization is never contacted
            }
            $out[] = ['ip' => (string) $t['ip'], 'port' => (int) $t['port'], 'cert_pin' => $pin];
            if (count($out) >= self::MAX_TARGETS) {
                break;
            }
        }
        return $out;
    }

    /**
     * What a job carries, for checking its results later: "ip|port" => SHA-256 of the pin sent ('' pin: first contact).
     *
     * @param list<mixed> $jobTargets the 'winrm' list of a signed job (built by jobTargets(), read back from the payload)
     * @return array<string,string>
     */
    public static function sentMap(array $jobTargets): array
    {
        $map = [];
        foreach ($jobTargets as $t) {
            if (is_array($t) && is_string($t['ip'] ?? null) && is_int($t['port'] ?? null)) {
                $map[$t['ip'] . '|' . $t['port']] = hash('sha256', (string) ($t['cert_pin'] ?? ''));
            }
        }
        return $map;
    }

    /**
     * Take in what the agent read from one server (a full scan's 'winrm' results). Returns 'cert_changed' when the
     * server presented another certificate key than the pinned one for the first time (the caller alerts), 'pinned' when
     * this contact pinned the first key, 'ignored' for a server not listed or not in this job, else 'saved'.
     *
     * Only servers the job was handed out with count, and only while their pin is still the one sent ($sent, from
     * agent_jobs.winrm_sent, built by Sentinel at hand-out): a stale job can't undo an admin's accept or reset, and an
     * agent can't report on a server it wasn't asked to read.
     *
     * @param array<string,mixed> $r one entry of the results' 'winrm' list (untrusted)
     * @param array<string,string> $sent "ip|port" => SHA-256 of the pin sent (see sentMap())
     */
    public function saveResult(int $siteId, array $r, array $sent): string
    {
        $ip = is_string($r['ip'] ?? null) && filter_var($r['ip'], FILTER_VALIDATE_IP) !== false ? inet_ntop((string) inet_pton($r['ip'])) : '';
        $port = is_int($r['port'] ?? null) ? $r['port'] : 0;
        $stmt = $this->db->prepare('SELECT * FROM winrm_targets WHERE site_id = :s AND ip = :ip AND port = :p');
        $stmt->execute(['s' => $siteId, 'ip' => $ip, 'p' => $port]);
        $t = $stmt->fetch();
        if ($ip === '' || $t === false || !hash_equals((string) ($sent[$ip . '|' . $port] ?? ''), hash('sha256', (string) $t['cert_pin']))
            || (string) $t['pending_pin'] !== '') {
            return 'ignored';
        }
        $status = in_array($r['status'] ?? null, self::STATUSES, true) ? (string) $r['status'] : 'error';
        $error = WinRmInventory::clean($r['error'] ?? '', 255);
        $reportedPin = is_string($r['cert_pin'] ?? null) && WinRmInventory::validPin($r['cert_pin']) ? $r['cert_pin'] : '';
        $thumbprint = $reportedPin !== '' && is_string($r['cert_thumbprint'] ?? null) && preg_match('/^[0-9A-F]{40}$/', $r['cert_thumbprint']) === 1 ? $r['cert_thumbprint'] : '';
        $id = (int) $t['id'];
        if ($status === 'cert_changed') {
            if ((string) $t['cert_pin'] === '' || $reportedPin === (string) $t['cert_pin']) {
                // Nothing was pinned (or the "new" key is the pinned one): a confused or stale report. Keep the server as it was.
                $this->db->prepare("UPDATE winrm_targets SET status = 'error', error = :e, checked_at = UTC_TIMESTAMP() WHERE id = :id")
                    ->execute(['e' => 'unexpected certificate report', 'id' => $id]);
                return 'saved';
            }
            // Blocked until an admin accepts: pending_pin not empty keeps it out of the job. With no key read, a placeholder
            // still blocks (the admin can reset the pin once they know why).
            $this->db->prepare("UPDATE winrm_targets SET status = 'cert_changed', error = :e, pending_pin = :p, pending_thumbprint = :tp, pin_changed_at = UTC_TIMESTAMP(),
                                checked_at = UTC_TIMESTAMP() WHERE id = :id")
                ->execute(['e' => $error !== '' ? $error : 'the server\'s certificate key is not the pinned one', 'p' => $reportedPin !== '' ? $reportedPin : '-', 'tp' => $thumbprint, 'id' => $id]);
            return 'cert_changed';
        }
        $result = 'saved';
        // First contact: the agent read the key without signing in, then signed in pinned to exactly that key. A sign-in
        // that got past TLS (read, or refused by Windows) proves the server presented it: pin.
        if ((string) $t['cert_pin'] === '' && $reportedPin !== '' && in_array($status, ['ok', 'auth_failed'], true)) {
            $this->db->prepare('UPDATE winrm_targets SET cert_pin = :p, cert_thumbprint = :tp, pin_at = UTC_TIMESTAMP() WHERE id = :id AND cert_pin IS NULL')
                ->execute(['p' => $reportedPin, 'tp' => $thumbprint, 'id' => $id]);
            $result = 'pinned';
        }
        $parsed = $status === 'ok' ? self::validated($r) : null;
        if ($parsed === null) {
            // No answer is not evidence of a fix: the programs and updates from the last good read stay.
            $this->db->prepare('UPDATE winrm_targets SET status = :st, error = :e, checked_at = UTC_TIMESTAMP() WHERE id = :id')
                ->execute(['st' => $status === 'ok' ? 'error' : $status, 'e' => $status === 'ok' ? 'unreadable inventory' : $error, 'id' => $id]);
            return $result;
        }
        ['os' => $os, 'programs' => $programs, 'hotfixes' => $hotfixes] = $parsed;
        $this->db->beginTransaction();
        try {
            $this->db->prepare('DELETE FROM winrm_programs WHERE target_id = :id')->execute(['id' => $id]);
            foreach (array_chunk($programs, 500) as $chunk) {
                $sql = 'INSERT INTO winrm_programs (target_id, name, version, publisher) VALUES ' . implode(',', array_fill(0, count($chunk), '(?, ?, ?, ?)'));
                $this->db->prepare($sql)->execute(array_merge(...array_map(static fn (array $p): array => [$id, $p['name'], $p['version'], $p['publisher']], $chunk)));
            }
            $this->db->prepare('DELETE FROM winrm_hotfixes WHERE target_id = :id')->execute(['id' => $id]);
            foreach (array_chunk($hotfixes, 500) as $chunk) {
                $sql = 'INSERT IGNORE INTO winrm_hotfixes (target_id, kb) VALUES ' . implode(',', array_fill(0, count($chunk), '(?, ?)'));
                $this->db->prepare($sql)->execute(array_merge(...array_map(static fn (string $kb): array => [$id, $kb], $chunk)));
            }
            $this->db->prepare("UPDATE winrm_targets SET status = 'ok', error = '', checked_at = UTC_TIMESTAMP(), read_at = UTC_TIMESTAMP(),
                                product = :prod, caption = :cap, edition = :ed, install_type = :inst, display_version = :disp, arch = :arch, build = :b, ubr = :u,
                                computer_name = :name, boot_at = :boot, program_count = :n,
                                device_id = (SELECT d.id FROM devices d WHERE d.source = 'agent' AND d.site_id = :s AND d.ip_addresses = :ip AND d.removed_at IS NULL ORDER BY d.last_seen DESC LIMIT 1)
                                WHERE id = :id")
                ->execute(['prod' => $os['product'], 'cap' => $os['caption'], 'ed' => $os['edition'], 'inst' => $os['install'], 'disp' => $os['display'], 'arch' => $os['arch'],
                           'b' => (int) $os['build'], 'u' => (int) $os['ubr'], 'name' => $os['name'], 'boot' => $os['boot'] !== '' ? str_replace('T', ' ', $os['boot']) : null,
                           'n' => count($programs), 's' => $siteId, 'ip' => $ip, 'id' => $id]);
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        return $result;
    }

    /**
     * An agent's 'ok' report checked field by field again (the agent parsed it, but its report is still untrusted):
     * the same rules as WinRmInventory::parse(). null when the build is missing or a list is too long.
     *
     * @param array<string,mixed> $r
     * @return array{os:array<string,string>, programs:list<array{name:string, version:string, publisher:string}>, hotfixes:list<string>}|null
     */
    private static function validated(array $r): ?array
    {
        $o = is_array($r['os'] ?? null) ? $r['os'] : [];
        if (!is_string($o['build'] ?? null) || preg_match('/^\d{4,6}$/', $o['build']) !== 1) {
            return null;
        }
        $os = ['build' => $o['build'], 'ubr' => is_string($o['ubr'] ?? null) && preg_match('/^\d{1,7}$/', $o['ubr']) === 1 ? $o['ubr'] : '0'];
        foreach (['product' => 100, 'edition' => 60, 'install' => 30, 'display' => 20, 'arch' => 20, 'name' => 64, 'caption' => 150, 'boot' => 25] as $field => $max) {
            $os[$field] = WinRmInventory::clean($o[$field] ?? '', $max);
        }
        if ($os['boot'] !== '' && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/', $os['boot']) !== 1) {
            $os['boot'] = '';
        }
        $list = is_array($r['programs'] ?? null) ? $r['programs'] : [];
        $fixes = is_array($r['hotfixes'] ?? null) ? $r['hotfixes'] : [];
        if (count($list) > WinRmInventory::MAX_PROGRAMS || count($fixes) > WinRmInventory::MAX_HOTFIXES) {
            return null;
        }
        $programs = [];
        foreach ($list as $p) {
            $name = is_array($p) ? WinRmInventory::clean($p['name'] ?? '', 200) : '';
            if ($name !== '') {
                // The same name and version listed twice (both registry views) is kept once.
                $version = WinRmInventory::clean($p['version'] ?? '', 100);
                $programs[mb_strtolower($name) . "\0" . $version] = ['name' => $name, 'version' => $version, 'publisher' => WinRmInventory::clean($p['publisher'] ?? '', 150)];
            }
        }
        $hotfixes = [];
        foreach ($fixes as $h) {
            if (is_string($h) && preg_match('/^KB\d{6,8}$/', $h) === 1) {
                $hotfixes[$h] = true;
            }
        }
        return ['os' => $os, 'programs' => array_values($programs), 'hotfixes' => array_keys($hotfixes)];
    }

    /**
     * The programs a server reported at its last good read.
     *
     * @return list<array{name:string, version:string, publisher:string}>
     */
    public function programs(int $targetId): array
    {
        $stmt = $this->db->prepare('SELECT name, version, publisher FROM winrm_programs WHERE target_id = :id ORDER BY name, version');
        $stmt->execute(['id' => $targetId]);
        return $stmt->fetchAll();
    }

    /** The updates (KB numbers) a server reported at its last good read. @return list<string> */
    public function hotfixes(int $targetId): array
    {
        $stmt = $this->db->prepare('SELECT kb FROM winrm_hotfixes WHERE target_id = :id ORDER BY kb');
        $stmt->execute(['id' => $targetId]);
        return array_map('strval', $stmt->fetchAll(PDO::FETCH_COLUMN));
    }

    /** What a status means, for the Agents page. */
    public static function statusLabel(string $status): string
    {
        return match ($status) {
            'new' => __('not read yet (at the next full scan)'),
            'ok' => __('read'),
            'cert_changed' => __('certificate key changed: sign-in stopped'),
            'auth_failed' => __('sign-in refused'),
            'unreachable' => __('not reachable on the WinRM HTTPS port'),
            'not_ready' => __('waiting (no account on the agent yet)'),
            default => __('read failed'),
        };
    }
}
