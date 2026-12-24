<?php

declare(strict_types=1);

namespace Sentinel\Agent;

use Sentinel\Api\ApiKernel;
use Sentinel\Core\App;
use Sentinel\Core\Request;
use Sentinel\Core\Response;

/**
 * The agent API (/agent/v1), used only by on-premises agents. Agents always
 * connect out to Sentinel; Sentinel never connects to them.
 *
 * - POST /agent/v1/enrol   {code, hostname, version} -> agent ID, token (once), server public key
 * - POST /agent/v1/poll    {hostname, version, running[]} -> signed jobs to run, job IDs to stop
 * - POST /agent/v1/jobs/{id}/results  results of one job
 * - POST /agent/v1/secrets/{id}/ack   {ok, error}: the agent opened and kept (or refused) a sealed directory password
 * - POST /agent/v1/diagnostics        the agent's diagnostics report, when an admin asked for one
 * - POST /agent/v1/update/manifest    {version}: the signed agent release manifest (only to an agent asked to update)
 * - POST /agent/v1/update/file        {version, path}: one file of that release, base64
 * - POST /agent/v1/update/result      {version, ok, message}: the agent couldn't stage the update
 * - POST /agent/v1/prove              {agent_id, nonce, server} WITHOUT the agent's token: Sentinel signs the nonce,
 *                                     the agent and the address, and only for the address an admin set as the move
 *                                     target, so an agent can tell a new address really is this Sentinel before it
 *                                     sends it anything (a relay to another address gets no signature for its own URL)
 * - POST /agent/v1/move/check         a moved agent asks its original address for the current move (signed)
 * - POST /agent/v1/move/result        {server, ok, message}: what the agent did about a move
 *   (Sentinel only relays the release; the agent and its root helper accept it only when it is signed with the
 *   maintainer's release key they pinned at install.)
 *
 * The poll answer also carries the site's check-in interval and one-off requests from the Agents page ("restart":
 * the agent exits and its service starts it again; "diagnostics": send a report). Neither can make the agent scan or
 * run anything, so they need no signature.
 *
 * Sealed passwords: the poll body carries the agent's public key (box_public_key) and whether it holds a directory
 * password (holds_directory). The answer carries, signed with the server key, the sealed passwords waiting for it
 * (DirectoryRepository; Sentinel can't open them) and, when the site no longer wants it to keep one, an instruction
 * to delete it.
 *
 * Security assumptions: no session or cookies; poll and results need the
 * agent's bearer token (revocable); enrolment is limited per address and
 * needs a one-time code. Jobs are signed (AgentService) and the agent checks
 * them itself. Request bodies are size- and depth-limited JSON. Errors never
 * reveal internals.
 */
final class AgentKernel
{
    /** Largest results body (bytes) and JSON depth. */
    private const MAX_RESULTS = 16777216;

    /** Whether the last body() was refused for its size (one request per process). */
    private static bool $tooLarge = false;

    /** Update files one agent may fetch per minute: several whole releases, so a slow or repeated update never runs into it. */
    private const UPDATE_FILES_PER_MINUTE = 3000;
    private const MAX_DEPTH = 12;
    public const POLL_SECONDS = 60;
    /** An update request is handed out at most this often, this many minutes apart (scans go on in between). */
    public const UPDATE_HANDOUTS = 3;
    public const UPDATE_RETRY_MINUTES = 30;

    /** Handle one agent API request. */
    public static function handle(Request $request): Response
    {
        try {
            if ($request->method !== 'POST') {
                return ApiKernel::error(405, 'Method not allowed.');
            }
            if ($request->path === '/agent/v1/enrol') {
                return self::enrol($request);
            }
            if ($request->path === '/agent/v1/prove') {
                return self::prove($request);
            }
            $agent = App::agents()->authenticate($request->header('Authorization'));
            if ($agent === null) {
                return ApiKernel::error(401, 'Unknown or revoked agent token.')->header('WWW-Authenticate', 'Bearer');
            }
            // An update asks for each of its files (over 500) in its own request, so those have their own, larger allowance
            // (1.85.2): with the ordinary one every update was refused partway. Only files of a signed release are served.
            $limiter = App::limiter();
            $files = $request->path === '/agent/v1/update/file';
            $bucket = ($files ? 'agent-files:' : 'agent:') . (int) $agent['id'];
            if ($limiter->tooMany($bucket, $files ? self::UPDATE_FILES_PER_MINUTE : 120, 60)) {
                return ApiKernel::error(429, 'Too many requests.')->header('Retry-After', '60');
            }
            $limiter->hit($bucket);
            if ($request->path === '/agent/v1/poll') {
                return self::poll($request, $agent);
            }
            if (preg_match('#^/agent/v1/jobs/([1-9][0-9]{0,9})/results$#', $request->path, $m)) {
                return self::results($request, $agent, (int) $m[1]);
            }
            if (preg_match('#^/agent/v1/secrets/([1-9][0-9]{0,9})/ack$#', $request->path, $m)) {
                return self::ackSecret($agent, (int) $m[1]);
            }
            if ($request->path === '/agent/v1/move/check') {
                // A moved agent asks its configured (original) address now and then what it should use: the signed
                // current move address, '' for none. Lets Sentinel recall agents from an address that took them over.
                $mv = App::agentMove();
                return ApiKernel::json(App::agentSigner()->sign(['v' => 1, 'type' => 'agent_move_status', 'agent_id' => (int) $agent['id'],
                    'server' => $mv['url'], 'move_id' => $mv['id'], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z')]));
            }
            if ($request->path === '/agent/v1/move/result') {
                $body = self::body(8192) ?? [];
                App::agents()->saveMoveResult((int) $agent['id'], self::short($body['server'] ?? '', 255), ($body['ok'] ?? false) === true, self::short($body['message'] ?? '', 300));
                self::auditLimited($agent, 'agent.move_reported', ['client_id' => (int) $agent['client_id'], 'ok' => ($body['ok'] ?? false) === true]);
                return ApiKernel::json(['ok' => true]);
            }
            if (in_array($request->path, ['/agent/v1/update/manifest', '/agent/v1/update/file', '/agent/v1/update/result'], true)) {
                return self::update($request->path, $agent);
            }
            if ($request->path === '/agent/v1/diagnostics') {
                $body = self::body(65536);
                if ($body === null) {
                    return ApiKernel::error(400, 'Send the diagnostics as a JSON object.');
                }
                App::agents()->saveDiagnostics((int) $agent['id'], $body);
                return ApiKernel::json(['ok' => true]);
            }
            return ApiKernel::error(404, 'Not found.');
        } catch (\Throwable $ex) {
            error_log('[msp-sentinel] agent API ' . get_class($ex) . ': ' . $ex->getMessage() . ' in ' . $ex->getFile() . ':' . $ex->getLine());
            return ApiKernel::error(500, 'Internal error. It has been logged for the administrator.');
        }
    }

    /** POST /agent/v1/enrol */
    private static function enrol(Request $request): Response
    {
        $limiter = App::limiter();
        $bucket = 'agent-enrol:' . $request->ip();
        if ($limiter->tooMany($bucket, 10, 3600)) {
            return ApiKernel::error(429, 'Too many enrollment attempts. Try again later.')->header('Retry-After', '3600');
        }
        $body = self::body(65536);
        if ($body === null || !is_string($body['code'] ?? null)) {
            return ApiKernel::error(400, 'Send {"code": "..."} as JSON.');
        }
        $result = App::agents()->enrol($body['code'], self::short($body['hostname'] ?? '', 255), self::short($body['version'] ?? '', 20), $request->ip());
        if ($result === null) {
            $limiter->hit($bucket);
            return ApiKernel::error(403, 'The enrollment code is unknown, already used or expired. Create a new one in Sentinel.');
        }
        App::audit()->log('agent.enrolled', null, null, 'agent', $result['agent_id'], ['client_id' => $result['client_id'], 'site_id' => $result['site_id']], $request->ip());
        // The agent pins the key, its site and its client: it refuses jobs for any other site or client.
        return ApiKernel::json(['agent_id' => $result['agent_id'], 'site_id' => $result['site_id'], 'client_id' => $result['client_id'], 'token' => $result['token'],
                                'server_public_key' => App::agentSigner()->publicKey(), 'poll_seconds' => self::POLL_SECONDS,
                                // The agent release key (public half): agents pin it now, so updates work without a site visit.
                                'release_public_key' => App::agentRelease()->publicKey()], 201);
    }

    /**
     * POST /agent/v1/poll
     *
     * @param array<string,mixed> $agent
     */
    private static function poll(Request $request, array $agent): Response
    {
        $body = self::body(65536) ?? [];
        App::agents()->touch((int) $agent['id'], $request->ip(), self::short($body['hostname'] ?? $agent['hostname'], 255), self::short($body['version'] ?? $agent['version'], 20));
        if (is_string($body['box_public_key'] ?? null)
            && App::agents()->setBoxKey((int) $agent['id'], (string) $agent['box_public_key'], (string) $agent['box_key_pending'], $body['box_public_key']) === 'pending') {
            // Not used until an admin approves it on the Agents page (compare the fingerprint with the agent's status).
            self::auditLimited($agent, 'agent.key_change_pending', ['client_id' => (int) $agent['client_id'],
                'fingerprint' => \Sentinel\AgentClient\AgentKey::fingerprint($body['box_public_key'])], $request->ip());
        }
        // 1.78: the agent's own SSH public key (ed25519), shown to admins to add to the servers' authorized_keys. Only the
        // public half, checked for shape; an idle check-in sends it.
        if (is_string($body['ssh_public_key'] ?? null) && $body['ssh_public_key'] !== (string) ($agent['ssh_public_key'] ?? '')
            && preg_match('~^ssh-ed25519 [A-Za-z0-9+/]{60,100}={0,2}( [\w.@-]{1,64})?$~', $body['ssh_public_key']) === 1) {
            App::db()->prepare('UPDATE agents SET ssh_public_key = :k WHERE id = :id')->execute(['k' => $body['ssh_public_key'], 'id' => (int) $agent['id']]);
            if ((string) ($agent['ssh_public_key'] ?? '') !== '') { // a different key than before: worth a look before it is copied to a server
                self::auditLimited($agent, 'agent.ssh_key_changed', ['client_id' => (int) $agent['client_id']], $request->ip());
            }
        }
        $paused = (int) $agent['is_archived'] === 1 || (int) $agent['client_paused'] === 1 || (int) $agent['site_paused'] === 1 || App::scope()->globallyPaused();
        $running = array_values(array_filter((array) ($body['running'] ?? []), static fn ($id): bool => is_int($id) && $id > 0));
        $stop = App::agents()->jobsToStop((int) $agent['id']);
        $jobs = [];
        foreach ($running as $id) {
            $job = App::agents()->job((int) $agent['id'], $id);
            // Kill switch, a scheduled scan whose window closed (it resumes in the next window), or an authorization that
            // ended or was revoked since the scan started (1.85.2): stop.
            if ($paused || $job === null || !AgentService::inWindow($job, $agent)
                || !App::agents()->authorisationCurrent((int) $job['authorisation_id'], \Sentinel\Scope\ScopeService::today((string) $agent['timezone']))) {
                $stop[] = $id;
            }
        }
        // Still working on the rest: keep them alive.
        App::agents()->extendLease((int) $agent['id'], array_values(array_diff($running, $stop)));
        // Only a check-in that can act on them gets jobs and one-off requests: the agent says "idle" from its main loop,
        // and "not idle" from check-ins during a scan and from its status command (both ignore jobs and requests, so
        // anything handed to them would be lost). Older agents don't say: they get jobs when not running one, never
        // requests (they can't act on them).
        $idle = $body['idle'] ?? null;
        $requests = $idle === true ? App::agents()->takeRequests((int) $agent['id']) : [];
        if ($requests !== []) {
            App::audit()->log('agent.requests_handed_out', null, null, 'agent', (int) $agent['id'], ['client_id' => (int) $agent['client_id'], 'requests' => array_keys($requests)], $request->ip());
        }
        // How the agent is installed (1.36): '' (machine or VM), 'docker' (updated by pulling a new image) or 'lxc'.
        $install = in_array($body['install'] ?? '', ['', 'docker', 'lxc'], true) ? (string) ($body['install'] ?? '') : '';
        if (array_key_exists('install', $body) && $install !== (string) ($agent['install_type'] ?? '')) {
            App::db()->prepare('UPDATE agents SET install_type = :t WHERE id = :id')->execute(['t' => $install, 'id' => (int) $agent['id']]);
            $agent['install_type'] = $install;
        }
        if ($install === 'docker') {
            // A Docker agent has no update helper: an earlier request ends here instead of being handed out.
            $cleared = App::db()->prepare("UPDATE agents SET update_to = '' WHERE id = :id AND update_to <> ''");
            $cleared->execute(['id' => (int) $agent['id']]);
            if ($cleared->rowCount() > 0) {
                App::audit()->log('agent.update_skipped', null, null, 'agent', (int) $agent['id'], ['client_id' => (int) $agent['client_id'], 'reason' => 'docker: update by pulling the new image'], $request->ip());
            }
        }
        // An update request the agent reports back on: the helper's result (what it installed, or why not).
        if (is_array($body['update_result'] ?? null) && is_string($body['update_result']['version'] ?? null)) {
            $r = $body['update_result'];
            App::agents()->saveUpdateResult((int) $agent['id'], self::short($r['version'], 20), ($r['ok'] ?? false) === true, self::short($r['message'] ?? '', 300),
                self::short($body['version'] ?? '', 20), self::short($r['request'] ?? '', 30));
        }
        // Update: at an idle check-in, when an admin asked and the agent isn't on that version yet (signed by Sentinel's
        // key only to say "this server asks"; the code itself must carry the release key's signature). Alone, like a restart.
        $update = null;
        // The agent now runs the version asked for (its result may have been lost): the request is done.
        if ((string) ($body['version'] ?? '') !== '') {
            App::db()->prepare("UPDATE agents SET update_to = '' WHERE id = :id AND update_to <> '' AND update_to = :v")->execute(['id' => (int) $agent['id'], 'v' => (string) $body['version']]);
        }
        // Read again: the result just reported may have ended the request.
        $now = App::db()->query('SELECT update_to, update_requested_at, update_handouts, (update_handed_at IS NULL OR update_handed_at < UTC_TIMESTAMP() - INTERVAL '
            . self::UPDATE_RETRY_MINUTES . ' MINUTE) AS due FROM agents WHERE id = ' . (int) $agent['id'])->fetch();
        $updateTo = (string) ($now['update_to'] ?? '');
        if ($idle === true && !isset($requests['restart']) && $updateTo !== '' && $updateTo !== (string) ($body['version'] ?? '') && (int) $now['due'] === 1) {
            if ((int) $now['update_handouts'] >= self::UPDATE_HANDOUTS) {
                // Handed out several times without a result: the helper isn't working. End it; scans go on.
                App::agents()->saveUpdateResult((int) $agent['id'], $updateTo, false, 'No result from the agent\'s update helper after ' . self::UPDATE_HANDOUTS
                    . ' attempts (is sentinel-agent-update.path running on the appliance?). Upgrade by hand.', (string) ($body['version'] ?? ''), (string) $now['update_requested_at']);
            } else {
                App::db()->prepare('UPDATE agents SET update_handed_at = UTC_TIMESTAMP(), update_handouts = update_handouts + 1 WHERE id = :id')->execute(['id' => (int) $agent['id']]);
                $update = App::agentSigner()->sign(['v' => 1, 'type' => 'agent_update', 'agent_id' => (int) $agent['id'], 'site_id' => (int) $agent['site_id'],
                    'client_id' => (int) $agent['client_id'], 'version' => $updateTo, 'request' => (string) $now['update_requested_at'], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z')]);
            }
        }
        // Move to a new Sentinel address (Administration, System): at an idle check-in, to agents not there yet, unless
        // this agent already failed to move to that address since it was set. Signed: the agent checks it, then asks
        // the new address to prove it holds this Sentinel's key before it switches.
        // The address the agent says it uses: only a plain http(s) URL is kept (anything else is ignored), and the audit
        // entry is rate-limited, so an agent that flips between two addresses can't flood the log.
        $server = is_string($body['server'] ?? null) ? self::short($body['server'], 255) : '';
        if ($server !== '' && self::isServerUrl($server) && $server !== (string) ($agent['server_url'] ?? '')) {
            App::db()->prepare('UPDATE agents SET server_url = :u WHERE id = :id')->execute(['u' => $server, 'id' => (int) $agent['id']]);
            self::auditLimited($agent, 'agent.address_changed', ['client_id' => (int) $agent['client_id'], 'server' => $server], $request->ip());
        }
        $move = null;
        $mv = App::agentMove();
        // Only to agents that prove a new address safely (1.23.1+: no token before the proof, proof bound to the address).
        $agentVersion = (string) ($body['version'] ?? '');
        $safeMover = preg_match('/^\d+\.\d+\.\d+$/', $agentVersion) === 1 && version_compare($agentVersion, '1.23.1', '>=');
        if ($idle === true && $update === null && !isset($requests['restart']) && $mv['url'] !== '' && !$mv['complete'] && $safeMover && is_string($body['server'] ?? null)
            && rtrim($body['server'], '/') !== rtrim($mv['url'], '/') && !App::agents()->moveFailedSince((int) $agent['id'], $mv['url'], $mv['requested_at'])
            && App::agents()->takeMoveHandout((int) $agent['id'], $mv['id'])) {
            $move = App::agentSigner()->sign(['v' => 1, 'type' => 'agent_move', 'agent_id' => (int) $agent['id'], 'site_id' => (int) $agent['site_id'], 'client_id' => (int) $agent['client_id'],
                'server' => $mv['url'], 'ca_pem' => $mv['ca'], 'move_id' => $mv['id'], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z')]);
        }
        // The agent release key: offered (signed with this server's key) to agents that have none pinned, or that hold an
        // older key of the rotation chain (with the statements from that key on, each signed by the key before). Hourly at
        // most. Root's update helper on the appliance checks it all again before pinning.
        $keyOffer = null;
        if (is_string($body['release_key_fp'] ?? null)) {
            $fpSeen = self::short($body['release_key_fp'], 40);
            if ($fpSeen !== (string) ($agent['release_key_fp'] ?? '')) {
                App::db()->prepare('UPDATE agents SET release_key_fp = :f WHERE id = :id')->execute(['f' => $fpSeen, 'id' => (int) $agent['id']]);
            }
            $rkey = App::agentRelease()->publicKey();
            $rotations = null;
            if ($fpSeen !== '' && $rkey !== '') {
                $chain = App::releaseKey()['chain'];
                foreach ($chain as $i => $link) {
                    if ($fpSeen === \Sentinel\System\ReleaseManifest::keyFingerprint($link['old_key'])) {
                        $rotations = array_map(static fn (array $l): array => ['statement' => $l['statement'], 'signature' => $l['signature']], array_slice($chain, $i));
                        break;
                    }
                }
            }
            if ($idle === true && $rkey !== '' && $fpSeen !== \Sentinel\System\ReleaseManifest::keyFingerprint($rkey) && ($fpSeen === '' || $rotations !== null)
                && App::agents()->takeKeyOffer((int) $agent['id'])) {
                $keyOffer = App::agentSigner()->sign(['v' => 1, 'type' => 'agent_release_key', 'agent_id' => (int) $agent['id'], 'site_id' => (int) $agent['site_id'],
                    'client_id' => (int) $agent['client_id'], 'key' => $rkey, 'rotations' => $rotations ?? [], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z')]);
            }
        }
        // A restart, an update or a move goes out alone: jobs in the same answer would be marked sent and never run.
        $giveJobs = !$paused && !isset($requests['restart']) && $update === null && $move === null && ($idle === true || ($idle === null && $running === []));
        if ($giveJobs) {
            foreach (App::agents()->jobsFor((int) $agent['id']) as $job) {
                if (!AgentService::inWindow($job, $agent)) {
                    continue; // scheduled jobs start only inside the scan window
                }
                $signed = App::agentService()->signedJob($job, $agent);
                if ($signed === null) {
                    App::agents()->finishJob((int) $job['id'], 'cancelled', ['messages' => [$job['kind'] === 'engagement'
                        ? __('Canceled: the engagement is no longer active (stopped, or its window ended), or the site has no valid internal authorization.')
                        : __('Canceled: the site has no valid internal authorization any more.')]]);
                    continue;
                }
                // The Linux servers this job may report on, with the pin each was sent with (read back from what was signed).
                $payload = json_decode($signed['payload'], true);
                App::agents()->markSent((int) $job['id'], SshRepository::sentMap(is_array($payload['ssh'] ?? null) ? $payload['ssh'] : []),
                    \Sentinel\Agent\WinRmRepository::sentMap(is_array($payload['winrm'] ?? null) ? $payload['winrm'] : []));
                $jobs[] = $signed;
            }
        }
        return ApiKernel::json(['jobs' => $jobs, 'stop' => array_values(array_unique($stop)), 'paused' => $paused,
                                'poll_seconds' => max(30, min(600, (int) ($agent['agent_poll_seconds'] ?? self::POLL_SECONDS)))] + $requests + ($update !== null ? ['update' => $update] : []) + ($move !== null ? ['move' => $move] : []) + ($keyOffer !== null ? ['release_key' => $keyOffer] : [])
            + self::secrets($agent, ($body['holds_directory'] ?? false) === true, is_string($body['directory_username'] ?? null) ? $body['directory_username'] : null,
                ($body['holds_snmp'] ?? false) === true, is_string($body['snmp_username'] ?? null) ? $body['snmp_username'] : null,
                ($body['holds_ssh'] ?? false) === true, is_string($body['ssh_username'] ?? null) ? $body['ssh_username'] : null,
                ($body['holds_winrm'] ?? false) === true, is_string($body['winrm_username'] ?? null) ? $body['winrm_username'] : null));
    }

    /**
     * POST /agent/v1/jobs/{id}/results
     *
     * @param array<string,mixed> $agent
     */
    private static function results(Request $request, array $agent, int $jobId): Response
    {
        $job = App::agents()->job((int) $agent['id'], $jobId);
        if ($job === null) {
            return ApiKernel::error(404, 'Not found.');
        }
        // Compressed when they were too large for the web server (1.85.2); the unpacked size is limited just the same.
        $body = self::body(self::MAX_RESULTS, strtolower((string) $request->header('Content-Encoding')) === 'gzip');
        if ($body === null) {
            return self::$tooLarge ? ApiKernel::error(413, 'The results are larger than 16 MB.') : ApiKernel::error(400, 'Send the results as a JSON object (at most 16 MB).');
        }
        // Claim the job first: a second upload of the same results (a retry) is answered 409 and not processed twice.
        if (!App::agents()->claimIngest($jobId)) {
            return ApiKernel::error(409, 'This job is already finished, canceled or expired.');
        }
        set_time_limit(900);
        try {
            $stats = App::agentService()->ingest($job, $agent, $body);
        } catch (\Throwable $ex) {
            App::agents()->finishJob($jobId, 'failed', ['messages' => [__('The results could not be saved. It has been logged for the administrator.')]]);
            throw $ex;
        }
        return ApiKernel::json(['ok' => true] + $stats);
    }

    /**
     * Sealed directory passwords for this agent (signed, so the agent can tell they came through its pinned server),
     * and a signed instruction to delete the one it holds when its site no longer wants that.
     *
     * @param array<string,mixed> $agent
     * @return array<string,mixed>
     */
    private static function secrets(array $agent, bool $holds, ?string $heldUser, bool $holdsSnmp = false, ?string $snmpUser = null,
                                    bool $holdsSsh = false, ?string $sshUser = null, bool $holdsWinrm = false, ?string $winrmUser = null): array
    {
        $out = [];
        $signer = App::agentSigner();
        $sent = [];
        foreach (App::directory()->dropsFor((int) $agent['id']) as $d) {
            // 1.71: each box says what it is for (the directory password or the SNMP credentials); the agent keeps them apart.
            $purpose = isset(\Sentinel\Agent\DirectoryRepository::PURPOSES[(string) $d['purpose']]) ? (string) $d['purpose'] : 'directory_password';
            $sent[$purpose] = true;
            $out['secrets'][] = $signer->sign(['v' => 1, 'type' => 'agent_secret', 'purpose' => $purpose, 'drop_id' => (int) $d['id'],
                'agent_id' => (int) $agent['id'], 'site_id' => (int) $agent['site_id'], 'client_id' => (int) $agent['client_id'],
                'nonce' => (string) $d['nonce'], 'username' => (string) $d['username'], 'sealed' => (string) $d['sealed'],
                'expires_at' => str_replace(' ', 'T', (string) $d['expires_at']) . 'Z']);
        }
        if ($holdsSnmp && !isset($sent['snmp']) && App::snmpSettings()->shouldForget((int) $agent['id'], (int) $agent['site_id'], $snmpUser)) {
            $out['forget_snmp'] = $signer->sign(['v' => 1, 'type' => 'agent_forget', 'purpose' => 'snmp', 'agent_id' => (int) $agent['id'],
                'site_id' => (int) $agent['site_id'], 'client_id' => (int) $agent['client_id'], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z')]);
        }
        if ($holdsSsh && !isset($sent['ssh']) && App::sshInventory()->shouldForget((int) $agent['id'], (int) $agent['site_id'], $sshUser)) {
            $out['forget_ssh'] = $signer->sign(['v' => 1, 'type' => 'agent_forget', 'purpose' => 'ssh', 'agent_id' => (int) $agent['id'],
                'site_id' => (int) $agent['site_id'], 'client_id' => (int) $agent['client_id'], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z')]);
        }
        if ($holdsWinrm && !isset($sent['winrm']) && App::winrmInventory()->shouldForget((int) $agent['id'], (int) $agent['site_id'], $winrmUser)) {
            $out['forget_winrm'] = $signer->sign(['v' => 1, 'type' => 'agent_forget', 'purpose' => 'winrm', 'agent_id' => (int) $agent['id'],
                'site_id' => (int) $agent['site_id'], 'client_id' => (int) $agent['client_id'], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z')]);
        }
        if ($holds && !isset($sent['directory_password']) && App::directory()->shouldForget((int) $agent['id'], (int) $agent['site_id'], $heldUser)) {
            $out['forget'] = $signer->sign(['v' => 1, 'type' => 'agent_forget', 'purpose' => 'directory_password', 'agent_id' => (int) $agent['id'],
                'site_id' => (int) $agent['site_id'], 'client_id' => (int) $agent['client_id'], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z')]);
        }
        return $out;
    }

    /**
     * POST /agent/v1/prove (no token: the agent sends nothing secret to an address before it is proven). Signs only for
     * the move address an admin set, for an active agent; rate-limited per address.
     */
    private static function prove(Request $request): Response
    {
        $limiter = App::limiter();
        $bucket = 'agent-prove:' . $request->ip();
        if ($limiter->tooMany($bucket, 60, 3600)) {
            return ApiKernel::error(429, 'Too many requests.')->header('Retry-After', '3600');
        }
        $limiter->hit($bucket);
        $body = self::body(4096) ?? [];
        $nonce = is_string($body['nonce'] ?? null) && preg_match('/^[0-9a-f]{32,64}$/', $body['nonce']) === 1 ? $body['nonce'] : '';
        $agentId = is_int($body['agent_id'] ?? null) ? $body['agent_id'] : 0;
        $server = is_string($body['server'] ?? null) ? rtrim($body['server'], '/') : '';
        $move = App::agentMove()['url'];
        $active = $agentId > 0 && (int) App::db()->query("SELECT COUNT(*) FROM agents WHERE status = 'active' AND id = " . $agentId)->fetchColumn() === 1;
        if ($nonce === '' || !$active || $move === '' || $server !== rtrim($move, '/')) {
            return ApiKernel::error(404, 'No move to that address.');
        }
        return ApiKernel::json(App::agentSigner()->sign(['v' => 1, 'type' => 'agent_prove', 'agent_id' => $agentId, 'nonce' => $nonce, 'server' => $server]));
    }

    /**
     * The update endpoints. Only an agent an admin asked to update gets the release, and only that version.
     *
     * @param array<string,mixed> $agent
     */
    private static function update(string $path, array $agent): Response
    {
        $body = self::body(8192) ?? [];
        $version = is_string($body['version'] ?? null) ? $body['version'] : '';
        if ($path === '/agent/v1/update/result') {
            App::agents()->saveUpdateResult((int) $agent['id'], self::short($version, 20), ($body['ok'] ?? false) === true, self::short($body['message'] ?? '', 300),
                (string) $agent['version'], self::short($body['request'] ?? '', 30));
            self::auditLimited($agent, 'agent.update_reported', ['client_id' => (int) $agent['client_id'], 'version' => self::short($version, 20), 'ok' => ($body['ok'] ?? false) === true]);
            return ApiKernel::json(['ok' => true]);
        }
        if ($version === '' || $version !== (string) ($agent['update_to'] ?? '')) {
            return ApiKernel::error(404, 'No update was asked for this agent.');
        }
        $release = App::agentRelease();
        if ($path === '/agent/v1/update/manifest') {
            $m = $release->manifestFor($version);
            return $m === null ? ApiKernel::error(404, 'No signed release of that version here.') : ApiKernel::json($m);
        }
        $file = is_string($body['path'] ?? null) ? $release->file($version, $body['path']) : null;
        return $file === null ? ApiKernel::error(404, 'Not part of the signed release.') : ApiKernel::json(['content' => base64_encode($file)]);
    }

    /**
     * POST /agent/v1/secrets/{id}/ack: the agent opened and kept a sealed password (ok true), or couldn't (error).
     *
     * @param array<string,mixed> $agent
     */
    private static function ackSecret(array $agent, int $dropId): Response
    {
        $body = self::body(4096) ?? [];
        $ok = ($body['ok'] ?? false) === true;
        $purpose = App::directory()->acknowledge((int) $agent['id'], $dropId, $ok, self::short($body['error'] ?? '', 200));
        if ($purpose === null) {
            return ApiKernel::error(404, 'Not found.');
        }
        $what = match ($purpose) { 'snmp' => 'snmp_credentials', 'ssh' => 'ssh_password', 'winrm' => 'winrm_account', default => 'directory_password' };
        App::audit()->log('agent.' . $what . ($ok ? '_received' : '_refused'), null, null, 'agent', (int) $agent['id'], ['client_id' => (int) $agent['client_id'], 'site_id' => (int) $agent['site_id']]);
        return ApiKernel::json(['ok' => true]);
    }

    /**
     * The request body as a JSON object, or null (too large, too deep, not an object).
     *
     * @return array<string,mixed>|null
     */
    private static function body(int $max, bool $gzip = false): ?array
    {
        $raw = (string) file_get_contents('php://input', false, null, 0, $max + 1);
        if ($gzip && strlen($raw) <= $max) {
            // At most $max + 1 bytes are ever unpacked, so a small body can't expand into all of the memory.
            $plain = @gzdecode($raw, $max + 1);
            self::$tooLarge = $plain === false && str_starts_with($raw, "\x1f\x8b"); // more than that, or a damaged stream
            $raw = (string) $plain;
        }
        self::$tooLarge = self::$tooLarge || strlen($raw) > $max;
        if ($raw === '' || strlen($raw) > $max) {
            return null;
        }
        try {
            $data = json_decode($raw, true, self::MAX_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        return is_array($data) && !array_is_list($data) ? $data : null;
    }

    /** At most this many audit entries of one kind per agent per hour from agent reports (the state is still saved). */
    public const AUDIT_PER_HOUR = 20;

    /**
     * Audit an event an agent reports about itself, at most AUDIT_PER_HOUR times per agent and kind per hour.
     *
     * Untrusted: everything in $details came from the agent (already shortened and cleaned by the caller). Security
     * assumption: a compromised agent could otherwise send these reports in a loop and bury real entries in the audit
     * log; past the limit the report is still saved on the agent, only the log entry is skipped.
     *
     * @param array<string,mixed> $agent
     * @param array<string,mixed> $details
     */
    private static function auditLimited(array $agent, string $action, array $details, ?string $ip = null): void
    {
        $limiter = App::limiter();
        $bucket = 'agent-audit:' . (int) $agent['id'] . ':' . $action;
        if ($limiter->tooMany($bucket, self::AUDIT_PER_HOUR, 3600)) {
            return;
        }
        $limiter->hit($bucket);
        App::audit()->log($action, null, null, 'agent', (int) $agent['id'], $details, $ip);
    }

    /** Whether an address an agent reports looks like a Sentinel address: an http(s) URL with a host and nothing odd. */
    private static function isServerUrl(string $url): bool
    {
        if (filter_var($url, FILTER_VALIDATE_URL) === false) {
            return false;
        }
        $parts = parse_url($url);
        return is_array($parts) && in_array(strtolower((string) ($parts['scheme'] ?? '')), ['http', 'https'], true)
            && ($parts['host'] ?? '') !== '' && !isset($parts['user']) && !isset($parts['pass']);
    }

    /** A scalar from the body as a short clean string. */
    private static function short(mixed $v, int $max): string
    {
        return \Sentinel\Inventory\InventoryRepository::clean($v, $max);
    }
}
