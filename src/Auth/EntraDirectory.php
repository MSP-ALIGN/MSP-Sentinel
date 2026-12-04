<?php

declare(strict_types=1);

namespace Sentinel\Auth;

/**
 * Reads the Microsoft 365 directory (Entra ID) for admin-side Microsoft sign-in (1.75): finding a user's account to
 * link, and whether linked accounts are still enabled. Uses the app's own identity (client credentials with the client
 * secret Sentinel already keeps for sign-in) and the read-only application permission User.Read.All, which "Connect to
 * Microsoft 365" grants. It only ever reads users; nothing is written to Microsoft.
 *
 * Untrusted: every answer from Microsoft (the token endpoint and Graph). Object IDs must be GUIDs, names are cut to
 * length, and only the fields asked for are used. The search text is an admin's input: quotes and backslashes are
 * removed and it is cut short before it goes into Graph's $search.
 *
 * Security assumptions:
 * - The tenant, client ID and secret come from Sentinel's settings (the secret is stored encrypted), never from a
 *   request. Errors never contain the token or the secret.
 * - HTTPS only (plain HTTP only for the test suite's mock), no redirects followed, answers capped in size.
 * - Guests from other directories (userType Guest) are never offered for linking.
 */
final class EntraDirectory
{
    public const GRAPH = 'https://graph.microsoft.com/v1.0';
    /** Graph's $filter "id in (...)" takes at most 15 values. */
    private const CHUNK = 15;
    private const MAX_BYTES = 2_000_000;

    private ?string $token = null;

    /**
     * @param string $tenant    the tenant ID (a GUID)
     * @param string $client    the application (client) ID
     * @param string $secret    the client secret (from the encrypted settings; never logged)
     * @param string $authority sign-in service, e.g. https://login.microsoftonline.com (the test mock otherwise)
     * @param string $graph     Microsoft Graph's address (the test mock otherwise)
     * @param bool   $allowHttp only for the test suite's mock
     */
    public function __construct(
        private readonly string $tenant,
        private readonly string $client,
        private readonly string $secret,
        private readonly string $authority = EntraSso::DEFAULT_AUTHORITY,
        private readonly string $graph = self::GRAPH,
        private readonly bool $allowHttp = false,
    ) {
    }

    /**
     * Accounts in the directory whose name, sign-in name or email starts with the text (at most 15), members only.
     *
     * @param string $text Untrusted (an admin's search).
     * @return list<array{id:string, name:string, upn:string, email:string, enabled:bool}>
     * @throws SsoException
     */
    public function search(string $text): array
    {
        $q = mb_substr(trim((string) preg_replace('/["\\\\\x00-\x1F]/u', '', $text)), 0, 60);
        if (mb_strlen($q) < 2) {
            return [];
        }
        $search = '"displayName:' . $q . '" OR "userPrincipalName:' . $q . '" OR "mail:' . $q . '"';
        $data = $this->get('/users?$search=' . rawurlencode($search) . '&$select=id,displayName,userPrincipalName,mail,accountEnabled,userType&$top=15', ['ConsistencyLevel: eventual']);
        $out = [];
        foreach ((array) ($data['value'] ?? []) as $u) {
            $row = is_array($u) ? self::row($u) : null;
            if ($row !== null && strcasecmp((string) ($u['userType'] ?? 'Member'), 'Guest') !== 0) {
                $out[] = $row;
            }
        }
        return $out;
    }

    /**
     * One account by its object ID, or null when there is none (deleted, or never existed). Guests come back with
     * guest = true so the caller can refuse them.
     *
     * @return array{id:string, name:string, upn:string, email:string, enabled:bool, guest:bool}|null
     * @throws SsoException
     */
    public function find(string $oid): ?array
    {
        if (!EntraSso::validGuid($oid)) {
            return null;
        }
        [$status, $data] = $this->request('/users/' . rawurlencode($oid) . '?$select=id,displayName,userPrincipalName,mail,accountEnabled,userType');
        if ($status === 404) {
            return null;
        }
        $this->check($status);
        $row = self::row($data);
        return $row === null ? null : $row + ['guest' => strcasecmp((string) ($data['userType'] ?? 'Member'), 'Guest') === 0];
    }

    /**
     * Whether each account is enabled: object ID => true/false. Accounts Microsoft no longer has are missing from the
     * answer (deleted).
     *
     * @param list<string> $oids
     * @return array<string,bool>
     * @throws SsoException
     */
    public function enabled(array $oids): array
    {
        $oids = array_values(array_unique(array_filter($oids, [EntraSso::class, 'validGuid'])));
        $out = [];
        foreach (array_chunk($oids, self::CHUNK) as $chunk) {
            // Only GUIDs (checked above) go into the filter.
            $filter = 'id in (' . implode(',', array_map(static fn (string $id): string => "'" . $id . "'", $chunk)) . ')';
            $data = $this->get('/users?$filter=' . rawurlencode($filter) . '&$select=id,accountEnabled&$top=' . self::CHUNK);
            $found = 0;
            foreach ((array) ($data['value'] ?? []) as $u) {
                $id = is_array($u) ? strtolower((string) ($u['id'] ?? '')) : '';
                if (in_array($id, $chunk, true) && is_bool($u['accountEnabled'] ?? null)) {
                    $out[$id] = $u['accountEnabled'];
                    $found++;
                }
            }
            // None of three or more accounts: a wrong tenant or a Graph problem, not mass deletion (1.75 review).
            if ($found === 0 && count($chunk) >= 3) {
                throw new SsoException(__('Microsoft returned none of the {n} linked accounts asked for; nobody was blocked. Check the tenant and the app\'s permissions.', ['n' => count($chunk)]));
            }
        }
        return $out;
    }

    /**
     * A directory account as Sentinel uses it, or null when the answer doesn't look like one.
     *
     * @param array<string,mixed> $u
     * @return array{id:string, name:string, upn:string, email:string, enabled:bool}|null
     */
    private static function row(array $u): ?array
    {
        $id = strtolower(is_string($u['id'] ?? null) ? $u['id'] : '');
        if (!EntraSso::validGuid($id)) {
            return null;
        }
        $clean = static fn (mixed $v, int $max): string => mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]/u', '', is_string($v) ? $v : '')), 0, $max);
        return ['id' => $id, 'name' => $clean($u['displayName'] ?? '', 200), 'upn' => $clean($u['userPrincipalName'] ?? '', 200),
            'email' => $clean($u['mail'] ?? '', 200), 'enabled' => ($u['accountEnabled'] ?? true) !== false];
    }

    /**
     * A Graph GET that must succeed.
     *
     * @param list<string> $headers
     * @return array<string,mixed>
     * @throws SsoException
     */
    private function get(string $path, array $headers = []): array
    {
        [$status, $data] = $this->request($path, $headers);
        $this->check($status);
        return $data;
    }

    /** @throws SsoException */
    private function check(int $status): void
    {
        if ($status === 401 || $status === 403) {
            throw new SsoException(__('Sentinel may not read your Microsoft 365 directory yet. Click "Connect to Microsoft 365" under Integrations → Sign in with Microsoft again to grant it (read users only).'), 403);
        }
        if ($status < 200 || $status >= 300) {
            throw new SsoException(__('Microsoft Graph refused a request (HTTP {s}).', ['s' => $status]));
        }
    }

    /**
     * One Graph GET with the app's token.
     *
     * @param list<string> $headers
     * @return array{0:int, 1:array<string,mixed>}
     * @throws SsoException
     */
    private function request(string $path, array $headers = []): array
    {
        return $this->send('GET', rtrim($this->graph, '/') . $path, null, array_merge(['Authorization: Bearer ' . $this->token()], $headers));
    }

    /**
     * The app's own access token for Graph (client credentials), kept for this object's lifetime (one request or one
     * check run).
     *
     * @throws SsoException
     */
    private function token(): string
    {
        if ($this->token !== null) {
            return $this->token;
        }
        if (!EntraSso::validGuid($this->tenant) || !EntraSso::validGuid($this->client) || $this->secret === '') {
            throw new SsoException(__('Sign in with Microsoft is not set up.'));
        }
        [$status, $data] = $this->send('POST', rtrim($this->authority, '/') . '/' . $this->tenant . '/oauth2/v2.0/token', http_build_query([
            'client_id' => $this->client, 'client_secret' => $this->secret, 'grant_type' => 'client_credentials', 'scope' => 'https://graph.microsoft.com/.default',
        ], '', '&'), ['Content-Type: application/x-www-form-urlencoded']);
        $token = is_string($data['access_token'] ?? null) ? $data['access_token'] : '';
        if ($status !== 200 || $token === '' || strlen($token) > 20000) {
            throw new SsoException(__('Microsoft refused Sentinel\'s app sign-in (the client secret may have expired: click "Connect to Microsoft 365" to renew it).'));
        }
        return $this->token = $token;
    }

    /**
     * @param list<string> $headers
     * @return array{0:int, 1:array<string,mixed>}
     * @throws SsoException
     */
    private function send(string $method, string $url, ?string $body, array $headers): array
    {
        $p = parse_url($url);
        if (!is_array($p) || !in_array($p['scheme'] ?? '', $this->allowHttp ? ['https', 'http'] : ['https'], true) || ($p['host'] ?? '') === '') {
            throw new SsoException(__('The Microsoft address is not valid.'));
        }
        $out = '';
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => array_merge(['Accept: application/json'], $headers),
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT => 15, // runs in the worker: a slow Microsoft must not hold it up for long
            CURLOPT_PROTOCOLS => $this->allowHttp ? (CURLPROTO_HTTP | CURLPROTO_HTTPS) : CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'MSP-Sentinel',
            CURLOPT_WRITEFUNCTION => static function ($c, string $chunk) use (&$out): int {
                $out .= $chunk;
                return strlen($out) > self::MAX_BYTES ? 0 : strlen($chunk);
            },
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($ok === false) {
            error_log('[msp-sentinel] Microsoft directory: ' . mb_substr($err, 0, 200));
            throw new SsoException(__('Could not reach Microsoft. Check that the server can reach login.microsoftonline.com and graph.microsoft.com.'));
        }
        $data = $out === '' ? [] : json_decode($out, true);
        return [$status, is_array($data) ? $data : []];
    }
}
