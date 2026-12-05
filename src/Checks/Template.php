<?php

declare(strict_types=1);

namespace Sentinel\Checks;

/**
 * One check template (1.76), compiled from the open-source template format (see pack/LICENSE-*) into what Sentinel's engine runs: HTTP requests
 * (GET or HEAD only) or plain TCP probes, with their matchers and extractors. Every safety rule lives here and is
 * applied when the pack is built and again whenever it is loaded (also on the agent), so a template that breaks one is
 * never run, wherever the pack came from:
 *
 * - read-only: HTTP GET and HEAD only, no request body; TCP probes send at most 1 KB; no template whose flaw itself
 *   wipes, resets, deletes or disconnects something, or whose query string carries such an action (1.79.1);
 * - no tags for intrusive kinds of test (exploits, injection, file reads, brute force, DoS, fuzzing, default logins,
 *   takeovers, authenticated tests) and none of the excluded protocols (code, headless browser, JavaScript, files,
 *   DNS, workflows, flows);
 * - no out-of-band callbacks (interactsh), no word-list files or combined payloads, no multi-request correlation; a
 *   short list of literal paths for one placeholder (at most 25, none with "..") is allowed, as plain GETs;
 * - at most 4 requests per template (25 with such a path list), and at most 400 KB per template;
 * - only the placeholders Sentinel fills itself ({{BaseURL}}, {{RootURL}}, {{Hostname}}, {{Host}}, {{Port}},
 *   {{Scheme}}, {{Path}}, {{randstr}}) and the template's own literal variables.
 *
 * Untrusted: the template (the pack is vetted, but it is data from a public library) and later every response.
 * Security assumptions: compiling has no side effects; evaluation is in Dsl/match() only.
 */
final class Template
{
    /** Tags that mark tests Sentinel never runs (agreed with the owner: detection only, nothing intrusive). */
    public const UNSAFE_TAGS = ['intrusive', 'dos', 'fuzz', 'fuzzing', 'bruteforce', 'brute-force', 'rce', 'sqli', 'xss', 'lfi', 'rfi', 'ssrf', 'ssti',
        'injection', 'xxe', 'deserialization', 'fileupload', 'file-upload', 'oast', 'oob', 'default-login', 'traversal', 'redirect', 'open-redirect',
        'takeover', 'auth-bypass', 'authenticated', 'credential-stuffing', 'crlf', 'csrf', 'prototype-pollution', 'cache-poisoning', 'smuggling',
        'kev-exploit', 'exploit', 'honeypot', 'osint', 'creds-stuffing',
        // 1.76 review: tests that read files, sign in or bypass a login, whatever they are called
        'path-traversal', 'lfr', 'file-download', 'file-read', 'arbitrary-file-read', 'authbypass', 'bypass', 'backdoor', 'default-jwt', 'jwt',
        'htmli', 'hardcoded-credentials', 'default-credentials', 'default-creds', 'privesc', 'idor', 'race', 'unauth-rce', 'cmdi', 'command-injection'];
    /** Words in a template's id or name that mark the same kinds of tests, when the tags don't say so. */
    private const UNSAFE_NAME = '/(?:^|[^a-z])(?:lfi|rfi|rce|sqli|xss|ssrf|ssti|xxe|traversal|bypass|backdoor|injection|deserializ\w*|upload|default-?jwt|default-?login|hard-?coded[ -](?:credential|password|key)s?|arbitrary[ -]file|file[ -](?:read|download|inclusion|disclosure)|path[ -]disclosure|code[ -]execution|command[ -]execution|remote[ -]code|privilege[ -]escalation|account[ -]takeover|default[ -](?:credential|password|login)s?|weak[ -](?:credential|password)s?)(?:$|[^a-z])/i';
    /**
     * Side effects (1.79.1 review): a GET can still change a vulnerable site ("?do_reset_wordpress=1" wipes a database).
     * Templates whose name or description says the flaw itself wipes, resets, deletes or disconnects something, and
     * requests whose query string carries such an action, are refused, whatever the tags say.
     */
    private const SIDE_EFFECT_TEXT = '/(?:^|[^a-z])(?:wip(?:e|es|ed|ing)|database[ -]reset|reset(?:s|ting)? (?:the )?(?:database|site|wordpress|configuration|settings)|disconnect(?:s|ing)? (?:the )?plugin|delet(?:e|es|ing) (?:arbitrary|any|all|the)|drop(?:s|ping)? (?:the )?(?:database|tables?)|truncat\w+|shut(?:s|ting)? down|reboot\w*)(?:$|[^a-z])/i';
    private const SIDE_EFFECT_QUERY = '/[?&][^#]*(?:reset|wipe|delet|disconnect|truncat|uninstall|deactivat|shutdown|reboot|get-mail|launch\.php|inform_after)/i';
    /** Templates refused after a review of what their requests do on a vulnerable target (1.79.1): kept out by ID. */
    private const REVIEWED_UNSAFE = ['CVE-2020-36333', 'CVE-2024-7714', 'CVE-2024-51739', 'CVE-2024-32870', 'CVE-2026-110706', 'unauth-mautic-upgrade',
        'seeyon-createmysql-exposure'];
    /** Headers a template may never set (sign-in, session, framing, and the ones used to slip past access controls). */
    private const FORBIDDEN_HEADERS = ['cookie', 'authorization', 'proxy-authorization', 'host', 'content-length', 'transfer-encoding', 'connection',
        'x-forwarded-for', 'x-real-ip', 'x-originating-ip', 'x-remote-ip', 'x-remote-addr', 'x-client-ip', 'client-ip', 'true-client-ip', 'forwarded',
        'x-original-url', 'x-rewrite-url', 'x-forwarded-host', 'x-http-method-override', 'x-http-method', 'x-method-override', 'x-api-key', 'x-auth-token'];
    /** Template kinds Sentinel never runs. */
    private const UNSAFE_PROTOCOLS = ['flow', 'headless', 'code', 'javascript', 'file', 'dns', 'workflows', 'websocket', 'whois', 'ssl', 'self-contained'];
    public const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
    private const MAX_REQUESTS = 4;
    private const MAX_PATH_LIST = 25;
    private const PLACEHOLDERS = ['baseurl', 'rooturl', 'hostname', 'host', 'port', 'scheme', 'path', 'randstr'];
    private const PARTS = ['body', 'header', 'all', 'response', 'raw', 'status', 'data', 'request'];

    /**
     * Compile a template (decoded from YAML or from the pack) or throw UnsupportedTemplate.
     *
     * @param array<string,mixed> $t
     * @return array<string,mixed>
     */
    public static function compile(array $t): array
    {
        $id = (string) ($t['id'] ?? '');
        if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$/', $id) !== 1) {
            throw new UnsupportedTemplate('bad id');
        }
        foreach (self::UNSAFE_PROTOCOLS as $p) {
            if (array_key_exists($p, $t)) {
                throw new UnsupportedTemplate('excluded protocol ' . $p);
            }
        }
        $info = is_array($t['info'] ?? null) ? $t['info'] : [];
        $tags = array_values(array_filter(array_map(static fn (string $x): string => strtolower(trim($x)), is_array($info['tags'] ?? null) ? array_map('strval', $info['tags']) : explode(',', (string) ($info['tags'] ?? ''))), static fn (string $x): bool => $x !== ''));
        if (array_intersect($tags, self::UNSAFE_TAGS) !== []) {
            throw new UnsupportedTemplate('excluded tag');
        }
        foreach ($tags as $tag) {
            if (preg_match('/(?:-injection|-bypass|-traversal|lfi|rce)$/', $tag) === 1) {
                throw new UnsupportedTemplate('excluded tag');
            }
        }
        if (preg_match(self::UNSAFE_NAME, $id) === 1 || preg_match(self::UNSAFE_NAME, (string) (is_scalar($info['name'] ?? null) ? $info['name'] : '')) === 1) {
            throw new UnsupportedTemplate('excluded by name');
        }
        if (in_array($id, self::REVIEWED_UNSAFE, true)) {
            throw new UnsupportedTemplate('excluded after review (side effects)');
        }
        $about = (is_scalar($info['name'] ?? null) ? (string) $info['name'] : '') . "\n" . (is_scalar($info['description'] ?? null) ? (string) $info['description'] : '');
        if (preg_match(self::SIDE_EFFECT_TEXT, $about) === 1) {
            throw new UnsupportedTemplate('side effects');
        }
        $severity = strtolower((string) ($info['severity'] ?? 'info'));
        if (!in_array($severity, self::SEVERITIES, true)) {
            $severity = 'info';
        }
        $whole = (string) json_encode($t);
        if (strlen($whole) > 400_000) {
            throw new UnsupportedTemplate('template too large'); // e.g. huge word lists: slow to match, heavy for the agent
        }
        if (stripos($whole, 'interactsh') !== false || stripos($whole, '{{username}}') !== false || stripos($whole, '{{password}}') !== false) {
            throw new UnsupportedTemplate('callback or credentials');
        }
        // A literal signed token (JWT) anywhere: forged or default-secret sessions.
        if (preg_match('/eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}/', $whole) === 1) {
            throw new UnsupportedTemplate('literal token');
        }
        $vars = [];
        foreach ((array) ($t['variables'] ?? []) as $k => $v) {
            if (!is_string($k) || !is_scalar($v) || preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,40}$/', $k) !== 1 || str_contains((string) $v, '(')) {
                throw new UnsupportedTemplate('variables with functions');
            }
            $vars[strtolower($k)] = (string) $v;
        }
        $http = $t['http'] ?? $t['requests'] ?? null;
        $tcp = $t['tcp'] ?? $t['network'] ?? null;
        if (is_array($http) && $tcp === null) {
            $kind = 'http';
            $requests = self::httpRequests($http, $vars);
        } elseif (is_array($tcp) && $http === null) {
            $kind = 'tcp';
            $requests = self::tcpRequests($tcp);
        } else {
            throw new UnsupportedTemplate('no supported protocol');
        }
        foreach ($requests as $r) {
            foreach ($r['extractors'] as $x) {
                if ($x['name'] !== '' && isset($vars[$x['name']])) {
                    throw new UnsupportedTemplate('extractor name taken');
                }
            }
        }
        $class = is_array($info['classification'] ?? null) ? $info['classification'] : [];
        $cves = array_values(array_filter(array_map('strval', (array) ($class['cve-id'] ?? [])), static fn (string $c): bool => preg_match('/^CVE-\d{4}-\d{4,7}$/', strtoupper($c)) === 1));
        $refs = array_values(array_filter(array_map('strval', (array) ($info['reference'] ?? [])), static fn (string $r): bool => preg_match('#^https://[^\s<>"]{1,300}$#', $r) === 1));
        $clean = static fn (mixed $s, int $max): string => mb_substr(trim((string) preg_replace('/\s+/', ' ', is_scalar($s) ? (string) $s : '')), 0, $max);
        return [
            'id' => $id, 'kind' => $kind, 'name' => $clean($info['name'] ?? $id, 200), 'severity' => $severity, 'tags' => array_slice($tags, 0, 20),
            'cve' => strtoupper($cves[0] ?? ''), 'description' => $clean($info['description'] ?? '', 600), 'remediation' => $clean($info['remediation'] ?? '', 600),
            'references' => array_slice($refs, 0, 3), 'requests' => $requests, 'vars' => $vars, 'sentinel' => self::sentinelMeta($id, $t['sentinel'] ?? null),
        ];
    }

    /**
     * @param array<int,mixed> $list
     * @param array<string,string> $vars
     * @return list<array<string,mixed>>
     */
    private static function httpRequests(array $list, array $vars): array
    {
        $out = [];
        $count = 0;
        foreach ($list as $r) {
            if (!is_array($r)) {
                throw new UnsupportedTemplate('bad request');
            }
            // A short list of literal paths for one placeholder (1.76): each becomes a plain GET; anything else is refused.
            $list = self::pathList($r);
            if (!empty($r['attack']) && ($list === null || $r['attack'] !== 'batteringram')) {
                throw new UnsupportedTemplate('unsupported request option attack');
            }
            foreach (['fuzzing', 'req-condition', 'race', 'pipeline', 'unsafe', 'threads', 'body', 'cookie-reuse', 'disable-cookie'] as $k) {
                if (!empty($r[$k])) {
                    throw new UnsupportedTemplate('unsupported request option ' . $k);
                }
            }
            $calls = [];
            if (isset($r['raw'])) {
                foreach ((array) $r['raw'] as $raw) {
                    $calls[] = self::parseRaw((string) $raw);
                }
            } else {
                $method = strtoupper((string) ($r['method'] ?? 'GET'));
                $headers = [];
                foreach ((array) ($r['headers'] ?? []) as $k => $v) {
                    $headers[(string) $k] = (string) $v;
                }
                foreach ((array) ($r['path'] ?? []) as $p) {
                    if ($list === null) {
                        $calls[] = ['method' => $method, 'url' => (string) $p, 'headers' => $headers];
                        continue;
                    }
                    foreach ($list['values'] as $value) {
                        $calls[] = ['method' => $method, 'url' => str_ireplace('{{' . $list['name'] . '}}', $value, (string) $p), 'headers' => $headers];
                    }
                }
            }
            foreach ($calls as &$c) {
                if (!in_array($c['method'], ['GET', 'HEAD'], true)) {
                    throw new UnsupportedTemplate('method ' . $c['method']);
                }
                // Every request starts at the service under test; a fixed address or name is refused here (Engine
                // also skips any URL that leaves the target's origin at run time).
                if (preg_match('#^(\{\{(BaseURL|RootURL)\}\}|https?://\{\{(Hostname|Host)\}\})#i', $c['url']) !== 1) {
                    throw new UnsupportedTemplate('request not at the target');
                }
                self::checkUrl($c['url']);
                // Checked as sent: with the template's literal variables filled in and percent-encoding undone, so
                // "?{{a}}=1" with a = do_reset or "?do_%72eset=1" can't slip past (1.79.1 review).
                $sent = rawurldecode(rawurldecode(strtr($c['url'], array_combine(array_map(static fn (string $k): string => '{{' . $k . '}}', array_keys($vars)), array_values($vars)) ?: [])));
                if (preg_match(self::SIDE_EFFECT_QUERY, $c['url']) === 1 || preg_match(self::SIDE_EFFECT_QUERY, $sent) === 1) {
                    throw new UnsupportedTemplate('side effects in the request');
                }
                self::checkPlaceholders($c['url'], $vars);
                foreach ($c['headers'] as $hk => $hv) {
                    if (preg_match('/^[A-Za-z0-9-]{1,60}$/', (string) $hk) !== 1 || strlen($hv) > 1000 || preg_match('/[\r\n\x00]/', $hv) === 1) {
                        throw new UnsupportedTemplate('bad header');
                    }
                    if (in_array(strtolower((string) $hk), self::FORBIDDEN_HEADERS, true)) {
                        throw new UnsupportedTemplate('forbidden header ' . strtolower((string) $hk));
                    }
                    self::checkPlaceholders($hv, $vars);
                }
            }
            unset($c);
            $count += count($calls);
            if ($calls === [] || $count > ($list === null ? self::MAX_REQUESTS : self::MAX_PATH_LIST)) {
                throw new UnsupportedTemplate('too many or no requests');
            }
            $out[] = [
                'calls' => $calls,
                'redirects' => !empty($r['redirects']) || !empty($r['host-redirects']),
                'max_redirects' => max(0, min(3, (int) ($r['max-redirects'] ?? 3))),
                'stop_at_first_match' => !empty($r['stop-at-first-match']),
                'condition' => strtolower((string) ($r['matchers-condition'] ?? 'or')) === 'and' ? 'and' : 'or',
                'matchers' => self::matchers($r['matchers'] ?? null),
                'extractors' => self::extractors($r['extractors'] ?? []),
            ];
        }
        return $out;
    }

    /**
     * @param array<int,mixed> $list
     * @return list<array<string,mixed>>
     */
    private static function tcpRequests(array $list): array
    {
        $out = [];
        foreach ($list as $r) {
            if (!is_array($r)) {
                throw new UnsupportedTemplate('bad request');
            }
            $hosts = array_map('strval', (array) ($r['host'] ?? ['{{Hostname}}']));
            $ports = [];
            foreach ($hosts as $h) {
                if (preg_match('/^(?:tls:\/\/)?\{\{Hostname\}\}(?::(\d{1,5}))?$/', $h, $m) !== 1) {
                    throw new UnsupportedTemplate('tcp host');
                }
                if (isset($m[1])) {
                    $ports[] = (int) $m[1];
                }
                if (str_starts_with($h, 'tls://')) {
                    throw new UnsupportedTemplate('tcp over tls');
                }
            }
            foreach (preg_split('/\s*,\s*/', (string) ($r['port'] ?? '')) ?: [] as $p) {
                if ($p !== '' && ctype_digit($p)) {
                    $ports[] = (int) $p;
                }
            }
            $ports = array_values(array_unique(array_filter($ports, static fn (int $p): bool => $p > 0 && $p < 65536)));
            if ($ports === []) {
                throw new UnsupportedTemplate('tcp without a port');
            }
            $inputs = [];
            $bytes = 0;
            foreach ((array) ($r['inputs'] ?? []) as $in) {
                if (!is_array($in) || isset($in['read']) || isset($in['name'])) {
                    throw new UnsupportedTemplate('tcp input');
                }
                $data = (string) ($in['data'] ?? '');
                if (str_contains($data, '{{')) {
                    throw new UnsupportedTemplate('tcp input with placeholders');
                }
                $bin = strtolower((string) ($in['type'] ?? '')) === 'hex' ? (ctype_xdigit($data) && strlen($data) % 2 === 0 ? (string) hex2bin($data) : throw new UnsupportedTemplate('bad hex')) : $data;
                $bytes += strlen($bin);
                $inputs[] = base64_encode($bin);
            }
            if ($bytes > 1024) {
                throw new UnsupportedTemplate('tcp input too large');
            }
            $out[] = [
                'ports' => array_slice($ports, 0, 10), 'inputs' => $inputs, 'read' => max(64, min(8192, (int) ($r['read-size'] ?? 2048))),
                'condition' => strtolower((string) ($r['matchers-condition'] ?? 'or')) === 'and' ? 'and' : 'or',
                'matchers' => self::matchers($r['matchers'] ?? null), 'extractors' => self::extractors($r['extractors'] ?? []),
            ];
        }
        if (count($out) > 2) {
            throw new UnsupportedTemplate('too many tcp requests');
        }
        return $out;
    }

    /**
     * A request's path list (payloads with one name and literal values), or null when it has none. Values with
     * placeholders Sentinel doesn't fill are dropped; word-list files, several lists, other attack modes and values
     * with ".." are refused.
     *
     * @param array<string,mixed> $r
     * @return array{name:string, values:list<string>}|null
     */
    private static function pathList(array $r): ?array
    {
        if (empty($r['payloads'])) {
            return null;
        }
        $p = $r['payloads'];
        if (!is_array($p) || count($p) !== 1 || isset($r['raw']) || (($r['attack'] ?? 'batteringram') !== 'batteringram')) {
            throw new UnsupportedTemplate('payloads');
        }
        $name = (string) array_key_first($p);
        $values = $p[$name];
        if (preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,30}$/', $name) !== 1 || !is_array($values) || count($values) > self::MAX_PATH_LIST) {
            throw new UnsupportedTemplate('payloads'); // a string here would be a word-list file
        }
        $keep = [];
        foreach ($values as $v) {
            if (!is_scalar($v)) {
                throw new UnsupportedTemplate('payloads');
            }
            $v = (string) $v;
            if (str_contains($v, '..') || stripos($v, '%2e') !== false || preg_match('/[\x00-\x20<>"\\\\]/', $v) === 1) {
                throw new UnsupportedTemplate('payloads with traversal');
            }
            if (!str_contains($v, '{{')) {
                $keep[] = $v;
            }
        }
        if ($keep === []) {
            throw new UnsupportedTemplate('payloads');
        }
        return ['name' => strtolower($name), 'values' => $keep];
    }

    /** @return array{method:string, url:string, headers:array<string,string>} */
    private static function parseRaw(string $raw): array
    {
        $lines = preg_split('/\r?\n/', trim($raw)) ?: [];
        if (preg_match('/^([A-Z]+) (\S+) HTTP\/1\.[01]$/', (string) array_shift($lines), $m) !== 1) {
            throw new UnsupportedTemplate('raw request line');
        }
        $headers = [];
        foreach ($lines as $l) {
            if (trim($l) === '') {
                throw new UnsupportedTemplate('raw request with a body');
            }
            if (preg_match('/^([A-Za-z0-9-]+):\s*(.*)$/', $l, $h) !== 1) {
                throw new UnsupportedTemplate('raw header');
            }
            if (strcasecmp($h[1], 'Host') !== 0) {
                $headers[$h[1]] = $h[2]; // the others are checked with every header (FORBIDDEN_HEADERS)
            }
        }
        $path = $m[2];
        if (!str_starts_with($path, '/') && !str_starts_with($path, '{{')) {
            throw new UnsupportedTemplate('raw path');
        }
        return ['method' => $m[1], 'url' => str_starts_with($path, '{{') ? $path : '{{RootURL}}' . $path, 'headers' => $headers];
    }

    /**
     * Refuse a request URL that reads files or signs in: any form of "..", an encoded dot or slash, a backslash, or a
     * literal password, token or session parameter.
     */
    private static function checkUrl(string $url): void
    {
        $path = (string) preg_replace('/\{\{[^}]*\}\}/', '', $url);
        if (str_contains($path, '..') || str_contains($path, '\\') || preg_match('/%(?:25)*(?:2e|5c|c0|c1|e0|f0)|%u00(?:2e|5c)/i', $path) === 1) {
            throw new UnsupportedTemplate('traversal');
        }
        if (preg_match('/[?&;](?:[a-z_]*pass(?:word|wd)?|pwd|passphrase|username|user_?name|login|secret|token|api_?key|apikey|auth|session(?:id)?|sid|jwt|key)=/i', $path) === 1) {
            throw new UnsupportedTemplate('credentials in the URL');
        }
    }

    /** @param array<string,string> $vars */
    private static function checkPlaceholders(string $s, array $vars): void
    {
        if (strlen($s) > 2000) {
            throw new UnsupportedTemplate('value too long');
        }
        preg_match_all('/\{\{([^}]*)\}\}/', $s, $m);
        foreach ($m[1] as $name) {
            $n = strtolower(trim($name));
            if (!in_array($n, self::PLACEHOLDERS, true) && !isset($vars[$n]) && preg_match('/^randstr(_\d{1,2})?$/', $n) !== 1) {
                throw new UnsupportedTemplate('placeholder ' . $n);
            }
        }
        foreach ($vars as $v) {
            if (preg_match('/\{\{(?!(?:baseurl|rooturl|hostname|host|port|scheme|path|randstr)\}\})/i', $v) === 1) {
                throw new UnsupportedTemplate('variable with placeholders');
            }
        }
    }

    /** @return list<array<string,mixed>> */
    private static function matchers(mixed $list): array
    {
        if (!is_array($list) || $list === []) {
            throw new UnsupportedTemplate('no matchers');
        }
        $out = [];
        foreach ($list as $m) {
            if (!is_array($m)) {
                throw new UnsupportedTemplate('bad matcher');
            }
            $type = strtolower((string) ($m['type'] ?? ''));
            $part = self::part((string) ($m['part'] ?? 'body'));
            if (!empty($m['internal'])) {
                throw new UnsupportedTemplate('internal matcher'); // a gate between requests: Sentinel runs requests one at a time
            }
            $c = ['type' => $type, 'part' => $part, 'condition' => strtolower((string) ($m['condition'] ?? 'or')) === 'and' ? 'and' : 'or',
                'negative' => !empty($m['negative']), 'nocase' => !empty($m['case-insensitive'])];
            switch ($type) {
                case 'word':
                    if (!empty($m['encoding'])) {
                        throw new UnsupportedTemplate('word encoding');
                    }
                    $c['values'] = array_values(array_map('strval', (array) ($m['words'] ?? [])));
                    foreach ($c['values'] as $w) {
                        if (str_contains($w, '{{')) {
                            throw new UnsupportedTemplate('word with placeholders');
                        }
                    }
                    break;
                case 'regex':
                    $c['values'] = array_values(array_map('strval', (array) ($m['regex'] ?? [])));
                    foreach ($c['values'] as $re) {
                        if (Dsl::delimit($re) === null) {
                            throw new UnsupportedTemplate('regex not supported');
                        }
                    }
                    break;
                case 'status':
                    $c['values'] = array_values(array_map('intval', (array) ($m['status'] ?? [])));
                    break;
                case 'size':
                    $c['values'] = array_values(array_map('intval', (array) ($m['size'] ?? [])));
                    break;
                case 'binary':
                    $c['values'] = array_values(array_map(static fn ($h): string => ctype_xdigit((string) $h) && strlen((string) $h) % 2 === 0 ? strtolower((string) $h) : throw new UnsupportedTemplate('bad binary'), (array) ($m['binary'] ?? [])));
                    break;
                case 'dsl':
                    $c['values'] = array_values(array_map(static fn ($e): array => self::expression((string) $e), (array) ($m['dsl'] ?? [])));
                    break;
                default:
                    throw new UnsupportedTemplate('matcher type ' . $type);
            }
            if ($c['values'] === []) {
                throw new UnsupportedTemplate('empty matcher');
            }
            $out[] = $c;
        }
        return $out;
    }

    /** @return list<array<string,mixed>> */
    private static function extractors(mixed $list): array
    {
        $out = [];
        foreach (is_array($list) ? $list : [] as $e) {
            if (!is_array($e)) {
                continue;
            }
            $type = strtolower((string) ($e['type'] ?? ''));
            $x = ['type' => $type, 'name' => strtolower((string) ($e['name'] ?? '')), 'part' => self::part((string) ($e['part'] ?? 'body')), 'internal' => !empty($e['internal'])];
            if ($x['name'] !== '' && preg_match('/^[a-z_][a-z0-9_]{0,40}$/', $x['name']) !== 1) {
                throw new UnsupportedTemplate('bad extractor name');
            }
            // An extractor may not overwrite a placeholder or response variable: its value comes from the tested host
            // and would otherwise end up in later URLs or headers.
            if ($x['name'] !== '' && (in_array($x['name'], self::PLACEHOLDERS, true) || in_array($x['name'], self::PARTS, true)
                || in_array($x['name'], ['status_code', 'content_length', 'content_type', 'all_headers', 'header'], true))) {
                throw new UnsupportedTemplate('extractor name taken');
            }
            if ($type === 'regex') {
                $x['values'] = array_values(array_map('strval', (array) ($e['regex'] ?? [])));
                $x['group'] = max(0, min(20, (int) ($e['group'] ?? 0)));
                foreach ($x['values'] as $re) {
                    if (Dsl::delimit($re) === null) {
                        throw new UnsupportedTemplate('extractor regex');
                    }
                }
            } elseif ($type === 'kval') {
                $x['values'] = array_values(array_map(static fn ($k): string => strtolower(str_replace('-', '_', (string) $k)), (array) ($e['kval'] ?? [])));
            } elseif ($type === 'dsl') {
                $x['values'] = array_values(array_map(static fn ($ex): array => self::expression((string) $ex), (array) ($e['dsl'] ?? [])));
            } else {
                throw new UnsupportedTemplate('extractor type ' . $type);
            }
            $out[] = $x;
        }
        return $out;
    }

    /** What a Sentinel check is for (1.77): the product it identifies and how a match is judged. */
    public const KINDS = ['admin', 'portal', 'app', 'eol', 'exposure'];

    /**
     * Sentinel's own metadata of a curated check (1.77; only ids starting "sentinel-" may carry it): which set it is in
     * ("daily": also run by the regular external scan; "engagement": engagements only), its kind (admin: an
     * infrastructure management page; portal: a VPN or remote-access login meant for users; app: an application's
     * admin page; eol: a product out of support; exposure: an exposed file or endpoint), the product's name, and the
     * product id (CPE, without the version) its version is matched with.
     *
     * @return array{set:string, kind:string, product:string, cpe:string}|null
     */
    private static function sentinelMeta(string $id, mixed $m): ?array
    {
        if ($m === null) {
            return null;
        }
        if (!str_starts_with($id, 'sentinel-') || !is_array($m)) {
            throw new UnsupportedTemplate('sentinel metadata');
        }
        $set = (string) ($m['set'] ?? '');
        $kind = (string) ($m['kind'] ?? '');
        $product = trim((string) ($m['product'] ?? ''));
        $cpe = (string) ($m['cpe'] ?? '');
        if (!in_array($set, ['daily', 'engagement'], true) || !in_array($kind, self::KINDS, true) || $product === '' || mb_strlen($product) > 80
            || ($cpe !== '' && preg_match('#^cpe:/[aoh]:[a-z0-9_.\-]{1,60}:[a-z0-9_.\-]{1,80}$#', $cpe) !== 1)) {
            throw new UnsupportedTemplate('sentinel metadata');
        }
        return ['set' => $set, 'kind' => $kind, 'product' => $product, 'cpe' => $cpe];
    }

    /** A DSL expression that reads no multi-request variables (body_2, status_code_1 ...). */
    private static function expression(string $e): array
    {
        $tree = Dsl::compile($e);
        foreach (Dsl::variables($tree) as $v) {
            if (preg_match('/_\d+$/', $v) === 1) {
                throw new UnsupportedTemplate('multi-request variable');
            }
        }
        return $tree;
    }

    private static function part(string $p): string
    {
        $p = strtolower(trim($p));
        if ($p === '') {
            return 'body';
        }
        if (preg_match('/_\d+$/', $p) === 1) {
            throw new UnsupportedTemplate('multi-request part');
        }
        if (in_array($p, self::PARTS, true) || preg_match('/^[a-z][a-z0-9_]{0,40}$/', $p) === 1) {
            return $p; // a header by name (content_type, server, location ...)
        }
        throw new UnsupportedTemplate('part ' . $p);
    }
}
