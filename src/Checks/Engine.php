<?php

declare(strict_types=1);

namespace Sentinel\Checks;

/**
 * Runs compiled check templates (Template) against one host (1.76): every web service nmap found (HTTP or HTTPS) and
 * the TCP ports the templates name, if open. Used by Sentinel for external engagement tests and by the agent for
 * internal ones, so both behave the same.
 *
 * Gentle by design: identical requests are sent once (many templates ask for the same page) and the answer reused;
 * requests are paced (a pause between each, longer at the gentle pace); a time and request budget per host stops a
 * run that grows too long; the stop callback (kill switch, window, scope) is checked before every request.
 *
 * Untrusted: every response. Bodies are cut to Response::MAX_BODY, regexes are bounded (Dsl), evidence is cut short
 * and escaped wherever it is shown.
 *
 * Security assumptions: the caller passes only hosts inside the engagement's signed scope and re-checks scope in the
 * stop callback; templates were compiled by Template (read-only requests only), and a request only ever goes to the
 * host and port under test (redirects to another host or port are not followed).
 */
final class Engine
{
    /** Pause between requests (microseconds) by pace. */
    public const PAUSE = ['gentle' => 500_000, 'normal' => 100_000, 'test' => 0]; // 'test': the test suite only (App::webhookTestMode)
    /** Most requests sent to one host in one run, and the most time spent on it (seconds). */
    public const MAX_REQUESTS = 6000;
    public const MAX_SECONDS = 2700;

    /** Most bytes of answers kept for reuse (a host answering every path with 1 MB can't exhaust memory). */
    private const CACHE_BYTES = 33_554_432;

    /** @var array<string,Response|null> */
    private array $cache = [];
    private int $cacheBytes = 0;
    private int $sent = 0;
    private int $answered = 0;
    private bool $halted = false;
    private float $started;
    /** @var array<string,Response|null> base URL => its answer to a random path (when $baseline is on) */
    private array $baselines = [];

    /**
     * @param list<array<string,mixed>> $templates compiled (TemplatePack)
     * @param \Closure(string, string, array<string,string>, int): ?Response $http method, URL, headers, max redirects
     * @param \Closure(string, int, list<string>, int): ?string $tcp host, port, inputs (raw bytes), read size → answer
     * @param bool $baseline 1.77: first ask each web service for a random path; a match whose request would also match
     *        that answer is dropped (a site answering every address with the same page proves nothing)
     */
    public function __construct(private readonly array $templates, private readonly \Closure $http, private readonly \Closure $tcp, private readonly string $pace = 'gentle',
        private readonly bool $baseline = false)
    {
        $this->started = microtime(true);
    }

    /**
     * Run every template against one host.
     *
     * @param list<array{port:int, service?:string, tunnel?:string}> $openPorts what nmap found open
     * @param callable(): bool $stop true when the run must stop now
     * @return array{matches:list<array<string,mixed>>, requests:int, answered:int, stopped:bool, complete:bool, web:list<string>}
     *         complete: ran to the end (not stopped) and either some service answered or there was nothing to test, so
     *         a match that is missing now really is gone (a host that didn't answer at all proves nothing)
     */
    public function run(string $host, array $openPorts, callable $stop): array
    {
        $matches = [];
        $stopped = false;
        $bases = self::webBases($host, $openPorts);
        $open = array_map(static fn (array $p): int => (int) $p['port'], $openPorts);
        $tcpTargets = false;
        if ($this->baseline) {
            foreach ($bases as $base) {
                if ($stop() || $this->overBudget()) {
                    $stopped = true;
                    break;
                }
                // Not a guessable name (a site can't special-case it), and not something any check asks for.
                $this->baselines[$base] = $this->fetch('GET', $base . '/sentinel-' . bin2hex(random_bytes(6)), [], 0);
            }
        }
        foreach ($this->templates as $t) {
            if ($stopped = $stopped || $this->halted || $this->overBudget() || $stop()) {
                break;
            }
            if ($t['kind'] === 'http') {
                foreach ($bases as $base) {
                    $m = $this->runHttp($t, $base, $host, $stop);
                    if ($m !== null) {
                        $matches[] = $m;
                    }
                }
            } else {
                foreach ($t['requests'] as $req) {
                    foreach (array_intersect($req['ports'], $open) as $port) {
                        $tcpTargets = true;
                        if ($stop() || $this->overBudget()) {
                            $stopped = true;
                            break 2;
                        }
                        $m = $this->runTcp($t, $req, $host, (int) $port);
                        if ($m !== null) {
                            $matches[] = $m;
                        }
                    }
                }
            }
        }
        // A stop or the budget can also end the run inside the last template.
        $stopped = $stopped || $this->halted;
        $complete = !$stopped && ($this->answered > 0 || ($bases === [] && !$tcpTargets));
        return ['matches' => $matches, 'requests' => $this->sent, 'answered' => $this->answered, 'stopped' => $stopped, 'complete' => $complete, 'web' => $bases];
    }

    /**
     * The web services to test: http(s)://host:port for each open port nmap identified as HTTP, or a common web port.
     *
     * @param list<array<string,mixed>> $ports
     * @return list<string>
     */
    public static function webBases(string $host, array $ports): array
    {
        $out = [];
        $h = str_contains($host, ':') ? '[' . $host . ']' : $host;
        foreach ($ports as $p) {
            $port = (int) ($p['port'] ?? 0);
            $svc = strtolower((string) ($p['service'] ?? ''));
            if (in_array($p['scheme'] ?? null, ['http', 'https'], true)) { // known for sure (the daily scan's own fetch)
                $out[] = $p['scheme'] . '://' . $h . (($p['scheme'] === 'https' && $port === 443) || ($p['scheme'] === 'http' && $port === 80) ? '' : ':' . $port);
                continue;
            }
            $tls = str_contains($svc, 'https') || str_contains($svc, 'ssl') || strtolower((string) ($p['tunnel'] ?? '')) === 'ssl' || in_array($port, [443, 8443, 9443, 4443, 10443], true);
            if (str_contains($svc, 'http') || in_array($port, [80, 443, 8080, 8443, 8000, 8888, 9443, 10443], true)) {
                $out[] = ($tls ? 'https' : 'http') . '://' . $h . (($tls && $port === 443) || (!$tls && $port === 80) ? '' : ':' . $port);
            }
        }
        return array_values(array_unique($out));
    }

    /**
     * One HTTP template against one web service; the match, or null.
     *
     * @param array<string,mixed> $t
     * @return array<string,mixed>|null
     */
    private function runHttp(array $t, string $base, string $host, callable $stop): ?array
    {
        $p = parse_url($base);
        $fill = ['baseurl' => $base, 'rooturl' => $base, 'hostname' => ($p['host'] ?? $host) . (isset($p['port']) ? ':' . $p['port'] : ''), 'host' => (string) ($p['host'] ?? $host),
            'port' => (string) ($p['port'] ?? (($p['scheme'] ?? 'http') === 'https' ? 443 : 80)), 'scheme' => (string) ($p['scheme'] ?? 'http'), 'path' => '', 'randstr' => bin2hex(random_bytes(8))];
        $vars = [];
        foreach ($t['vars'] as $k => $v) {
            $vars[$k] = self::fill($v, $fill);
        }
        foreach ($t['requests'] as $req) {
            foreach ($req['calls'] as $call) {
                if ($stop() || $this->overBudget()) {
                    $this->halted = true;
                    return null;
                }
                $url = self::fill($call['url'], $fill + $vars);
                if (!self::sameOrigin($url, $base)) {
                    continue; // a template may only ask the service under test
                }
                $headers = array_map(static fn (string $v): string => self::fill($v, $fill + $vars), $call['headers']);
                // Values extracted from earlier answers came from the host: never let them add a header line or a
                // second request.
                if (preg_match('/[\x00-\x1F\x7F]/', $url . implode('', $headers)) === 1) {
                    continue;
                }
                $res = $this->fetch($call['method'], $url, $headers, $req['redirects'] ? $req['max_redirects'] : 0);
                if ($res === null) {
                    continue;
                }
                $evidence = self::evaluateRequest($req, $res->vars() + $vars + $fill, $vars);
                if ($evidence !== null && ($this->baselines[$base] ?? null) !== null) {
                    $ignored = [];
                    if (self::evaluateRequest($req, $this->baselines[$base]->vars() + $fill, $ignored) !== null) {
                        $evidence = null; // the same proof on a random path: the site answers everything alike
                    }
                }
                if ($evidence !== null) {
                    return self::result($t, $url, $evidence, self::versionOf($vars['version'] ?? null));
                }
            }
        }
        return null;
    }

    /**
     * @param array<string,mixed> $t
     * @param array<string,mixed> $req
     * @return array<string,mixed>|null
     */
    private function runTcp(array $t, array $req, string $host, int $port): ?array
    {
        $this->pause();
        $this->sent++;
        $answer = ($this->tcp)($host, $port, array_map(static fn (string $b): string => (string) base64_decode($b, true), $req['inputs']), (int) $req['read']);
        if ($answer === null) {
            return null;
        }
        $this->answered++;
        $answer = substr($answer, 0, Response::MAX_BODY);
        $vars = ['raw' => $answer, 'body' => $answer, 'data' => $answer, 'response' => $answer, 'all' => $answer];
        $extracted = [];
        $evidence = self::evaluateRequest($req, $vars, $extracted);
        return $evidence === null ? null : self::result($t, $host . ':' . $port, $evidence);
    }

    /** One request, cached: the same method, URL and headers are only ever sent once per run. */
    private function fetch(string $method, string $url, array $headers, int $redirects): ?Response
    {
        ksort($headers);
        $key = $method . ' ' . $url . ' ' . json_encode($headers) . ' ' . $redirects;
        if (array_key_exists($key, $this->cache)) {
            return $this->cache[$key];
        }
        $this->pause();
        $this->sent++;
        $res = ($this->http)($method, $url, $headers, $redirects);
        if ($res !== null) {
            $this->answered++;
        }
        $bytes = $res === null ? 0 : strlen($res->body) + 2048;
        if ($this->cacheBytes + $bytes <= self::CACHE_BYTES) {
            $this->cache[$key] = $res;
            $this->cacheBytes += $bytes + strlen($key);
        }
        return $res;
    }

    /**
     * Matchers and extractors of one request against a response's variables; the evidence when it matches, else null.
     * Named extractors add variables (also for the template's next requests, through $carry). An evaluation error (a
     * regex limit, a missing variable) means no match, even for negative matchers. Extracted values are shown as
     * evidence only when they look like a version number: anything else could be a password or token from an exposed
     * file, which must not be copied into Sentinel's database and reports.
     *
     * @param array<string,mixed> $req
     * @param array<string,mixed> $vars
     * @param array<string,mixed> $carry
     */
    public static function evaluateRequest(array $req, array $vars, array &$carry): ?string
    {
        $found = [];
        foreach ($req['extractors'] as $x) {
            try {
                $value = self::extract($x, $vars);
            } catch (EvaluationError) {
                $value = null;
            }
            if ($value === null) {
                continue;
            }
            if ($x['name'] !== '') {
                $vars[$x['name']] = $value;
                $carry[$x['name']] = $value;
            }
            if (!$x['internal'] && preg_match('/^v?\d{1,6}(?:\.\d{1,6}){1,4}(?:[-._+]?[A-Za-z0-9]{1,12}){0,2}$/', $value) === 1) {
                $found[] = $value;
            }
        }
        $results = [];
        $evidence = [];
        try {
            foreach ($req['matchers'] as $m) {
                [$ok, $what] = self::matcher($m, $vars);
                if ($m['negative']) {
                    $ok = !$ok;
                    $what = '';
                }
                $results[] = $ok;
                if ($ok && $what !== '') {
                    $evidence[] = $what;
                }
            }
        } catch (EvaluationError) {
            return null;
        }
        $hit = $req['condition'] === 'and' ? !in_array(false, $results, true) : in_array(true, $results, true);
        if (!$hit) {
            return null;
        }
        return mb_substr(implode(' · ', array_unique(array_merge($found, $evidence))), 0, 300);
    }

    /**
     * @param array<string,mixed> $m
     * @param array<string,mixed> $vars
     * @return array{0:bool, 1:string}
     */
    private static function matcher(array $m, array $vars): array
    {
        $subject = $m['type'] === 'status' || $m['type'] === 'size' ? '' : self::partOf($m['part'], $vars);
        $and = $m['condition'] === 'and';
        $hits = [];
        foreach ($m['values'] as $v) {
            $ok = match ($m['type']) {
                'word' => $m['nocase'] ? stripos($subject, (string) $v) !== false : str_contains($subject, (string) $v),
                'regex' => Dsl::regex(($m['nocase'] ? '(?i)' : '') . (string) $v, $subject),
                'status' => (int) ($vars['status_code'] ?? 0) === (int) $v,
                'size' => (int) ($vars['content_length'] ?? 0) === (int) $v,
                'binary' => str_contains(bin2hex($subject), (string) $v),
                'dsl' => Dsl::truthy(Dsl::evaluate($v, $vars)),
                default => false,
            };
            if ($ok) {
                $hits[] = is_string($v) ? $v : '';
            } elseif ($and) {
                return [false, ''];
            }
            if ($ok && !$and) {
                break;
            }
        }
        $ok = $and ? count($hits) === count($m['values']) : $hits !== [];
        $what = in_array($m['type'], ['word', 'regex'], true) ? mb_substr(implode(', ', $hits), 0, 120) : '';
        return [$ok, $what];
    }

    /**
     * @param array<string,mixed> $x
     * @param array<string,mixed> $vars
     */
    private static function extract(array $x, array $vars): ?string
    {
        if ($x['type'] === 'kval') {
            foreach ($x['values'] as $k) {
                if (($vars[$k] ?? '') !== '') {
                    return mb_substr((string) $vars[$k], 0, 200);
                }
            }
            return null;
        }
        if ($x['type'] === 'dsl') {
            foreach ($x['values'] as $tree) {
                $v = (string) Dsl::evaluate($tree, $vars);
                if ($v !== '') {
                    return mb_substr($v, 0, 200);
                }
            }
            return null;
        }
        $subject = self::partOf($x['part'], $vars);
        foreach ($x['values'] as $re) {
            $p = Dsl::delimit((string) $re);
            if ($p !== null && @preg_match($p, $subject, $mm) === 1 && isset($mm[$x['group']]) && is_string($mm[$x['group']]) && $mm[$x['group']] !== '') {
                return mb_substr($mm[$x['group']], 0, 200);
            }
        }
        return null;
    }

    /** @param array<string,mixed> $vars */
    private static function partOf(string $part, array $vars): string
    {
        return match ($part) {
            'body', 'data' => (string) ($vars['body'] ?? ''),
            'header' => (string) ($vars['header'] ?? ''),
            'all', 'response', 'raw' => (string) ($vars['all'] ?? ''),
            'status' => (string) ($vars['status_code'] ?? ''),
            'request' => '',
            default => (string) ($vars[$part] ?? ''),
        };
    }

    /**
     * @param array<string,mixed> $t
     * @return array<string,mixed>
     */
    private static function result(array $t, string $target, string $evidence, string $version = ''): array
    {
        return ['id' => $t['id'], 'name' => $t['name'], 'severity' => $t['severity'], 'cve' => $t['cve'], 'target' => mb_substr($target, 0, 300),
            'evidence' => $evidence, 'tags' => array_slice($t['tags'], 0, 8), 'remediation' => $t['remediation'], 'references' => $t['references'],
            'version' => $version, 'sentinel' => $t['sentinel'] ?? null];
    }

    /**
     * A product version read by a check's extractor named "version" (1.77), when it looks like one ("9.1.18.2", "7.2.4",
     * "15.2.1544.4"); otherwise ''. It is matched against vulnerability data, so nothing else may pass.
     */
    public static function versionOf(mixed $v): string
    {
        // Anything after the numbers ("9.1R18", "7.0-build123") is left out entirely rather than cut off: "9.1" alone
        // would look precise and confirm every 9.1 vulnerability on a device that has the fixes.
        return is_string($v) && preg_match('/^v?(\d{1,6}(?:\.\d{1,6}){1,4})$/i', trim($v), $m) === 1 ? $m[1] : '';
    }

    /**
     * Results that came from an agent (untrusted), made safe: only templates Sentinel's own pack has count, and their
     * name, severity, CVE and fix text come from that pack, never from the agent; the target must be the tested host
     * itself (its address and a port, or a web address on it), otherwise the address is shown; the evidence is cut
     * short and stripped of control characters. One result per template and target, at most 500.
     *
     * @param list<array<string,mixed>> $templates the pack (compiled)
     * @return list<array<string,mixed>>
     */
    public static function cleanResults(mixed $raw, array $templates, string $ip): array
    {
        $byId = [];
        foreach ($templates as $t) {
            $byId[$t['id']] = $t;
        }
        $clean = static fn (mixed $v, int $max): string => mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', mb_scrub(is_scalar($v) ? (string) $v : '', 'UTF-8'))), 0, $max);
        $out = [];
        foreach (array_slice(is_array($raw) ? array_values($raw) : [], 0, 500) as $r) {
            $id = is_array($r) ? (string) ($r['id'] ?? '') : '';
            if (!isset($byId[$id])) {
                continue;
            }
            $target = self::targetOn($clean($r['target'] ?? '', 300), $ip);
            $out[$id . '|' . $target] = self::result($byId[$id], $target, $clean($r['evidence'] ?? '', 300), self::versionOf($r['version'] ?? null));
        }
        return array_values($out);
    }

    /** $target when it points at $ip ("ip:port" or an http(s) URL on that address), otherwise $ip. */
    private static function targetOn(string $target, string $ip): string
    {
        $h = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
        if (preg_match('/^' . preg_quote($h, '/') . ':\d{1,5}$/', $target) === 1) {
            return $target;
        }
        $p = parse_url($target);
        if (is_array($p) && in_array(strtolower((string) ($p['scheme'] ?? '')), ['http', 'https'], true) && !isset($p['user']) && !isset($p['pass'])
            && strtolower(trim((string) ($p['host'] ?? ''), '[]')) === strtolower($ip)) {
            return $target;
        }
        return $ip;
    }

    /** @param array<string,string> $values */
    public static function fill(string $s, array $values): string
    {
        return (string) preg_replace_callback('/\{\{([^}]*)\}\}/', static function (array $m) use ($values): string {
            $n = strtolower(trim($m[1]));
            if (preg_match('/^randstr(_\d{1,2})?$/', $n) === 1) {
                return $values['randstr'] ?? bin2hex(random_bytes(8));
            }
            return $values[$n] ?? '';
        }, $s);
    }

    /** True when the URL is on the same scheme, host and port as the service under test. */
    public static function sameOrigin(string $url, string $base): bool
    {
        $a = parse_url($url);
        $b = parse_url($base);
        if (!is_array($a) || !is_array($b)) {
            return false;
        }
        $port = static fn (array $x): int => (int) ($x['port'] ?? (($x['scheme'] ?? '') === 'https' ? 443 : 80));
        return strtolower((string) ($a['scheme'] ?? '')) === strtolower((string) ($b['scheme'] ?? '')) && strtolower((string) ($a['host'] ?? '')) === strtolower((string) ($b['host'] ?? ''))
            && $port($a) === $port($b);
    }

    private function overBudget(): bool
    {
        return $this->sent >= self::MAX_REQUESTS || microtime(true) - $this->started > self::MAX_SECONDS;
    }

    private function pause(): void
    {
        if ($this->sent > 0) {
            usleep(self::PAUSE[$this->pace] ?? self::PAUSE['gentle']);
        }
    }
}
