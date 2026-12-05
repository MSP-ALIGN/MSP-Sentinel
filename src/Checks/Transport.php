<?php

declare(strict_types=1);

namespace Sentinel\Checks;

/**
 * The network side of check templates (1.76): one HTTP GET or HEAD, and one small TCP exchange. Used by Engine through
 * closures, so tests can swap in their own and Sentinel and the agent share the same code.
 *
 * Untrusted: the URL and headers (built from a vetted template and the host under test) and every answer.
 *
 * Security assumptions:
 * - GET and HEAD only (Template already refuses anything else; checked again here). No request body.
 * - Redirects are followed only within the same scheme, host and port, at most 3, so a check never reaches a host
 *   outside the engagement's scope.
 * - Certificates aren't verified: pen-test targets often use self-signed ones, and nothing secret is sent.
 * - Short timeouts, answers capped (Response::MAX_BODY), no cookies kept, no proxy from the environment.
 * - The TCP exchange sends at most 1 KB (Template) and reads a bounded answer within a few seconds.
 * - Where it really connects comes from Connector (always the target in production; the test suite's mocks in test
 *   mode, where an unmapped target is refused).
 */
final class Transport
{
    public function __construct(private readonly \Sentinel\Scanning\Connector $connector)
    {
    }

    private const TIMEOUT = 8;
    private const CONNECT_TIMEOUT = 5;

    /** @param array<string,string> $headers */
    public function http(string $method, string $url, array $headers, int $maxRedirects): ?Response
    {
        if (!in_array($method, ['GET', 'HEAD'], true)) {
            return null;
        }
        $base = $url;
        for ($hop = 0; $hop <= $maxRedirects; $hop++) {
            $res = $this->once($method, $url, $headers);
            if ($res === null || $hop === $maxRedirects || !in_array($res[0]->status, [301, 302, 303, 307, 308], true) || $res[1] === '') {
                return $res[0] ?? null;
            }
            $next = self::resolve($url, $res[1]);
            if ($next === null || !Engine::sameOrigin($next, $base)) {
                return $res[0]; // never follow a redirect to another host or port
            }
            $url = $next;
        }
        return null;
    }

    /**
     * @param array<string,string> $headers
     * @return array{0:Response, 1:string}|null the answer and its Location header
     */
    private function once(string $method, string $url, array $headers): ?array
    {
        $p = parse_url($url);
        if (!is_array($p) || !in_array($p['scheme'] ?? '', ['http', 'https'], true) || ($p['host'] ?? '') === '') {
            return null;
        }
        $host = trim((string) $p['host'], '[]');
        $port = (int) ($p['port'] ?? ($p['scheme'] === 'https' ? 443 : 80));
        try {
            [$toIp, $toPort] = $this->connector->endpoint($host, $port);
        } catch (\RuntimeException) {
            return null; // test mode: no mock for this target
        }
        $lines = [];
        $statusLine = '';
        $body = '';
        $location = '';
        $ch = curl_init($url);
        $send = ['User-Agent: Mozilla/5.0 (compatible; MSP-Sentinel)', 'Accept: */*'];
        foreach ($headers as $k => $v) {
            if (strcasecmp($k, 'User-Agent') === 0) {
                $send[0] = 'User-Agent: ' . $v;
            } else {
                $send[] = $k . ': ' . $v;
            }
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_NOBODY => $method === 'HEAD',
            CURLOPT_HTTPHEADER => $send,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT,
            CURLOPT_TIMEOUT => self::TIMEOUT,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_ENCODING => '',
            // Any host and port curl reads from the URL connects to the endpoint (empty host and port match all), so a
            // URL that PHP and curl parse differently still can't reach another address.
            CURLOPT_CONNECT_TO => ['::' . (str_contains($toIp, ':') ? '[' . $toIp . ']' : $toIp) . ':' . $toPort],
            CURLOPT_HEADERFUNCTION => static function ($c, string $line) use (&$lines, &$statusLine, &$location): int {
                $t = rtrim($line, "\r\n");
                if (preg_match('/^HTTP\/[0-9.]+ \d{3}/', $t) === 1) {
                    $statusLine = $t;
                    $lines = [];
                } elseif ($t !== '' && count($lines) < 200) {
                    $lines[] = mb_substr($t, 0, 2000);
                    if (stripos($t, 'location:') === 0) {
                        $location = trim(substr($t, 9));
                    }
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($c, string $chunk) use (&$body): int {
                $room = Response::MAX_BODY - strlen($body);
                if ($room > 0) {
                    $body .= substr($chunk, 0, $room);
                }
                return strlen($body) >= Response::MAX_BODY ? 0 : strlen($chunk);
            },
        ]);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        curl_close($ch);
        if (($ok === false && $errno !== CURLE_WRITE_ERROR) || $status === 0) {
            return null;
        }
        return [new Response($status, $lines, $body, $statusLine), $location];
    }

    /** An absolute URL for a Location header, or null. */
    private static function resolve(string $from, string $location): ?string
    {
        if (preg_match('#^https?://#i', $location) === 1) {
            return $location;
        }
        $p = parse_url($from);
        if (!is_array($p) || !isset($p['scheme'], $p['host'])) {
            return null;
        }
        $origin = $p['scheme'] . '://' . (str_contains($p['host'], ':') ? '[' . $p['host'] . ']' : $p['host']) . (isset($p['port']) ? ':' . $p['port'] : '');
        if (str_starts_with($location, '/')) {
            return $origin . $location;
        }
        $dir = rtrim(substr((string) ($p['path'] ?? '/'), 0, (int) strrpos((string) ($p['path'] ?? '/'), '/') + 1), '/');
        return $origin . $dir . '/' . $location;
    }

    /**
     * Send the inputs over one TCP connection and read the answer (at most $read bytes, a few seconds).
     *
     * @param list<string> $inputs raw bytes
     */
    public function tcp(string $host, int $port, array $inputs, int $read): ?string
    {
        try {
            [$toIp, $toPort] = $this->connector->endpoint($host, $port);
        } catch (\RuntimeException) {
            return null;
        }
        $addr = (str_contains($toIp, ':') ? '[' . $toIp . ']' : $toIp) . ':' . $toPort;
        $s = @stream_socket_client('tcp://' . $addr, $errno, $errstr, self::CONNECT_TIMEOUT);
        if ($s === false) {
            return null;
        }
        stream_set_timeout($s, 4);
        foreach ($inputs as $in) {
            @fwrite($s, $in);
        }
        $out = '';
        $deadline = microtime(true) + 4;
        while (strlen($out) < $read && microtime(true) < $deadline && !feof($s)) {
            $chunk = @fread($s, $read - strlen($out));
            if ($chunk === false || ($chunk === '' && (stream_get_meta_data($s)['timed_out'] ?? false))) {
                break;
            }
            $out .= $chunk;
            if ($chunk === '') {
                usleep(50_000);
            }
        }
        fclose($s);
        return $out === '' ? null : $out;
    }
}
