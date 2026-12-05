<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

/**
 * Minimal HTTPS GET for public threat feeds (NVD, CISA KEV, FIRST EPSS).
 *
 * Security assumptions:
 * - Only URLs built from configured base URLs are fetched. TLS is verified,
 *   redirects are not followed, there is a timeout, and the body size is capped.
 * - Responses are untrusted. Callers parse JSON with a depth limit and
 *   validate every field.
 * - The optional NVD API key is sent only as a header, never in the URL,
 *   and never logged. The caller only adds it for https or loopback URLs.
 * - HTTP 403/429/503 raise RateLimited, so callers back off (Retry-After honoured).
 */
final class FeedHttp
{
    /** @param int $maxBytes Body size cap. */
    public function __construct(private readonly int $timeout = 60, private readonly int $maxBytes = 50_000_000)
    {
    }

    /**
     * GET a URL and decode its JSON.
     *
     * @param list<string> $headers Extra request headers.
     * @return array<mixed>
     * @throws \RuntimeException on network, HTTP, size or JSON errors (messages never include headers).
     */
    public function getJson(string $url, array $headers = []): array
    {
        $data = json_decode($this->fetch($url, array_merge(['Accept: application/json'], $headers)), true, 64);
        if (!is_array($data)) {
            throw new \RuntimeException('Feed returned something that is not JSON.');
        }
        return $data;
    }

    /** A plain-text feed (1.73: the IEEE MAC address registry, CSV), with the same limits and checks as getJson(). */
    public function getText(string $url): string
    {
        return $this->fetch($url, ['Accept: text/csv, text/plain']);
    }

    /**
     * Download a large public file to $file (1.78: the distribution security data), streaming, with the same TLS,
     * redirect and timeout rules as fetch() and a size cap of $maxBytes. With $etag, the server may answer 304 (not
     * changed): nothing is written then. $accept: what to ask for (1.79: MSRC's documents as XML).
     *
     * @return array{status:int, etag:string} status 200 (written) or 304 (unchanged)
     * @throws \RuntimeException on network, HTTP or size errors (the partial file is deleted)
     */
    public function download(string $url, string $file, string $etag, int $maxBytes, string $accept = 'application/zip, application/octet-stream'): array
    {
        if (!in_array(parse_url($url, PHP_URL_SCHEME), ['https', 'http'], true)) {
            throw new \RuntimeException('Feed URL must be http(s).');
        }
        $out = fopen($file, 'wb');
        if ($out === false) {
            throw new \RuntimeException('Cannot write the download.');
        }
        $written = 0;
        $tooBig = false;
        $newEtag = '';
        $ch = curl_init($url);
        $headers = ['Accept: ' . (preg_match('~^[a-z0-9/+.*, -]{1,100}$~', $accept) === 1 ? $accept : 'application/octet-stream')];
        if ($etag !== '' && preg_match('/^[\x21-\x7e]{1,200}$/', $etag) === 1) {
            $headers[] = 'If-None-Match: ' . $etag;
        }
        curl_setopt_array($ch, [
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT => max($this->timeout, 1800),
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
            CURLOPT_USERAGENT => 'MSP-Sentinel (self-hosted)',
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_NOPROXY => 'localhost,127.0.0.1,::1',
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$newEtag): int {
                if (preg_match('/^etag:\s*([\x21-\x7e]{1,200})\s*$/i', $line, $m) === 1) {
                    $newEtag = $m[1];
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use ($out, &$written, &$tooBig, $maxBytes): int {
                if ($written + strlen($chunk) > $maxBytes) {
                    $tooBig = true;
                    return 0;
                }
                $written += strlen($chunk);
                return (int) fwrite($out, $chunk);
            },
        ]);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        curl_close($ch);
        fclose($out);
        $fail = match (true) {
            $tooBig => 'Feed download was larger than ' . (int) ($maxBytes / 1048576) . ' MB.',
            $ok === false => 'Feed could not be reached: ' . mb_substr($error, 0, 200),
            !in_array($status, [200, 304], true) => 'Feed returned HTTP ' . $status . '.',
            default => null,
        };
        if ($fail !== null || $status === 304) {
            @unlink($file);
        }
        if ($fail !== null) {
            throw new \RuntimeException($fail);
        }
        return ['status' => $status, 'etag' => $newEtag];
    }

    /** @param list<string> $headers */
    private function fetch(string $url, array $headers): string
    {
        $scheme = parse_url($url, PHP_URL_SCHEME);
        if (!in_array($scheme, ['https', 'http'], true)) {
            throw new \RuntimeException('Feed URL must be http(s).');
        }
        $body = '';
        $tooBig = false;
        $max = $this->maxBytes;
        $retryAfter = null;
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
            CURLOPT_USERAGENT => 'MSP-Sentinel (self-hosted)',
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_ENCODING => '', // accept gzip
            CURLOPT_NOPROXY => 'localhost,127.0.0.1,::1', // a configured proxy is used for the public feeds, never for local addresses
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$retryAfter): int {
                if (preg_match('/^retry-after:\s*(\d{1,6})\s*$/i', $line, $m)) {
                    $retryAfter = (int) $m[1];
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$body, &$tooBig, $max): int {
                if (strlen($body) + strlen($chunk) > $max) {
                    $tooBig = true;
                    return 0;
                }
                $body .= $chunk;
                return strlen($chunk);
            },
        ]);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        curl_close($ch);
        if ($tooBig) {
            throw new \RuntimeException('Feed response was too large.');
        }
        if ($ok === false) {
            throw new \RuntimeException('Feed could not be reached: ' . mb_substr($error, 0, 200));
        }
        if (in_array($status, [403, 429, 503], true)) {
            // Rate limited or temporarily unavailable: callers back off instead of retrying.
            throw new RateLimited('Feed returned HTTP ' . $status . ' (rate limit or maintenance).', min(max($retryAfter ?? 60, 30), 3600));
        }
        if ($status !== 200) {
            throw new \RuntimeException('Feed returned HTTP ' . $status . '.');
        }
        return $body;
    }
}
