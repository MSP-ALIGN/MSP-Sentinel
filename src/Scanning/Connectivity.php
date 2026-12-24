<?php

declare(strict_types=1);

namespace Sentinel\Scanning;

use Sentinel\Core\Config;

/**
 * Whether Sentinel itself has a working internet connection (1.85.2), asked only when a scanned host answers nothing at
 * all: with Sentinel offline every host looks "closed", which must never count as fixed.
 *
 * Asks the public vulnerability feeds Sentinel already uses (NVD, then CISA) for their headers: any HTTP answer, even an
 * error, means online. The addresses come from the config (never from a client, a scan or a request); nothing about a
 * client is sent. The answer is kept for a few seconds only: it must be about now.
 */
final class Connectivity
{
    private const KEEP_SECONDS = 10;

    private ?bool $last = null;
    private float $askedAt = 0.0;

    /** @param list<string> $urls http(s) addresses to try, in order */
    public function __construct(private readonly array $urls, private readonly int $timeout = 8)
    {
    }

    /** From the feed addresses in the config. */
    public static function fromConfig(Config $config): self
    {
        return new self([(string) $config->get('nvd.base_url', 'https://services.nvd.nist.gov'),
            (string) $config->get('kev.url', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json')]);
    }

    /** True when any of the addresses answers (certificates checked; a configured proxy is used, as for the feeds). */
    public function online(): bool
    {
        if ($this->last !== null && microtime(true) - $this->askedAt < self::KEEP_SECONDS) {
            return $this->last;
        }
        $this->last = false;
        foreach ($this->urls as $url) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [CURLOPT_NOBODY => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_CONNECTTIMEOUT => $this->timeout,
                CURLOPT_TIMEOUT => $this->timeout, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
                CURLOPT_USERAGENT => 'MSP-Sentinel (self-hosted)', CURLOPT_NOPROXY => 'localhost,127.0.0.1,::1']);
            curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_close($ch);
            if ($status > 0) {
                $this->last = true;
                break;
            }
        }
        $this->askedAt = microtime(true);
        return $this->last;
    }
}
