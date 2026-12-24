<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

use Sentinel\Core\Config;

/**
 * Refreshes the public threat feeds:
 * - NVD: answers to "which CVEs affect this product/version?" (CVE API 2.0,
 *   virtualMatchString: all of a product's CVEs), paginated, cached for 7 days. Requests are paced
 *   ACROSS processes (the time of the last request is kept in the database,
 *   under a lock): about 6 s apart without an API key, under 1 s with one.
 *   A 403, 429 or 503 stops all NVD requests until Retry-After has passed.
 * - CISA KEV: the full Known Exploited Vulnerabilities catalog (replaced each time);
 * - FIRST EPSS: exploit-probability scores for CVEs on open services.
 *
 * Security assumptions: these are public data sources. Nothing here contacts
 * client systems. Base URLs come from config only. The NVD API key (config
 * nvd.api_key) is sent as a header, and only to https or loopback URLs; it
 * is never logged or shown. NVD responses are untrusted (FeedParser validates them).
 */
final class FeedUpdater
{
    private const NVD_PAGE = 1000;
    /** Chrome alone has over 8,000 CVEs. */
    private const NVD_MAX_PAGES = 30;
    private const EPSS_BATCH = 50;

    /** Use fromConfig() normally. */
    public function __construct(
        private readonly VulnRepository $repo,
        private readonly FeedHttp $http,
        private readonly string $nvdBase,
        private readonly ?string $nvdKey,
        private readonly string $kevUrl,
        private readonly string $epssBase,
        private readonly ?float $nvdDelayOverride = null,
    ) {
    }

    /**
     * Build from config: nvd.base_url, nvd.api_key, nvd.delay, kev.url, epss.base_url.
     *
     * @param int $timeout Per-request timeout (the scan worker uses a short one).
     */
    public static function fromConfig(Config $config, VulnRepository $repo, int $timeout = 120): self
    {
        $base = rtrim((string) $config->get('nvd.base_url', 'https://services.nvd.nist.gov'), '/');
        $delay = $config->get('nvd.delay');
        return new self(
            $repo,
            new FeedHttp($timeout),
            $base,
            self::usableKey($config, $base),
            (string) $config->get('kev.url', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
            rtrim((string) $config->get('epss.base_url', 'https://api.first.org'), '/'),
            is_numeric($delay) ? (float) $delay : null,
        );
    }

    /**
     * The configured NVD API key, if it is well formed and the NVD URL is
     * https or a loopback address (a key is never sent in cleartext elsewhere).
     */
    public static function usableKey(Config $config, ?string $base = null): ?string
    {
        $key = trim((string) $config->get('nvd.api_key', ''));
        $base ??= (string) $config->get('nvd.base_url', 'https://services.nvd.nist.gov');
        $host = (string) parse_url($base, PHP_URL_HOST);
        $safeTransport = parse_url($base, PHP_URL_SCHEME) === 'https' || in_array($host, ['127.0.0.1', 'localhost', '::1', '[::1]'], true);
        return $safeTransport && preg_match('/^[A-Za-z0-9-]{20,64}$/D', $key) ? $key : null;
    }

    /**
     * Fetch one CPE query from NVD and store the result, together with every other due query about the same product.
     *
     * @param string $query Match string built by Cpe (validated, escaped).
     * @return bool True on success (failures are recorded on the query).
     * @throws RateLimited when NVD refuses requests (the caller must stop fetching).
     */
    public function fetchQuery(string $query): bool
    {
        $prefix = Cpe::productPrefix($query);
        $queries = array_values(array_unique(array_merge([$query], $this->repo->dueForProduct($prefix))));
        try {
            foreach ($this->readProduct($prefix, $queries) as $q => $answer) {
                $this->repo->storeQueryResult((string) $q, $answer['cves'], $answer['note']);
            }
            return true;
        } catch (RateLimited $ex) {
            $this->repo->setNvdBlockedUntil(time() + $ex->retryAfterSeconds);
            $this->repo->markQueryError($query, $ex->getMessage());
            throw $ex;
        } catch (\RuntimeException $ex) {
            foreach ($queries as $q) {
                $this->repo->markQueryError($q, $ex->getMessage());
            }
            return false;
        }
    }

    /**
     * Read one product's CVEs from NVD and answer several version queries from them, without storing anything (also used
     * by the read-only dry run, Vulns\CveRecheck). Each CVE carries 'range' ('in' or 'unbounded') for the queried version;
     * CVEs whose own ranges exclude it are left out (FeedParser::nvdPage). Untrusted: NVD's JSON, parsed by FeedParser.
     *
     * 1.85.4: NVD is asked for ALL of the product's CVEs and Sentinel compares the versions itself. Asked for one exact
     * version, NVD leaves out most CVEs that give a range (checked live on 2026-12-24: 0 of 16 for 7-Zip 23.01, 2 of 73 for
     * Samba 4.6.3). One download now also serves every version of the product.
     *
     * @param string       $prefix  Cpe::productPrefix() of all the queries
     * @param list<string> $queries
     * @return array<string, array{cves:list<array<string,mixed>>, note:string}> by query
     * @throws RateLimited when NVD asks us to back off; \RuntimeException on other failures.
     */
    public function readProduct(string $prefix, array $queries): array
    {
        $versions = [];
        $found = [];
        foreach ($queries as $q) {
            $fields = preg_split('/(?<!\\\\):/', $q) ?: [];
            $versions[$q] = [stripslashes((string) ($fields[5] ?? '')), stripslashes((string) ($fields[6] ?? ''))];
            $found[$q] = [];
        }
        $total = 0;
        for ($page = 0; $page < self::NVD_MAX_PAGES; $page++) {
            $this->nvdPace();
            $url = $this->nvdBase . '/rest/json/cves/2.0?' . http_build_query([
                'virtualMatchString' => rtrim($prefix, ':'), 'startIndex' => $page * self::NVD_PAGE, 'resultsPerPage' => self::NVD_PAGE,
            ]);
            $answer = $this->http->getJson($url, $this->nvdKey !== null ? ['apiKey: ' . $this->nvdKey] : []);
            foreach ($versions as $q => [$version, $update]) {
                $parsed = FeedParser::nvdPage($answer, $prefix, $version, $update);
                $total = $parsed['total'];
                foreach ($parsed['cves'] as $cve) {
                    $found[$q][$cve['cve_id']] = $cve;
                }
            }
            // A page with fewer rows than NVD itself counts is cut short: a failure, never "the rest was fixed" (1.85.2).
            if (count($answer['vulnerabilities']) < min(self::NVD_PAGE, $total - $page * self::NVD_PAGE)) {
                throw new \RuntimeException('NVD sent an incomplete answer; keeping the previous one.');
            }
            unset($answer); // up to 15 MB of JSON: not two pages at once
            if (($page + 1) * self::NVD_PAGE >= $total) {
                break;
            }
        }
        $note = $total > self::NVD_PAGE * self::NVD_MAX_PAGES
            ? sprintf('Only the first %d of %d NVD results were read.', self::NVD_PAGE * self::NVD_MAX_PAGES, $total) : '';
        return array_map(static fn (array $cves): array => ['cves' => array_values($cves), 'note' => $note], $found);
    }

    /** True while NVD has asked us to back off. */
    public function nvdBlocked(): bool
    {
        return $this->repo->nvdBlockedUntil() > time();
    }

    /**
     * Fetch due NVD queries (pending, failed, or older than 7 days, and still needed).
     * Stops at the first rate-limit answer.
     *
     * @return array{ok:int, failed:int, blocked:bool, down?:bool} failed: without the lookups NVD refused; down: admins should know
     */
    public function refreshNvd(int $limit): array
    {
        $ok = $failed = $refused = 0;
        if ($this->nvdBlocked()) {
            $this->repo->feedStatus('nvd', false, 'NVD asked us to wait; skipped this run.');
            return ['ok' => 0, 'failed' => 0, 'blocked' => true];
        }
        try {
            $asked = [];
            foreach ($this->repo->dueQueries($limit) as $query) {
                // One download answers every due version of a product (1.85.4), so products are counted.
                $prefix = Cpe::productPrefix($query);
                if (isset($asked[$prefix])) {
                    continue;
                }
                $asked[$prefix] = true;
                if ($this->fetchQuery($query)) {
                    $ok++;
                } else {
                    $failed++;
                    // NVD answers 404 for a product or version it doesn't accept: the lookup is refused, the feed is fine.
                    $refused += str_contains((string) ($this->repo->query($query)['error'] ?? ''), 'HTTP 404') ? 1 : 0;
                }
            }
        } catch (RateLimited $ex) {
            $this->repo->feedStatus('nvd', false, "Fetched {$ok}, then NVD asked us to wait: " . $ex->getMessage());
            return ['ok' => $ok, 'failed' => $failed + 1, 'blocked' => true];
        }
        // The feed works when most lookups did: one product that keeps failing doesn't make all data "old". A run of only refused
        // lookups shows nothing (good answers are kept for a week, so it is normal; but NVD also answers 404 for an API key it
        // doesn't accept): the time of the last success stays as it was.
        $real = $failed - $refused;
        $this->repo->feedStatus('nvd', $ok > 0 ? $real * 2 <= $ok : $failed === 0, $failed === 0 ? "Fetched {$ok} product queries." : "Fetched {$ok}, {$failed} failed.", $ok);
        $last = $this->repo->feedStatuses()['nvd']['last_success'] ?? null;
        // Worth an alert: most lookups failed, or all were refused and nothing has worked for longer than answers are kept.
        $down = ($real >= 3 && $real > $ok) || ($ok === 0 && $refused > 0 && ($refused >= 10 || $last === null || strtotime($last . ' UTC') < time() - 8 * 86400));
        return ['ok' => $ok, 'failed' => $real, 'blocked' => false, 'down' => $down];
    }

    /** Download the KEV catalog and replace the local copy. Returns the number of entries, or throws. */
    public function refreshKev(): int
    {
        try {
            $rows = FeedParser::kev($this->http->getJson($this->kevUrl));
            if (count($rows) < 1) {
                throw new \RuntimeException('The KEV catalog was empty; keeping the previous copy.');
            }
            // The catalog only grows: far fewer entries than stored is a broken download, not removed vulnerabilities (1.85.2).
            $known = $this->repo->kevCount();
            if ($known >= 100 && count($rows) < $known * 0.9) {
                throw new \RuntimeException('The KEV catalog had only ' . count($rows) . ' of ' . $known . ' known entries; keeping the previous copy.');
            }
            $this->repo->replaceKev($rows);
            $this->repo->feedStatus('kev', true, count($rows) . ' known exploited vulnerabilities.', count($rows));
            return count($rows);
        } catch (\RuntimeException $ex) {
            $this->repo->feedStatus('kev', false, $ex->getMessage());
            throw $ex;
        }
    }

    /** Refresh EPSS scores for CVEs on open services (paced like the public API asks). Returns how many were updated. */
    public function refreshEpss(): int
    {
        $count = 0;
        try {
            foreach (array_chunk($this->repo->matchedCveIds(), self::EPSS_BATCH) as $i => $batch) {
                if ($i > 0) {
                    usleep((int) (($this->nvdDelayOverride ?? 1.0) * 1e6));
                }
                $rows = FeedParser::epss($this->http->getJson($this->epssBase . '/data/v1/epss?' . http_build_query(['cve' => implode(',', $batch)])));
                $this->repo->storeEpss($rows);
                $count += count($rows);
            }
            $this->repo->feedStatus('epss', true, "{$count} scores updated.", $count);
            return $count;
        } catch (\RuntimeException $ex) {
            $this->repo->feedStatus('epss', false, $ex->getMessage());
            throw $ex;
        }
    }

    /**
     * Wait until the NVD rate limit allows another request. The last request
     * time is shared through the database, so the cron job and scan workers
     * together never exceed the limit.
     *
     * @throws RateLimited while NVD has asked us to back off.
     */
    private function nvdPace(): void
    {
        $until = $this->repo->nvdBlockedUntil();
        if ($until > time()) {
            throw new RateLimited('NVD asked us to wait until ' . gmdate('Y-m-d H:i', $until) . ' UTC.', $until - time());
        }
        $delay = $this->nvdDelayOverride ?? ($this->nvdKey !== null ? 0.7 : 6.5);
        $this->repo->withNvdPaceLock(function () use ($delay): void {
            $wait = $this->repo->nvdLastRequest() + $delay - microtime(true);
            if ($wait > 0) {
                usleep((int) (min($wait, 60) * 1e6));
            }
            $this->repo->setNvdLastRequest(microtime(true));
        });
    }
}
