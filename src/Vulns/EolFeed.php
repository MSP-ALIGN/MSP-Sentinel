<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

use PDO;

/**
 * Firmware end-of-life from the public endoflife.date data (1.72), refreshed daily with the other feeds.
 *
 * Only products the feed covers are known: FortiOS ("fortios") and Cisco IOS XE ("cisco-ios-xe"). For other firmware
 * (SonicOS, UniFi, Meraki, classic Cisco IOS) the end of support is reported as not known, never guessed.
 *
 * Nothing about any client is sent: each request is a plain GET of one product's public list.
 * Untrusted: the feed's answer. Cycles and versions must match strict patterns, dates must be real dates, and the
 * list is replaced only when it parsed and isn't empty (a broken answer keeps the previous copy).
 */
final class EolFeed
{
    /** Products read from the feed (endoflife.date slugs). */
    public const PRODUCTS = ['fortios', 'cisco-ios-xe'];

    public function __construct(private readonly PDO $db, private readonly FeedHttp $http, private readonly string $base, private readonly ?VulnRepository $repo = null)
    {
    }

    /** The products that failed in the last refresh (why), for the feeds job's alert. @var list<string> */
    public array $lastErrors = [];

    /**
     * Refresh every product. Returns how many release lines are known, or throws when every product failed; when only
     * some failed, lastErrors says which (the feeds job alerts and retries like any other failed feed).
     */
    public function refresh(): int
    {
        $total = 0;
        $errors = [];
        foreach (self::PRODUCTS as $product) {
            try {
                $rows = self::parse($this->http->getJson(rtrim($this->base, '/') . '/api/' . $product . '.json'));
                if ($rows === []) {
                    throw new \RuntimeException('empty answer');
                }
                $this->db->beginTransaction();
                $this->db->prepare('DELETE FROM eol_cycles WHERE product = :p')->execute(['p' => $product]);
                $ins = $this->db->prepare('INSERT INTO eol_cycles (product, cycle, eol_date, ended, latest, fetched_at) VALUES (:p, :c, :d, :e, :l, UTC_TIMESTAMP())');
                foreach ($rows as $r) {
                    $ins->execute(['p' => $product, 'c' => $r['cycle'], 'd' => $r['eol_date'], 'e' => $r['ended'] ? 1 : 0, 'l' => $r['latest']]);
                }
                $this->db->commit();
                $total += count($rows);
            } catch (\Throwable $ex) {
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                $errors[] = $product . ': ' . mb_substr($ex->getMessage(), 0, 150);
            }
        }
        $this->lastErrors = $errors;
        $ok = count($errors) < count(self::PRODUCTS);
        $this->repo?->feedStatus('eol', $ok && $errors === [], $total . ' firmware release lines.' . ($errors !== [] ? ' Failed: ' . implode('; ', $errors) : ''), $total);
        if (!$ok) {
            throw new \RuntimeException('End-of-life feed failed: ' . implode('; ', $errors));
        }
        return $total;
    }

    /**
     * The feed's list for one product, validated.
     *
     * @param array<mixed> $data
     * @return list<array{cycle:string, eol_date:?string, ended:bool, latest:string}>
     */
    public static function parse(array $data): array
    {
        $out = [];
        foreach (array_slice($data, 0, 500) as $c) {
            if (!is_array($c) || !is_scalar($c['cycle'] ?? null) || preg_match('/^[0-9][0-9A-Za-z.\-]{0,38}$/D', (string) $c['cycle']) !== 1) {
                continue;
            }
            $eol = $c['eol'] ?? null;
            $date = is_string($eol) && preg_match('/^\d{4}-\d{2}-\d{2}$/D', $eol) === 1 && checkdate((int) substr($eol, 5, 2), (int) substr($eol, 8, 2), (int) substr($eol, 0, 4)) ? $eol : null;
            $latest = is_scalar($c['latest'] ?? null) && preg_match('/^[0-9][0-9A-Za-z.\-()]{0,38}$/D', (string) $c['latest']) === 1 ? (string) $c['latest'] : '';
            $out[] = ['cycle' => (string) $c['cycle'], 'eol_date' => $date, 'ended' => $eol === true, 'latest' => $latest];
        }
        return $out;
    }

    /**
     * The support status of one firmware version: the release line it belongs to (the longest cycle the version starts
     * with), when support ends and whether it has. null: not known (product not covered, or the line isn't listed).
     *
     * @return array{cycle:string, eol_date:?string, ended:bool, latest:string}|null
     */
    public function lookup(string $product, string $version): ?array
    {
        if (!in_array($product, self::PRODUCTS, true) || $version === '') {
            return null;
        }
        $stmt = $this->db->prepare('SELECT cycle, eol_date, ended, latest FROM eol_cycles WHERE product = :p');
        $stmt->execute(['p' => $product]);
        $best = null;
        foreach ($stmt->fetchAll() as $r) {
            $cycle = (string) $r['cycle'];
            if (($version === $cycle || str_starts_with($version, $cycle . '.')) && ($best === null || strlen($cycle) > strlen($best['cycle']))) {
                $best = $r;
            }
        }
        if ($best === null) {
            return null;
        }
        $date = $best['eol_date'] !== null ? (string) $best['eol_date'] : null;
        return ['cycle' => (string) $best['cycle'], 'eol_date' => $date,
            'ended' => (int) $best['ended'] === 1 || ($date !== null && $date <= gmdate('Y-m-d')), 'latest' => (string) $best['latest']];
    }
}
