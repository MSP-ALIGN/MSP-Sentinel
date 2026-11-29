<?php

declare(strict_types=1);

namespace Sentinel\Inventory;

use PDO;
use Sentinel\Vulns\FeedHttp;

/**
 * Network-card makers from the IEEE registry (1.73): which company a MAC address prefix belongs to (Apple, Dell,
 * Raspberry Pi...), one clue among others for telling Macs and PCs from appliances. Refreshed monthly with the feeds
 * from the public IEEE MA-L list; nothing about any client is sent.
 *
 * A randomized ("private") MAC address, as phones and recent laptops use on Wi-Fi, has no maker: lookup() returns ''.
 *
 * Untrusted: the registry download. Only rows with a 6-hex-digit prefix and a printable name are kept; the table is
 * replaced only when at least MIN_ROWS rows parsed (a broken download keeps the previous copy).
 */
final class MacVendors
{
    /** Days between downloads. */
    public const REFRESH_DAYS = 30;
    /** A registry with fewer rows than this is treated as broken (the real one has about 38,000). */
    public const MIN_ROWS = 10000;
    /** Hours to wait after a failed download before trying again (it only matters monthly). */
    public const RETRY_HOURS = 24;

    /** @param int $minRows MIN_ROWS; the test suite passes a smaller number for its small mock registry. */
    public function __construct(private readonly PDO $db, private readonly ?FeedHttp $http = null, private readonly string $url = '', private readonly ?\Sentinel\Vulns\VulnRepository $repo = null,
        private readonly int $minRows = self::MIN_ROWS)
    {
    }

    /** Download when due (monthly). Returns the number of makers, or null when not due. Throws on failure. */
    public function refreshIfDue(): ?int
    {
        $row = $this->db->query("SELECT last_success, last_attempt FROM feed_status WHERE name = 'oui'")->fetch();
        if ($row !== false && is_string($row['last_success']) && strtotime($row['last_success'] . ' UTC') > time() - self::REFRESH_DAYS * 86400) {
            return null;
        }
        // A failing download (the site refusing, a redirect) is retried once a day, not with every hourly feeds run.
        if ($row !== false && is_string($row['last_attempt']) && $row['last_success'] !== $row['last_attempt'] && strtotime($row['last_attempt'] . ' UTC') > time() - self::RETRY_HOURS * 3600) {
            return null;
        }
        return $this->refresh();
    }

    /** Download and replace the registry. Returns the number of makers. */
    public function refresh(): int
    {
        if ($this->http === null || $this->url === '') {
            throw new \RuntimeException('No MAC registry address configured.');
        }
        try {
            $rows = self::parse($this->http->getText($this->url));
            if (count($rows) < $this->minRows) {
                throw new \RuntimeException('The MAC registry had too few entries; keeping the previous copy.');
            }
            $this->db->beginTransaction();
            $this->db->exec('DELETE FROM mac_vendors');
            foreach (array_chunk($rows, 500, true) as $chunk) {
                $sql = 'INSERT IGNORE INTO mac_vendors (prefix, vendor) VALUES ' . implode(',', array_fill(0, count($chunk), '(?, ?)'));
                $args = [];
                foreach ($chunk as $prefix => $vendor) {
                    array_push($args, (string) $prefix, $vendor);
                }
                $this->db->prepare($sql)->execute($args);
            }
            $this->db->commit();
            $this->repo?->feedStatus('oui', true, count($rows) . ' network-card makers.', count($rows));
            return count($rows);
        } catch (\Throwable $ex) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            $this->repo?->feedStatus('oui', false, mb_substr($ex->getMessage(), 0, 200));
            throw $ex instanceof \RuntimeException ? $ex : new \RuntimeException($ex->getMessage());
        }
    }

    /**
     * The IEEE CSV ("Registry,Assignment,Organization Name,Organization Address"), validated.
     *
     * @return array<string,string> prefix (6 upper-case hex digits) => maker
     */
    public static function parse(string $csv): array
    {
        $out = [];
        $fh = fopen('php://temp', 'r+');
        fwrite($fh, $csv);
        rewind($fh);
        while (($row = fgetcsv($fh, 4096, ',', '"', '')) !== false) {
            if (count($row) < 3 || ($row[0] ?? '') !== 'MA-L' || preg_match('/^[0-9A-F]{6}$/D', strtoupper((string) $row[1])) !== 1) {
                continue;
            }
            $name = mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', mb_scrub((string) $row[2], 'UTF-8'))), 0, 120);
            if ($name !== '') {
                $out[strtoupper((string) $row[1])] = $name;
            }
            if (count($out) >= 100000) {
                break;
            }
        }
        fclose($fh);
        return $out;
    }

    /** The maker of a MAC address ('' when unknown or randomized). */
    public function lookup(string $mac): string
    {
        $hex = strtoupper((string) preg_replace('/[^0-9A-Fa-f]/', '', $mac));
        if (strlen($hex) !== 12 || (hexdec($hex[1]) & 0x2) !== 0) {
            return ''; // not a MAC, or locally administered (randomized): no maker
        }
        $stmt = $this->db->prepare('SELECT vendor FROM mac_vendors WHERE prefix = :p');
        $stmt->execute(['p' => substr($hex, 0, 6)]);
        return (string) ($stmt->fetchColumn() ?: '');
    }
}
