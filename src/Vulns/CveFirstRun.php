<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

use PDO;
use Sentinel\Core\Settings;
use Sentinel\Findings\Confidence;

/**
 * The first complete CVE lookup after updating to 1.85.4.
 *
 * Until then Sentinel missed most CVEs that give their affected versions as a range, so the first complete lookup finds
 * many at once that aren't new. While it runs, CVE findings that open, reopen or become a Fail are marked (first_run):
 * they show everywhere in Sentinel, but only the known-exploited ones alert people and open tickets (agreed with the
 * owner). It ends when every answer still needed was fetched again (an NVD outage doesn't end it), or after MAX_DAYS.
 *
 * Untrusted input: none. The state is one setting (cve_first_run_since), written by migration 0084 and here.
 */
final class CveFirstRun
{
    /** Never longer than this: a product NVD always refuses would keep it open. */
    public const MAX_DAYS = 14;

    /** Whether it is going on now. */
    public static function active(PDO $db): bool
    {
        $since = (string) $db->query("SELECT value FROM settings WHERE name = 'cve_first_run_since'")->fetchColumn();
        return $since !== '' && strtotime($since . ' UTC') > time() - self::MAX_DAYS * 86400;
    }

    /**
     * End it when nothing is left to fetch. Called by bin/feeds.php after the findings were refreshed.
     *
     * @return array{findings:int, exploited:int}|null how many open findings it brought, or null while it goes on (or was over)
     */
    public static function finish(PDO $db, Settings $settings): ?array
    {
        if ($settings->fresh('cve_first_run_since') === '') {
            return null;
        }
        // Failing ones count too: ended during an outage, everything they bring later would alert and open tickets. Except a
        // product that failed five times while NVD worked for others: that one alone must not keep everything quiet.
        $left = (int) $db->query('SELECT COUNT(*) FROM cpe_queries WHERE complete = 0 AND fetched_at IS NOT NULL
            AND NOT (fail_count >= 5 AND failed_at <= COALESCE((SELECT last_success FROM feed_status WHERE name = \'nvd\'), \'2000-01-01\')) AND last_needed > UTC_TIMESTAMP() - INTERVAL 30 DAY')->fetchColumn();
        if ($left > 0 && self::active($db)) {
            return null;
        }
        $settings->set('cve_first_run_since', '');
        $row = $db->query('SELECT COUNT(*) AS n, COALESCE(SUM(' . Confidence::kevSql() . "), 0) AS kev FROM findings f JOIN clients c ON c.id = f.client_id AND c.is_archived = 0
                           LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id WHERE f.first_run = 1 AND f.status = 'open'")->fetch();
        return ['findings' => (int) $row['n'], 'exploited' => (int) $row['kev']];
    }
}
