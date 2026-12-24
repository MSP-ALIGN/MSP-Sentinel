<?php

declare(strict_types=1);

/**
 * Migration 0084 (1.85.4): complete CVE lookups.
 * - cpe_queries.complete: whether the stored answer comes from all of the product's CVEs. Answers stored before searched
 *   NVD for one exact version, which leaves out most CVEs that apply; they stay in use until they are fetched again.
 * - findings.first_run: found by that first complete lookup, not newly appeared. Such findings alert and open tickets only
 *   when known exploited (Vulns\CveFirstRun).
 * - settings cve_first_run_since: when that first run began. Only set where older answers exist, so not on a new install.
 *
 * Idempotent: columns are added only when missing, and the setting only together with the first column. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Complete CVE lookups',
    'up' => static function (PDO $db, Migrator $m): void {
        $m->addColumnIfMissing('findings', 'first_run', 'TINYINT(1) NOT NULL DEFAULT 0');
        $has = (int) $db->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'cpe_queries' AND COLUMN_NAME = 'complete'")->fetchColumn();
        if ($has === 0) {
            // The setting first: if this stops halfway, running it again does both.
            $db->exec("REPLACE INTO settings (name, value) SELECT 'cve_first_run_since', DATE_FORMAT(UTC_TIMESTAMP(), '%Y-%m-%d %H:%i:%s') FROM DUAL
                       WHERE EXISTS (SELECT 1 FROM cpe_queries WHERE fetched_at IS NOT NULL)");
            $m->addColumnIfMissing('cpe_queries', 'complete', 'TINYINT(1) NOT NULL DEFAULT 0');
        }
    },
];
