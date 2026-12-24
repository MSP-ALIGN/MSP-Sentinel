<?php

declare(strict_types=1);

/**
 * Migration 0081 (1.85.1): Sentinel checks each CVE's own version range instead of trusting NVD's search.
 * - cpe_query_cves.match_range: where the queried version stands in the CVE's affected ranges: 'in' (inside a range or
 *   listed exactly) or 'unbounded' (NVD gives no usable range). Rows cached before this are 'legacy': used as before
 *   until the feeds job fetches the answer again.
 * - cpe_queries.ranges_checked = 0 marks answers cached before this; the feeds job fetches them again first.
 * - The confidence of a match gains 'unverified' (no usable range, or a version too vague to check, such as "4"):
 *   shown, never a Fail or its own ticket. service_vulns, software_vulns and component_vulns.
 * - findings.cve_set: the CVEs a finding listed and how each stood (Confidence::mark), so a false-positive decision is
 *   kept when only the installed version changes and reopened only when a new CVE appears.
 *
 * Idempotent: each column is added only when missing, and each ENUM is widened only when it lacks 'unverified'
 * (widening keeps every existing value). Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'CVE version ranges and unverified matches',
    'up' => static function (PDO $db, Migrator $m): void {
        $m->addColumnIfMissing('cpe_query_cves', 'match_range', "ENUM('in','unbounded','legacy') NOT NULL DEFAULT 'legacy'");
        $m->addColumnIfMissing('cpe_queries', 'ranges_checked', 'TINYINT(1) NOT NULL DEFAULT 0');
        $m->addColumnIfMissing('findings', 'cve_set', 'MEDIUMTEXT NULL');
        foreach (['service_vulns' => "ENUM('confirmed','distro','possible','unverified')", 'software_vulns' => "ENUM('confirmed','distro','possible','unverified')",
                  'component_vulns' => "ENUM('confirmed','possible','unverified')"] as $table => $type) {
            $col = $db->prepare('SELECT COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :t AND COLUMN_NAME = \'confidence\'');
            $col->execute(['t' => $table]);
            $current = (string) $col->fetchColumn();
            if ($current !== '' && !str_contains($current, "'unverified'")) {
                // Table and type are fixed strings above, never input.
                $db->exec("ALTER TABLE {$table} MODIFY confidence {$type} NOT NULL");
            }
        }
    },
];
