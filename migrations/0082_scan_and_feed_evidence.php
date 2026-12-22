<?php

declare(strict_types=1);

/**
 * Migration 0082 (1.85.2): remember when evidence was missing, so missing evidence never counts as a fix.
 * - services.silent_since and devices.silent_since: since when a service known to be open (or, for the agents' scans, a device
 *   with known services) gave no answer; it closes only when a later scan finds the same. Cleared when it answers.
 * - findings.cve_set becomes MEDIUMTEXT where an early build of migration 0081 made it TEXT.
 * - cpe_queries.failed_at: when an NVD lookup last failed. A lookup that keeps failing is tried daily instead of never;
 *   those given up on before this have no date and are tried again at the next feeds run.
 *
 * Idempotent: columns are added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Silent hosts and failed vulnerability lookups',
    'up' => static function (PDO $db, Migrator $m): void {
        $m->addColumnIfMissing('services', 'silent_since', 'DATETIME NULL');
        $m->addColumnIfMissing('devices', 'silent_since', 'DATETIME NULL');
        $type = $db->query("SELECT DATA_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'findings' AND COLUMN_NAME = 'cve_set'")->fetchColumn();
        if (strtolower((string) $type) === 'text') {
            $db->exec('ALTER TABLE findings MODIFY cve_set MEDIUMTEXT NULL');
        }
        $m->addColumnIfMissing('cpe_queries', 'failed_at', 'DATETIME NULL');
    },
];
