<?php

declare(strict_types=1);

/**
 * Migration 0068 (1.72): firmware end-of-life.
 * - eol_cycles: support dates per product release line ("cycle"), from the public endoflife.date feed (daily, with the
 *   other feeds): product slug, cycle, the date security support ends (NULL when not dated), whether it has ended
 *   without a date, and the latest release in that line.
 *
 * Idempotent: the table is created only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Firmware end-of-life',
    'up' => static function (PDO $db, Migrator $m): void {
        if ($m->tableExists('eol_cycles')) {
            return;
        }
        $db->exec("CREATE TABLE eol_cycles (
            product VARCHAR(40) NOT NULL,
            cycle VARCHAR(40) NOT NULL,
            eol_date DATE NULL,
            ended TINYINT(1) NOT NULL DEFAULT 0,
            latest VARCHAR(40) NOT NULL DEFAULT '',
            fetched_at DATETIME NOT NULL,
            PRIMARY KEY (product, cycle)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    },
];
