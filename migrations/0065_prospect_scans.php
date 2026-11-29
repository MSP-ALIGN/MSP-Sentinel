<?php

declare(strict_types=1);

/**
 * Migration 0065 (1.69): prospect scans, quick public checks of domains that are not clients yet.
 * - prospect_scans: company and domain as typed (validated), the grade and score, the checks as JSON (no page bodies),
 *   who ran it, and when it is deleted (expires_at, 90 days later; Retention removes expired rows).
 *
 * Kept apart from clients on purpose: no client, findings, tickets or alerts refer to a prospect scan.
 *
 * Idempotent: the table is created only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Prospect scans',
    'up' => static function (PDO $db, Migrator $m): void {
        if ($m->tableExists('prospect_scans')) {
            return;
        }
        $db->exec(
            "CREATE TABLE prospect_scans (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                company VARCHAR(150) NOT NULL,
                domain VARCHAR(253) NOT NULL,
                grade CHAR(1) NOT NULL,
                score TINYINT UNSIGNED NOT NULL,
                result MEDIUMTEXT NOT NULL,
                created_by INT UNSIGNED NULL,
                created_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL,
                KEY idx_prospect_created (created_at),
                KEY idx_prospect_expires (expires_at),
                KEY idx_prospect_user (created_by, created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
    },
];
