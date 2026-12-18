<?php

declare(strict_types=1);

/**
 * Migration 0080 (1.84): reminders before a client's authorization to scan ends.
 * - authorisation_reminders: one row per reminder sent (kind 'external' or 'internal', the authorization whose end date
 *   it was about, and the stage: 30 or 7 days), so each reminder goes out once. A renewal recorded meanwhile is a
 *   different authorization with a later end date, so no further reminder follows for the old one.
 *
 * Idempotent: the table is created only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Authorization expiry reminders',
    'up' => static function (PDO $db, Migrator $m): void {
        if (!$m->tableExists('authorisation_reminders')) {
            $db->exec("CREATE TABLE authorisation_reminders (
                kind ENUM('external','internal') NOT NULL,
                authorisation_id INT UNSIGNED NOT NULL,
                stage TINYINT UNSIGNED NOT NULL,
                sent_at DATETIME NOT NULL,
                PRIMARY KEY (kind, authorisation_id, stage)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
    },
];
