<?php

declare(strict_types=1);

/**
 * Migration 0083 (1.85.3).
 * - engagement_cred_attempts: the accounts a pen test's default-password check tried on each host, written before each
 *   try, so a run that dies halfway never leads to a second try. Usernames only (from Sentinel's own published list),
 *   never passwords. Removed with their engagement.
 * - source_links.patches_empty_since: since when an RMM reported no missing updates at all for a client that had some; that
 *   is believed only when a later sync says the same.
 *
 * Idempotent: the table and the column are added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Default-password attempts, and gaps in patch data',
    'up' => static function (PDO $db, Migrator $m): void {
        $db->exec('CREATE TABLE IF NOT EXISTS engagement_cred_attempts (
            engagement_id INT UNSIGNED NOT NULL,
            ip VARCHAR(45) NOT NULL,
            username VARCHAR(64) NOT NULL,
            tried_at DATETIME NOT NULL,
            PRIMARY KEY (engagement_id, ip, username),
            CONSTRAINT fk_cred_attempts_engagement FOREIGN KEY (engagement_id) REFERENCES engagements (id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci');
        $m->addColumnIfMissing('source_links', 'patches_empty_since', 'DATETIME NULL');
    },
];
