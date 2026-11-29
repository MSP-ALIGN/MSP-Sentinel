<?php

declare(strict_types=1);

/**
 * Migration 0066 (1.70): configuration change tracking.
 * - change_state: the last state Sentinel saw per client, kind (ports, email, domain_admins) and subject (an address,
 *   a domain, a directory), as JSON {key: label}; watched: for ports, the ports earlier complete scans covered.
 * - changes: one row per change seen: what was added, removed or changed, before and after, whether it is risky (risky
 *   ones alert), and whether someone marked it expected (who, when, why).
 *
 * Idempotent: each table is created only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Configuration change tracking',
    'up' => static function (PDO $db, Migrator $m): void {
        if (!$m->tableExists('change_state')) {
            $db->exec(
                "CREATE TABLE change_state (
                    client_id INT UNSIGNED NOT NULL,
                    kind VARCHAR(20) NOT NULL,
                    subject VARCHAR(255) NOT NULL,
                    state MEDIUMTEXT NOT NULL,
                    watched MEDIUMTEXT NULL,
                    created_at DATETIME NOT NULL,
                    updated_at DATETIME NOT NULL,
                    PRIMARY KEY (client_id, kind, subject)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
            );
        }
        $m->addColumnIfMissing('change_state', 'watched', 'MEDIUMTEXT NULL AFTER state'); // develop builds before the review fix
        if (!$m->tableExists('changes')) {
            $db->exec(
                "CREATE TABLE changes (
                    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                    client_id INT UNSIGNED NOT NULL,
                    kind VARCHAR(20) NOT NULL,
                    subject VARCHAR(255) NOT NULL,
                    change_type VARCHAR(10) NOT NULL,
                    item VARCHAR(255) NOT NULL,
                    before_text VARCHAR(500) NOT NULL DEFAULT '',
                    after_text VARCHAR(500) NOT NULL DEFAULT '',
                    risky TINYINT(1) NOT NULL DEFAULT 0,
                    created_at DATETIME NOT NULL,
                    expected_at DATETIME NULL,
                    expected_by INT UNSIGNED NULL,
                    expected_note VARCHAR(300) NULL,
                    KEY idx_changes_client (client_id, created_at),
                    KEY idx_changes_created (created_at),
                    KEY idx_changes_review (client_id, risky, expected_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
            );
        }
    },
];
