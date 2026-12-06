<?php

declare(strict_types=1);

/**
 * Migration 0078 (1.79): Microsoft security update data (MSRC's monthly CVRF documents) and the Windows servers' matches.
 * - msrc_documents: the monthly documents read (ID, release dates, when fetched, how many fixes were kept).
 * - msrc_products: Microsoft's product IDs and names (only Windows products are kept).
 * - msrc_fixes: per CVE and Windows product, the security update (KB) that fixes it and the build it brings, with the
 *   severity, CVSS score and whether Microsoft saw it exploited.
 * - winrm_missing: per Windows server, the fixes its build doesn't have yet (rebuilt after each read and feeds run).
 * - winrm_targets.match_*: the server's product as Microsoft names it, the newest build available for it, and how many
 *   monthly updates it is behind.
 *
 * Idempotent: each table is created only when missing and each column added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Microsoft security update data and Windows server matches',
    'up' => static function (PDO $db, Migrator $m): void {
        if (!$m->tableExists('msrc_documents')) {
            $db->exec("CREATE TABLE msrc_documents (
                doc_id VARCHAR(40) NOT NULL PRIMARY KEY,
                title VARCHAR(200) NOT NULL DEFAULT '',
                released_at DATETIME NOT NULL,
                revised_at DATETIME NOT NULL,
                fixes INT UNSIGNED NOT NULL DEFAULT 0,
                ok TINYINT(1) NOT NULL DEFAULT 0,
                message VARCHAR(300) NOT NULL DEFAULT '',
                fetched_at DATETIME NULL,
                checked_at DATETIME NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('msrc_products')) {
            $db->exec("CREATE TABLE msrc_products (
                product_id VARCHAR(20) NOT NULL PRIMARY KEY,
                name VARCHAR(200) NOT NULL,
                KEY idx_msrc_products_name (name(100))
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('msrc_fixes')) {
            $db->exec("CREATE TABLE msrc_fixes (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                doc_id VARCHAR(40) NOT NULL,
                product_id VARCHAR(20) NOT NULL,
                cve VARCHAR(30) NOT NULL,
                kb VARCHAR(12) NOT NULL,
                fixed_build VARCHAR(30) NOT NULL,
                build INT UNSIGNED NOT NULL,
                ubr INT UNSIGNED NOT NULL,
                severity VARCHAR(10) NOT NULL DEFAULT 'unknown',
                score DECIMAL(3,1) NULL,
                exploited TINYINT(1) NOT NULL DEFAULT 0,
                title VARCHAR(255) NOT NULL DEFAULT '',
                KEY idx_msrc_fixes_product (product_id, build, ubr),
                KEY idx_msrc_fixes_doc (doc_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('winrm_missing')) {
            $db->exec("CREATE TABLE winrm_missing (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                target_id INT UNSIGNED NOT NULL,
                cve VARCHAR(30) NOT NULL,
                kb VARCHAR(12) NOT NULL,
                fixed_build VARCHAR(30) NOT NULL,
                severity VARCHAR(10) NOT NULL DEFAULT 'unknown',
                score DECIMAL(3,1) NULL,
                exploited TINYINT(1) NOT NULL DEFAULT 0,
                released_at DATETIME NULL,
                title VARCHAR(255) NOT NULL DEFAULT '',
                KEY idx_winrm_missing_target (target_id),
                CONSTRAINT fk_winrm_missing_target FOREIGN KEY (target_id) REFERENCES winrm_targets (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        $m->addColumnIfMissing('winrm_targets', 'match_product', "VARCHAR(200) NOT NULL DEFAULT ''");
        $m->addColumnIfMissing('winrm_targets', 'match_state', "VARCHAR(20) NOT NULL DEFAULT ''");
        $m->addColumnIfMissing('winrm_targets', 'latest_build', "VARCHAR(30) NOT NULL DEFAULT ''");
        $m->addColumnIfMissing('winrm_targets', 'latest_kb', "VARCHAR(12) NOT NULL DEFAULT ''");
        $m->addColumnIfMissing('winrm_targets', 'latest_released_at', 'DATETIME NULL');
        $m->addColumnIfMissing('winrm_targets', 'months_behind', 'TINYINT UNSIGNED NOT NULL DEFAULT 0');
    },
];
