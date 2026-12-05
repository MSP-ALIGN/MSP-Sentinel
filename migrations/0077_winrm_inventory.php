<?php

declare(strict_types=1);

/**
 * Migration 0077 (1.79): signed-in Windows inventory over WinRM through the site's agent.
 * - site_winrm: a site's Windows sign-in account (only its user name and the state of the sealed box; the password is
 *   sealed in the browser to the agent and never stored here). Same cred_* columns as site_ssh, so the drop relay
 *   (DirectoryRepository::PURPOSES) handles it.
 * - winrm_targets: the Windows servers an admin listed (address and HTTPS port), each with its pinned certificate key,
 *   a changed key waiting for an admin (with the certificates' SHA-1 thumbprints, shown for comparison only), and what the last read found (version, build and update revision).
 * - winrm_programs: the installed programs the last successful read returned, per server.
 * - winrm_hotfixes: the installed updates (KB numbers) the last successful read returned, per server.
 * - agent_jobs.winrm_sent: which Windows servers a full job was handed out with, and the pin each was sent with (JSON:
 *   "ip|port" => SHA-256 of the pin), so results only count for those and only while the pin is unchanged.
 *
 * Idempotent: each table is created only when missing and each column added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Signed-in Windows inventory over WinRM',
    'up' => static function (PDO $db, Migrator $m): void {
        if (!$m->tableExists('site_winrm')) {
            $db->exec("CREATE TABLE site_winrm (
                site_id INT UNSIGNED NOT NULL PRIMARY KEY,
                client_id INT UNSIGNED NOT NULL,
                username VARCHAR(104) NOT NULL DEFAULT '',
                cred_state ENUM('none','waiting','held','failed') NOT NULL DEFAULT 'none',
                cred_agent_id INT UNSIGNED NULL,
                cred_set_at DATETIME NULL,
                cred_confirmed_at DATETIME NULL,
                cred_error VARCHAR(255) NOT NULL DEFAULT '',
                updated_by INT UNSIGNED NULL,
                updated_at DATETIME NOT NULL,
                KEY idx_site_winrm_client (client_id),
                CONSTRAINT fk_site_winrm_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('winrm_targets')) {
            $db->exec("CREATE TABLE winrm_targets (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                site_id INT UNSIGNED NOT NULL,
                client_id INT UNSIGNED NOT NULL,
                ip VARCHAR(45) NOT NULL,
                port SMALLINT UNSIGNED NOT NULL DEFAULT 5986,
                cert_pin VARCHAR(60) NULL,
                cert_thumbprint VARCHAR(40) NOT NULL DEFAULT '',
                pin_at DATETIME NULL,
                pending_pin VARCHAR(60) NULL,
                pending_thumbprint VARCHAR(40) NOT NULL DEFAULT '',
                pin_changed_at DATETIME NULL,
                status VARCHAR(24) NOT NULL DEFAULT 'new',
                error VARCHAR(255) NOT NULL DEFAULT '',
                checked_at DATETIME NULL,
                read_at DATETIME NULL,
                product VARCHAR(100) NOT NULL DEFAULT '',
                caption VARCHAR(150) NOT NULL DEFAULT '',
                edition VARCHAR(60) NOT NULL DEFAULT '',
                install_type VARCHAR(30) NOT NULL DEFAULT '',
                display_version VARCHAR(20) NOT NULL DEFAULT '',
                arch VARCHAR(20) NOT NULL DEFAULT '',
                build INT UNSIGNED NOT NULL DEFAULT 0,
                ubr INT UNSIGNED NOT NULL DEFAULT 0,
                computer_name VARCHAR(64) NOT NULL DEFAULT '',
                boot_at DATETIME NULL,
                program_count INT UNSIGNED NOT NULL DEFAULT 0,
                device_id INT UNSIGNED NULL,
                created_by INT UNSIGNED NULL,
                created_at DATETIME NOT NULL,
                UNIQUE KEY uq_winrm_targets_addr (site_id, ip, port),
                KEY idx_winrm_targets_client (client_id),
                CONSTRAINT fk_winrm_targets_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('winrm_programs')) {
            $db->exec("CREATE TABLE winrm_programs (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                target_id INT UNSIGNED NOT NULL,
                name VARCHAR(200) NOT NULL,
                version VARCHAR(100) NOT NULL DEFAULT '',
                publisher VARCHAR(150) NOT NULL DEFAULT '',
                KEY idx_winrm_programs_target (target_id),
                CONSTRAINT fk_winrm_programs_target FOREIGN KEY (target_id) REFERENCES winrm_targets (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('winrm_hotfixes')) {
            $db->exec("CREATE TABLE winrm_hotfixes (
                target_id INT UNSIGNED NOT NULL,
                kb VARCHAR(12) NOT NULL,
                PRIMARY KEY (target_id, kb),
                CONSTRAINT fk_winrm_hotfixes_target FOREIGN KEY (target_id) REFERENCES winrm_targets (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin");
        }
        $m->addColumnIfMissing('agent_jobs', 'winrm_sent', 'TEXT NULL');
    },
];
