<?php

declare(strict_types=1);

/**
 * Migration 0074 (1.78): signed-in Linux inventory over SSH through the site's agent.
 * - agents.ssh_public_key: the agent's own SSH public key (ed25519), shown to admins to add to authorized_keys.
 * - site_ssh: a site's optional SSH password (only its user name and the state of the sealed box; the password itself
 *   is sealed in the browser to the agent and never stored here). Same cred_* columns as site_directory and site_snmp,
 *   so the drop relay (DirectoryRepository::PURPOSES) handles it.
 * - ssh_targets: the servers an admin listed (address, port, user, sign-in method), each with its pinned host key, a
 *   changed key waiting for an admin, and what the last read found.
 * - ssh_packages: the installed packages the last successful read returned, per server.
 *
 * Idempotent: each table is created only when missing and each column added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Signed-in Linux inventory over SSH',
    'up' => static function (PDO $db, Migrator $m): void {
        $m->addColumnIfMissing('agents', 'ssh_public_key', "VARCHAR(200) NOT NULL DEFAULT ''");
        if (!$m->tableExists('site_ssh')) {
            $db->exec("CREATE TABLE site_ssh (
                site_id INT UNSIGNED NOT NULL PRIMARY KEY,
                client_id INT UNSIGNED NOT NULL,
                username VARCHAR(32) NOT NULL DEFAULT '',
                cred_state ENUM('none','waiting','held','failed') NOT NULL DEFAULT 'none',
                cred_agent_id INT UNSIGNED NULL,
                cred_set_at DATETIME NULL,
                cred_confirmed_at DATETIME NULL,
                cred_error VARCHAR(255) NOT NULL DEFAULT '',
                updated_by INT UNSIGNED NULL,
                updated_at DATETIME NOT NULL,
                KEY idx_site_ssh_client (client_id),
                CONSTRAINT fk_site_ssh_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('ssh_targets')) {
            $db->exec("CREATE TABLE ssh_targets (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                site_id INT UNSIGNED NOT NULL,
                client_id INT UNSIGNED NOT NULL,
                ip VARCHAR(45) NOT NULL,
                port SMALLINT UNSIGNED NOT NULL DEFAULT 22,
                username VARCHAR(32) NOT NULL,
                auth ENUM('key','password') NOT NULL DEFAULT 'key',
                host_key TEXT NULL,
                key_pinned_at DATETIME NULL,
                pending_key TEXT NULL,
                key_changed_at DATETIME NULL,
                status VARCHAR(24) NOT NULL DEFAULT 'new',
                error VARCHAR(255) NOT NULL DEFAULT '',
                checked_at DATETIME NULL,
                read_at DATETIME NULL,
                os_id VARCHAR(40) NOT NULL DEFAULT '',
                os_like VARCHAR(100) NOT NULL DEFAULT '',
                os_version VARCHAR(40) NOT NULL DEFAULT '',
                os_codename VARCHAR(40) NOT NULL DEFAULT '',
                os_name VARCHAR(100) NOT NULL DEFAULT '',
                kernel VARCHAR(100) NOT NULL DEFAULT '',
                manager VARCHAR(8) NOT NULL DEFAULT '',
                package_count INT UNSIGNED NOT NULL DEFAULT 0,
                device_id INT UNSIGNED NULL,
                created_by INT UNSIGNED NULL,
                created_at DATETIME NOT NULL,
                UNIQUE KEY uq_ssh_targets_addr (site_id, ip, port),
                KEY idx_ssh_targets_client (client_id),
                CONSTRAINT fk_ssh_targets_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('ssh_packages')) {
            $db->exec("CREATE TABLE ssh_packages (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                target_id INT UNSIGNED NOT NULL,
                name VARCHAR(200) NOT NULL,
                version VARCHAR(200) NOT NULL,
                source VARCHAR(200) NOT NULL,
                source_version VARCHAR(200) NOT NULL,
                arch VARCHAR(20) NOT NULL DEFAULT '',
                KEY idx_ssh_packages_target (target_id),
                KEY idx_ssh_packages_source (source(64)),
                CONSTRAINT fk_ssh_packages_target FOREIGN KEY (target_id) REFERENCES ssh_targets (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
        }
    },
];
