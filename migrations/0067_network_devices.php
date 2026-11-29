<?php

declare(strict_types=1);

/**
 * Migration 0067 (1.71): network devices read over SNMP by the on-premises agent.
 * - site_snmp: a site's SNMP settings (version, user name, protocols, and the addresses of the devices to read: the
 *   credentials are only ever sent there; never a secret) and the state of the sealed
 *   credentials on their way to, or held by, the site's agent (cred_*, as site_directory), plus the last read's result.
 * - agent_secret_drops.purpose: what a sealed box is for ('directory_password' or 'snmp'); existing rows are directory
 *   passwords.
 * - devices.snmp / snmp_seen_at: what the device reported over SNMP (vendor, model, firmware, uptime, SNMP version), as
 *   validated JSON, and when.
 *
 * Idempotent: the table is created only when missing, and each column added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Network devices over SNMP',
    'up' => static function (PDO $db, Migrator $m): void {
        if (!$m->tableExists('site_snmp')) {
            $db->exec("CREATE TABLE site_snmp (
                site_id INT UNSIGNED NOT NULL PRIMARY KEY,
                client_id INT UNSIGNED NOT NULL,
                version VARCHAR(2) NOT NULL,
                username VARCHAR(64) NOT NULL DEFAULT '',
                targets TEXT NULL,
                auth VARCHAR(10) NOT NULL DEFAULT '',
                priv VARCHAR(10) NOT NULL DEFAULT '',
                cred_state ENUM('none','waiting','held','failed') NOT NULL DEFAULT 'none',
                cred_agent_id INT UNSIGNED NULL,
                cred_set_at DATETIME NULL,
                cred_confirmed_at DATETIME NULL,
                cred_error VARCHAR(255) NOT NULL DEFAULT '',
                last_result VARCHAR(500) NOT NULL DEFAULT '',
                last_read_at DATETIME NULL,
                updated_by INT UNSIGNED NULL,
                updated_at DATETIME NOT NULL,
                KEY idx_site_snmp_client (client_id),
                CONSTRAINT fk_site_snmp_site FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        $m->addColumnIfMissing('site_snmp', 'targets', 'TEXT NULL AFTER username'); // develop builds before the review fix
        $m->addColumnIfMissing('agent_secret_drops', 'purpose', "VARCHAR(20) NOT NULL DEFAULT 'directory_password'");
        $m->addColumnIfMissing('devices', 'snmp', 'TEXT NULL');
        $m->addColumnIfMissing('devices', 'snmp_seen_at', 'DATETIME NULL');
    },
];
