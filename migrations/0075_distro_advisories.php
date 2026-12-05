<?php

declare(strict_types=1);

/**
 * Migration 0075 (1.78): distribution security data (OSV.dev bulk downloads) and what it matched on Linux servers.
 * - distro_feeds: one row per distribution release Sentinel downloads (only releases seen on a listed server), with
 *   the download's ETag so an unchanged file isn't read again.
 * - distro_advisories: the fixed versions per package from that data (eco_key is Sentinel's name for the release,
 *   e.g. "Debian:12", "RHEL:9"; package is the source package for Debian, Ubuntu and Alpine, the RPM name otherwise).
 * - ssh_vulns: what the last match found per server: package, installed and fixed version, CVE, severity.
 *
 * Idempotent: each table is created only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Distribution security data and Linux server matches',
    'up' => static function (PDO $db, Migrator $m): void {
        if (!$m->tableExists('distro_feeds')) {
            $db->exec("CREATE TABLE distro_feeds (
                eco_key VARCHAR(40) NOT NULL PRIMARY KEY,
                folder VARCHAR(60) NOT NULL,
                etag VARCHAR(200) NOT NULL DEFAULT '',
                records INT UNSIGNED NOT NULL DEFAULT 0,
                ok TINYINT(1) NOT NULL DEFAULT 0,
                message VARCHAR(300) NOT NULL DEFAULT '',
                fetched_at DATETIME NULL,
                checked_at DATETIME NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('distro_advisories')) {
            $db->exec("CREATE TABLE distro_advisories (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                eco_key VARCHAR(40) NOT NULL,
                package VARCHAR(200) NOT NULL,
                advisory VARCHAR(60) NOT NULL,
                cves VARCHAR(1000) NOT NULL DEFAULT '',
                introduced VARCHAR(200) NOT NULL DEFAULT '0',
                fixed VARCHAR(200) NOT NULL,
                severity VARCHAR(10) NOT NULL DEFAULT 'unknown',
                score DECIMAL(3,1) NULL,
                summary VARCHAR(300) NOT NULL DEFAULT '',
                KEY idx_distro_adv_pkg (eco_key, package(80))
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
        }
        if (!$m->tableExists('ssh_vulns')) {
            $db->exec("CREATE TABLE ssh_vulns (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                target_id INT UNSIGNED NOT NULL,
                package VARCHAR(200) NOT NULL,
                installed VARCHAR(200) NOT NULL,
                fixed VARCHAR(200) NOT NULL,
                cve VARCHAR(60) NOT NULL,
                advisory VARCHAR(60) NOT NULL DEFAULT '',
                severity VARCHAR(10) NOT NULL DEFAULT 'unknown',
                score DECIMAL(3,1) NULL,
                KEY idx_ssh_vulns_target (target_id),
                CONSTRAINT fk_ssh_vulns_target FOREIGN KEY (target_id) REFERENCES ssh_targets (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
        }
    },
];
