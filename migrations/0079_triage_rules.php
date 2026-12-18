<?php

declare(strict_types=1);

/**
 * Migration 0079 (1.83): triage rules and the NinjaOne patch quick check.
 * - triage_rules: "decide once" rules. One issue (finding type and kind, the first part of its key such as "port" or
 *   "vuln", and the CVE or, without one, the title; titles up to 300 characters like findings), the grade it
 *   was made on, the decision (accepted or false_positive), the note, who made it, when it expires, and whether its
 *   expiry has been handled.
 * - triage_rule_clients: the clients a rule covers (none listed and all_clients = 1: every client, also future ones).
 * - findings.triage_rule_id: the rule that made a finding's current decision (NULL when a person decided it).
 * - source_links.patch_checked_at: when the inventory source was last asked for newly installed patches.
 *
 * Idempotent: each table is created only when missing and each column added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Triage rules and the patch quick check',
    'up' => static function (PDO $db, Migrator $m): void {
        if (!$m->tableExists('triage_rules')) {
            $db->exec("CREATE TABLE triage_rules (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                finding_type VARCHAR(20) NOT NULL,
                finding_kind VARCHAR(20) NOT NULL DEFAULT '',
                cve_id VARCHAR(30) NOT NULL DEFAULT '',
                title VARCHAR(300) NOT NULL DEFAULT '',
                severity ENUM('fail','warn') NOT NULL,
                decision ENUM('accepted','false_positive') NOT NULL,
                note VARCHAR(500) NOT NULL,
                all_clients TINYINT(1) NOT NULL DEFAULT 0,
                created_by INT UNSIGNED NULL,
                created_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL,
                renewed_at DATETIME NULL,
                expired_handled TINYINT(1) NOT NULL DEFAULT 0,
                KEY idx_triage_rules_match (finding_type, cve_id),
                KEY idx_triage_rules_expiry (expired_handled, expires_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if (!$m->tableExists('triage_rule_clients')) {
            $db->exec("CREATE TABLE triage_rule_clients (
                rule_id INT UNSIGNED NOT NULL,
                client_id INT UNSIGNED NOT NULL,
                PRIMARY KEY (rule_id, client_id),
                KEY idx_trc_client (client_id),
                CONSTRAINT fk_trc_rule FOREIGN KEY (rule_id) REFERENCES triage_rules (id) ON DELETE CASCADE,
                CONSTRAINT fk_trc_client FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        $m->addColumnIfMissing('findings', 'triage_rule_id', 'INT UNSIGNED NULL');
        if (!$m->indexExists('findings', 'idx_findings_triage_rule')) {
            $db->exec('ALTER TABLE findings ADD KEY idx_findings_triage_rule (triage_rule_id)');
        }
        $m->addColumnIfMissing('source_links', 'patch_checked_at', 'DATETIME NULL');
    },
];
