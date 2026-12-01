<?php

declare(strict_types=1);

/**
 * Migration 0071 (1.74.1): the risk score's ceilings now add up to 100 (42/24/17/17 instead of 60/35/25/25), so scores
 * recorded under 1.74.0 would not compare with new ones on a chart. They are cleared (the open Fail/Warning counts
 * stay) and ScoreHistory estimates those days, calibrated to today's score, like migration 0070 did for older days.
 *
 * Idempotent: the settings marker 'risk_score_model' is set to '1.74.1' afterwards; when it already has that value,
 * nothing happens, so scores recorded under this rule are never cleared by a second run.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Risk score ceilings add up to 100 (clear scores recorded under 1.74.0)',
    'up' => static function (PDO $db, Migrator $m): void {
        if ((int) $db->query("SELECT COUNT(*) FROM settings WHERE name = 'risk_score_model' AND value = '1.74.1'")->fetchColumn() > 0) {
            return;
        }
        if ($m->tableExists('finding_stats')) {
            $db->exec('UPDATE finding_stats SET score = NULL, level = NULL WHERE score IS NOT NULL');
        }
        $db->exec("INSERT INTO settings (name, value) VALUES ('risk_score_model', '1.74.1') ON DUPLICATE KEY UPDATE value = VALUES(value)");
    },
];
