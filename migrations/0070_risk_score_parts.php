<?php

declare(strict_types=1);

/**
 * Migration 0070 (1.74): the risk score is now made of four capped parts and counts each problem once per client.
 * Scores recorded before this release used the old rule, so they would not compare with new ones on a chart. They are
 * cleared (the open Fail/Warning counts stay), and ScoreHistory estimates those days from the counts, calibrated to
 * today's score, as it already does for days before 1.62.
 *
 * Idempotent: a marker in settings ('risk_score_model' = '1.74', or a later value) records that the old scores were
 * cleared; when it is there, nothing happens, so scores recorded under the new rule are never cleared by a second run.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Risk score parts (clear scores recorded under the old rule)',
    'up' => static function (PDO $db, Migrator $m): void {
        // Any marker (this one, or a later rule's such as '1.74.1') means the old-rule scores are already gone.
        if ((int) $db->query("SELECT COUNT(*) FROM settings WHERE name = 'risk_score_model'")->fetchColumn() > 0) {
            return;
        }
        if ($m->tableExists('finding_stats')) {
            $db->exec('UPDATE finding_stats SET score = NULL, level = NULL WHERE score IS NOT NULL');
        }
        $db->exec("INSERT INTO settings (name, value) VALUES ('risk_score_model', '1.74') ON DUPLICATE KEY UPDATE value = VALUES(value)");
    },
];
