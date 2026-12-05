<?php

declare(strict_types=1);

/**
 * Migration 0073 (1.77): edge devices recognized by the daily scan are stored as website components, so their versions
 * are matched against vulnerability data like a CMS or a JavaScript library.
 * - web_components.kind gains 'edge'.
 * - web_components.name is widened to 80 characters (product names such as "Veeam Backup Enterprise Manager").
 *
 * Idempotent: each change is made only when the column doesn't have it yet. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Edge devices as website components (kind edge, longer names)',
    'up' => static function (PDO $db, Migrator $m): void {
        $col = static fn (string $c): string => (string) $db->query("SELECT COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'web_components' AND COLUMN_NAME = " . $db->quote($c))->fetchColumn();
        $kind = $col('kind');
        if ($kind !== '' && !str_contains($kind, "'edge'")) {
            $values = array_map(static fn (string $v): string => trim($v, "'"), explode(',', substr($kind, 5, -1)));
            $values[] = 'edge';
            $db->exec('ALTER TABLE web_components MODIFY kind ENUM(' . implode(',', array_map(static fn (string $v): string => $db->quote($v), $values)) . ') NOT NULL');
        }
        if (preg_match('/^varchar\((\d+)\)/i', $col('name'), $mm) === 1 && (int) $mm[1] < 80) {
            $db->exec('ALTER TABLE web_components MODIFY name VARCHAR(80) NOT NULL');
        }
    },
];
