<?php

declare(strict_types=1);

/**
 * Migration 0069 (1.73): Mac and Linux detection.
 * - mac_vendors: the IEEE registry of network-card makers (MA-L, 24-bit prefixes), refreshed monthly with the feeds:
 *   the hexadecimal prefix and the organization name.
 * - devices.os_reason: why the agent's operating-system guess was made ("Apple network card and Screen Sharing"), shown
 *   on the device's page.
 *
 * Idempotent: the table is created only when missing, the column added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Mac and Linux detection',
    'up' => static function (PDO $db, Migrator $m): void {
        if (!$m->tableExists('mac_vendors')) {
            $db->exec("CREATE TABLE mac_vendors (
                prefix CHAR(6) NOT NULL PRIMARY KEY,
                vendor VARCHAR(120) NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        $m->addColumnIfMissing('devices', 'os_reason', "VARCHAR(255) NOT NULL DEFAULT ''");
    },
];
