<?php

declare(strict_types=1);

/**
 * Migration 0064 (1.66): computers that are not in the RMM on purpose.
 * - devices.rmm_exempt_at: when someone marked an agent-found computer "Not in RMM by design" (NULL: not marked). Such a
 *   computer is not checked for being unmanaged (InventoryRepository::unmanaged).
 * - devices.rmm_exempt_by: the user who marked it; devices.rmm_exempt_note: why (required, up to 300 characters).
 *
 * Idempotent: the columns are added only when missing. No data is changed. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Mark computers as not in the RMM on purpose',
    'up' => static function (PDO $db, Migrator $m): void {
        $m->addColumnIfMissing('devices', 'rmm_exempt_at', 'DATETIME NULL');
        $m->addColumnIfMissing('devices', 'rmm_exempt_by', 'INT UNSIGNED NULL');
        $m->addColumnIfMissing('devices', 'rmm_exempt_note', 'VARCHAR(300) NULL');
    },
];
