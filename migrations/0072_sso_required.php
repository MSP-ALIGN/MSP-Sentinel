<?php

declare(strict_types=1);

/**
 * Migration 0072 (1.75): admin-side Microsoft sign-in.
 * - users.break_glass: an emergency Admin account that keeps password sign-in while Microsoft sign-in is required (one
 *   or two of them, so a Microsoft outage or a misconfiguration can't lock everyone out).
 * - users.sso_blocked_at / sso_blocked_reason: set while the linked Microsoft 365 account is disabled ('disabled') or
 *   gone ('deleted'), as the 15-minute directory check last saw it; sign-in and API tokens are refused meanwhile.
 *
 * Idempotent: each column is added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Admin-side Microsoft sign-in (emergency accounts, blocked Microsoft accounts)',
    'up' => static function (PDO $db, Migrator $m): void {
        $m->addColumnIfMissing('users', 'break_glass', 'TINYINT(1) NOT NULL DEFAULT 0');
        $m->addColumnIfMissing('users', 'sso_blocked_at', 'DATETIME NULL');
        $m->addColumnIfMissing('users', 'sso_blocked_reason', "VARCHAR(20) NOT NULL DEFAULT ''");
    },
];
