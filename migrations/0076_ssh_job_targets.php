<?php

declare(strict_types=1);

/**
 * Migration 0076 (1.78): agent_jobs.ssh_sent records which Linux servers a full job was handed out with, and the host
 * key pin each was sent with (JSON: "ip|port" => SHA-256 of the pin). Results are taken only for those servers, and only
 * while the pin is still the one sent, so a stale or misbehaving job can't update a server Sentinel didn't ask it to
 * read, or undo an admin's accept or reset of a host key.
 *
 * Idempotent: the column is added only when missing. Safe to run twice.
 */

use Sentinel\Migrations\Migrator;

return [
    'description' => 'Linux servers sent with each agent job',
    'up' => static function (PDO $db, Migrator $m): void {
        $m->addColumnIfMissing('agent_jobs', 'ssh_sent', 'TEXT NULL');
    },
];
