<?php

declare(strict_types=1);

namespace Sentinel\Core;

use PDO;

/**
 * Counts failed attempts in a sliding time window (used for login and 2FA).
 *
 * Buckets are keyed by a SHA-256 of a label such as "login-user:alice" or
 * "login-ip:192.0.2.10". The raw username isn't stored, so it doesn't leak
 * through this table.
 *
 * Security assumptions:
 * - Throttling by both username and IP limits password guessing against one
 *   account and spraying from one address.
 * - It doesn't stop a distributed attack on its own. Strong passwords and
 *   mandatory 2FA are the main defence.
 */
final class RateLimiter
{
    /** Uses the auth_throttle table on the given connection. */
    public function __construct(private readonly PDO $db)
    {
    }

    /** True when the bucket has reached $max failures in the last $windowSeconds. */
    public function tooMany(string $bucket, int $max, int $windowSeconds): bool
    {
        $stmt = $this->db->prepare(
            'SELECT COUNT(*) FROM auth_throttle WHERE bucket = :b AND attempted_at > UTC_TIMESTAMP() - INTERVAL :w SECOND'
        );
        $stmt->execute(['b' => hash('sha256', $bucket), 'w' => $windowSeconds]);
        return (int) $stmt->fetchColumn() >= $max;
    }

    /** Record one failure; returns the new row's ID (read before the housekeeping below, which would reset it to 0). */
    public function hit(string $bucket): int
    {
        $stmt = $this->db->prepare('INSERT INTO auth_throttle (bucket, attempted_at) VALUES (:b, UTC_TIMESTAMP())');
        $stmt->execute(['b' => hash('sha256', $bucket)]);
        $id = (int) $this->db->lastInsertId();
        // Housekeeping: drop rows older than a day (now and then, not on every hit).
        if (random_int(1, 50) === 1) {
            $this->db->exec('DELETE FROM auth_throttle WHERE attempted_at < UTC_TIMESTAMP() - INTERVAL 1 DAY');
        }
        return $id;
    }

    /**
     * Take one attempt from the bucket before checking the credential, atomically: the attempt is written first and the
     * bucket counted after, so parallel requests can't all read "under the limit" before any failure is recorded (each
     * one sees at least the attempts written before it). Returns the attempt's ID to pass to release() when the
     * credential turns out correct, or null when the bucket already holds $max failures (nothing is kept then, so a
     * locked user's tries don't extend the lock).
     * Untrusted: the bucket is built from the client address and a submitted username (hashed before it is stored).
     * Security assumption: the row ID comes from the INSERT itself (hit()), never from a later statement, so release()
     * always gives back exactly this attempt.
     */
    public function reserve(string $bucket, int $max, int $windowSeconds): ?int
    {
        $id = $this->hit($bucket);
        if ($id < 1) {
            throw new \RuntimeException('The sign-in attempt could not be recorded.');
        }
        $stmt = $this->db->prepare(
            'SELECT COUNT(*) FROM auth_throttle WHERE bucket = :b AND attempted_at > UTC_TIMESTAMP() - INTERVAL :w SECOND'
        );
        $stmt->execute(['b' => hash('sha256', $bucket), 'w' => $windowSeconds]);
        if ((int) $stmt->fetchColumn() > $max) {
            $this->release($id);
            return null;
        }
        return $id;
    }

    /** Give back an attempt taken with reserve() (the credential was correct, or the attempt was refused as locked). */
    public function release(int $attemptId): void
    {
        $this->db->prepare('DELETE FROM auth_throttle WHERE id = :id')->execute(['id' => $attemptId]);
    }

    /** Forget failures (after a successful login). */
    public function clear(string $bucket): void
    {
        $stmt = $this->db->prepare('DELETE FROM auth_throttle WHERE bucket = :b');
        $stmt->execute(['b' => hash('sha256', $bucket)]);
    }
}
