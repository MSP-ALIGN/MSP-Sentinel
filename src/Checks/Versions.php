<?php

declare(strict_types=1);

namespace Sentinel\Checks;

/**
 * Version constraints for check templates' compare_versions() (1.76): "<= 9.0.29", ">= 1.0, < 2.0", "= 3.1". A version
 * that can't be read never satisfies anything, so a missing or garbled version never makes a finding.
 *
 * Untrusted: both the version (from the tested host) and the constraints (from the pack). Only digits and dots are
 * compared; a leading "v" and anything after the numbers (-beta, +build) are ignored.
 */
final class Versions
{
    /**
     * Whether $version satisfies every constraint (each argument may hold several, separated by commas).
     *
     * @param list<string> $constraints
     */
    public static function satisfies(string $version, array $constraints): bool
    {
        $v = self::normalize($version);
        if ($v === null || $constraints === []) {
            return false;
        }
        foreach ($constraints as $group) {
            foreach (explode(',', $group) as $c) {
                $c = trim($c);
                if ($c === '') {
                    continue;
                }
                if (preg_match('/^(<=|>=|!=|==|=|<|>)?\s*v?([0-9][0-9.]*)/', $c, $m) !== 1) {
                    return false;
                }
                $op = $m[1] === '' || $m[1] === '=' ? '==' : $m[1];
                $want = self::normalize($m[2]);
                if ($want === null || !version_compare(self::pad($v, $want), self::pad($want, $v), $op)) {
                    return false;
                }
            }
        }
        return true;
    }

    /** The numeric part of a version ("v2.4.58-ubuntu" → "2.4.58"), or null. */
    public static function normalize(string $v): ?string
    {
        return preg_match('/^\s*v?([0-9]+(?:\.[0-9]+)*)/i', $v, $m) === 1 ? rtrim($m[1], '.') : null;
    }

    /** Pad with ".0" so "2.4" and "2.4.0" compare equal (version_compare treats them differently). */
    private static function pad(string $a, string $b): string
    {
        $parts = substr_count($b, '.') - substr_count($a, '.');
        return $parts > 0 ? $a . str_repeat('.0', $parts) : $a;
    }
}
