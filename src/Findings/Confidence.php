<?php

declare(strict_types=1);

namespace Sentinel\Findings;

/**
 * How sure Sentinel is that a CVE applies (1.85.1), and the rules that follow from it.
 *
 * A CVE finding's evidence starts with its confidence ("confirmed|Google Chrome 159.0.8154.113"):
 * - confirmed: the installed or reported version is inside the CVE's own affected range;
 * - distro: a distribution build in range, whose fix may be backported;
 * - possible: in range, but the CVE is limited to platforms the device's OS can't be checked against;
 * - unverified: NVD gives no usable range, or the version is too vague to check (a bare "4"). Shown, but never a
 *   Fail, never its own ticket, never "fix first", and never the short known-exploited deadline.
 *
 * Untrusted: evidence strings are built by FindingsEngine from scan and inventory data; only their prefix is read.
 */
final class Confidence
{
    /** Ranks, weakest first: a false-positive decision is kept unless the confidence rises (FindingsEngine). */
    public const RANK = ['unverified' => 0, 'possible' => 1, 'distro' => 2, 'confirmed' => 3];

    /**
     * SQL that is true when finding alias $f has a CVE in the known-exploited catalog (alias $k, LEFT JOINed on
     * k.cve_id = f.cve_id) and the match is not unverified. Aliases are constants of the caller, never input.
     */
    public static function kevSql(string $f = 'f', string $k = 'k'): string
    {
        return "({$k}.cve_id IS NOT NULL AND {$f}.evidence NOT LIKE 'unverified|%')";
    }

    /** The confidence at the start of a CVE finding's evidence, or null when it has none. */
    public static function of(string $evidence): ?string
    {
        $c = strstr($evidence, '|', true);
        return $c !== false && isset(self::RANK[$c]) ? $c : null;
    }

    /**
     * How one CVE stood in a finding, as stored with it: its confidence rank, then "f" when it is graded Fail and "k"
     * when it is known exploited and not unverified. "3fk" is a confirmed, known-exploited Fail.
     */
    public static function mark(string $confidence, string $severity, bool $inKev): string
    {
        return (self::RANK[$confidence] ?? 0) . ($severity === 'fail' ? 'f' : '') . ($inKev && $confidence !== 'unverified' ? 'k' : '');
    }

    /** The strongest of two confidences (by RANK). */
    public static function strongest(string $a, string $b): string
    {
        return (self::RANK[$b] ?? -1) > (self::RANK[$a] ?? -1) ? $b : $a;
    }
}
