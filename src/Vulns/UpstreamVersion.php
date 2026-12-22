<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

/**
 * Compares upstream product versions as NVD writes them in CVE configurations ("162.0.1", "2.0.172.37", "8.9p1",
 * "4.6.4", "1.0rc1"), so Sentinel can check an installed version against a CVE's affected range itself (1.85.1)
 * instead of trusting NVD's search, which returns CVEs whose own ranges exclude the version.
 *
 * A version is split into runs of digits and runs of letters (separators ".", "-", "_", "+", "~" and ":" only split):
 * digit runs compare as numbers, letter runs alphabetically, and a number is newer than letters at the same place.
 * A missing part counts as 0 against a number ("2.0" = "2.0.0", "8.9" < "8.9.1") and is older than letters
 * ("8.9" < "8.9p1", "1.1.1" < "1.1.1a"), except pre-release words (alpha, beta, rc, pre, preview, dev), which are older
 * than nothing ("1.0rc1" < "1.0"). Single letters are never pre-releases (OpenSSL's 1.1.1a comes after 1.1.1).
 *
 * Callers that would drop a CVE on a comparison should check uncertain() first (FeedParser::rangeFor): when letters
 * or updates decide the order, it can't be trusted (formats differ between products and NVD).
 *
 * Untrusted input: both versions come from scans, inventory sources or NVD. Only their characters are compared; at
 * most 50 parts each are read, so a long or odd string can't cost more than that.
 */
final class UpstreamVersion
{
    private const PRE = ['alpha' => true, 'beta' => true, 'rc' => true, 'pre' => true, 'preview' => true, 'dev' => true];

    /** -1, 0 or 1 as $a is older than, the same as or newer than $b. */
    public static function compare(string $a, string $b): int
    {
        $pa = self::parts($a);
        $pb = self::parts($b);
        $n = max(count($pa), count($pb));
        for ($i = 0; $i < $n; $i++) {
            $x = $pa[$i] ?? null;
            $y = $pb[$i] ?? null;
            if ($x === $y) {
                continue;
            }
            if ($x === null) {
                $c = self::missingVersus($y);
                if ($c !== 0) {
                    return $c;
                }
                continue;
            }
            if ($y === null) {
                $c = -self::missingVersus($x);
                if ($c !== 0) {
                    return $c;
                }
                continue;
            }
            $xn = ctype_digit($x);
            $yn = ctype_digit($y);
            if ($xn && $yn) {
                $c = self::numeric($x, $y);
            } elseif ($xn !== $yn) {
                $c = $xn ? 1 : -1; // a number is newer than letters at the same place
            } else {
                $c = strcmp($x, $y) <=> 0;
            }
            if ($c !== 0) {
                return $c;
            }
        }
        return 0;
    }

    /**
     * Runs of digits and of letters, lower case, at most 50.
     *
     * @return list<string>
     */
    private static function parts(string $v): array
    {
        preg_match_all('/\d+|[a-z]+/', self::bare($v), $m);
        return array_slice($m[0], 0, 50);
    }

    /**
     * How a missing part compares with a present one: equal to 0 (a missing number counts as 0), older than any other
     * number or letters, newer than a pre-release word.
     */
    private static function missingVersus(string $present): int
    {
        if (ctype_digit($present)) {
            return ltrim($present, '0') === '' ? 0 : -1;
        }
        return isset(self::PRE[$present]) ? 1 : -1;
    }

    /**
     * True when the order of two versions can't be trusted to drop a CVE (1.85.1, after review): their leading numbers
     * are equal (a missing number is 0: "1.1.1" = "1.1.1.0") and letters or an update follow in either one (OpenSSL's
     * "1.1.1a" against "1.1.1", OpenSSH's "8.9p1" against "8.9", Java's "1.8.0_301" against NVD's "1.8.0update_301").
     * Different numbers are never a close call ("9.6p1" against "9.0", "3.0.13" against "3.0.0alpha1"). Untrusted
     * input: only compared.
     */
    public static function uncertain(string $a, string $b): bool
    {
        $x = self::numbers($a);
        $y = self::numbers($b);
        // A version without numbers (a bare label in NVD's list) says nothing about this one: not a close call.
        if ($x === [] || $y === [] || $x !== $y) {
            return false;
        }
        return preg_match('/^[\d.]+$/', self::bare($a)) !== 1 || preg_match('/^[\d.]+$/', self::bare($b)) !== 1;
    }

    /** Lower case, at most 200 characters, without a leading "v" before a digit ("v1.2" is 1.2). */
    private static function bare(string $v): string
    {
        return (string) preg_replace('/^v(?=\d)/', '', strtolower(substr(trim($v), 0, 200)));
    }

    /**
     * The leading dotted numbers of a version (until anything else, such as letters or "_"), without leading zeros and
     * with trailing zeros removed.
     *
     * @return list<string>
     */
    private static function numbers(string $v): array
    {
        if (preg_match('/^\d+(?:\.\d+)*/', self::bare($v), $m) !== 1) {
            return [];
        }
        $out = array_map(static fn (string $p): string => ltrim($p, '0') === '' ? '0' : ltrim($p, '0'), array_slice(explode('.', $m[0]), 0, 50));
        while ($out !== [] && end($out) === '0') {
            array_pop($out);
        }
        return $out;
    }

    /** Compare two digit strings as numbers of any length (leading zeros ignored). */
    private static function numeric(string $x, string $y): int
    {
        $x = ltrim($x, '0');
        $y = ltrim($y, '0');
        return strlen($x) <=> strlen($y) ?: strcmp($x, $y) <=> 0;
    }
}
