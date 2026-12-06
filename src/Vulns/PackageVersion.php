<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

/**
 * Package version comparison the way each Linux package manager does it (1.78), so "installed < fixed" is decided
 * locally (the package lists never leave Sentinel):
 * - dpkg (Debian, Ubuntu): epoch, upstream version and revision; "~" sorts before anything, even the end.
 * - rpm (Red Hat, AlmaLinux, Rocky): epoch, version and release compared with rpmvercmp ("~" before, "^" after).
 * - apk (Alpine): numbers, an optional letter, _suffixes (alpha, beta, pre, rc before the release; cvs, svn, git, hg,
 *   p after it) and the -rN package release.
 *
 * Untrusted: both versions (from a server, and from the public data). Pure functions over strings; nothing is
 * evaluated. A version that cannot be read compares as null (the caller then reports nothing: no guess).
 */
final class PackageVersion
{
    /** -1, 0 or 1 like strcmp, or null when either version cannot be read for that manager. */
    public static function compare(string $manager, string $a, string $b): ?int
    {
        if ($a === '' || $b === '' || strlen($a) > 200 || strlen($b) > 200) {
            return null;
        }
        return match ($manager) {
            'dpkg' => self::dpkg($a, $b),
            'rpm' => self::rpm($a, $b),
            'apk' => self::apk($a, $b),
            default => null,
        };
    }

    /** dpkg: [epoch:]upstream[-revision]. */
    public static function dpkg(string $a, string $b): ?int
    {
        $pa = self::dpkgParse($a);
        $pb = self::dpkgParse($b);
        if ($pa === null || $pb === null) {
            return null;
        }
        if ($pa[0] !== $pb[0]) {
            return $pa[0] <=> $pb[0];
        }
        return self::dpkgPart($pa[1], $pb[1]) ?: self::dpkgPart($pa[2], $pb[2]);
    }

    /** @return array{0:int, 1:string, 2:string}|null */
    private static function dpkgParse(string $v): ?array
    {
        $epoch = 0;
        if (preg_match('/^(\d{1,9}):(.*)$/s', $v, $m) === 1) {
            $epoch = (int) $m[1];
            $v = $m[2];
        }
        $dash = strrpos($v, '-');
        $upstream = $dash === false ? $v : substr($v, 0, $dash);
        $revision = $dash === false ? '' : substr($v, $dash + 1);
        if ($upstream === '' || preg_match('/^[A-Za-z0-9.+~:-]+$/', $upstream) !== 1 || preg_match('/^[A-Za-z0-9.+~]*$/', $revision) !== 1) {
            return null;
        }
        return [$epoch, $upstream, $revision];
    }

    /** dpkg's verrevcmp: alternating non-digit runs (by character order) and digit runs (by number). */
    private static function dpkgPart(string $a, string $b): int
    {
        $order = static function (string $c): int {
            if ($c === '~') {
                return -1;
            }
            if ($c === '' || ctype_digit($c)) {
                return 0;
            }
            return ctype_alpha($c) ? ord($c) : ord($c) + 256;
        };
        $i = 0;
        $j = 0;
        $la = strlen($a);
        $lb = strlen($b);
        while ($i < $la || $j < $lb) {
            $diff = 0;
            while (($i < $la && !ctype_digit($a[$i])) || ($j < $lb && !ctype_digit($b[$j]))) {
                $ac = $i < $la && !ctype_digit($a[$i]) ? $order($a[$i]) : 0;
                $bc = $j < $lb && !ctype_digit($b[$j]) ? $order($b[$j]) : 0;
                if ($ac !== $bc) {
                    return $ac <=> $bc;
                }
                $i++;
                $j++;
            }
            while ($i < $la && $a[$i] === '0') {
                $i++;
            }
            while ($j < $lb && $b[$j] === '0') {
                $j++;
            }
            while ($i < $la && ctype_digit($a[$i]) && $j < $lb && ctype_digit($b[$j])) {
                if ($diff === 0) {
                    $diff = ord($a[$i]) <=> ord($b[$j]);
                }
                $i++;
                $j++;
            }
            if ($i < $la && ctype_digit($a[$i])) {
                return 1;
            }
            if ($j < $lb && ctype_digit($b[$j])) {
                return -1;
            }
            if ($diff !== 0) {
                return $diff;
            }
        }
        return 0;
    }

    /** rpm: [epoch:]version[-release]; a missing epoch is 0. */
    public static function rpm(string $a, string $b): ?int
    {
        $pa = self::rpmParse($a);
        $pb = self::rpmParse($b);
        if ($pa === null || $pb === null) {
            return null;
        }
        if ($pa[0] !== $pb[0]) {
            return $pa[0] <=> $pb[0];
        }
        $c = self::rpmvercmp($pa[1], $pb[1]);
        // A release missing on one side (rare in advisories) matches any release, as rpm does.
        return $c !== 0 || $pa[2] === '' || $pb[2] === '' ? $c : self::rpmvercmp($pa[2], $pb[2]);
    }

    /** @return array{0:int, 1:string, 2:string}|null */
    private static function rpmParse(string $v): ?array
    {
        $epoch = 0;
        if (preg_match('/^(\d{1,9}):(.*)$/s', $v, $m) === 1) {
            $epoch = (int) $m[1];
            $v = $m[2];
        }
        if ($v === '' || preg_match('/^[A-Za-z0-9._+~^-]+$/', $v) !== 1) {
            return null;
        }
        $dash = strrpos($v, '-');
        return [$epoch, $dash === false ? $v : substr($v, 0, $dash), $dash === false ? '' : substr($v, $dash + 1)];
    }

    /** rpm's rpmvercmp (lib/rpmvercmp.c), segment by segment. */
    private static function rpmvercmp(string $a, string $b): int
    {
        if ($a === $b) {
            return 0;
        }
        $i = 0;
        $j = 0;
        $la = strlen($a);
        $lb = strlen($b);
        $sep = static fn (string $s, int $k, int $l): bool => $k < $l && !ctype_alnum($s[$k]) && $s[$k] !== '~' && $s[$k] !== '^';
        while ($i < $la || $j < $lb) {
            while ($sep($a, $i, $la)) {
                $i++;
            }
            while ($sep($b, $j, $lb)) {
                $j++;
            }
            $ca = $i < $la ? $a[$i] : '';
            $cb = $j < $lb ? $b[$j] : '';
            if ($ca === '~' || $cb === '~') {
                if ($ca !== '~') {
                    return 1;
                }
                if ($cb !== '~') {
                    return -1;
                }
                $i++;
                $j++;
                continue;
            }
            if ($ca === '^' || $cb === '^') {
                if ($ca === '') {
                    return -1;
                }
                if ($cb === '') {
                    return 1;
                }
                if ($ca !== '^') {
                    return 1;
                }
                if ($cb !== '^') {
                    return -1;
                }
                $i++;
                $j++;
                continue;
            }
            if ($ca === '' || $cb === '') {
                break;
            }
            $num = ctype_digit($ca);
            $test = $num ? 'ctype_digit' : 'ctype_alpha';
            $si = $i;
            $sj = $j;
            while ($i < $la && $test($a[$i])) {
                $i++;
            }
            while ($j < $lb && $test($b[$j])) {
                $j++;
            }
            $sa = substr($a, $si, $i - $si);
            $sb = substr($b, $sj, $j - $sj);
            if ($sb === '') {
                return $num ? 1 : -1; // a number is newer than letters
            }
            if ($num) {
                $sa = ltrim($sa, '0');
                $sb = ltrim($sb, '0');
                if (strlen($sa) !== strlen($sb)) {
                    return strlen($sa) <=> strlen($sb);
                }
            }
            $c = strcmp($sa, $sb);
            if ($c !== 0) {
                return $c < 0 ? -1 : 1;
            }
        }
        $endA = $i >= $la;
        $endB = $j >= $lb;
        if ($endA && $endB) {
            return 0;
        }
        return $endA ? -1 : 1;
    }

    /** apk: 1.2.3[a][_suffixN...][-rN]. */
    public static function apk(string $a, string $b): ?int
    {
        $pa = self::apkParse($a);
        $pb = self::apkParse($b);
        if ($pa === null || $pb === null) {
            return null;
        }
        $n = max(count($pa['nums']), count($pb['nums']));
        for ($k = 0; $k < $n; $k++) {
            if (!isset($pa['nums'][$k]) || !isset($pb['nums'][$k])) {
                return isset($pa['nums'][$k]) ? 1 : -1; // 1.2.1 is newer than 1.2
            }
            $c = self::bigCompare($pa['nums'][$k], $pb['nums'][$k]);
            if ($c !== 0) {
                return $c;
            }
        }
        if ($pa['letter'] !== $pb['letter']) {
            return strcmp($pa['letter'], $pb['letter']) < 0 ? -1 : 1;
        }
        $n = max(count($pa['suffixes']), count($pb['suffixes']));
        for ($k = 0; $k < $n; $k++) {
            $sa = $pa['suffixes'][$k] ?? [0, '0']; // no suffix ranks between pre-release and post-release ones
            $sb = $pb['suffixes'][$k] ?? [0, '0'];
            if ($sa[0] !== $sb[0]) {
                return $sa[0] <=> $sb[0];
            }
            $c = self::bigCompare($sa[1], $sb[1]);
            if ($c !== 0) {
                return $c;
            }
        }
        return self::bigCompare($pa['rev'], $pb['rev']);
    }

    /** @return array{nums:list<string>, letter:string, suffixes:list<array{0:int, 1:string}>, rev:string}|null */
    private static function apkParse(string $v): ?array
    {
        if (preg_match('/^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:-r(\d+))?$/', $v, $m) !== 1) {
            return null;
        }
        $rank = ['alpha' => -4, 'beta' => -3, 'pre' => -2, 'rc' => -1, 'cvs' => 1, 'svn' => 2, 'git' => 3, 'hg' => 4, 'p' => 5];
        $suffixes = [];
        preg_match_all('/_(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)/', $m[3], $sm, PREG_SET_ORDER);
        foreach ($sm as $s) {
            $suffixes[] = [$rank[$s[1]], $s[2] === '' ? '0' : $s[2]];
        }
        return ['nums' => explode('.', $m[1]), 'letter' => $m[2], 'suffixes' => $suffixes, 'rev' => ($m[4] ?? '') === '' ? '0' : $m[4]];
    }

    /** Compare two digit strings of any length as numbers. */
    private static function bigCompare(string $a, string $b): int
    {
        $a = ltrim($a, '0');
        $b = ltrim($b, '0');
        return strlen($a) !== strlen($b) ? strlen($a) <=> strlen($b) : (strcmp($a, $b) <=> 0);
    }
}
