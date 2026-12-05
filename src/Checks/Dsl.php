<?php

declare(strict_types=1);

namespace Sentinel\Checks;

/**
 * The expression language of check templates (1.76): the subset of the template format's expression language that Sentinel supports, parsed into a
 * small tree and evaluated against one response. No PHP code is ever evaluated: only the operators and the fixed list
 * of functions below exist. An expression that uses anything else fails to compile, and its template is left out of
 * the pack.
 *
 * Grammar: literals ('…', "…", numbers, true, false), variables (response parts and extracted values), function calls,
 * ( ), !, unary -, * / %, + -, < <= > >=, == !=, =~ (regex), &&, ||.
 *
 * Untrusted: expressions come from the template pack (vetted, but treated as data) and every value from the tested
 * host. Regular expressions run with PCRE limits and a length cap; inputs are cut to Response::MAX_BODY.
 *
 * Security assumptions: evaluation has no side effects (no file, network, or process access); unknown variables are
 * empty strings, so a template can't probe Sentinel's own state.
 */
final class Dsl
{
    /** Functions templates may call, with their minimum and maximum argument counts. */
    public const FUNCTIONS = [
        'contains' => [2, 2], 'contains_all' => [2, 20], 'contains_any' => [2, 20], 'regex' => [2, 2],
        'to_lower' => [1, 1], 'tolower' => [1, 1], 'to_upper' => [1, 1], 'toupper' => [1, 1], 'len' => [1, 1],
        'compare_versions' => [2, 10], 'mmh3' => [1, 1], 'base64_py' => [1, 1], 'base64' => [1, 1], 'base64_decode' => [1, 1],
        'md5' => [1, 1], 'sha1' => [1, 1], 'sha256' => [1, 1], 'concat' => [1, 20], 'replace' => [3, 3], 'trim' => [1, 1],
        'starts_with' => [2, 20], 'ends_with' => [2, 20], 'hex_encode' => [1, 1], 'hex_decode' => [1, 1],
        'url_encode' => [1, 1], 'url_decode' => [1, 1], 'line_starts_with' => [2, 20], 'line_ends_with' => [2, 20],
    ];

    private const MAX_LENGTH = 4000;
    private const MAX_DEPTH = 40;

    /** @var list<array{0:string,1:string}> */
    private array $tokens = [];
    private int $pos = 0;
    private int $depth = 0;

    /**
     * Parse an expression into a tree (arrays), or throw UnsupportedTemplate.
     *
     * @return array<int|string,mixed>
     */
    public static function compile(string $expr): array
    {
        if (strlen($expr) > self::MAX_LENGTH) {
            throw new UnsupportedTemplate('expression too long');
        }
        $p = new self();
        $p->tokens = self::tokenize($expr);
        $tree = $p->parseOr();
        if ($p->pos !== count($p->tokens)) {
            throw new UnsupportedTemplate('unexpected token in expression');
        }
        return $tree;
    }

    /**
     * Evaluate a compiled tree with these variables (lower-case names).
     *
     * @param array<int|string,mixed> $node
     * @param array<string,mixed> $vars
     */
    public static function evaluate(array $node, array $vars): mixed
    {
        switch ($node[0]) {
            case 'lit':
                return $node[1];
            case 'var':
                // A variable the response doesn't have (a missing header, a value an earlier request should have
                // extracted) is an error, not '': otherwise contains(header, missing_token) would be true.
                if (!array_key_exists($node[1], $vars)) {
                    throw new EvaluationError('unknown variable ' . $node[1]);
                }
                return $vars[$node[1]];
            case 'not':
                return !self::truthy(self::evaluate($node[1], $vars));
            case 'neg':
                return -self::num(self::evaluate($node[1], $vars));
            case 'and':
                return self::truthy(self::evaluate($node[1], $vars)) && self::truthy(self::evaluate($node[2], $vars));
            case 'or':
                return self::truthy(self::evaluate($node[1], $vars)) || self::truthy(self::evaluate($node[2], $vars));
            case 'bin':
                return self::binary((string) $node[1], self::evaluate($node[2], $vars), self::evaluate($node[3], $vars));
            case 'call':
                $args = array_map(static fn (array $a): mixed => self::evaluate($a, $vars), $node[2]);
                return self::call((string) $node[1], $args);
        }
        return '';
    }

    /** True for non-empty strings (other than "false"), non-zero numbers and true. */
    public static function truthy(mixed $v): bool
    {
        if (is_bool($v)) {
            return $v;
        }
        if (is_int($v) || is_float($v)) {
            return $v != 0;
        }
        $s = (string) $v;
        return $s !== '' && $s !== 'false' && $s !== '0';
    }

    /** @return list<array{0:string,1:string}> */
    private static function tokenize(string $s): array
    {
        $out = [];
        $n = strlen($s);
        for ($i = 0; $i < $n;) {
            $c = $s[$i];
            if (ctype_space($c)) {
                $i++;
                continue;
            }
            if ($c === "'" || $c === '"') {
                $j = $i + 1;
                $buf = '';
                while ($j < $n && $s[$j] !== $c) {
                    if ($s[$j] === '\\' && $j + 1 < $n) {
                        $next = $s[$j + 1];
                        $buf .= match ($next) { 'n' => "\n", 'r' => "\r", 't' => "\t", default => $next };
                        $j += 2;
                        continue;
                    }
                    $buf .= $s[$j++];
                }
                if ($j >= $n) {
                    throw new UnsupportedTemplate('unterminated string');
                }
                $out[] = ['str', $buf];
                $i = $j + 1;
                continue;
            }
            if (ctype_digit($c)) {
                preg_match('/\G[0-9]+(\.[0-9]+)?/', $s, $m, 0, $i);
                $out[] = ['num', $m[0]];
                $i += strlen($m[0]);
                continue;
            }
            if (ctype_alpha($c) || $c === '_') {
                preg_match('/\G[A-Za-z_][A-Za-z0-9_]*/', $s, $m, 0, $i);
                $out[] = ['id', $m[0]];
                $i += strlen($m[0]);
                continue;
            }
            $two = substr($s, $i, 2);
            if (in_array($two, ['&&', '||', '==', '!=', '<=', '>=', '=~'], true)) {
                $out[] = ['op', $two];
                $i += 2;
                continue;
            }
            if (str_contains('()!,<>+-*/%', $c)) {
                $out[] = ['op', $c];
                $i++;
                continue;
            }
            throw new UnsupportedTemplate('unsupported character in expression');
        }
        return $out;
    }

    private function peek(): ?array
    {
        return $this->tokens[$this->pos] ?? null;
    }

    private function accept(string $op): bool
    {
        $t = $this->peek();
        if ($t !== null && $t[0] === 'op' && $t[1] === $op) {
            $this->pos++;
            return true;
        }
        return false;
    }

    private function enter(): void
    {
        if (++$this->depth > self::MAX_DEPTH) {
            throw new UnsupportedTemplate('expression nested too deeply');
        }
    }

    /** @return array<int|string,mixed> */
    private function parseOr(): array
    {
        $this->enter();
        $left = $this->parseAnd();
        while ($this->accept('||')) {
            $left = ['or', $left, $this->parseAnd()];
        }
        $this->depth--;
        return $left;
    }

    /** @return array<int|string,mixed> */
    private function parseAnd(): array
    {
        $left = $this->parseCompare();
        while ($this->accept('&&')) {
            $left = ['and', $left, $this->parseCompare()];
        }
        return $left;
    }

    /** @return array<int|string,mixed> */
    private function parseCompare(): array
    {
        $left = $this->parseAdd();
        foreach (['==', '!=', '<=', '>=', '<', '>', '=~'] as $op) {
            if ($this->accept($op)) {
                return ['bin', $op, $left, $this->parseAdd()];
            }
        }
        return $left;
    }

    /** @return array<int|string,mixed> */
    private function parseAdd(): array
    {
        $left = $this->parseMul();
        while (true) {
            if ($this->accept('+')) {
                $left = ['bin', '+', $left, $this->parseMul()];
            } elseif ($this->accept('-')) {
                $left = ['bin', '-', $left, $this->parseMul()];
            } else {
                return $left;
            }
        }
    }

    /** @return array<int|string,mixed> */
    private function parseMul(): array
    {
        $left = $this->parseUnary();
        while (true) {
            foreach (['*', '/', '%'] as $op) {
                if ($this->accept($op)) {
                    $left = ['bin', $op, $left, $this->parseUnary()];
                    continue 2;
                }
            }
            return $left;
        }
    }

    /** @return array<int|string,mixed> */
    private function parseUnary(): array
    {
        if ($this->accept('!')) {
            return ['not', $this->parseUnary()];
        }
        if ($this->accept('-')) {
            return ['neg', $this->parseUnary()];
        }
        return $this->parsePrimary();
    }

    /** @return array<int|string,mixed> */
    private function parsePrimary(): array
    {
        $t = $this->peek() ?? throw new UnsupportedTemplate('expression ends early');
        $this->pos++;
        if ($t[0] === 'str') {
            return ['lit', $t[1]];
        }
        if ($t[0] === 'num') {
            return ['lit', str_contains($t[1], '.') ? (float) $t[1] : (int) $t[1]];
        }
        if ($t[0] === 'op' && $t[1] === '(') {
            $e = $this->parseOr();
            if (!$this->accept(')')) {
                throw new UnsupportedTemplate('missing )');
            }
            return $e;
        }
        if ($t[0] === 'id') {
            $name = strtolower($t[1]);
            if ($name === 'true' || $name === 'false') {
                return ['lit', $name === 'true'];
            }
            if ($this->accept('(')) {
                if (!isset(self::FUNCTIONS[$name])) {
                    throw new UnsupportedTemplate('unsupported function ' . $name);
                }
                $args = [];
                if (!$this->accept(')')) {
                    do {
                        $args[] = $this->parseOr();
                    } while ($this->accept(','));
                    if (!$this->accept(')')) {
                        throw new UnsupportedTemplate('missing ) after arguments');
                    }
                }
                [$min, $max] = self::FUNCTIONS[$name];
                if (count($args) < $min || count($args) > $max) {
                    throw new UnsupportedTemplate('wrong number of arguments for ' . $name);
                }
                return ['call', $name, $args];
            }
            return ['var', $name];
        }
        throw new UnsupportedTemplate('unexpected token');
    }

    private static function num(mixed $v): float|int
    {
        if (is_int($v) || is_float($v)) {
            return $v;
        }
        if (is_bool($v)) {
            return $v ? 1 : 0;
        }
        $s = trim((string) $v);
        return is_numeric($s) ? $s + 0 : 0;
    }

    private static function binary(string $op, mixed $a, mixed $b): mixed
    {
        $numeric = (is_int($a) || is_float($a) || is_numeric((string) $a)) && (is_int($b) || is_float($b) || is_numeric((string) $b));
        switch ($op) {
            case '==':
                return $numeric && !is_bool($a) && !is_bool($b) ? self::num($a) == self::num($b) : self::str($a) === self::str($b);
            case '!=':
                return !self::binary('==', $a, $b);
            case '<':
                return self::num($a) < self::num($b);
            case '<=':
                return self::num($a) <= self::num($b);
            case '>':
                return self::num($a) > self::num($b);
            case '>=':
                return self::num($a) >= self::num($b);
            case '=~':
                return self::regex(self::str($b), self::str($a));
            case '+':
                return $numeric ? self::num($a) + self::num($b) : self::str($a) . self::str($b);
            case '-':
                return self::num($a) - self::num($b);
            case '*':
                return self::num($a) * self::num($b);
            case '/':
                $d = self::num($b);
                return $d == 0 ? 0 : self::num($a) / $d;
            case '%':
                $d = (int) self::num($b);
                return $d === 0 ? 0 : (int) self::num($a) % $d;
        }
        return '';
    }

    private static function str(mixed $v): string
    {
        if (is_bool($v)) {
            return $v ? 'true' : 'false';
        }
        return (string) $v;
    }

    /**
     * A regex from a template, matched safely: an invalid pattern never matches, and a match that hits PCRE's
     * backtracking or recursion limit (a hostile answer against a slow pattern) throws EvaluationError, so the request
     * doesn't match even when the matcher is negative.
     */
    public static function regex(string $pattern, string $subject): bool
    {
        $re = self::delimit($pattern);
        if ($re === null) {
            return false;
        }
        $r = @preg_match($re, $subject);
        if ($r === false) {
            throw new EvaluationError('regex error ' . preg_last_error());
        }
        return $r === 1;
    }

    /** The variable names an expression reads (to refuse templates that need multi-request variables). */
    public static function variables(array $node): array
    {
        if (($node[0] ?? '') === 'var') {
            return [(string) $node[1]];
        }
        $out = [];
        foreach (array_slice($node, 1) as $child) {
            if (is_array($child)) {
                if (isset($child[0]) && is_string($child[0])) {
                    $out = array_merge($out, self::variables($child));
                } else {
                    foreach ($child as $c) {
                        if (is_array($c)) {
                            $out = array_merge($out, self::variables($c));
                        }
                    }
                }
            }
        }
        return array_values(array_unique($out));
    }

    /**
     * A template's regex (Go RE2 syntax, mostly PCRE-compatible) as a PHP pattern, or null when it can't be one.
     * (?i) and similar inline flags work as they are.
     */
    public static function delimit(string $pattern): ?string
    {
        if ($pattern === '' || strlen($pattern) > 2000) {
            return null;
        }
        $re = '~' . str_replace('~', '\~', $pattern) . '~s';
        return @preg_match($re, '') === false ? null : $re;
    }

    /** Longest string a function may build (a body is at most 1 MB; this leaves room for an encoding of it). */
    private const MAX_RESULT = 4_194_304;

    /** @param list<mixed> $a */
    private static function call(string $fn, array $a): mixed
    {
        $s = static fn (int $i): string => self::str($a[$i] ?? '');
        // Check the size before building, so replace(body, "a", body) or nested concat() can't exhaust memory.
        $size = match ($fn) {
            'concat' => array_sum(array_map(static fn (mixed $v): int => strlen(self::str($v)), $a)),
            'replace' => $s(1) === '' ? strlen($s(0)) : strlen($s(0)) + substr_count($s(0), $s(1)) * max(0, strlen($s(2)) - strlen($s(1))),
            'base64', 'base64_py', 'hex_encode', 'url_encode' => strlen($s(0)) * 3,
            default => 0,
        };
        if ($size > self::MAX_RESULT) {
            throw new EvaluationError('result too large');
        }
        switch ($fn) {
            case 'contains':
                return str_contains($s(0), $s(1));
            case 'contains_all':
                for ($i = 1; $i < count($a); $i++) {
                    if (!str_contains($s(0), $s($i))) {
                        return false;
                    }
                }
                return true;
            case 'contains_any':
                for ($i = 1; $i < count($a); $i++) {
                    if (str_contains($s(0), $s($i))) {
                        return true;
                    }
                }
                return false;
            case 'regex':
                return self::regex($s(0), $s(1));
            case 'to_lower':
            case 'tolower':
                return strtolower($s(0));
            case 'to_upper':
            case 'toupper':
                return strtoupper($s(0));
            case 'len':
                return strlen($s(0));
            case 'compare_versions':
                return Versions::satisfies($s(0), array_map(static fn (mixed $c): string => self::str($c), array_slice($a, 1)));
            case 'mmh3':
                return (string) self::mmh3($s(0));
            case 'base64_py':
                return chunk_split(base64_encode($s(0)), 76, "\n");
            case 'base64':
                return base64_encode($s(0));
            case 'base64_decode':
                return (string) base64_decode($s(0), false);
            case 'md5':
                return md5($s(0));
            case 'sha1':
                return sha1($s(0));
            case 'sha256':
                return hash('sha256', $s(0));
            case 'concat':
                return implode('', array_map(static fn (mixed $v): string => self::str($v), $a));
            case 'replace':
                return str_replace($s(1), $s(2), $s(0));
            case 'trim':
                return trim($s(0));
            case 'starts_with':
            case 'ends_with':
                for ($i = 1; $i < count($a); $i++) {
                    if ($fn === 'starts_with' ? str_starts_with($s(0), $s($i)) : str_ends_with($s(0), $s($i))) {
                        return true;
                    }
                }
                return false;
            case 'line_starts_with':
            case 'line_ends_with':
                foreach (preg_split('/\r?\n/', $s(0)) ?: [] as $line) {
                    for ($i = 1; $i < count($a); $i++) {
                        if ($fn === 'line_starts_with' ? str_starts_with($line, $s($i)) : str_ends_with($line, $s($i))) {
                            return true;
                        }
                    }
                }
                return false;
            case 'hex_encode':
                return bin2hex($s(0));
            case 'hex_decode':
                return ctype_xdigit($s(0)) && strlen($s(0)) % 2 === 0 ? (string) hex2bin($s(0)) : '';
            case 'url_encode':
                return rawurlencode($s(0));
            case 'url_decode':
                return rawurldecode($s(0));
        }
        return '';
    }

    /** MurmurHash3 (x86, 32-bit, seed 0) as a signed integer, as favicon-hash checks use it. */
    public static function mmh3(string $key): int
    {
        $len = strlen($key);
        $h = 0;
        $c1 = 0xcc9e2d51;
        $c2 = 0x1b873593;
        $mul = static fn (int $a, int $b): int => (((($a & 0xffff) * $b) + (((($a >> 16) * $b) & 0xffff) << 16))) & 0xffffffff;
        $rotl = static fn (int $x, int $r): int => (($x << $r) | ($x >> (32 - $r))) & 0xffffffff;
        $blocks = intdiv($len, 4);
        for ($i = 0; $i < $blocks; $i++) {
            $k = ord($key[$i * 4]) | (ord($key[$i * 4 + 1]) << 8) | (ord($key[$i * 4 + 2]) << 16) | (ord($key[$i * 4 + 3]) << 24);
            $k = $mul($k, $c1);
            $k = $rotl($k, 15);
            $k = $mul($k, $c2);
            $h ^= $k;
            $h = $rotl($h, 13);
            $h = ($mul($h, 5) + 0xe6546b64) & 0xffffffff;
        }
        $k = 0;
        $tail = $blocks * 4;
        switch ($len & 3) {
            case 3:
                $k ^= ord($key[$tail + 2]) << 16;
                // no break
            case 2:
                $k ^= ord($key[$tail + 1]) << 8;
                // no break
            case 1:
                $k ^= ord($key[$tail]);
                $k = $mul($k, $c1);
                $k = $rotl($k, 15);
                $k = $mul($k, $c2);
                $h ^= $k;
        }
        $h ^= $len;
        $h ^= $h >> 16;
        $h = $mul($h, 0x85ebca6b);
        $h ^= $h >> 13;
        $h = $mul($h, 0xc2b2ae35);
        $h ^= $h >> 16;
        return $h >= 0x80000000 ? $h - 0x100000000 : $h;
    }
}
