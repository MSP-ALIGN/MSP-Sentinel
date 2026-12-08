<?php

declare(strict_types=1);

namespace Sentinel\Core;

/**
 * Looks up interface strings in a language file.
 *
 * English source text is the key. lang/<code>.php returns an array that maps
 * source text to the translated text. A missing entry falls back to the
 * English text, so a partial translation never breaks the UI.
 *
 * Security assumptions: language files are trusted code shipped with the app.
 * Output is plain text, and callers escape it.
 */
final class Translator
{
    /** @param array<string,string> $strings */
    private function __construct(private readonly array $strings)
    {
    }

    /** Load a language by code (e.g. "en"). Unknown or invalid codes fall back to English. */
    public static function load(string $code): self
    {
        if (!preg_match('/^[a-z]{2}(_[A-Z]{2})?$/', $code)) {
            $code = 'en';
        }
        $file = SENTINEL_ROOT . '/lang/' . $code . '.php';
        $strings = is_file($file) ? require $file : [];
        return new self(is_array($strings) ? $strings : []);
    }

    /**
     * Translate $text and fill in its {placeholders}.
     *
     * 1.80: English plurals written as "word(s)" or "word(es)" are resolved from the nearest count before them in the
     * same string ("{n} day(s)" reads "1 day" or "3 days"). Only the trusted template is parsed, never the values.
     *
     * @param array<string,scalar> $params Values for {placeholders}. May be untrusted; never interpreted.
     */
    public function translate(string $text, array $params = []): string
    {
        $out = self::plurals($this->strings[$text] ?? $text, $params);
        if ($params === []) {
            return $out;
        }
        $replace = [];
        foreach ($params as $key => $value) {
            $replace['{' . $key . '}'] = (string) $value;
        }
        return strtr($out, $replace);
    }

    /**
     * Resolve "word(s)" / "word(es)" in a template: singular when the nearest count in the three words before it is 1,
     * plural otherwise. A count is a {placeholder} whose value is a number, or a number written in the template. With
     * no count nearby (e.g. "http(s)", "authorization(s) #12") the text is left as written.
     *
     * Security: $template is trusted source text; parameter values are only compared as numbers, never inserted here.
     *
     * @param array<string,scalar> $params
     */
    private static function plurals(string $template, array $params): string
    {
        if (!str_contains($template, '(s)') && !str_contains($template, '(es)')) {
            return $template;
        }
        // A verb right after the word agrees with it ("1 item is", "3 items are").
        $singularVerb = ['are' => 'is', 'need' => 'needs', 'continue' => 'continues', 'have' => 'has', 'were' => 'was'];
        return (string) preg_replace_callback('/([A-Za-z][A-Za-z-]*)\((e?s)\)( (?:are|need|continue|have|were)\b)?/', static function (array $m) use ($template, $params, $singularVerb): string {
            $offset = (int) $m[0][1];
            // The words before this one, nearest first, stopping at the start of the clause (a period or semicolon).
            $before = preg_split('/\s+/', trim(substr($template, max(0, $offset - 80), min(80, $offset)))) ?: [];
            $count = null;
            foreach (array_slice(array_reverse($before), 0, 3) as $word) {
                if (preg_match('/[.;]$/', $word)) {
                    break;
                }
                if (preg_match('/^\{([a-z_]+)\}$/i', $word, $p) && isset($params[$p[1]])) {
                    $value = str_replace(',', '', (string) $params[$p[1]]);
                    $count = is_numeric($value) ? (float) $value : -1.0;
                    break;
                }
                if (preg_match('/^\(?(\d+)$/', $word, $p)) {
                    $count = (float) $p[1];
                    break;
                }
            }
            $verb = isset($m[3]) && $m[3][1] >= 0 ? (string) $m[3][0] : '';
            if ($count === null) {
                return $m[1][0] . '(' . $m[2][0] . ')' . $verb;
            }
            if ($count == 1.0) {
                return $m[1][0] . ($verb !== '' ? ' ' . $singularVerb[trim($verb)] : '');
            }
            return $m[1][0] . $m[2][0] . $verb;
        }, $template, -1, $n, PREG_OFFSET_CAPTURE);
    }
}
