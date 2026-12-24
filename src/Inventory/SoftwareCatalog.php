<?php

declare(strict_types=1);

namespace Sentinel\Inventory;

/**
 * Maps installed-program names (as Windows and macOS report them) to the
 * CPE product names NVD uses, so installed software can be matched to known
 * vulnerabilities.
 *
 * Honest by design: only programs in this list are matched, by an anchored
 * pattern on the whole name, and only with a clean version number (from the
 * version field, or from the name when the field is empty). Anything else is
 * shown as "not in the software catalogue", never guessed. Products whose
 * versions don't line up with NVD (Microsoft Office, Java "Update" numbers)
 * are left out on purpose.
 *
 * Untrusted: names, publishers and versions come from the inventory source.
 * They are only matched with fixed patterns.
 */
final class SoftwareCatalog
{
    /**
     * product label => [name pattern (no anchors), CPE 2.2 prefix (vendor:product)]. The whole program name must be
     * the product name followed only by SUFFIX parts (version numbers, "(x64)"-style brackets, x64/x86, a language
     * code), so "Google Chrome Helper" or "Microsoft Edge WebView2 Runtime" are never read as the browser.
     */
    public const PRODUCTS = [
        'Google Chrome' => ['Google Chrome', 'cpe:/a:google:chrome'],
        'Mozilla Firefox ESR' => ['Mozilla Firefox(?: \\d[\\d.]*)? ESR', 'cpe:/a:mozilla:firefox'],
        'Mozilla Firefox' => ['Mozilla Firefox', 'cpe:/a:mozilla:firefox'],
        'Mozilla Thunderbird' => ['Mozilla Thunderbird', 'cpe:/a:mozilla:thunderbird'],
        'Microsoft Edge' => ['Microsoft Edge', 'cpe:/a:microsoft:edge_chromium'],
        '7-Zip' => ['7-Zip', 'cpe:/a:7-zip:7-zip'],
        'Notepad++' => ['Notepad\\+\\+', 'cpe:/a:notepad-plus-plus:notepad++'],
        'Adobe Acrobat Reader' => ['Adobe Acrobat Reader(?: DC)?', 'cpe:/a:adobe:acrobat_reader_dc'],
        'Adobe Acrobat' => ['Adobe Acrobat(?: DC)?', 'cpe:/a:adobe:acrobat_dc'],
        'VLC media player' => ['VLC media player', 'cpe:/a:videolan:vlc_media_player'],
        'PuTTY' => ['PuTTY(?: release)?', 'cpe:/a:putty:putty'],
        'WinSCP' => ['WinSCP', 'cpe:/a:winscp:winscp'],
        'WinRAR' => ['WinRAR', 'cpe:/a:rarlab:winrar'],
        'Wireshark' => ['Wireshark', 'cpe:/a:wireshark:wireshark'],
        'FileZilla Client' => ['FileZilla(?: Client)?', 'cpe:/a:filezilla-project:filezilla_client'],
        'TeamViewer' => ['TeamViewer', 'cpe:/a:teamviewer:teamviewer'],
        'AnyDesk' => ['AnyDesk', 'cpe:/a:anydesk:anydesk'],
        'KeePass' => ['KeePass(?: Password Safe)?', 'cpe:/a:keepass:keepass'],
        'Git' => ['Git(?: version)?', 'cpe:/a:git-scm:git'],
        'Node.js' => ['Node\\.js', 'cpe:/a:nodejs:node.js'],
        'Python' => ['Python \\d+\\.\\d+(?:\\.\\d+)?', 'cpe:/a:python:python'],
    ];

    /**
     * What may follow a product name: a version (at most 3 digits before the first dot, so a year such as
     * "Adobe Acrobat 2020", a different product line, never matches), bracketed notes like "(x64 en-US)",
     * x64/x86, or a language code in the "en-US" form.
     */
    private const SUFFIX = '(?:\\s+(?:\\d{1,3}(?:\\.\\d+)*|\\([^)]{0,40}\\)|x64|x86|(?-i:[a-z]{2}-[A-Z]{2})))*';

    /** Products whose installers pad versions with ".0" (e.g. "0.80.0.0"), normalised to NVD's form ("0.80"). */
    private const PADDED = ['PuTTY', '7-Zip', 'WinRAR', 'KeePass'];


    /**
     * Identify one installed program.
     *
     * @return array{product:string, cpe:string}|null cpe includes the version (CPE 2.2), or null if not in the catalogue
     *         or the version isn't a clean number.
     */
    public static function identify(string $name, string $version): ?array
    {
        $name = trim($name);
        if ($name === '' || strlen($name) > 255) {
            return null;
        }
        foreach (self::PRODUCTS as $label => [$pattern, $cpe]) {
            if (preg_match('/^' . $pattern . self::SUFFIX . '$/i', $name) !== 1) {
                continue;
            }
            $v = self::version($version !== '' ? $version : $name);
            if ($v === null) {
                return null;
            }
            if ($label === 'Python') {
                // Windows reports "3.12.1150.0" (micro × 1000 + release level); only a full x.y.z version is trusted.
                if (preg_match('/^(\d+)\.(\d+)\.(\d+)\.\d+$/', $v, $m) && (int) $m[3] >= 1000) {
                    $v = $m[1] . '.' . $m[2] . '.' . intdiv((int) $m[3], 1000);
                } elseif (preg_match('/^\d+\.\d+\.\d+$/', $v) !== 1) {
                    return null;
                }
            }
            if (in_array($label, self::PADDED, true)) {
                $v = (string) preg_replace('/^(\d+\.\d+?)(?:\.0+)+$/', '$1', $v);
            }
            // NVD lists Firefox ESR as Firefox with software edition "esr" (1.85.3; its own product name ended in 2012).
            return ['product' => $label, 'cpe' => $cpe . ':' . $v . ($label === 'Mozilla Firefox ESR' ? '::~~esr~~~' : '')];
        }
        return null;
    }

    /** True if a program is in the catalogue at all (for "not in the catalogue" counts). */
    public static function known(string $name): bool
    {
        foreach (self::PRODUCTS as [$pattern]) {
            if (preg_match('/^' . $pattern . self::SUFFIX . '$/i', trim($name)) === 1) {
                return true;
            }
        }
        return false;
    }

    /** A clean dotted version number (e.g. "120.0.6099.130"), or null. */
    private static function version(string $text): ?string
    {
        return preg_match('/(?<![\d.])(\d{1,6}(?:\.\d{1,6}){1,4})(?![\d.])/', $text, $m) === 1 ? $m[1] : null;
    }
}
