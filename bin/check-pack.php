<?php

declare(strict_types=1);

/**
 * Step 2 of building the check-template pack (1.76), for maintainers: compile every template from step 1
 * (bin/build-check-pack.py) with Sentinel's engine and write the ones that pass every safety rule to src/Checks/pack/
 * (pack-N.json files under 4 MB each, meta.json, and the template library's MIT license). Prints how many were kept and
 * the most common reasons the others were left out. Also: "stats" prints what the shipped pack holds.
 *
 * Usage: php bin/check-pack.php build /tmp/templates.json <library commit> [/path/to/LICENSE.md]
 *        php bin/check-pack.php stats
 *
 * Untrusted: the JSON (downloaded template data); nothing in it is executed, only compiled by Template.
 */

require dirname(__DIR__) . '/src/bootstrap.php';

use Sentinel\Checks\Template;
use Sentinel\Checks\TemplatePack;
use Sentinel\Checks\UnsupportedTemplate;

$cmd = $argv[1] ?? '';
if ($cmd === 'stats') {
    $pack = new TemplatePack();
    $by = [];
    foreach ($pack->templates() as $t) {
        $by[$t['kind'] . ' ' . $t['severity']] = ($by[$t['kind'] . ' ' . $t['severity']] ?? 0) + 1;
    }
    ksort($by);
    echo json_encode(['meta' => $pack->meta(), 'usable' => count($pack->templates()), 'skipped' => $pack->skipped(), 'by_kind_and_severity' => $by], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
    exit(0);
}
if ($cmd !== 'build' || !is_file($argv[2] ?? '') || preg_match('/^[0-9a-f]{7,40}$/', $argv[3] ?? '') !== 1) {
    fwrite(STDERR, "Usage: php bin/check-pack.php build /tmp/templates.json <library commit> [LICENSE.md]\n       php bin/check-pack.php stats\n");
    exit(2);
}
$data = json_decode((string) file_get_contents($argv[2]), true);
$kept = [];
$reasons = [];
foreach ((array) ($data['templates'] ?? []) as $raw) {
    try {
        Template::compile(is_array($raw) ? $raw : throw new UnsupportedTemplate('not a template'));
        $kept[] = $raw;
    } catch (UnsupportedTemplate $ex) {
        $why = preg_replace('/ [A-Za-z0-9_.-]+$/', '', $ex->getMessage()) ?? $ex->getMessage();
        $reasons[$why] = ($reasons[$why] ?? 0) + 1;
    }
}
$dir = TemplatePack::DIR;
@mkdir($dir, 0755, true);
array_map('unlink', glob($dir . '/pack-*.json') ?: []);
$chunk = [];
$size = 0;
$n = 0;
$flush = static function () use (&$chunk, &$size, &$n, $dir): void {
    if ($chunk !== []) {
        file_put_contents($dir . '/pack-' . (++$n) . '.json', json_encode(['templates' => $chunk], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }
    [$chunk, $size] = [[], 0];
};
foreach ($kept as $t) {
    $len = strlen((string) json_encode($t, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    if ($size + $len > 4_000_000) {
        $flush();
    }
    $chunk[] = $t;
    $size += $len;
}
$flush();
file_put_contents($dir . '/meta.json', json_encode(['source' => 'https://github.com/projectdiscovery/nuclei-templates', 'commit' => $argv[3], 'license' => 'MIT (LICENSE-nuclei-templates.md)',
    'built_at' => gmdate('Y-m-d\TH:i:s\Z'), 'count' => count($kept)], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
if (is_file($argv[4] ?? '')) {
    copy($argv[4], $dir . '/LICENSE-nuclei-templates.md');
}
arsort($reasons);
echo 'Kept ' . count($kept) . ' of ' . count((array) ($data['templates'] ?? [])) . " templates in {$n} file(s).\nLeft out, most common reasons:\n";
foreach (array_slice($reasons, 0, 25, true) as $why => $count) {
    echo "  {$count}  {$why}\n";
}
