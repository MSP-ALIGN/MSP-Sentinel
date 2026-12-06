<?php

declare(strict_types=1);

namespace Sentinel\Checks;

/**
 * The vetted check-template pack (1.76) that ships with each release in src/Checks/pack/: JSON files holding templates
 * in their source form (decoded from a public open-source template library, MIT-licensed; its license and source are next to them),
 * plus meta.json (where and when it was built, how many). Sentinel's own curated checks (1.77, src/Checks/curated/) load
 * with them, under the same rules. Every template is compiled again when the pack is loaded, so
 * Template's safety rules apply here too, also on the agent; one that fails is skipped and counted.
 *
 * Untrusted: the files are part of the signed release, but are treated as data: sizes are capped, and only templates
 * that compile are used.
 * Security assumptions: read-only; the directory is Sentinel's own (or the test suite's fixture pack in test mode).
 */
final class TemplatePack
{
    public const DIR = __DIR__ . '/pack';
    /** Sentinel's own curated checks (1.77): sentinel-*.json, same format, same rules. */
    public const CURATED_DIR = __DIR__ . '/curated';
    private const MAX_FILE_BYTES = 8_000_000;
    private const SEVERITY_ORDER = ['critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3, 'info' => 4];

    /** @var list<array<string,mixed>>|null */
    private ?array $templates = null;
    private int $skipped = 0;

    public function __construct(private readonly string $dir = self::DIR, private readonly string $curatedDir = self::CURATED_DIR)
    {
    }

    /**
     * Every usable template, most severe first (so a run cut short by its budget has done the important ones).
     *
     * @return list<array<string,mixed>>
     */
    public function templates(): array
    {
        if ($this->templates !== null) {
            return $this->templates;
        }
        $out = [];
        $seen = [];
        foreach (array_merge(glob($this->curatedDir . '/sentinel-*.json') ?: [], glob($this->dir . '/pack-*.json') ?: []) as $file) {
            if (!is_file($file) || filesize($file) > self::MAX_FILE_BYTES) {
                continue;
            }
            $data = json_decode((string) file_get_contents($file), true);
            foreach (is_array($data['templates'] ?? null) ? $data['templates'] : [] as $raw) {
                try {
                    $t = is_array($raw) ? Template::compile($raw) : throw new UnsupportedTemplate('not a template');
                } catch (UnsupportedTemplate) {
                    $this->skipped++;
                    continue;
                }
                // Daily-scan and product metadata counts only in Sentinel's own folder: an upstream template that copied
                // the "sentinel" key must not join the daily scan or name a product.
                if (!str_starts_with($file, $this->curatedDir . '/')) {
                    $t['sentinel'] = null;
                }
                if (!isset($seen[$t['id']])) {
                    $seen[$t['id']] = true;
                    $out[] = $t;
                }
            }
        }
        usort($out, static fn (array $a, array $b): int => [self::SEVERITY_ORDER[$a['severity']], $a['kind'], $a['id']] <=> [self::SEVERITY_ORDER[$b['severity']], $b['kind'], $b['id']]);
        return $this->templates = $out;
    }

    /**
     * Sentinel's curated checks that the regular daily external scan also runs (1.77): edge devices and admin pages.
     *
     * @return list<array<string,mixed>>
     */
    public function daily(): array
    {
        return array_values(array_filter($this->templates(), static fn (array $t): bool => ($t['sentinel']['set'] ?? '') === 'daily'));
    }

    /** Templates in the files that didn't compile (should be 0 for a pack Sentinel built). */
    public function skipped(): int
    {
        $this->templates();
        return $this->skipped;
    }

    /** @return array<string,mixed> what meta.json says (source, commit, built_at, count), or [] */
    public function meta(): array
    {
        $m = is_file($this->dir . '/meta.json') ? json_decode((string) file_get_contents($this->dir . '/meta.json'), true) : null;
        return is_array($m) ? $m : [];
    }
}
