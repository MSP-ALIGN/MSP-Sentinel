<?php
/**
 * Help (1.34: task-based). Expects: $entries = ['topics' => [...], 'releases' => [...]] (trusted text, still escaped).
 *
 * A table of contents, then the topics grouped by their 'section' (start, tasks, admin, reference; anything else
 * goes under Reference), each card with an id anchor (the slug of its title, e.g. /help#searching-and-filtering).
 * The filter box filters the cards of every section; a section whose cards all are hidden is hidden too
 * (data-filter-group, sentinel.js). The release history is last, folded away. Every value is escaped with e().
 * 1.80: the search box comes first; numbered steps are a list; each topic links back to the contents.
 * 1.86: the contents stay beside the topics on a wide screen, and each topic is folded until opened (its link, the
 * address or a search opens it), so the page is a list to pick from rather than one long text.
 */
$sections = [
    'start' => ['id' => 'start-here', 'title' => __('Start here'), 'icon' => 'bi-flag'],
    'tasks' => ['id' => 'everyday-tasks', 'title' => __('Everyday tasks'), 'icon' => 'bi-list-check'],
    'admin' => ['id' => 'setting-up', 'title' => __('Setting up and running Sentinel (admins)'), 'icon' => 'bi-gear'],
    'reference' => ['id' => 'reference', 'title' => __('Reference'), 'icon' => 'bi-book'],
];
$grouped = array_fill_keys(array_keys($sections), []);
foreach (($entries['topics'] ?? []) as $topic) {
    $key = isset($sections[$topic['section'] ?? '']) ? $topic['section'] : 'reference';
    $grouped[$key][] = $topic;
}
/** The anchor for a topic title: lower case, runs of other characters as "-" (the result is escaped where used). */
$slug = static fn (string $title): string => trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower($title)), '-');
$releases = $entries['releases'] ?? [];
/**
 * Paragraphs into blocks (1.80): consecutive "N. text" paragraphs become one numbered list (start = the first N);
 * everything else stays a paragraph string. Trusted help text; escaped where shown.
 *
 * @param list<string> $paragraphs
 * @return list<string|array{start:int,items:list<string>}>
 */
$blocks = static function (array $paragraphs): array {
    $out = [];
    foreach ($paragraphs as $p) {
        if (preg_match('/^(\d{1,2})\. (.+)$/s', (string) $p, $m) === 1) {
            $last = array_key_last($out);
            if ($last !== null && is_array($out[$last])) {
                $out[$last]['items'][] = $m[2];
                continue;
            }
            $out[] = ['start' => (int) $m[1], 'items' => [$m[2]]];
            continue;
        }
        $out[] = (string) $p;
    }
    return $out;
};
?>
        <?php // 1.80: search first, then the contents. ?>
        <div class="d-flex align-items-center gap-2 mb-3"><label class="visually-hidden" for="help-filter"><?= e(__('Search the help')) ?></label>
            <input class="form-control" type="search" id="help-filter" maxlength="100" data-filter-list="#help-topics" data-filter-count="#help-filter-count" data-filter-from-url placeholder="<?= e(__('Search the help…')) ?>">
            <span class="small text-body-secondary text-nowrap" id="help-filter-count" aria-live="polite"></span></div>

<div class="row g-3">
    <div class="col-xl-3 col-lg-4">
        <nav class="card mb-3 help-toc" aria-labelledby="help-toc-title" id="help-contents">
            <div class="card-header"><h2 class="card-title h5 mb-0" id="help-toc-title"><?= e(__('Contents')) ?></h2></div>
            <div class="card-body">
                <ul class="list-unstyled mb-0" id="help-toc">
                    <?php foreach ($sections as $key => $s): if ($grouped[$key] === []) { continue; } ?>
                    <li class="mb-2"><i class="bi <?= e($s['icon']) ?> me-2" aria-hidden="true"></i><a href="#<?= e($s['id']) ?>"><?= e($s['title']) ?></a>
                        <div class="small ms-4 help-toc-topics"><?php foreach ($grouped[$key] as $t): ?><a class="link-secondary" href="#<?= e($slug((string) $t['title'])) ?>"><?= e($t['title']) ?></a><?php endforeach; ?></div></li>
                    <?php endforeach; ?>
                    <?php if ($releases !== []): ?>
                    <li><i class="bi bi-clock-history me-2" aria-hidden="true"></i><a href="#release-history"><?= e(__('Release history')) ?></a></li>
                    <?php endif; ?>
                </ul>
            </div>
        </nav>
    </div>
    <div class="col-xl-9 col-lg-8">
        <div id="help-topics">
            <?php foreach ($sections as $key => $s): if ($grouped[$key] === []) { continue; } ?>
            <section data-filter-group id="<?= e($s['id']) ?>" class="mb-4" aria-labelledby="<?= e($s['id']) ?>-title">
                <h2 class="h4 mb-3" id="<?= e($s['id']) ?>-title"><i class="bi <?= e($s['icon']) ?> me-2" aria-hidden="true"></i><?= e($s['title']) ?></h2>
                <?php foreach ($grouped[$key] as $topic): ?>
                <details data-filter-item id="<?= e($slug((string) $topic['title'])) ?>" class="card mb-2 help-topic">
                    <summary class="card-header"><h3 class="card-title h6 mb-0"><?= e($topic['title']) ?></h3><?php // Anchors of earlier titles (1.51.1), so old links and bookmarks still land on the topic. ?><?php foreach ((array) ($topic['old_anchors'] ?? []) as $old): ?><span id="<?= e($slug((string) $old)) ?>"></span><?php endforeach; ?></summary>
                    <div class="card-body">
                        <?php // 1.80: runs of "1. ...", "2. ..." paragraphs are shown as a numbered list. ?>
                        <?php foreach ($blocks($topic['paragraphs']) as $block): ?>
                        <?php if (is_array($block)): ?>
                        <ol<?= $block['start'] !== 1 ? ' start="' . e($block['start']) . '"' : '' ?>><?php foreach ($block['items'] as $item): ?><li><?= e($item) ?></li><?php endforeach; ?></ol>
                        <?php else: ?>
                        <p><?= e($block) ?></p>
                        <?php endif; ?>
                        <?php endforeach; ?>
                        <a class="small link-secondary" href="#help-contents"><i class="bi bi-arrow-up me-1" aria-hidden="true"></i><?= e(__('Back to contents')) ?></a>
                    </div>
                </details>
                <?php endforeach; ?>
            </section>
            <?php endforeach; ?>
        </div>

        <?php if ($releases !== []): ?>
        <details class="card mb-3" id="release-history">
            <summary class="card-header h5 mb-0"><?= e(__('Release history')) ?> <span class="text-body-secondary small"><?= e(__('newest first')) ?></span></summary>
            <div class="card-body">
                <?php foreach ($releases as $release): ?>
                <h3 class="h6"><?= e($release['version']) ?> <span class="text-body-secondary small"><?= e($release['date']) ?></span></h3>
                <ul>
                    <?php foreach ($release['items'] as $item): ?>
                    <li><?= e($item) ?></li>
                    <?php endforeach; ?>
                </ul>
                <?php endforeach; ?>
            </div>
        </details>
        <?php endif; ?>
    </div>
</div>
