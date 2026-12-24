<?php
/**
 * A finding's history, newest first as given.
 * Used by findings/show.php (the full page) and findings/panel.php (the side panel, 1.86; $panel true): the same data and
 * the same forms. Finding text comes from scans and outside systems: always escaped.
 */
use Sentinel\Core\Csrf;
?>
            <ul class="list-group list-group-flush small">
                <?php foreach ($events as $ev): ?>
                <li class="list-group-item">
                    <strong><?= e($eventLabels[$ev['event']] ?? $ev['event']) ?></strong>
                    <span class="text-body-secondary"><?= e(when($ev['created_at'])) ?><?= $ev['username'] !== null ? ' · ' . e($ev['username']) : ' · ' . e(__('automatic')) ?></span>
                    <?php if ($ev['note'] !== null && $ev['note'] !== ''): ?><div class="text-pre-line"><?= e($ev['note']) ?></div><?php endif; ?>
                </li>
                <?php endforeach; ?>
            </ul>
