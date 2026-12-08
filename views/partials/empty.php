<?php
/**
 * An empty state (1.80): one look for "nothing here yet" everywhere: an icon, a short message, and optionally the next
 * step as a link.
 * Expects: $emptyText (string); optional $emptyIcon (Bootstrap icon class, default bi-inbox), $emptyHint (string, a
 * second sentence), $emptyAction (['url' => path, 'label' => text], shown as a button-style link).
 * Security: every value is escaped; the URL goes through url() and is written by the calling view, never taken from input.
 */
$emptyIcon = (isset($emptyIcon) && preg_match('/^bi-[a-z0-9-]+$/', (string) $emptyIcon)) ? $emptyIcon : 'bi-inbox';
?>
<div class="sn-empty" data-testid="empty-state">
    <i class="bi <?= e($emptyIcon) ?>" aria-hidden="true"></i>
    <div>
        <p><?= e($emptyText ?? '') ?></p>
        <?php if (!empty($emptyHint)): ?><p class="small mt-1"><?= e($emptyHint) ?></p><?php endif; ?>
        <?php if (!empty($emptyAction['url']) && !empty($emptyAction['label'])): ?>
        <div class="sn-empty-action"><a class="btn btn-outline-primary btn-sm" href="<?= e(url((string) $emptyAction['url'])) ?>"><?= e($emptyAction['label']) ?></a></div>
        <?php endif; ?>
    </div>
</div>
<?php unset($emptyIcon, $emptyText, $emptyHint, $emptyAction); ?>
