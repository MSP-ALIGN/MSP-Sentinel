<?php
/**
 * Flash messages and a single error message.
 * Expects: $flashes (list of type/message), optional $error (string). All values escaped.
 * 1.80: each type has its own icon (color is never the only signal), and flash messages can be closed (Bootstrap's
 * data-bs-dismiss, no inline script; without JavaScript the close button does nothing and the message just stays).
 */
$icons = ['success' => 'bi-check-circle-fill', 'info' => 'bi-info-circle-fill', 'warning' => 'bi-exclamation-triangle-fill', 'danger' => 'bi-x-octagon-fill'];
foreach (($flashes ?? []) as $flash):
    $type = isset($icons[$flash['type'] ?? '']) ? $flash['type'] : 'info';
?>
<div class="alert alert-<?= e($type) ?> alert-dismissible" role="alert"><i class="bi <?= e($icons[$type]) ?>" aria-hidden="true"></i><?= e($flash['message'] ?? '') ?><button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="<?= e(__('Close')) ?>"></button></div>
<?php endforeach; ?>
<?php if (!empty($error)): ?>
<div class="alert alert-danger" role="alert"><i class="bi bi-exclamation-triangle-fill" aria-hidden="true"></i><?= e($error) ?></div>
<?php endif; ?>
