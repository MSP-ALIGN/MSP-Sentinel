<?php
/**
 * Prospect scans (1.69): the form and the recent scans.
 * Expects: $scans (ProspectRepository::recent), $errors (field => message), $values (company, domain as typed).
 * Every value is escaped (company names and domains were typed by users). No inline styles or scripts.
 */
use Sentinel\Core\Csrf;

$gradeClass = static fn (string $g): string => ['A' => 'text-bg-success', 'B' => 'text-bg-success', 'C' => 'text-bg-warning', 'D' => 'text-bg-warning', '-' => 'text-bg-secondary'][$g] ?? 'text-bg-danger';
?>
<div class="row g-4">
    <div class="col-lg-5">
        <div class="card">
            <div class="card-header"><h2 class="h6 mb-0"><i class="bi bi-binoculars me-1" aria-hidden="true"></i><?= e(__('Scan a prospect')) ?></h2></div>
            <div class="card-body">
                <p class="small text-body-secondary"><?= e(__('A quick, safe look at a company that is not a client yet, for a one-page report you can send them. It reads public DNS records and certificate logs, and visits the website\'s home page once, as a browser would. No port scans, no probing, nothing that needs their permission.')) ?></p>
                <form method="post" action="<?= e(url('/prospects')) ?>" novalidate>
                    <?= Csrf::field() ?>
                    <div class="mb-3">
                        <label class="form-label" for="prospect-company"><?= e(__('Company name')) ?></label>
                        <input class="form-control<?= isset($errors['company']) ? ' is-invalid' : '' ?>" id="prospect-company" name="company" value="<?= e($values['company']) ?>" maxlength="150" required<?= isset($errors['company']) ? ' aria-describedby="prospect-company-error"' : '' ?>>
                        <?php if (isset($errors['company'])): ?><div class="invalid-feedback" id="prospect-company-error"><?= e($errors['company']) ?></div><?php endif; ?>
                    </div>
                    <div class="mb-3">
                        <label class="form-label" for="prospect-domain"><?= e(__('Their domain')) ?></label>
                        <input class="form-control<?= isset($errors['domain']) ? ' is-invalid' : '' ?>" id="prospect-domain" name="domain" value="<?= e($values['domain']) ?>" maxlength="260" placeholder="prospect-company.com" autocomplete="off" required<?= isset($errors['domain']) ? ' aria-describedby="prospect-domain-error"' : '' ?>>
                        <?php if (isset($errors['domain'])): ?><div class="invalid-feedback" id="prospect-domain-error"><?= e($errors['domain']) ?></div><?php endif; ?>
                    </div>
                    <button type="submit" class="btn btn-primary"><i class="bi bi-search me-1" aria-hidden="true"></i><?= e(__('Scan now')) ?></button>
                    <div class="form-text"><?= e(__('Takes up to a minute. Scans are kept for 90 days, then deleted.')) ?></div>
                </form>
            </div>
        </div>
    </div>
    <div class="col-lg-7">
        <div class="card">
            <div class="card-header"><h2 class="h6 mb-0"><?= e(__('Recent prospect scans')) ?></h2></div>
            <?php if ($scans === []): ?>
            <div class="card-body text-body-secondary"><?= e(__('No prospect scans yet.')) ?></div>
            <?php else: ?>
            <div class="table-responsive">
                <table class="table table-hover align-middle mb-0">
                    <thead><tr><th scope="col"><?= e(__('Company')) ?></th><th scope="col"><?= e(__('Domain')) ?></th><th scope="col"><?= e(__('Grade')) ?></th><th scope="col" class="d-none d-md-table-cell"><?= e(__('Scanned')) ?></th><?php if (can('clients.manage')): ?><th scope="col"><span class="visually-hidden"><?= e(__('Actions')) ?></span></th><?php endif; ?></tr></thead>
                    <tbody>
                    <?php foreach ($scans as $s): ?>
                        <tr>
                            <td><a href="<?= e(url('/prospects/' . (int) $s['id'])) ?>"><?= e($s['company']) ?></a></td>
                            <td><?= e($s['domain']) ?></td>
                            <td><span class="badge <?= e($gradeClass((string) $s['grade'])) ?>"><?= e($s['grade'] === '-' ? __('No grade') : __('Grade {g}', ['g' => $s['grade']])) ?></span></td>
                            <td class="small d-none d-md-table-cell"><?= e(when((string) $s['created_at'])) ?><?php if ($s['username'] !== null): ?><div class="text-body-secondary"><?= e($s['username']) ?></div><?php endif; ?></td>
                            <?php // 1.80: turning a prospect into a client is one click from the list too (same link as the prospect's page). ?>
                            <?php if (can('clients.manage')): ?><td class="text-end"><a class="btn btn-sm btn-outline-secondary" href="<?= e(url('/clients/new?prospect=' . (int) $s['id'])) ?>"><i class="bi bi-building-add me-1" aria-hidden="true"></i><?= e(__('Make a client')) ?></a></td><?php endif; ?>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <?php endif; ?>
        </div>
    </div>
</div>
