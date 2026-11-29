<?php
/**
 * The one-page prospect report (1.69), in the shared report design (ReportTheme): the MSP's logo and name, an A to F
 * grade, the top issues in plain language, what is already fine, and the contact block with an invitation to a full
 * assessment. Printed or saved as PDF from the browser.
 * Expects: $p (ProspectRepository::find), $b (ReportTheme::brand of the current branding).
 * Every value is escaped: the company and domain were typed by a user, the checks came from DNS, certificate logs and
 * the prospect's website; text in the page margins goes through ReportTheme::cssString(). No scripts; served with the
 * strict report CSP. Status is never shown by color alone (a word in every mark).
 */
use Sentinel\Reports\ReportTheme;

$r = $p['result'];
$checks = $r['checks'] ?? [];
$problems = array_values(array_filter($checks, static fn (array $c): bool => in_array($c['status'], ['fail', 'warn'], true)));
usort($problems, static fn (array $x, array $y): int => $y['points'] <=> $x['points']);
$good = array_values(array_filter($checks, static fn (array $c): bool => $c['status'] === 'ok'));
$notes = array_values(array_filter($checks, static fn (array $c): bool => $c['status'] === 'info' && in_array($c['key'], ['names', 'software_versions', 'server_version'], true)));
$grade = (string) $p['grade'];
$noGrade = $grade === '-';
$verdict = match ($grade) {
    '-' => [__('Too little could be checked to give a grade'), 'attention'],
    'A' => [__('Well protected from the outside'), 'good'],
    'B' => [__('Mostly well protected, a few gaps'), 'good'],
    'C' => [__('Several gaps worth closing'), 'attention'],
    'D' => [__('Clear gaps an attacker could use'), 'attention'],
    default => [__('Serious gaps an attacker could use'), 'risk'],
};
$company = (string) $p['company'];
$date = substr((string) $p['created_at'], 0, 10);
$title = __('External security snapshot');
$footLine = $b['name'] . ' · ' . $company . ' · ' . $title;
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= e($title . ' – ' . $company . ' – ' . $date) ?></title>
<style>
<?= ReportTheme::css($b, $footLine, $b['name']) ?>
.grade { display: flex; align-items: center; justify-content: center; width: 30mm; height: 30mm; border-radius: 10px; font-size: 40pt; font-weight: 800; color: #fff; background: var(--fail); margin: 0 auto; }
.grade.g-good { background: var(--ok); } .grade.g-attention { background: var(--warn); }
.grade-cap { text-align: center; font-size: 8pt; letter-spacing: .08em; color: var(--muted); margin-top: 4px; }
.cta { margin-top: 16px; padding: 12px 16px; border-radius: 10px; background: var(--soft); border-left: 4px solid var(--accent); break-inside: avoid; }
.cta h2 { margin: 0 0 4px; font-size: 12pt; }
.goodlist { margin: 4px 0 0; padding-left: 18px; }
.fine { font-size: 8pt; color: var(--muted); margin-top: 10px; }
</style>
</head>
<body>
<main class="sheet">
<?= ReportTheme::docHead($b, $title, $company . ' · ' . $p['domain'] . ' · ' . $date) ?>
<h1><?= e($title) ?></h1>
<p class="muted"><?= e(__('Prepared for {c} ({d}) by {m} on {date}.', ['c' => $company, 'd' => $p['domain'], 'm' => $b['name'], 'date' => $date])) ?></p>

<div class="glance">
    <div>
        <div class="grade g-<?= e($verdict[1]) ?>" role="img" aria-label="<?= e($noGrade ? __('No grade') : __('Grade {g}', ['g' => $grade])) ?>"><?= e($noGrade ? '?' : $grade) ?></div>
        <div class="grade-cap"><?= e(mb_strtoupper($noGrade ? __('No grade') : __('Grade {g} · score {s} of 100', ['g' => $grade, 's' => (int) $p['score']]))) ?></div>
    </div>
    <div>
        <p class="verdict verdict-<?= e($verdict[1]) ?>"><?= e($verdict[0]) ?></p>
        <p><?= e($noGrade ? __('We looked for what anyone on the internet can see about {d}, but found neither email nor a website to check.', ['d' => $p['domain']])
            : __('We looked at what anyone on the internet can see about {d}: its email security records, its website and its public footprint. We found {n} issue(s) worth fixing.', ['d' => $p['domain'], 'n' => count($problems)])) ?></p>
    </div>
</div>

<?php if ($problems !== []): ?>
<h2><?= e(__('What we found')) ?></h2>
<?php foreach (array_slice($problems, 0, 5) as $i => $c): ?>
<div class="risk <?= e($c['status']) ?>">
    <h3><span class="rank"><?= $i + 1 ?></span><?= e($c['title']) ?> <span class="sev sev-<?= e($c['status']) ?>"><?= e($c['status'] === 'fail' ? __('PROBLEM') : __('WORTH FIXING')) ?></span></h3>
    <p><?= e($c['detail']) ?></p>
</div>
<?php endforeach; ?>
<?php if (count($problems) > 5): ?><p class="muted"><?= e(__('And {n} more.', ['n' => count($problems) - 5])) ?></p><?php endif; ?>
<?php endif; ?>

<?php if ($good !== []): ?>
<h2><?= e(__('Already in good shape')) ?></h2>
<ul class="goodlist">
<?php foreach ($good as $c): ?><li><?= e($c['title']) ?></li><?php endforeach; ?>
</ul>
<?php endif; ?>
<?php foreach ($notes as $c): ?><p class="muted"><?= e($c['title']) ?>. <?= e($c['detail']) ?></p><?php endforeach; ?>

<div class="cta">
    <h2><?= e(__('Book a full assessment')) ?></h2>
    <p><?= e(__('This snapshot only covers what is public. A full assessment, with your permission, also checks your network, devices, accounts and backups, and gives you a prioritized plan to fix what matters most.')) ?></p>
    <?= ReportTheme::contact($b) ?>
</div>
<p class="fine"><?= e(__('Public checks only, at one point in time: DNS records, public certificate logs and one visit to the website\'s home page. No systems were scanned or tested. This is not a full assessment.')) ?></p>
</main>
<?= ReportTheme::footer($b, $footLine, $date) ?>
</body>
</html>
