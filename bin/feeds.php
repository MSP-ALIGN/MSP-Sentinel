<?php

declare(strict_types=1);

/**
 * CLI: refresh vulnerability data and re-match every open service.
 *
 *   php bin/feeds.php            refresh now
 *   php bin/feeds.php --if-due   refresh only when due (see Vulns\FeedSchedule): the installer's cron job runs this
 *                                every 5 minutes, so data arrives within minutes of installing and "Refresh now"
 *                                in the web interface starts within 5 minutes. Otherwise it refreshes daily.
 *
 * Only one run at a time (database lock): a run that finds another one going exits at once.
 *
 * Steps: CISA KEV catalog -> NVD product queries that are new or older than
 * 7 days (rate-limited) -> re-match all services -> EPSS scores for matched CVEs.
 * Each step reports its own result, so one feed being down doesn't stop the others.
 *
 * Security assumptions: CLI only. Only public feeds are contacted (configured
 * base URLs). No client system is touched.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require dirname(__DIR__) . '/src/bootstrap.php';

use Sentinel\Core\App;

try {
    App::boot();
    $schedule = new \Sentinel\Vulns\FeedSchedule(App::settings());
    $opts = getopt('', ['if-due']);
    if (isset($opts['if-due']) && !$schedule->due()) {
        exit(0); // not due: nothing to do (this runs every 5 minutes)
    }
    $lock = App::db()->quote('msp_sentinel_feeds_' . substr(hash('sha256', (string) App::db()->query('SELECT DATABASE()')->fetchColumn()), 0, 16));
    if ((int) App::db()->query("SELECT GET_LOCK({$lock}, 0)")->fetchColumn() !== 1) {
        fwrite(STDOUT, "Another feeds run is still going.\n");
        exit(0);
    }
    if (isset($opts['if-due']) && !$schedule->due()) {
        exit(0); // another run finished while this one waited for the lock
    }
    $schedule->started();
    $exit = 1; // until the run gets to its end
    register_shutdown_function(static function () use ($schedule, &$exit): void {
        try {
            $schedule->finished($exit === 0);
        } catch (\Throwable) {
            // the database went away: the next run starts over
        }
    });
    fwrite(STDOUT, '[' . gmdate('Y-m-d H:i:s') . "] Refreshing vulnerability data\n");
    $updater = App::feedUpdater();
    $exit = 0;
    $alerts = App::alerts();
    try {
        fwrite(STDOUT, 'KEV: ' . $updater->refreshKev() . " entries\n");
    } catch (\RuntimeException $ex) {
        fwrite(STDOUT, 'KEV failed: ' . $ex->getMessage() . "\n");
        $alerts->feedFailed('kev', $ex->getMessage());
        $exit = 1;
    }
    $nvd = $updater->refreshNvd((int) App::config()->get('nvd.max_queries_per_run', 500));
    fwrite(STDOUT, "NVD: {$nvd['ok']} queries fetched, {$nvd['failed']} failed\n");
    $exit = $nvd['failed'] > 0 ? 1 : $exit;
    if ($nvd['blocked']) {
        $alerts->feedFailed('nvd', 'NVD asked Sentinel to slow down; the remaining lookups will run later.');
    } elseif ($nvd['down'] ?? false) {
        // 1.85.3: an outage or a refused API key used to show only in the log.
        $alerts->feedFailed('nvd', 'Most or all NVD lookups fail. New CVEs may be missing until it works again. If you set an NVD API key, check that it is still valid.');
    }
    $m = App::vulnMatcher()->matchClient(null, 0);
    fwrite(STDOUT, "Matching: {$m['services']} services, {$m['matches']} matches, {$m['pending']} waiting for data\n");
    $wm = App::vulnMatcher()->matchComponents(new \Sentinel\Web\WebsiteRepository(App::db()), null, 0);
    fwrite(STDOUT, "Website components: {$wm['components']} checked, {$wm['matches']} matches, {$wm['pending']} waiting for data\n");
    $sm = App::vulnMatcher()->matchSoftware(App::inventory(), null, 0);
    fwrite(STDOUT, "Installed software: {$sm['products']} products, {$sm['matches']} matches, {$sm['pending']} waiting for data\n");
    try {
        $eol = App::eolFeed();
        fwrite(STDOUT, 'End-of-life: ' . $eol->refresh() . " firmware release lines\n"); // 1.72
        if ($eol->lastErrors !== []) {
            // Some products failed (the others were refreshed): alert and retry like any failed feed.
            $alerts->feedFailed('eol', implode('; ', $eol->lastErrors));
            $exit = 1;
        }
    } catch (\RuntimeException $ex) {
        fwrite(STDOUT, 'End-of-life failed: ' . $ex->getMessage() . "\n");
        $alerts->feedFailed('eol', $ex->getMessage());
        $exit = 1;
    }
    try {
        // 1.78: distribution security data for signed-in Linux servers (only the releases seen), then the local match.
        $distro = App::distroFeed();
        $d = $distro->refresh();
        fwrite(STDOUT, "Linux distribution data: {$d['releases']} release(s), {$d['updated']} updated, {$d['unchanged']} unchanged\n");
        fwrite(STDOUT, 'Linux servers matched: ' . $distro->matchAll() . "\n");
        App::vulns()->recordFeed('osv', $d['releases'] > 0, $d['errors']);
        if ($d['errors'] !== []) {
            $alerts->feedFailed('osv', implode('; ', $d['errors']));
            $exit = 1;
        }
    } catch (\Throwable $ex) {
        fwrite(STDOUT, 'Linux distribution data failed: ' . $ex->getMessage() . "\n");
        App::vulns()->recordFeed('osv', true, [$ex->getMessage()]); // a first download that never works is seen too
        $alerts->feedFailed('osv', $ex->getMessage());
        $exit = 1;
    }
    try {
        // 1.79: Microsoft's security update data for signed-in Windows servers (only once one was read), then the local match.
        $msrc = App::msrcFeed();
        $w = $msrc->refresh();
        fwrite(STDOUT, "Microsoft security updates: {$w['documents']} document(s), {$w['updated']} updated, {$w['unchanged']} unchanged\n");
        fwrite(STDOUT, 'Windows servers matched: ' . $msrc->matchAll() . "\n");
        App::vulns()->recordFeed('msrc', $msrc->needed(), $w['errors']);
        if ($w['errors'] !== []) {
            $alerts->feedFailed('msrc', implode('; ', $w['errors']));
            $exit = 1;
        }
    } catch (\Throwable $ex) {
        fwrite(STDOUT, 'Microsoft security updates failed: ' . $ex->getMessage() . "\n");
        App::vulns()->recordFeed('msrc', true, [$ex->getMessage()]); // a first download that never works is seen too
        $alerts->feedFailed('msrc', $ex->getMessage());
        $exit = 1;
    }
    try {
        // 1.73: network-card makers (IEEE registry), monthly: one clue for telling Macs and PCs from appliances.
        $oui = App::macVendors()->refreshIfDue();
        fwrite(STDOUT, $oui === null ? "Network-card makers: up to date\n" : 'Network-card makers: ' . $oui . " prefixes\n");
    } catch (\RuntimeException $ex) {
        // Not a failed run (the rest is up to date; this list only matters monthly): retried a day later (MacVendors).
        fwrite(STDOUT, 'Network-card makers failed: ' . $ex->getMessage() . "\n");
        $alerts->feedFailed('oui', $ex->getMessage());
    }
    try {
        fwrite(STDOUT, 'EPSS: ' . $updater->refreshEpss() . " scores\n");
    } catch (\RuntimeException $ex) {
        fwrite(STDOUT, 'EPSS failed: ' . $ex->getMessage() . "\n");
        $alerts->feedFailed('epss', $ex->getMessage());
        $exit = 1;
    }
    // New data can create or resolve findings (and accepted risks can be affected), so refresh them all.
    try {
        // New vulnerability data can create new Fail findings: alert on those (no digest from the feeds job).
        $n = App::findingsEngine()->refreshAll(static function (int $clientId, array $result) use ($alerts): void {
            $alerts->findingsChanged($clientId, $result, false);
        });
        fwrite(STDOUT, 'Findings: refreshed for ' . $n . " client(s)\n");
        (new \Sentinel\Reports\StatsRecorder(App::db()))->recordToday(true); // daily counts for report trends
        if (($first = \Sentinel\Vulns\CveFirstRun::finish(App::db(), App::settings())) !== null) {
            fwrite(STDOUT, "First complete CVE lookup done: {$first['findings']} open finding(s), {$first['exploited']} known exploited\n");
            $alerts->cveFirstRunDone($first);
        }
        $sent = App::outbox()->flush(200);
        fwrite(STDOUT, "Alerts: {$sent['sent']} sent, {$sent['failed']} failed\n");
    } catch (\Throwable $ex) {
        fwrite(STDOUT, 'Findings failed: ' . $ex->getMessage() . "\n");
        $exit = 1;
    }
    exit($exit);
} catch (\Throwable $ex) {
    $exit = 1; // the shutdown function records the run as failed (retried within an hour)
    fwrite(STDERR, 'Feeds failed: ' . $ex->getMessage() . "\n");
    exit(1);
}
