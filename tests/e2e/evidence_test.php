<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.85.2: missing evidence is never a fix. Hosts that answer nothing, a scanner that is offline, NVD
 * and CISA answers without data, website components waiting for data, lookups that kept failing, backups on a full disk
 * or larger than 4 GB, and agent uploads refused for their size. Fake nmap and mock servers on 127.0.0.1 only;
 * documentation addresses, made-up names and CVE numbers.
 */

use Sentinel\Core\App;
use Sentinel\Scanning\NmapXmlParser;
use Sentinel\System\Backup;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;
use Sentinel\Vulns\FeedHttp;
use Sentinel\Vulns\FeedParser;
use Sentinel\Vulns\FeedUpdater;

/** A client with one host (203.0.113.231, not in the nmap fixture) with Remote Desktop open, and its finding. */
$host = static function (TestContext $ctx): array {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Evidence Example'")->fetchColumn();
    if ($cid === 0) {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $res = $admin->submit('/clients/new', '/clients', ['name' => 'Evidence Example', 'itflow_client_id' => '', 'timezone' => 'UTC', 'scan_window_start' => '00:00', 'scan_window_end' => '23:59',
            'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
        $cid = (int) basename((string) $res->location());
        $admin->submit('/clients/' . $cid . '/authorisations/new', '/clients/' . $cid . '/authorisations', ['approved_by_name' => 'Sam Example', 'approved_by_role' => 'Owner',
            'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400), 'valid_until' => gmdate('Y-m-d', time() + 86400 * 200), 'document_ref' => '', 'notes' => '',
            'scope' => '203.0.113.231', 'confirm' => '1']);
        $ctx->db->exec("INSERT INTO assets (client_id, ip, first_seen, last_seen) VALUES ({$cid}, '203.0.113.231', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
    }
    $aid = (int) $ctx->db->query("SELECT id FROM assets WHERE client_id = {$cid}")->fetchColumn();
    $ctx->db->exec("INSERT INTO services (asset_id, port, protocol, is_open, service_name, first_seen, last_seen) VALUES ({$aid}, 3389, 'tcp', 1, 'ms-wbt-server', UTC_TIMESTAMP(), UTC_TIMESTAMP())
                    ON DUPLICATE KEY UPDATE is_open = 1, closed_at = NULL");
    App::findingsEngine()->refreshClient($cid);
    return [$cid, $aid];
};
$status = static fn (TestContext $ctx, int $cid): string => (string) $ctx->db->query("SELECT status FROM findings WHERE client_id = {$cid} AND finding_key = 'port:203.0.113.231:3389'")->fetchColumn();
$silent = static function (TestContext $ctx, bool $on): void {
    $file = dirname($ctx->nmapLog) . '/nmap-silent.json';
    $on ? file_put_contents($file, json_encode(['203.0.113.231'])) : @unlink($file);
};
/** Queue a scan and run it, optionally with a config; returns the scan log's text for the host and the job summary. */
$scan = static function (TestContext $ctx, int $cid, array $env = []): array {
    $ctx->login('admin', 'Admin-Pass-0001!')->submit('/clients/' . $cid, '/clients/' . $cid . '/scan', []);
    $job = (int) $ctx->db->query("SELECT MAX(id) FROM scan_jobs WHERE client_id = {$cid}")->fetchColumn();
    [$code, $out] = $ctx->cli('bin/worker.php', ['--no-schedule', '--job=' . $job], $env);
    Assert::same(0, $code, $out);
    return [(string) $ctx->db->query("SELECT detail FROM scan_log WHERE job_id = {$job} AND result = 'scanned'")->fetchColumn(), (string) $ctx->db->query("SELECT summary FROM scan_jobs WHERE id = {$job}")->fetchColumn()];
};

return [
    'nmap output: a host where every port is filtered is silent; one answer of any kind is not' => function (TestContext $ctx): void {
        $xml = static fn (string $ports): array => NmapXmlParser::parse('<?xml version="1.0"?><nmaprun><host><status state="up" reason="user-set"/><address addr="203.0.113.231" addrtype="ipv4"/><ports>'
            . $ports . '</ports></host><runstats><finished exit="success"/></runstats></nmaprun>', '203.0.113.231');
        $filtered = '<extraports state="filtered" count="98"><extrareasons reason="no-response" count="98"/></extraports>';
        $port = static fn (string $state, string $reason): string => '<port protocol="tcp" portid="3389"><state state="' . $state . '" reason="' . $reason . '"/></port>';
        Assert::same([true, true], [$xml($filtered)['silent'], $xml($filtered)['complete']], 'dropped everywhere');
        Assert::true($xml($port('filtered', 'net-unreach'))['silent'], 'no route (Sentinel offline), one port asked');
        Assert::true($xml($filtered . $port('filtered', 'host-unreach'))['silent'], 'both forms');
        Assert::same([true, false], [$xml($port('filtered', 'net-unreach'))['no_route'], $xml($filtered)['no_route']], 'no route on this side');
        // Which ports gave no answer, as nmap 7.94 counts them, and as older versions do (not saying which).
        $counted = $xml('<extraports state="filtered" count="4"><extrareasons reason="no-response" count="3" proto="tcp" ports="21-22,3389"/><extrareasons reason="host-unreach" count="1" proto="tcp" ports="25"/></extraports>'
            . '<extraports state="closed" count="1"><extrareasons reason="conn-refused" count="1" proto="tcp" ports="80"/></extraports>');
        Assert::same(['no-response', 'host-unreach', '', ''], array_map(static fn (int $p): string => NmapXmlParser::unanswered($counted, $p), [22, 25, 80, 443]));
        Assert::same('no-response', NmapXmlParser::unanswered($xml($filtered . $port('open', 'syn-ack')), 443));
        Assert::same('', NmapXmlParser::unanswered($xml($filtered . $port('open', 'syn-ack')), 3389), 'an open port answered');
        Assert::true(!$xml($filtered . $port('closed', 'conn-refused'))['silent'], 'a refusal is an answer');
        Assert::true(!$xml($filtered . '<extraports state="closed" count="3"/>')['silent'], 'also when only counted');
        Assert::true(!$xml($filtered . $port('open', 'syn-ack'))['silent'], 'an open port');
    },
    'a host that answers nothing keeps its findings until a second scan agrees; never while Sentinel is offline' => function (TestContext $ctx) use ($host, $status, $silent, $scan): void {
        [$cid, $aid] = $host($ctx);
        Assert::same('open', $status($ctx, $cid));
        $silent($ctx, true);
        try {
            // Offline: the feeds Sentinel asks to tell are not reachable either.
            $offline = dirname($ctx->configPath) . '/config-offline.php';
            file_put_contents($offline, "<?php\n\$c = require " . var_export($ctx->configPath, true) . ";\n\$c['nvd']['base_url'] = \$c['kev']['url'] = 'http://127.0.0.1:1';\nreturn \$c;\n");
            foreach ([1, 2] as $n) {
                $ctx->db->exec("UPDATE services SET silent_since = IF({$n} = 2, UTC_TIMESTAMP() - INTERVAL 7 DAY, NULL) WHERE asset_id = {$aid}");
                [$detail, $summary] = $scan($ctx, $cid, ['SENTINEL_CONFIG' => $offline]);
                Assert::contains('seems to be offline', $detail);
                Assert::same('open', $status($ctx, $cid), 'offline: never closed, whatever was seen before');
            }
            Assert::contains('did not answer this time', $summary);

            // Online: a first silent scan only remembers; the same again a week later closes the port.
            $ctx->db->exec("UPDATE services SET silent_since = NULL WHERE asset_id = {$aid}");
            [$detail] = $scan($ctx, $cid);
            Assert::contains('until a later scan finds the same', $detail);
            Assert::same('open', $status($ctx, $cid), 'one silent scan (a firewall blocking Sentinel?) closes nothing');
            $scan($ctx, $cid);
            Assert::same('open', $status($ctx, $cid), 'another one right after proves no more');
            // A refusal is an answer: closed at once, as before.
            $silent($ctx, false);
            $scan($ctx, $cid);
            Assert::same('resolved', $status($ctx, $cid), 'a refused port closes at once');
            // Seen open again, the mark is gone: an old silence never counts as the first of two.
            App::scans()->recordHost($cid, null, '203.0.113.231', [], [3389], [['port' => 3389, 'service' => 'ms-wbt-server', 'product' => '', 'version' => '', 'extra' => '', 'cpe' => '']], false, 0);
            Assert::same(null, $ctx->db->query("SELECT silent_since FROM services WHERE asset_id = {$aid} AND port = 3389")->fetchColumn(), 'cleared, also by an incomplete scan');
            // One port stops answering while the rest of the host refuses (blocked, or the connection lost, partway through).
            $file = dirname($ctx->nmapLog) . '/nmap-silent.json';
            App::findingsEngine()->refreshClient($cid);
            file_put_contents($file, json_encode(['203.0.113.231:3389']));
            [$detail] = $scan($ctx, $cid);
            Assert::contains('3389', $detail);
            Assert::same('open', $status($ctx, $cid), 'that port alone is held too');
            // "Network unreachable" from a router at the far side (an address given up) follows the same rule, not "offline".
            file_put_contents($file, json_encode(['203.0.113.231:3389:net-unreach']));
            $scan($ctx, $cid);
            Assert::same('open', $status($ctx, $cid));
            $ctx->db->exec("UPDATE services SET silent_since = UTC_TIMESTAMP() - INTERVAL 7 DAY WHERE asset_id = {$aid}");
            [$detail] = $scan($ctx, $cid, ['SENTINEL_CONFIG' => $offline]);
            Assert::contains('offline', $detail);
            Assert::same('open', $status($ctx, $cid), 'offline: never closed');
            $scan($ctx, $cid);
            Assert::same('resolved', $status($ctx, $cid), 'the second time: closed');
            $host($ctx);
            Assert::same('open', $status($ctx, $cid));
            $silent($ctx, true);
            $scan($ctx, $cid);
            $ctx->db->exec("UPDATE services SET silent_since = silent_since - INTERVAL 7 DAY WHERE asset_id = {$aid}");
            $scan($ctx, $cid);
            Assert::same('resolved', $status($ctx, $cid), 'silent twice, days apart: closed (a firewall that drops everything is a fix)');

            // "Verify fix" after the client closed it at the firewall: believed at once when Sentinel is online.
            $host($ctx);
            $ctx->db->exec("UPDATE services SET silent_since = NULL WHERE asset_id = {$aid}");
            $fid = (int) $ctx->db->query("SELECT id FROM findings WHERE client_id = {$cid} AND finding_key = 'port:203.0.113.231:3389'")->fetchColumn();
            $verify = static function (array $env) use ($ctx, $fid, $cid): void {
                $ctx->db->exec("UPDATE findings SET verify_requested_at = NULL, verify_job_id = NULL WHERE id = {$fid}");
                $ctx->login('admin', 'Admin-Pass-0001!')->submit('/findings/' . $fid, '/findings/' . $fid . '/verify', []);
                $job = (int) $ctx->db->query("SELECT MAX(id) FROM scan_jobs WHERE client_id = {$cid} AND job_type = 'verify'")->fetchColumn();
                $ctx->cli('bin/worker.php', ['--no-schedule', '--job=' . $job], $env);
            };
            $verify(['SENTINEL_CONFIG' => $offline]);
            Assert::same(['open', 'not_verified'], array_values($ctx->db->query("SELECT status, verify_result FROM findings WHERE id = {$fid}")->fetch(PDO::FETCH_ASSOC)), 'offline: not verified');
            $verify([]);
            Assert::same(['resolved', 'fixed'], array_values($ctx->db->query("SELECT status, verify_result FROM findings WHERE id = {$fid}")->fetch(PDO::FETCH_ASSOC)), 'online: fixed');
        } finally {
            $silent($ctx, false);
            $ctx->db->exec("UPDATE clients SET scanning_paused = 1 WHERE id = {$cid}");
        }
    },
    'NVD or CISA answers without data keep what is known' => function (TestContext $ctx): void {
        foreach ([[], ['message' => 'x'], ['totalResults' => 0], ['totalResults' => '3', 'vulnerabilities' => []], ['totalResults' => 1, 'vulnerabilities' => 'x']] as $page) {
            try {
                FeedParser::nvdPage($page);
                Assert::true(false, 'should refuse ' . json_encode($page));
            } catch (\RuntimeException $ex) {
                Assert::contains('keeping the previous', $ex->getMessage());
            }
        }
        Assert::same(['total' => 0, 'cves' => []], FeedParser::nvdPage(['totalResults' => 0, 'vulnerabilities' => []]), 'a real "no CVEs"');
        $repo = App::vulns();
        $updater = new FeedUpdater($repo, new FeedHttp(10), $ctx->feedsUrl, null, $ctx->feedsUrl . '/kev.json', $ctx->feedsUrl, 0.0);
        foreach (['brokenanswer', 'shortanswer'] as $product) {
            $q = 'cpe:2.3:a:example:' . $product . ':1.0';
            $repo->ensureQuery($q);
            $repo->storeQueryResult($q, [['cve_id' => 'CVE-2097-0100', 'summary' => 'Made up.', 'cvss_score' => 9.8, 'cvss_severity' => 'CRITICAL', 'cvss_version' => '3.1', 'published' => null, 'last_modified' => null, 'range' => 'in']]);
            Assert::same(false, $updater->fetchQuery($q), $product . ' is a failure');
            Assert::same(['CVE-2097-0100'], $repo->cvesForQuery($q), $product . ': the stored CVEs stay');
        }
        // The KEV catalog: four entries where there were over a hundred is a broken download.
        $kept = $ctx->db->query('SELECT * FROM kev_catalog')->fetchAll(PDO::FETCH_ASSOC);
        for ($i = 0; $i < 120; $i++) {
            $ctx->db->exec(sprintf("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added) VALUES ('CVE-2097-9%03d', 'Example', 'Example', 'Test entry', '2026-01-01')", $i));
        }
        try {
            $updater->refreshKev();
            Assert::true(false, 'should refuse');
        } catch (\RuntimeException $ex) {
            Assert::contains('keeping the previous copy', $ex->getMessage());
        }
        Assert::same(120, (int) $ctx->db->query("SELECT COUNT(*) FROM kev_catalog WHERE cve_id LIKE 'CVE-2097-9%'")->fetchColumn(), 'kept');
        $ctx->db->exec("DELETE FROM kev_catalog WHERE cve_id LIKE 'CVE-2097-9%'");
        Assert::same(count($kept), (int) $ctx->db->query('SELECT COUNT(*) FROM kev_catalog')->fetchColumn());

        // A lookup that failed five times is tried daily, not never; those given up on earlier come back at once.
        $q = 'cpe:2.3:a:example:givenup:1.0';
        $repo->ensureQuery($q);
        for ($i = 0; $i < 6; $i++) {
            $repo->markQueryError($q, 'HTTP 503');
        }
        $due = static fn (): bool => in_array($q, $repo->dueQueries(5000), true);
        Assert::true(!$due(), 'just failed again: not hammered');
        $ctx->db->exec("UPDATE cpe_queries SET failed_at = UTC_TIMESTAMP() - INTERVAL 21 HOUR WHERE query = '{$q}'");
        Assert::true($due(), 'a day later: tried again');
        $ctx->db->exec("UPDATE cpe_queries SET failed_at = NULL WHERE query = '{$q}'");
        Assert::true($due(), 'given up on before 1.85.2: tried again');
        $ctx->db->exec("DELETE FROM cpe_queries WHERE query LIKE 'cpe:2.3:a:example:%answer:1.0' OR query = '{$q}'");
    },
    'a website CVE waits for data when the site moves to a new version' => function (TestContext $ctx): void {
        $db = $ctx->db;
        $db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES ('Evidence Web Example', 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $db->lastInsertId();
        $db->exec("INSERT INTO assets (client_id, ip, first_seen, last_seen) VALUES ({$cid}, '203.0.113.232', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $aid = (int) $db->lastInsertId();
        $db->exec("INSERT INTO services (asset_id, port, protocol, is_open, service_name, first_seen, last_seen) VALUES ({$aid}, 443, 'tcp', 1, 'https', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $db->exec("INSERT INTO web_pages (asset_id, port, scheme, status_code, first_seen, last_checked) VALUES ({$aid}, 443, 'https', 200, UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $page = (int) $db->lastInsertId();
        $db->exec("INSERT INTO web_components (web_page_id, kind, name, version, cpe, first_seen, last_seen) VALUES ({$page}, 'cms', 'Examplepress', '1.0', 'cpe:/a:example:press:1.0', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cve = [['cve_id' => 'CVE-2097-0200', 'summary' => 'Made up.', 'cvss_score' => 9.8, 'cvss_severity' => 'CRITICAL', 'cvss_version' => '3.1', 'published' => null, 'last_modified' => null, 'range' => 'in']];
        App::vulns()->ensureQuery('cpe:2.3:a:example:press:1.0');
        App::vulns()->storeQueryResult('cpe:2.3:a:example:press:1.0', $cve);
        $refresh = static function () use ($cid, $db): string {
            App::vulnMatcher()->matchComponents(new \Sentinel\Web\WebsiteRepository($db), $cid, 0);
            App::findingsEngine()->refreshClient($cid);
            return (string) $db->query("SELECT status FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'webvuln:%'")->fetchColumn();
        };
        Assert::same('open', $refresh());
        $db->exec("UPDATE web_components SET version = '1.1', cpe = 'cpe:/a:example:press:1.1' WHERE web_page_id = {$page}");
        Assert::same('open', $refresh(), 'NVD not asked about 1.1 yet: not "fixed"');
        App::vulns()->storeQueryResult('cpe:2.3:a:example:press:1.1', []);
        Assert::same('resolved', $refresh(), 'NVD answered: 1.1 is not affected');
        // A version NVD never knows doesn't hold findings forever, nor does a closed port.
        $prefix = 'webvuln:203.0.113.232:443:Examplepress:';
        $db->exec("UPDATE web_components SET cpe = 'cpe:/a:example:press:1.2' WHERE web_page_id = {$page}");
        App::vulns()->ensureQuery('cpe:2.3:a:example:press:1.2');
        Assert::same([$prefix], App::vulns()->componentsAwaitingData($cid));
        $db->exec("UPDATE services SET is_open = 0 WHERE asset_id = {$aid}");
        Assert::same([], App::vulns()->componentsAwaitingData($cid), 'the port is closed');
        $db->exec("UPDATE services SET is_open = 1 WHERE asset_id = {$aid}");
        $db->exec("UPDATE cpe_queries SET status = 'error', fail_count = 150 WHERE query = 'cpe:2.3:a:example:press:1.2'");
        Assert::same([$prefix], App::vulns()->componentsAwaitingData($cid), 'many failures in one outage: still waiting');
        $db->exec("UPDATE cpe_queries SET created_at = UTC_TIMESTAMP() - INTERVAL 15 DAY WHERE query = 'cpe:2.3:a:example:press:1.2'");
        Assert::same([], App::vulns()->componentsAwaitingData($cid), 'no answer for two weeks: NVD does not know this version');
        $db->exec("DELETE FROM cpe_queries WHERE query LIKE 'cpe:2.3:a:example:press:%'");
        $db->exec("DELETE FROM cpe_query_cves WHERE query LIKE 'cpe:2.3:a:example:press:%'");
    },
    'backups: a full disk is an error and never replaces good ones; files over 4 GB survive' => function (TestContext $ctx): void {
        $dir = dirname($ctx->configPath) . '/evidence-backups';
        @mkdir($dir, 0700);
        $in = $dir . '/in';
        file_put_contents($in, random_bytes(200000));
        // Through a link: decryptFile() removes a half-written output, which must never be the system's own /dev/full.
        foreach (['encryptFile', 'decryptFile'] as $method) {
            @unlink($dir . '/full');
            symlink('/dev/full', $dir . '/full');
            if ($method === 'decryptFile') {
                Backup::encryptFile($in, $in . '.enc', 'correct horse battery');
            }
            try {
                Backup::$method($method === 'encryptFile' ? $in : $in . '.enc', $dir . '/full', 'correct horse battery');
                Assert::true(false, $method . ' should notice the full disk');
            } catch (\RuntimeException $ex) {
                Assert::contains('disk full', $ex->getMessage());
            }
        }
        Assert::same('char', filetype('/dev/full'), 'untouched');
        // A backup that can't be packed leaves nothing that looks like one, and the older ones are not pruned.
        $good = $dir . '/msp-sentinel-backup-20260101-000000-aaaaaa.tar.gz';
        file_put_contents($good, 'an older backup');
        $bin = $dir . '/bin';
        @mkdir($bin);
        file_put_contents($bin . '/tar', "#!/bin/sh\necho 'tar: write error: No space left on device' >&2\nexit 2\n");
        chmod($bin . '/tar', 0700);
        [$code, $out] = $ctx->cli('bin/backup.php', ['--dir=' . $dir, '--keep=1'], ['PATH' => $bin . ':' . getenv('PATH')]);
        Assert::same(1, $code, 'reported as failed');
        Assert::contains('No space left on device', $out);
        Assert::same([$good], glob($dir . '/msp-sentinel-backup-*'), 'the older backup is still the only one');
        Assert::same([], glob($dir . '/.msp-sentinel-backup-*'), 'nothing left behind');
        // A leftover of a killed run is removed by the next one, after a day.
        @mkdir($dir . '/.msp-sentinel-backup-old');
        touch($dir . '/.msp-sentinel-backup-old', time() - 90000);
        [$code, $out] = $ctx->cli('bin/backup.php', ['--dir=' . $dir, '--keep=5']);
        Assert::same(0, $code, $out);
        Assert::true(!is_dir($dir . '/.msp-sentinel-backup-old'), 'cleaned up');
        $made = array_values(array_diff(glob($dir . '/msp-sentinel-backup-*') ?: [], [$good]));
        Assert::same('0600', substr(sprintf('%o', fileperms($made[0])), -4), 'private');

        // Over 4 GB (a sparse file: a few KB on disk), packed and unpacked with the commands Backup uses. Only a plain file
        // or folder is ever unpacked: a link in a prepared archive is refused.
        $b = new Backup(App::config(), $ctx->root, App::version());
        $call = static fn (string $m, mixed ...$a): mixed => (new ReflectionMethod($b, $m))->invoke($b, ...$a);
        $work = $dir . '/big';
        @mkdir($work);
        $fh = fopen($work . '/database.sql', 'wb');
        ftruncate($fh, 4294967296 + 1000);
        fclose($fh);
        $call('run', [$call('findBinary', ['tar'], 'tar'), '--create', '--sparse', '--gzip', '--file=' . $dir . '/big.tar.gz', '--directory=' . $work, 'database.sql'], null, 'x');
        Assert::contains(' 4294968296 ', $call('output', ['tar', '--list', '--verbose', '--gzip', '--file=' . $dir . '/big.tar.gz'], 'x'), 'its whole size is recorded');
        unlink($work . '/database.sql');
        symlink('/etc/passwd', $work . '/database.sql');
        $call('run', ['tar', '--create', '--gzip', '--file=' . $dir . '/link.tar.gz', '--directory=' . $work, 'database.sql'], null, 'x');
        try {
            $b->open($dir . '/link.tar.gz', null);
            Assert::true(false, 'a link must be refused');
        } catch (\RuntimeException $ex) {
            Assert::contains('unsafe path', $ex->getMessage());
        }
        // Backups made before 1.85.2 (packed by PHP itself) still open.
        $old = $dir . '/oldfiles';
        @mkdir($old . '/storage/reports', 0700, true);
        file_put_contents($old . '/database.sql', "SELECT 1;\n");
        file_put_contents($old . '/storage/reports/a report.txt', 'x');
        file_put_contents($old . '/storage/reports/v1..2.txt', 'x');
        $sha = ['database.sql' => hash_file('sha256', $old . '/database.sql'), 'storage/reports/a report.txt' => hash('sha256', 'x'), 'storage/reports/v1..2.txt' => hash('sha256', 'x')];
        file_put_contents($old . '/manifest.json', json_encode(['product' => 'msp-sentinel', 'version' => '1.85.0', 'files' => $sha]));
        $phar = new PharData($dir . '/old.tar');
        $phar->buildFromDirectory($old);
        $phar->compress(Phar::GZ);
        [$opened, $manifest] = $b->open($dir . '/old.tar.gz', null);
        Assert::same('1.85.0', $manifest['version']);
        $b->discard($opened);
        $call('removeTree', $dir);
    },
    'pen-test findings: one retest without any answer closes nothing; a second one, a day later, does' => function (TestContext $ctx): void {
        $db = $ctx->db;
        $db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES ('Evidence Pentest Example', 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $db->lastInsertId();
        $cols = $db->query("SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'engagements' AND IS_NULLABLE = 'NO' AND COLUMN_DEFAULT IS NULL AND EXTRA = ''")->fetchAll();
        $admin = (int) $db->query("SELECT id FROM users WHERE username = 'admin'")->fetchColumn();
        $add = static function (int $daysAgo, array $ports, array $checks, bool $complete) use ($db, $cid, $cols, $admin): void {
            $v = [];
            foreach ($cols as $c) {
                $v[$c['COLUMN_NAME']] = match (true) {
                    $c['COLUMN_NAME'] === 'client_id' => $cid, $c['COLUMN_NAME'] === 'tests' => 'tcp_full,default_creds', $c['COLUMN_NAME'] === 'created_by' => $admin,
                    str_contains($c['DATA_TYPE'], 'date') => gmdate('Y-m-d H:i:s', time() - $daysAgo * 86400), $c['DATA_TYPE'] === 'enum' => explode("'", $c['COLUMN_TYPE'])[1],
                    str_contains($c['DATA_TYPE'], 'int') => 1, default => 'x' };
            }
            $v['approved_at'] = gmdate('Y-m-d H:i:s', time() - $daysAgo * 86400);
            $db->prepare('INSERT INTO engagements (' . implode(',', array_keys($v)) . ') VALUES (' . implode(',', array_fill(0, count($v), '?')) . ')')->execute(array_values($v));
            $eid = (int) $db->lastInsertId();
            App::engagements()->addResult($eid, 'external', null, 'scan:1', '203.0.113.234', [], $ports, $checks, $complete);
            $db->exec("UPDATE engagement_results SET scanned_at = UTC_TIMESTAMP() - INTERVAL {$daysAgo} DAY WHERE engagement_id = {$eid}");
        };
        $status = static function () use ($cid, $db): string {
            App::findingsEngine()->refreshClient($cid);
            return implode(',', $db->query("SELECT CONCAT(SUBSTRING_INDEX(SUBSTRING_INDEX(finding_key, ':', 2), ':', -1), '=', status) FROM findings WHERE client_id = {$cid} ORDER BY finding_key")->fetchAll(PDO::FETCH_COLUMN));
        };
        $add(30, [['port' => 21, 'service' => 'ftp']], ['creds' => [['port' => 21, 'service' => 'ftp', 'result' => 'login', 'user' => 'admin', 'masked' => 'a•••n', 'tried' => 1]]], true);
        Assert::same('default_login=open,ftp=open', $status());
        $add(7, [], ['silent' => true], false);
        Assert::same('default_login=open,ftp=open', $status(), 'one silent retest (a firewall blocking Sentinel?)');
        $add(1, [], ['silent' => true], false);
        Assert::same('default_login=resolved,ftp=resolved', $status(), 'silent twice, days apart: no longer reachable');
    },
    'decisions on a server\'s missing updates, and password tests without an answer (1.85.2)' => function (TestContext $ctx): void {
        // Windows: the evidence is the build, which doesn't change when a missing update turns out to be exploited.
        $row = ['evidence' => 'windows_updates|26100.1', 'cve_set' => '', 'detail' => '', 'cve_id' => 'CVE-2097-0301'];
        $issue = ['evidence' => 'windows_updates|26100.1', 'cves' => ['CVE-2097-0302' => 'k'], 'cve_id' => 'CVE-2097-0302'];
        Assert::true(\Sentinel\Findings\FindingsEngine::decisionHolds('windows:1:windows_updates', $row, $issue), 'same build');
        Assert::same(['CVE-2097-0302'], \Sentinel\Findings\FindingsEngine::newSerious('windows:1:windows_updates', $row, $issue), 'but newly known exploited: a false positive reopens too');
        // A web login that can't be reached is an error, never "nothing to test".
        $sock = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int) substr(strrchr((string) stream_socket_get_name($sock, false), ':'), 1);
        fclose($sock);
        $check = new \Sentinel\Scanning\DefaultCredentials(\Sentinel\Scanning\Connector::fromTesting(['allow_documentation_ranges' => true, 'redirect_connections' => ['203.0.113.233:8080' => $port]]), 0.0);
        $r = $check->check('203.0.113.233', [['port' => 8080, 'service' => 'http', 'product' => '']], static fn (): bool => false);
        Assert::same(['error', 0], [$r[0]['result'] ?? 'nothing', $r[0]['tried'] ?? -1]);
    },
    'agent uploads: a result that is too large never blocks the next ones; a busy Sentinel is waited out' => function (TestContext $ctx): void {
        $dir = dirname($ctx->configPath) . '/evidence-agent';
        @mkdir($dir, 0700);
        $sock = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int) substr(strrchr((string) stream_socket_get_name($sock, false), ':'), 1);
        fclose($sock);
        $log = $dir . '/uploads.log';
        $proc = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . $port, $ctx->root . '/tests/mocks/upload_router.php'], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, null,
            ['UPLOAD_LOG' => $log, 'PATH' => (string) getenv('PATH')]);
        try {
            for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
                usleep(100000);
            }
            $http = new \Sentinel\AgentClient\Http('http://127.0.0.1:' . $port, 'token', null, true);
            $state = new \Sentinel\AgentClient\State($dir . '/state.json');
            $state->savePending(1, ['status' => 'done', 'hosts' => [str_repeat('compresses well ', 1000)]]); // fits once compressed
            $state->savePending(2, ['status' => 'done', 'hosts' => []]);
            $state->savePending(3, ['status' => 'done', 'hosts' => []]);                                    // refused either way
            $state->savePending(4, ['status' => 'done', 'hosts' => []]);
            $class = new ReflectionClass(\Sentinel\AgentClient\Runner::class);
            $runner = $class->newInstanceWithoutConstructor();
            foreach (['http' => $http, 'state' => $state, 'log' => static function (string $l): void {}] as $k => $v) {
                $class->getProperty($k)->setValue($runner, $v);
            }
            $class->getMethod('sendPending')->invoke($runner);
            $seen = array_map(static fn (string $l): string => implode(' ', array_map(static fn ($v): string => is_bool($v) ? ($v ? 'gzip' : 'plain') : (string) $v, array_replace(json_decode($l, true), [0 => basename(dirname(json_decode($l, true)[0]))]))), file($log, FILE_IGNORE_NEW_LINES));
            Assert::same(['1 413 plain done', '1 200 gzip done', '2 200 plain done', '3 413 plain done', '3 413 gzip done', '3 200 plain failed', '4 200 plain done'], $seen);
            Assert::same([], $state->pending(), 'nothing is stuck');

            $r = \Sentinel\AgentClient\Updater::file($http, '9.9.9', 'VERSION', 0);
            Assert::same([200, 'file'], [$r['status'], base64_decode($r['data']['content'])], '"too many requests" is waited out, not taken for a changed file');
        } finally {
            proc_terminate($proc);
            proc_close($proc);
            array_map('unlink', glob($dir . '/*') ?: []);
        }
    },
];
