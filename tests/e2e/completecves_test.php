<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.85.4: CVE lookups are complete. NVD is asked once for all of a product's CVEs and Sentinel compares
 * every version itself; what the first complete lookup finds alerts and opens tickets only when known exploited; one ITFlow
 * ticket covers a product at a client; the dry run lists what would open. Mock NVD, SMTP and ITFlow servers on 127.0.0.1;
 * made-up names, documentation addresses and CVE numbers.
 */

use Sentinel\Core\App;
use Sentinel\Itflow\ItflowTickets;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;
use Sentinel\Vulns\CveFirstRun;

$one = static fn (TestContext $ctx, string $sql): mixed => $ctx->db->query($sql)->fetchColumn();
/** The suite's client, linked to ITFlow client 951, with one host. */
$client = static function (TestContext $ctx): array {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Complete Example Ltd'")->fetchColumn();
    if ($cid === 0) {
        $ctx->db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES ('Complete Example Ltd', 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        (new \Sentinel\Psa\ClientLinks($ctx->db))->set($cid, 'itflow', '951');
        $ctx->db->exec("INSERT INTO assets (client_id, ip, first_seen, last_seen) VALUES ({$cid}, '203.0.113.245', UTC_TIMESTAMP(), UTC_TIMESTAMP()), ({$cid}, '203.0.113.246', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
    }
    return [$cid, ...array_map('intval', $ctx->db->query("SELECT id FROM assets WHERE client_id = {$cid} ORDER BY id")->fetchAll(PDO::FETCH_COLUMN))];
};
/** Make the CVEs a service matches exactly these: CVE => CVSS score; and refresh the findings with alerts. */
$service = static function (TestContext $ctx, int $asset, string $cpe, array $cves): void {
    $ctx->db->exec("INSERT INTO services (asset_id, port, protocol, is_open, service_name, product, version, cpe, first_seen, last_seen) VALUES ({$asset}, 443, 'tcp', 1, 'https', 'Example Firewall', '7.2.5', '{$cpe}', UTC_TIMESTAMP(), UTC_TIMESTAMP())
                    ON DUPLICATE KEY UPDATE is_open = 1");
    $sid = (int) $ctx->db->query("SELECT id FROM services WHERE asset_id = {$asset} AND port = 443")->fetchColumn();
    $ctx->db->exec("DELETE FROM service_vulns WHERE service_id = {$sid}");
    foreach ($cves as $id => $score) {
        $ctx->db->exec("REPLACE INTO cves (cve_id, summary, cvss_score, cvss_severity, cvss_version, fetched_at) VALUES ('{$id}', 'Made up.', {$score}, '" . ($score >= 9 ? 'CRITICAL' : 'HIGH') . "', '3.1', UTC_TIMESTAMP())");
        $ctx->db->exec("INSERT INTO service_vulns (service_id, cve_id, confidence, cpe, first_seen, last_seen) VALUES ({$sid}, '{$id}', 'confirmed', '{$cpe}', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
    }
};
$firewall = 'cpe:/o:example:fwos:7.2.5';

return [
    'one download of a product answers every version; NVD is never asked for one version' => function (TestContext $ctx) use ($one): void {
        $asked = static fn (): array => array_values(array_filter(array_map(static fn (string $l): string => (string) (json_decode($l, true)['query']['virtualMatchString'] ?? ''), file($ctx->feedsLog, FILE_IGNORE_NEW_LINES) ?: [])));
        $queries = ['cpe:2.3:a:mozilla:firefox:3.6.11', 'cpe:2.3:a:mozilla:firefox:3.6.12', 'cpe:2.3:a:mozilla:firefox:162.0.9'];
        foreach ($queries as $q) {
            App::vulns()->ensureQuery($q);
            $ctx->db->exec("UPDATE cpe_queries SET status = 'pending', fetched_at = NULL, complete = 0 WHERE query = '{$q}'");
        }
        $before = count($asked());
        Assert::true(App::feedUpdater()->fetchQuery($queries[0]), 'fetched');
        $new = array_slice($asked(), $before);
        Assert::same(['cpe:2.3:a:mozilla:firefox'], $new, 'one request, for the whole product');
        $range = static fn (string $q): string => (string) (App::vulns()->rangesForQuery($q)['CVE-2010-3765'] ?? 'out');
        Assert::same(['in', 'out', 'out'], array_map($range, $queries), 'each version judged by itself');
        Assert::same(3, (int) $one($ctx, "SELECT COUNT(*) FROM cpe_queries WHERE complete = 1 AND status = 'ok' AND query IN ('" . implode("','", $queries) . "')"));
        // An answer stored before lookups were complete is fetched again soon, not in a week.
        Assert::true(!in_array($queries[2], App::vulns()->dueQueries(5000), true), 'complete: not due');
        $ctx->db->exec("UPDATE cpe_queries SET complete = 0 WHERE query = '{$queries[2]}'");
        Assert::true(in_array($queries[2], App::vulns()->dueQueries(5000), true), 'incomplete: due now');
        $ctx->db->exec("DELETE FROM cpe_query_cves WHERE query IN ('" . implode("','", $queries) . "')");
        $ctx->db->exec("DELETE FROM cpe_queries WHERE query IN ('" . implode("','", $queries) . "')");
    },
    'the first complete lookup starts only where older answers exist, and ends when all were fetched again' => function (TestContext $ctx) use ($one): void {
        $up = (require dirname(__DIR__, 2) . '/migrations/0084_complete_cve_lookups.php')['up'];
        $m = new \Sentinel\Migrations\Migrator($ctx->db, dirname(__DIR__, 2) . '/migrations');
        Assert::same(null, CveFirstRun::finish($ctx->db, App::settings()), 'a new install has none');
        $q = 'cpe:2.3:a:example:firstrun:1.0';
        $ctx->db->exec("REPLACE INTO cpe_queries (query, status, fetched_at, created_at, last_needed, ranges_checked) VALUES ('{$q}', 'ok', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP(), 1)");
        $keep = $ctx->db->query('SELECT query FROM cpe_queries WHERE complete = 1')->fetchAll(PDO::FETCH_COLUMN);
        $ctx->db->exec('ALTER TABLE cpe_queries DROP COLUMN complete');
        $up($ctx->db, $m);
        Assert::true(CveFirstRun::active($ctx->db), 'an update of an install with data starts it');
        $since = App::settings()->fresh('cve_first_run_since');
        $up($ctx->db, $m);
        Assert::same($since, App::settings()->fresh('cve_first_run_since'), 'a second run changes nothing');
        foreach ($keep as $k) {
            $ctx->db->prepare('UPDATE cpe_queries SET complete = 1 WHERE query = :q')->execute(['q' => $k]);
        }
        Assert::same(null, CveFirstRun::finish($ctx->db, App::settings()), 'one answer is still the old one');
        $nvd = $ctx->db->query("SELECT last_success FROM feed_status WHERE name = 'nvd'")->fetchColumn();
        $ctx->db->exec("REPLACE INTO feed_status (name, last_attempt, last_success, message, item_count) VALUES ('nvd', UTC_TIMESTAMP(), UTC_TIMESTAMP() - INTERVAL 1 DAY, '', 0)");
        $ctx->db->exec("UPDATE cpe_queries SET fail_count = 9, failed_at = UTC_TIMESTAMP() WHERE query = '{$q}'");
        Assert::same(null, CveFirstRun::finish($ctx->db, App::settings()), 'an NVD outage does not end it');
        $ctx->db->exec("UPDATE feed_status SET last_success = UTC_TIMESTAMP() + INTERVAL 1 MINUTE WHERE name = 'nvd'");
        Assert::true(CveFirstRun::finish($ctx->db, App::settings()) !== null && !CveFirstRun::active($ctx->db), 'one product that keeps failing while NVD works does not hold it');
        App::settings()->set('cve_first_run_since', $since);
        $ctx->db->exec("UPDATE cpe_queries SET fail_count = 0, complete = 1 WHERE query = '{$q}'");
        Assert::true(CveFirstRun::finish($ctx->db, App::settings()) !== null && !CveFirstRun::active($ctx->db), 'over');
        $ctx->db->exec("DELETE FROM feed_status WHERE name = 'nvd'");
        if (is_string($nvd)) {
            $ctx->db->exec("INSERT INTO feed_status (name, last_attempt, last_success, message, item_count) VALUES ('nvd', UTC_TIMESTAMP(), '{$nvd}', '', 0)");
        }
        // Never longer than two weeks, and a finished one stays finished when the migration runs again.
        $up($ctx->db, $m);
        Assert::true(!CveFirstRun::active($ctx->db), 'stays over');
        App::settings()->set('cve_first_run_since', gmdate('Y-m-d H:i:s', time() - 15 * 86400));
        Assert::true(!CveFirstRun::active($ctx->db), 'over after two weeks');
        App::settings()->set('cve_first_run_since', '');
        $ctx->db->exec("DELETE FROM cpe_queries WHERE query = '{$q}'");
    },
    'first complete lookup: only known-exploited findings alert and open a ticket; one ticket covers the product' => function (TestContext $ctx) use ($client, $service, $one, $firewall): void {
        [$cid, $a, $b] = $client($ctx);
        $dir = dirname($ctx->feedsLog);
        @unlink($dir . '/itflow-tickets.json');
        @unlink($dir . '/itflow-fail.json');
        file_put_contents($dir . '/itflow-clients.json', json_encode([['client_id' => 951, 'client_name' => 'Complete Example Ltd', 'client_archived_at' => null, 'client_updated_at' => '2026-11-22 10:00:00']]));
        $s = App::settings();
        $keep = [];
        foreach (['itflow_url', 'itflow_enabled', 'tickets_enabled', 'tickets_since', 'tickets_weekly_since', 'tickets_weekly_enabled', 'itflow_board'] as $k) {
            $keep[$k] = $s->fresh($k);
        }
        $others = $ctx->db->query('SELECT id FROM clients WHERE itflow_sync_off = 0 AND id <> ' . $cid)->fetchAll(PDO::FETCH_COLUMN);
        $ctx->db->exec('UPDATE clients SET itflow_sync_off = 1 WHERE id <> ' . $cid);
        $url = str_replace('/ninja', '/itflow', (string) (require $ctx->configPath)['testing']['ninjaone_base_url']);
        $psa = new \Sentinel\Psa\ItflowProvider(new \Sentinel\Itflow\ItflowClient($url, 'itflow-test-key-0123456789abcdef', true), $url, true, 0);
        $run = static fn (): string => (new ItflowTickets($ctx->db, App::settings(), App::audit(), $psa, 'https://sentinel.msp.example'))->run();
        $sent = static fn (): array => json_decode((string) @file_get_contents($dir . '/itflow-tickets.json'), true) ?: ['tickets' => [], 'replies' => []];
        $alerts = static fn (): int => (int) $one($ctx, "SELECT COUNT(DISTINCT link) FROM notifications WHERE kind = 'finding_fail' AND body LIKE 'Complete Example Ltd:%'");
        $refresh = static fn () => App::alerts()->findingsChanged($cid, App::findingsEngine()->refreshClient($cid), false);
        try {
            $s->set('tickets_since', gmdate('Y-m-d H:i:s', time() - 3600));
            $s->set('tickets_weekly_since', gmdate('Y-m-d H:i:s', time() - 3600));
            $s->set('tickets_weekly_enabled', '1');
            $s->set('itflow_board', '0');
            $s->set('cve_first_run_since', gmdate('Y-m-d H:i:s'));
            // Its data is there (missing data would hold the findings open).
            $ctx->db->exec("REPLACE INTO cpe_queries (query, status, fetched_at, created_at, last_needed, ranges_checked, complete) VALUES ('cpe:2.3:o:example:fwos:7.2.5', 'ok', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP(), 1, 1)");
            // Three serious CVEs, none known to be exploited, and a Warning: shown, but quiet.
            $service($ctx, $a, $firewall, ['CVE-2097-1001' => 9.8, 'CVE-2097-1002' => 9.6, 'CVE-2097-1003' => 9.4, 'CVE-2097-1004' => 7.5]);
            $refresh();
            Assert::same(4, (int) $one($ctx, "SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_type = 'vuln' AND status = 'open' AND first_run = 1"), 'all shown, all marked');
            Assert::same(0, $alerts(), 'nobody is alerted');
            $out = $run();
            Assert::same([], $sent()['tickets'], 'no ticket, no weekly ticket: ' . $out);
            // The same firewall at a second address has a known-exploited one: one ticket, covering everything serious.
            $ctx->db->exec("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, required_action) VALUES ('CVE-2097-1009', 'Example', 'FWOS', 'Test entry', '2026-01-01', '2026-01-22', 'Update.')");
            $service($ctx, $b, $firewall, ['CVE-2097-1009' => 9.8, 'CVE-2097-1001' => 9.8]);
            $refresh();
            Assert::same(1, $alerts(), 'the known-exploited one alerts');
            $out = $run();
            $t = $sent()['tickets'];
            Assert::same(1, count($t), 'one ticket: ' . $out);
            $json = (string) json_encode($t[0]);
            Assert::contains('Known exploited: CVE-2097-1009', $json);
            Assert::contains('and 4 more of the same product - 2 places', $json);
            Assert::contains('This ticket covers 5 findings of the same product', $json);
            foreach (['CVE-2097-1001', 'CVE-2097-1002', 'CVE-2097-1003', '203.0.113.245:443', '203.0.113.246:443'] as $text) {
                Assert::contains($text, $json);
            }
            Assert::same([], $sent()['replies'] ?? [], 'named in the ticket: no notes');
            $run();
            Assert::same(1, count($sent()['tickets']), 'nothing more next time');
            // The first run is over: a new serious CVE follows the normal rules and joins the product's ticket with one note.
            $s->set('cve_first_run_since', '');
            $service($ctx, $b, $firewall, ['CVE-2097-1009' => 9.8, 'CVE-2097-1001' => 9.8, 'CVE-2097-1010' => 9.9, 'CVE-2097-1011' => 9.9]);
            $refresh();
            Assert::same(3, $alerts(), 'both alert');
            $run();
            Assert::same([1, 1], [count($sent()['tickets']), count($sent()['replies'])], 'one note, no second ticket');
            Assert::contains('2 more vulnerabilities of the same product', (string) json_encode($sent()['replies']));
            // One firmware update fixes the first firewall: the ticket stays open for the second, then is resolved.
            $ctx->db->exec("DELETE sv FROM service_vulns sv JOIN services s ON s.id = sv.service_id WHERE s.asset_id = {$a}");
            $refresh();
            $run();
            Assert::same('open', $sent()['tickets'][0]['status'], 'the second address is still affected');
            $last = (string) json_encode(array_slice($sent()['replies'], -1));
            Assert::same(2, count($sent()['replies']), 'one note for the three that were fixed');
            foreach (['Verified fixed by Sentinel', 'CVE-2097-1002', 'CVE-2097-1003', '4 finding(s) of this ticket are still open'] as $text) {
                Assert::contains($text, $last);
            }
            // A CVE of the ticket (not the leading one) becomes known exploited: said once, by name.
            $ctx->db->exec("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, required_action) VALUES ('CVE-2097-1010', 'Example', 'FWOS', 'Test entry', '2026-01-01', '2026-01-22', 'Update.')");
            $run();
            $run();
            Assert::same(3, count($sent()['replies']), 'one note');
            Assert::contains('CVE-2097-1010 is now known to be exploited', (string) json_encode($sent()['replies']));
            $ctx->db->exec("DELETE sv FROM service_vulns sv JOIN services s ON s.id = sv.service_id WHERE s.asset_id = {$b}");
            $refresh();
            $run();
            Assert::same('resolved', $sent()['tickets'][0]['status'], 'all fixed');
            // Seen again by a first complete lookup: the resolved ticket stays resolved.
            $s->set('cve_first_run_since', gmdate('Y-m-d H:i:s'));
            $service($ctx, $a, $firewall, ['CVE-2097-1003' => 9.4]);
            $refresh();
            $run();
            Assert::same(['resolved', 1], [$sent()['tickets'][0]['status'], count($sent()['tickets'])], 'not known exploited: no reopening');
            $s->set('cve_first_run_since', '');
            // It comes back after a while: an ordinary finding now.
            $service($ctx, $a, $firewall, ['CVE-2097-1002' => 9.6]);
            $refresh();
            Assert::same(0, (int) $one($ctx, "SELECT first_run FROM findings WHERE client_id = {$cid} AND cve_id = 'CVE-2097-1002'"), 'no longer marked');
            // ITFlow refuses the ticket for a while, with more findings of one product than go into one step: still one ticket.
            $ctx->db->exec("DELETE FROM itflow_tickets WHERE client_id = {$cid}");
            @unlink($dir . '/itflow-tickets.json');
            $ctx->db->exec("UPDATE findings SET status = 'resolved', resolved_at = UTC_TIMESTAMP() WHERE client_id = {$cid}");
            $add = $ctx->db->prepare("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, cve_id, status, first_seen, last_seen, opened_at)
                VALUES (:c, :k, 'vuln', 'fail', 'Example Browser: 1 known CVE(s)', '', :t, 'confirmed|Example Browser 130.0', 'CVE-2097-1001', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP())");
            for ($i = 1; $i <= 230; $i++) {
                $add->execute(['c' => $cid, 'k' => 'devvuln:ninjaone:many-' . $i . ':Example Browser', 't' => 'pc-' . $i]);
            }
            file_put_contents($dir . '/itflow-fail.json', json_encode(['refuse_clients' => [951]]));
            for ($i = 0; $i < 3; $i++) {
                $run();
            }
            Assert::same(1, (int) $one($ctx, "SELECT COUNT(*) FROM itflow_tickets WHERE client_id = {$cid} AND kind = 'finding'"), 'the others wait for the first one');
            @unlink($dir . '/itflow-fail.json');
            $ctx->db->exec("UPDATE itflow_tickets SET retry_at = UTC_TIMESTAMP() - INTERVAL 1 MINUTE WHERE client_id = {$cid}");
            for ($i = 0; $i < 3; $i++) {
                Assert::notContains('Stopped', $run());
            }
            Assert::same([1, 230], [count($sent()['tickets']), (int) $one($ctx, "SELECT COUNT(*) FROM itflow_tickets WHERE client_id = {$cid} AND state = 'open'")], 'one ticket for all 230');
            // Deleted in ITFlow: the finding that led it, alone of its product by now, gets a new ticket.
            $ctx->db->exec("UPDATE findings SET status = 'resolved', resolved_at = UTC_TIMESTAMP() WHERE client_id = {$cid} AND id NOT IN (SELECT finding_id FROM itflow_tickets WHERE client_id = {$cid} AND kind = 'finding')");
            $ctx->db->exec("UPDATE itflow_tickets SET state = 'gone' WHERE client_id = {$cid}");
            Assert::notContains('Stopped', $run());
            Assert::same(2, count($sent()['tickets']), 'a new ticket');
            $ctx->db->exec("DELETE FROM itflow_tickets WHERE client_id = {$cid}");
            $ctx->db->exec("DELETE e FROM finding_events e JOIN findings f ON f.id = e.finding_id WHERE f.client_id = {$cid} AND f.finding_key LIKE 'devvuln:ninjaone:many-%'");
            $ctx->db->exec("DELETE FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'devvuln:ninjaone:many-%'");
        } finally {
            $ctx->db->exec('UPDATE clients SET itflow_sync_off = 0 WHERE id IN (0' . implode('', array_map(static fn ($i): string => ',' . (int) $i, $others)) . ')');
            foreach ($keep as $k => $v) {
                $s->set($k, $v);
            }
            $s->set('cve_first_run_since', '');
            $ctx->db->exec("DELETE FROM kev_catalog WHERE cve_id IN ('CVE-2097-1009', 'CVE-2097-1010')");
            $ctx->db->exec("DELETE FROM cpe_queries WHERE query = 'cpe:2.3:o:example:fwos:7.2.5'");
        }
    },
    'the end of the first complete lookup is one message to the team' => function (TestContext $ctx) use ($one): void {
        $count = static fn (): int => (int) $one($ctx, "SELECT COUNT(*) FROM notifications WHERE title LIKE 'The first complete CVE lookup found 41%'");
        App::alerts()->cveFirstRunDone(['findings' => 0, 'exploited' => 0]);
        App::alerts()->cveFirstRunDone(['findings' => 41, 'exploited' => 3]);
        Assert::true($count() > 0, 'sent');
        Assert::contains('3 of them are known to be exploited', (string) $one($ctx, "SELECT body FROM notifications WHERE title LIKE 'The first complete CVE lookup found 41%' LIMIT 1"));
    },
    'tickets: which findings count as the same product' => function (TestContext $ctx): void {
        $p = static fn (string $key, string $evidence): ?string => ItflowTickets::ticketProduct(['finding_key' => $key, 'evidence' => $evidence]);
        Assert::same($p('vuln:203.0.113.1:443:CVE-2097-1', 'confirmed|cpe:2.3:o:example:fwos:7.2.5'), $p('vuln:203.0.113.2:443:CVE-2097-2', 'distro|cpe:/o:example:fwos:7.4.1'));
        Assert::true($p('vuln:203.0.113.1:22:CVE-2097-1', 'confirmed|cpe:2.3:a:example:ssh:9.3') !== $p('vuln:203.0.113.1:443:CVE-2097-1', 'confirmed|cpe:2.3:o:example:fwos:7.2.5'), 'another product');
        Assert::same($p('devvuln:ninjaone:1:Example Browser', 'confirmed|Example Browser 130.0.1'), $p('devvuln:ninjaone:2:Example Browser', 'unverified|Example Browser 131.0.0.2'));
        Assert::same($p('devvuln:agent:1:OpenSSH (port 22)', 'distro|OpenSSH (port 22) 9.6p1 Ubuntu 3'), $p('devvuln:agent:2:OpenSSH (port 2222)', 'confirmed|OpenSSH (port 2222) 9.3'), 'whatever the port');
        Assert::same([null, null], [$p('port:203.0.113.1:3389', '3389|ms-wbt-server'), $p('vuln:203.0.113.1:443:CVE-2097-1', 'confirmed|')]);
    },
    'a CVE that also lists "version not stated" is judged by its range' => function (TestContext $ctx): void {
        $m = static fn (string $v, array $b = []): array => ['vulnerable' => true, 'criteria' => "cpe:2.3:a:example:tool:{$v}:*:*:*:*:*:*:*"] + $b;
        $range = static fn (array ...$c): string => \Sentinel\Vulns\FeedParser::rangeFor([['nodes' => [['cpeMatch' => $c]]]], 'cpe:2.3:a:example:tool:', '9.9');
        Assert::same(['out', 'in', 'unbounded', 'unbounded'], [$range($m('-'), $m('*', ['versionEndExcluding' => '7.0'])), $range($m('-'), $m('*', ['versionEndExcluding' => '10.0'])), $range($m('-')), $range($m('*'))]);
    },
    'the dry run lists what would open, and writes nothing' => function (TestContext $ctx) use ($client, $one): void {
        [$cid, $a] = $client($ctx);
        $ctx->db->exec("UPDATE services SET cpe = 'cpe:/o:fortinet:fortios:7.2.5', product = 'FortiOS', version = '7.2.5' WHERE asset_id = {$a} AND port = 443");
        $ctx->db->exec("DELETE sv FROM service_vulns sv JOIN services s ON s.id = sv.service_id WHERE s.asset_id = {$a}");
        $before = [$one($ctx, 'SELECT COUNT(*) FROM findings'), $one($ctx, 'SELECT COUNT(*) FROM cpe_queries'), $one($ctx, 'SELECT COUNT(*) FROM service_vulns')];
        [$code, $out] = $ctx->cli('bin/cve-recheck.php', ['--client=' . $cid]);
        Assert::same(0, $code, $out);
        Assert::same(1, preg_match('/Would open: (\d+)/', $out, $m), $out);
        Assert::true((int) $m[1] > 0, 'something would open');
        Assert::contains('Complete Example Ltd | 203.0.113.245:443 | FortiOS 7.2.5: CVE-2099-0701', $out);
        Assert::same($before, [$one($ctx, 'SELECT COUNT(*) FROM findings'), $one($ctx, 'SELECT COUNT(*) FROM cpe_queries'), $one($ctx, 'SELECT COUNT(*) FROM service_vulns')], 'nothing written');
        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$cid}");
    },
];
