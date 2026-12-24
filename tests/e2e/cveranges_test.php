<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.85.1: a CVE is "confirmed" only when the version is inside the CVE's own affected range.
 *
 * NVD's search (virtualMatchString) returns CVEs whose own ranges exclude the version asked about: for Firefox 162 it
 * returned CVEs listing only Firefox 3.5 to 3.6.11. These tests use real, public NVD records (trimmed, in
 * tests/fixtures/feeds/nvd_range_*.json, served by the mock NVD on 127.0.0.1) for the CVEs in the false-positive
 * reports, with true positives just inside each range and true negatives at the first fixed version:
 * - CVE-2010-3765 (Firefox 3.5 to 3.6.11, listed version by version), CVE-2009-2935 (Chrome up to 2.0.172.37),
 *   CVE-2016-2315 (git 2.7.3), CVE-2008-5516 (git 0.6.0, 0.7.0), CVE-2022-38012 (Edge 105.0.1343.25),
 *   CVE-2017-7494 (Samba 3.5.0 to 4.4.13, 4.5.0 to 4.5.9, 4.6.0 to 4.6.3);
 * - CVE-2007-3670, CVE-2011-3389 and CVE-2026-57990 list the product with no usable range: unverified.
 * Devices, names and addresses are made up (documentation ranges); nothing is scanned.
 */

use Sentinel\Core\App;
use Sentinel\Findings\FindingsEngine;
use Sentinel\Inventory\InventoryRepository;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;
use Sentinel\Vulns\FeedParser;
use Sentinel\Vulns\UpstreamVersion;

/** The test client with a linked RMM (created once). */
$client = static function (TestContext $ctx): int {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Range Example Ltd'")->fetchColumn();
    if ($cid === 0) {
        $ctx->db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES ('Range Example Ltd', 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO source_links (client_id, source, org_id, org_name, linked_at, last_sync_at, last_sync_status) VALUES ({$cid}, 'ninjaone', 'org-range-1', 'Range Org', UTC_TIMESTAMP(), UTC_TIMESTAMP(), 'ok')");
        // Known exploited (inserted here; the KEV fixture is left alone). Removed again by the last test.
        $ctx->db->exec("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, required_action) VALUES
                        ('CVE-2010-3765', 'Mozilla', 'Firefox', 'Test entry', '2026-01-01', '2026-01-22', 'Apply updates.'),
                        ('CVE-2017-7494', 'Samba', 'Samba', 'Test entry', '2026-01-01', '2026-01-22', 'Apply updates.')");
    }
    return $cid;
};
/** Save the RMM's software list: device source id => [name, os, [[program, version], ...]]. */
$snapshot = static function (TestContext $ctx, int $cid, array $devices): void {
    $list = [];
    foreach ($devices as $sid => [$name, $os, $programs]) {
        $list[] = ['source_id' => $sid, 'name' => $name, 'device_class' => 'workstation', 'os_name' => $os, 'last_contact' => time(),
                   'software' => array_map(static fn (array $p): array => ['name' => $p[0], 'version' => $p[1], 'publisher' => 'Example'], $programs)];
    }
    App::inventory()->saveSnapshot($cid, 'ninjaone', ['devices' => $list, 'complete' => true]);
};
/** CVE => confidence of one device's program. */
$matches = static function (TestContext $ctx, int $cid, string $device, string $product): array {
    $stmt = $ctx->db->prepare('SELECT sv.cve_id, sv.confidence FROM software_vulns sv JOIN device_software s ON s.id = sv.software_id JOIN devices d ON d.id = s.device_id
                               WHERE d.client_id = :c AND d.name = :d AND s.product = :p ORDER BY sv.cve_id');
    $stmt->execute(['c' => $cid, 'd' => $device, 'p' => $product]);
    return $stmt->fetchAll(PDO::FETCH_KEY_PAIR);
};
$finding = static function (TestContext $ctx, int $cid, string $key): ?array {
    $stmt = $ctx->db->prepare('SELECT * FROM findings WHERE client_id = :c AND finding_key = :k');
    $stmt->execute(['c' => $cid, 'k' => $key]);
    $row = $stmt->fetch();
    return $row === false ? null : $row;
};
$devices = [
    'r-new' => ['range-pc-new', 'Windows 11 Pro', [['Mozilla Firefox', '162.0.1'], ['Google Chrome', '159.0.8154.113'], ['Microsoft Edge', '159.0.3400.60']]],
    'r-old' => ['range-pc-old', 'Windows 11 Pro', [['Mozilla Firefox', '3.6.11'], ['Google Chrome', '2.0.172.37'], ['Microsoft Edge', '105.0.1343.25'], ['Git', '2.7.3']]],
    'r-fixed' => ['range-pc-fixed', 'Windows 11 Pro', [['Mozilla Firefox', '3.6.12'], ['Google Chrome', '2.0.172.38'], ['Git', '2.7.4']]],
    'r-deb' => ['range-docker', 'Debian GNU/Linux 13', [['Git', '1:2.47.3-0+deb13u1']]],
];

return [
    'version ranges from real NVD records: inside a range or listed exactly is in; the fixed version is out' => function (TestContext $ctx): void {
        $records = [];
        foreach (glob(dirname(__DIR__) . '/fixtures/feeds/nvd_range_*.json') ?: [] as $file) {
            foreach (json_decode((string) file_get_contents($file), true)['vulnerabilities'] as $v) {
                $records[$v['cve']['id']] = $v['cve']['configurations'];
            }
        }
        $cases = [
            ['CVE-2010-3765', 'cpe:2.3:a:mozilla:firefox:', ['3.6.11' => 'in', '3.5' => 'in', '3.6.12' => 'out', '3.6.1' => 'out', '162.0.1' => 'out', '162.0.2' => 'out']],
            ['CVE-2009-2935', 'cpe:2.3:a:google:chrome:', ['2.0.172.37' => 'in', '1.0.154.36' => 'in', '2.0.172.38' => 'out', '159.0.8154.113' => 'out']],
            ['CVE-2016-2315', 'cpe:2.3:a:git-scm:git:', ['2.7.3' => 'in', '2.7.4' => 'out', '2.47.3' => 'out']],
            ['CVE-2008-5516', 'cpe:2.3:a:git-scm:git:', ['0.7.0' => 'in', '2.47.3' => 'out']],
            ['CVE-2022-38012', 'cpe:2.3:a:microsoft:edge_chromium:', ['105.0.1343.25' => 'in', '159.0.3400.60' => 'out']],
            ['CVE-2017-7494', 'cpe:2.3:a:samba:samba:', ['3.5.0' => 'in', '4.4.13' => 'in', '4.4.14' => 'out', '4.5.9' => 'in', '4.5.10' => 'out', '4.6.3' => 'in', '4.6.4' => 'out', '4.22.6' => 'out', '3.4.17' => 'out']],
            ['CVE-2026-57990', 'cpe:2.3:a:microsoft:edge_chromium:', ['159.0.3400.60' => 'unbounded']],
            ['CVE-2011-3389', 'cpe:2.3:a:google:chrome:', ['159.0.8154.113' => 'unbounded']],
            ['CVE-2007-3670', 'cpe:2.3:a:mozilla:firefox:', ['162.0.1' => 'unbounded']],
        ];
        foreach ($cases as [$cve, $prefix, $expect]) {
            foreach ($expect as $version => $want) {
                Assert::same($want, FeedParser::rangeFor($records[$cve], $prefix, (string) $version), "{$cve} at {$version}");
            }
        }
        // Close calls never drop a CVE (review): letters after the numbers, a shorter version, updates.
        $one = static fn (string $crit, array $extra = []): array => [['nodes' => [['cpeMatch' => [['vulnerable' => true, 'criteria' => $crit] + $extra]]]]];
        Assert::same('in', FeedParser::rangeFor($one('cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*', ['versionStartIncluding' => '1.1.1', 'versionEndExcluding' => '1.1.1w']), 'cpe:2.3:a:openssl:openssl:', '1.1.1a'), 'OpenSSL 1.1.1a is after 1.1.1');
        Assert::same('in', FeedParser::rangeFor($one('cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', ['versionStartIncluding' => '2.4.0', 'versionEndExcluding' => '2.4.58']), 'cpe:2.3:a:apache:http_server:', '2.4'), '2.4 is 2.4.0');
        Assert::same('in', FeedParser::rangeFor($one('cpe:2.3:a:example:tool:1.0:rc1:*:*:*:*:*:*'), 'cpe:2.3:a:example:tool:', '1.0rc1'), 'an update in NVD\'s entry');
        Assert::same('in', FeedParser::rangeFor($one('cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*', ['versionEndExcluding' => '9.9']), 'cpe:2.3:a:openbsd:openssh:', '8.9', 'p1'), 'an update in the query');
        Assert::same('unbounded', FeedParser::rangeFor($one('cpe:2.3:a:oracle:jre:1.8.0:update_301:*:*:*:*:*:*'), 'cpe:2.3:a:oracle:jre:', '1.8.0_301'), 'a format NVD writes differently: unverified, not dropped');
        Assert::same('unbounded', FeedParser::rangeFor($one('cpe:2.3:a:openbsd:openssh:8.9:-:*:*:*:*:*:*'), 'cpe:2.3:a:openbsd:openssh:', '8.9', 'p1'), '"-" is no update: a close call');
        Assert::same('out', FeedParser::rangeFor($one('cpe:2.3:a:mozilla:firefox:3.6.11:*:*:*:*:*:*:*'), 'cpe:2.3:a:mozilla:firefox:', '162.0.1'), 'a clear miss is dropped');
        // ...but different numbers are never a close call, so old rc, alpha and letter releases stay dropped (review).
        Assert::same('out', FeedParser::rangeFor($one('cpe:2.3:a:samba:samba:4.0.0:rc1:*:*:*:*:*:*'), 'cpe:2.3:a:samba:samba:', '4.19.5'), 'Samba 4.19.5 is not 4.0.0rc1');
        Assert::same('out', FeedParser::rangeFor($one('cpe:2.3:a:openssl:openssl:1.0.0t:*:*:*:*:*:*:*'), 'cpe:2.3:a:openssl:openssl:', '1.1.1w'), 'OpenSSL 1.1.1w is not 1.0.0t');
        Assert::same('out', FeedParser::rangeFor($one('cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*', ['versionEndExcluding' => '9.0']), 'cpe:2.3:a:openbsd:openssh:', '9.6p1'), 'OpenSSH 9.6p1 is after 9.0');
        Assert::same('in', FeedParser::rangeFor($one('cpe:2.3:a:example:tool:*:*:*:*:*:*:*:*', ['versionStartIncluding' => '1.0', 'versionEndExcluding' => '1.3']), 'cpe:2.3:a:example:tool:', 'v1.2'), 'a leading "v"');
        // Version comparison: numbers by value, letters after numbers' absence, pre-releases before the release.
        foreach ([['162.0.1', '3.6.11', 1], ['1.10', '1.9', 1], ['8.9', '8.9p1', -1], ['1.0rc1', '1.0', -1], ['4.22.6', '4.6.4', 1], ['2.0.172.37', '2.0.172.37', 0], ['007', '7', 0],
                  ['2.0', '2.0.0', 0], ['1.1.1a', '1.1.1', 1], ['1.0beta2', '1.0', -1]] as [$a, $b, $c]) {
            Assert::same($c, UpstreamVersion::compare($a, $b), "{$a} vs {$b}");
        }
        // Debian and Ubuntu package versions are distribution builds; Windows versions are not.
        Assert::true(InventoryRepository::isDistroVersion('1:2.47.3-0+deb13u1') && InventoryRepository::isDistroVersion('2.34.1-1ubuntu1.11'), 'distribution versions');
        Assert::true(!InventoryRepository::isDistroVersion('159.0.8154.113') && !InventoryRepository::isDistroVersion('4.22.6'), 'upstream versions');
    },
    'installed software: confirmed only inside the range; outside dropped; no usable range is unverified; Debian builds never confirmed' => function (TestContext $ctx) use ($client, $snapshot, $matches, $finding, $devices): void {
        $cid = $client($ctx);
        $snapshot($ctx, $cid, $devices);
        App::vulnMatcher()->matchSoftware(App::inventory(), $cid, 50);
        App::findingsEngine()->refreshClient($cid);

        // Current versions: none of the old CVEs NVD's search returned; the CVE with no usable range is unverified.
        Assert::same(['CVE-2007-3670' => 'unverified'], $matches($ctx, $cid, 'range-pc-new', 'Mozilla Firefox'), 'Firefox 162.0.1: CVE-2010-3765 (3.5 to 3.6.11) dropped');
        Assert::same(['CVE-2011-3389' => 'unverified'], $matches($ctx, $cid, 'range-pc-new', 'Google Chrome'), 'Chrome 159: CVE-2009-2935 (up to 2.0.172.37) dropped');
        Assert::same(['CVE-2026-57990' => 'unverified'], $matches($ctx, $cid, 'range-pc-new', 'Microsoft Edge'), 'Edge 159: CVE-2022-38012 (105.0.1343.25) dropped');
        // True positives just inside the range.
        $old = $matches($ctx, $cid, 'range-pc-old', 'Mozilla Firefox');
        Assert::same('confirmed', $old['CVE-2010-3765'] ?? '', 'Firefox 3.6.11 is affected');
        Assert::same('confirmed', $matches($ctx, $cid, 'range-pc-old', 'Google Chrome')['CVE-2009-2935'] ?? '', 'Chrome 2.0.172.37 is affected');
        Assert::same('confirmed', $matches($ctx, $cid, 'range-pc-old', 'Microsoft Edge')['CVE-2022-38012'] ?? '', 'Edge 105.0.1343.25 is affected');
        Assert::same(['CVE-2016-2315' => 'confirmed'], $matches($ctx, $cid, 'range-pc-old', 'Git'), 'git 2.7.3: CVE-2016-2315 only (CVE-2008-5516 is 0.6.0 and 0.7.0)');
        // True negatives at the first fixed version.
        Assert::true(!isset($matches($ctx, $cid, 'range-pc-fixed', 'Mozilla Firefox')['CVE-2010-3765']), 'Firefox 3.6.12 is fixed');
        Assert::true(!isset($matches($ctx, $cid, 'range-pc-fixed', 'Google Chrome')['CVE-2009-2935']), 'Chrome 2.0.172.38 is outside the range');
        Assert::same([], $matches($ctx, $cid, 'range-pc-fixed', 'Git'), 'git 2.7.4 is fixed');
        // Debian's git 1:2.47.3-0+deb13u1: a distribution build, and none of the old git CVEs.
        Assert::same([], $matches($ctx, $cid, 'range-docker', 'Git'), 'no CVE-2008-5516 or CVE-2016-2315 for git 2.47.3');
        Assert::same(1, (int) $ctx->db->query("SELECT s.distro FROM device_software s JOIN devices d ON d.id = s.device_id WHERE d.client_id = {$cid} AND d.name = 'range-docker'")->fetchColumn(), 'marked as a distribution build');

        // Findings: the known-exploited CVE inside the range still fails; unverified ones never fail.
        $ffOld = $finding($ctx, $cid, 'devvuln:ninjaone:r-old:Mozilla Firefox');
        Assert::same('fail', (string) ($ffOld['severity'] ?? ''), 'Firefox 3.6.11 with a known-exploited CVE in range is a Fail');
        Assert::true(str_starts_with((string) $ffOld['evidence'], 'confirmed|'), 'the group takes its strongest CVE\'s confidence');
        $edgeNew = $finding($ctx, $cid, 'devvuln:ninjaone:r-new:Microsoft Edge');
        Assert::same('warn', (string) ($edgeNew['severity'] ?? ''), 'a High CVE with no usable range stays visible as a Warning');
        Assert::true(str_starts_with((string) $edgeNew['evidence'], 'unverified|'), 'and says unverified');
        Assert::contains('unverified', (string) $edgeNew['detail']);
        Assert::same(null, $finding($ctx, $cid, 'devvuln:ninjaone:r-new:Mozilla Firefox'), 'a Medium unverified CVE makes no finding (listed on the device page only)');
        Assert::same(null, $finding($ctx, $cid, 'devvuln:ninjaone:r-deb:Git'), 'no git finding on the Debian host');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND severity = 'fail' AND evidence LIKE 'unverified|%'")->fetchColumn(), 'unverified is never a Fail');
    },
    'services: a vague version ("4") is unverified, a Warning with no ticket and no fix-first; inside the range still fails' => function (TestContext $ctx) use ($client, $finding): void {
        $cid = $client($ctx);
        $ips = ['192.0.2.141' => '4', '192.0.2.142' => '4.6.3', '192.0.2.143' => '4.6.4', '192.0.2.144' => '4.22.6'];
        foreach ($ips as $ip => $version) {
            $ctx->db->prepare('INSERT IGNORE INTO assets (client_id, ip, first_seen, last_seen) VALUES (:c, :ip, UTC_TIMESTAMP(), UTC_TIMESTAMP())')->execute(['c' => $cid, 'ip' => $ip]);
            $aid = (int) $ctx->db->query("SELECT id FROM assets WHERE client_id = {$cid} AND ip = '{$ip}'")->fetchColumn();
            $ctx->db->prepare("INSERT IGNORE INTO services (asset_id, port, protocol, service_name, product, version, cpe, is_open, first_seen, last_seen)
                               VALUES (:a, 445, 'tcp', 'netbios-ssn', 'Samba smbd', :v, :cpe, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP())")
                ->execute(['a' => $aid, 'v' => $version, 'cpe' => 'cpe:/a:samba:samba:' . $version]);
        }
        App::vulnMatcher()->matchClient($cid, 50);
        App::findingsEngine()->refreshClient($cid);
        $conf = static function (string $ip) use ($ctx, $cid): array {
            return $ctx->db->query("SELECT sv.cve_id, sv.confidence FROM service_vulns sv JOIN services s ON s.id = sv.service_id JOIN assets a ON a.id = s.asset_id
                                    WHERE a.client_id = {$cid} AND a.ip = '{$ip}'")->fetchAll(PDO::FETCH_KEY_PAIR);
        };
        Assert::same(['CVE-2017-7494' => 'unverified'], $conf('192.0.2.141'), 'version "4": only the known-exploited CVE, unverified');
        Assert::same(['CVE-2017-7494' => 'confirmed'], $conf('192.0.2.142'), '4.6.3 is just below the fix: affected');
        Assert::same([], $conf('192.0.2.143'), '4.6.4 is the fixed version');
        Assert::same([], $conf('192.0.2.144'), '4.22.6 is far outside every range');

        $vague = $finding($ctx, $cid, 'vuln:192.0.2.141:445:CVE-2017-7494');
        $real = $finding($ctx, $cid, 'vuln:192.0.2.142:445:CVE-2017-7494');
        Assert::same('warn', (string) $vague['severity'], 'kept visible as a Warning');
        Assert::same('fail', (string) $real['severity'], 'a version inside the range still fails');
        // No ticket of its own and no "fix first", unlike the real one; the due date follows the Warning policy.
        $kev = $ctx->db->query('SELECT f.id, ' . \Sentinel\Findings\Confidence::kevSql() . ' AS k FROM findings f LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id WHERE f.id IN ('
            . (int) $vague['id'] . ',' . (int) $real['id'] . ')')->fetchAll(PDO::FETCH_KEY_PAIR);
        Assert::same(0, (int) $kev[(int) $vague['id']], 'not counted as known exploited for tickets and deadlines');
        Assert::same(1, (int) $kev[(int) $real['id']]);
        $tier = $ctx->db->query('SELECT f.id, ' . \Sentinel\Findings\FixFirst::tierSql() . ' FROM findings f WHERE f.id IN (' . (int) $vague['id'] . ',' . (int) $real['id'] . ')')->fetchAll(PDO::FETCH_KEY_PAIR);
        Assert::same(0, (int) $tier[(int) $vague['id']], 'not on Fix first');
        Assert::same(1, (int) $tier[(int) $real['id']], 'the real one is first on Fix first');
        App::fixWorkflow()->recomputeDue($cid);
        $policy = App::fixWorkflow()->policy();
        $due = $ctx->db->query('SELECT id, DATEDIFF(due_at, COALESCE(opened_at, first_seen)) FROM findings WHERE id IN (' . (int) $vague['id'] . ',' . (int) $real['id'] . ')')->fetchAll(PDO::FETCH_KEY_PAIR);
        Assert::same($policy['warn'], (int) $due[(int) $vague['id']], 'Warning deadline');
        Assert::same($policy['kev'], (int) $due[(int) $real['id']], 'known-exploited deadline');
        // The client page labels it.
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        Assert::contains('Unverified: no usable version range', $ctx->clientSection($admin, $cid, 'vulnerabilities'));
    },
    'the dry run lists what would close, change or stay, flags known-exploited closures, and writes nothing' => function (TestContext $ctx) use ($snapshot): void {
        // Matches as Sentinel stored them before 1.85.1: everything NVD's search returned, "confirmed".
        $ctx->db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES ('Recheck Example Ltd', 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO source_links (client_id, source, org_id, org_name, linked_at, last_sync_at, last_sync_status) VALUES ({$cid}, 'ninjaone', 'org-recheck-1', 'Recheck Org', UTC_TIMESTAMP(), UTC_TIMESTAMP(), 'ok')");
        $snapshot($ctx, $cid, ['k-1' => ['recheck-pc', 'Windows 11 Pro', [['Google Chrome', '159.0.8154.113'], ['Mozilla Firefox', '3.6.11']]]]);
        $ctx->db->exec("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, required_action) VALUES ('CVE-2009-2935', 'Google', 'Chrome', 'Test entry', '2026-01-01', '2026-01-22', 'Apply updates.')");
        foreach ([['Google Chrome', 'CVE-2009-2935'], ['Mozilla Firefox', 'CVE-2010-3765']] as [$product, $cve]) {
            $ctx->db->exec("INSERT INTO software_vulns (software_id, cve_id, confidence, first_seen, last_seen)
                            SELECT s.id, '{$cve}', 'confirmed', UTC_TIMESTAMP(), UTC_TIMESTAMP() FROM device_software s JOIN devices d ON d.id = s.device_id
                            WHERE d.client_id = {$cid} AND s.product = '{$product}'");
        }
        App::findingsEngine()->refreshClient($cid);
        $chrome = (int) $ctx->db->query("SELECT id FROM findings WHERE client_id = {$cid} AND finding_key = 'devvuln:ninjaone:k-1:Google Chrome'")->fetchColumn();
        Assert::true($chrome > 0, 'the old false positive exists (a known-exploited Fail)');
        $state = static fn (): string => md5(json_encode([
            $ctx->db->query('SELECT software_id, cve_id, confidence FROM software_vulns ORDER BY software_id, cve_id')->fetchAll(),
            $ctx->db->query('SELECT id, status, severity, evidence, updated_at FROM findings ORDER BY id')->fetchAll(),
            $ctx->db->query('SELECT query, cve_id, match_range FROM cpe_query_cves ORDER BY query, cve_id')->fetchAll(),
            $ctx->db->query('SELECT COUNT(*) FROM finding_events')->fetchColumn()]));
        $before = $state();

        $updater = App::feedUpdater();
        $read = static function (string $q) use ($updater): array {
            return array_column($updater->readQuery($q)['cves'], 'range', 'cve_id');
        };
        $result = (new \Sentinel\Vulns\CveRecheck($ctx->db, \Closure::fromCallable($read)))->run($cid);
        $by = array_column($result['rows'], null, 'id');
        Assert::same('close', $by[$chrome]['outcome'], 'Chrome 159: CVE-2009-2935 is outside its range, so the finding would close');
        Assert::true($by[$chrome]['kev_closing'], 'and it is flagged as a known-exploited finding that would close');
        $firefox = (int) $ctx->db->query("SELECT id FROM findings WHERE client_id = {$cid} AND finding_key = 'devvuln:ninjaone:k-1:Mozilla Firefox'")->fetchColumn();
        Assert::same('stay', $by[$firefox]['outcome'], 'Firefox 3.6.11 is inside the range: it stays a Fail');
        Assert::true(!$by[$firefox]['kev_closing'], 'a known-exploited CVE inside the range keeps counting');

        // The command line prints the same, writes a CSV, and changes nothing either.
        $csv = sys_get_temp_dir() . '/cve-recheck-' . bin2hex(random_bytes(4)) . '.csv';
        [$code, $out] = $ctx->cli('bin/cve-recheck.php', ['--client=' . $cid, '--csv=' . $csv]);
        Assert::same(0, $code, $out);
        Assert::contains('Would close: 1.', $out);
        Assert::contains('Known-exploited findings that would close or stop counting as known exploited: 1', $out);
        Assert::contains('#' . $chrome . ' Recheck Example Ltd', $out);
        Assert::contains($chrome . ',"Recheck Example Ltd",recheck-pc,', (string) file_get_contents($csv));
        @unlink($csv);
        Assert::same($before, $state(), 'a dry run writes nothing');
        $ctx->db->exec("DELETE FROM kev_catalog WHERE cve_id = 'CVE-2009-2935'");
    },
    'mixed groups: an unverified known-exploited CVE never leads; decisions reopen for what they never covered' => function (TestContext $ctx) use ($snapshot, $finding): void {
        $db = $ctx->db;
        $db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES ('Mixed Example Ltd', 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $db->lastInsertId();
        $db->exec("INSERT INTO source_links (client_id, source, org_id, org_name, linked_at, last_sync_at, last_sync_status) VALUES ({$cid}, 'ninjaone', 'org-mixed-1', 'Mixed Org', UTC_TIMESTAMP(), UTC_TIMESTAMP(), 'ok')");
        $snapshot($ctx, $cid, ['m-1' => ['mixed-pc', 'Windows 11 Pro', [['Google Chrome', '159.0.8154.113']]]]);
        $db->exec("REPLACE INTO cves (cve_id, summary, cvss_score, cvss_severity, cvss_version, fetched_at) VALUES ('CVE-2097-0001', 'Made up.', 7.5, 'HIGH', '3.1', UTC_TIMESTAMP()),
                   ('CVE-2097-0002', 'Made up.', 9.8, 'CRITICAL', '3.1', UTC_TIMESTAMP()), ('CVE-2097-0003', 'Made up.', 9.1, 'CRITICAL', '3.1', UTC_TIMESTAMP())");
        $db->exec("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, required_action) VALUES ('CVE-2097-0002', 'Example', 'Example', 'Test entry', '2026-01-01', '2026-01-22', 'Update.')");
        $sw = (int) $db->query("SELECT s.id FROM device_software s JOIN devices d ON d.id = s.device_id WHERE d.client_id = {$cid}")->fetchColumn();
        $set = static function (array $cves) use ($db, $sw, $cid): array {
            $db->exec("DELETE FROM software_vulns WHERE software_id = {$sw}");
            foreach ($cves as $cve => $conf) {
                $db->exec("INSERT INTO software_vulns (software_id, cve_id, confidence, first_seen, last_seen) VALUES ({$sw}, '{$cve}', '{$conf}', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
            }
            return App::findingsEngine()->refreshClient($cid);
        };
        $key = 'devvuln:ninjaone:m-1:Google Chrome';
        $decide = static function (string $status) use ($db, $cid): void {
            $db->exec("UPDATE findings SET status = '{$status}' WHERE client_id = {$cid}");
        };

        // A confirmed High beside a higher-scoring unverified known-exploited CVE.
        $set(['CVE-2097-0001' => 'confirmed', 'CVE-2097-0002' => 'unverified']);
        $f = $finding($ctx, $cid, $key);
        Assert::same('CVE-2097-0001', (string) $f['cve_id'], 'the confirmed CVE leads');
        Assert::same('warn', (string) $f['severity']);
        Assert::notContains('Known exploited', (string) $f['title']);
        Assert::contains('1 of these CVEs are unverified', (string) $f['detail'], 'not called confirmed');
        Assert::contains('CVE-2097-0002', (string) $f['detail'], 'still shown');
        $sql = static fn (string $expr): int => (int) $db->query("SELECT {$expr} FROM findings f LEFT JOIN kev_catalog k ON k.cve_id = f.cve_id WHERE f.id = " . (int) $f['id'])->fetchColumn();
        Assert::same(0, $sql(\Sentinel\Findings\Confidence::kevSql()), 'no known-exploited ticket or deadline');
        Assert::same(0, $sql(\Sentinel\Findings\FixFirst::tierSql()), 'not on Fix first');

        // False positive: the group was confirmed already; the listed CVE's own match gets stronger.
        $decide('false_positive');
        $set(['CVE-2097-0001' => 'confirmed', 'CVE-2097-0002' => 'unverified']);
        Assert::same('false_positive', $finding($ctx, $cid, $key)['status'], 'nothing changed: kept');
        $set(['CVE-2097-0001' => 'confirmed']);
        $set(['CVE-2097-0001' => 'confirmed', 'CVE-2097-0002' => 'unverified']);
        Assert::same('false_positive', $finding($ctx, $cid, $key)['status'], 'a CVE that drops out for a run and comes back: kept');
        $stats = $set(['CVE-2097-0001' => 'confirmed', 'CVE-2097-0002' => 'confirmed']);
        Assert::same('open', $finding($ctx, $cid, $key)['status'], 'unverified to confirmed inside a confirmed group: reopened');
        Assert::same([(int) $f['id']], $stats['reopened_ids'], 'and alerted');

        // Accepted: a Fail was accepted; ordinary changes keep it, a new known-exploited or Fail-grade CVE reopens it.
        $set(['CVE-2097-0003' => 'confirmed']);
        $decide('accepted');
        $set(['CVE-2097-0003' => 'confirmed', 'CVE-2097-0001' => 'confirmed']);
        Assert::same('accepted', $finding($ctx, $cid, $key)['status'], 'a new High (Warning grade) stays covered');
        $set(['CVE-2097-0003' => 'confirmed', 'CVE-2097-0002' => 'unverified']);
        Assert::same('accepted', $finding($ctx, $cid, $key)['status'], 'an unverified one too');
        $stats = $set(['CVE-2097-0003' => 'confirmed', 'CVE-2097-0002' => 'confirmed']);
        Assert::same('open', $finding($ctx, $cid, $key)['status'], 'a confirmed known-exploited CVE was never accepted');
        Assert::same([(int) $f['id']], $stats['reopened_ids'], 'alerted');
        Assert::contains('CVE-2097-0002', (string) $db->query('SELECT note FROM finding_events WHERE finding_id = ' . (int) $f['id'] . " AND event = 'evidence_changed' ORDER BY id DESC LIMIT 1")->fetchColumn());
        // The accepted CVE itself becomes known exploited.
        $set(['CVE-2097-0003' => 'confirmed']);
        $decide('accepted');
        $db->exec("REPLACE INTO kev_catalog (cve_id, vendor, product, name, date_added, due_date, required_action) VALUES ('CVE-2097-0003', 'Example', 'Example', 'Test entry', '2026-01-01', '2026-01-22', 'Update.')");
        $set(['CVE-2097-0003' => 'confirmed']);
        Assert::same('open', $finding($ctx, $cid, $key)['status'], 'known exploited since it was accepted: reopened');
        // Stored before CVE lists were kept, details cut short: today's list becomes the baseline, nothing reopens.
        $decide('accepted');
        $db->exec("UPDATE findings SET cve_set = NULL, detail = 'CVEs: CVE-2097-0009 …' WHERE id = " . (int) $f['id']);
        $set(['CVE-2097-0003' => 'confirmed']);
        Assert::same('accepted', $finding($ctx, $cid, $key)['status'], 'unknown baseline: kept');
        Assert::same('CVE-2097-0003:3fk', $finding($ctx, $cid, $key)['cve_set']);
        // A server's missing updates (a different kind of evidence): known-exploited CVEs only.
        $row = ['evidence' => 'linux_updates|a|3', 'cve_set' => '', 'detail' => '', 'cve_id' => 'CVE-2097-0001'];
        Assert::same(['CVE-2097-0002'], FindingsEngine::newSerious('linux:1:linux_updates', $row, ['evidence' => 'linux_updates|b|4', 'cves' => ['CVE-2097-0002' => 'k']]));
        Assert::same([], FindingsEngine::newSerious('linux:1:linux_updates', ['cve_set' => null] + $row, ['evidence' => 'linux_updates|b|4', 'cves' => ['CVE-2097-0002' => 'k']]), 'no baseline yet');
        $db->exec("DELETE FROM kev_catalog WHERE cve_id LIKE 'CVE-2097-%'");
    },
    'a false positive stays when only the version changes; a new CVE or a stronger match reopens it' => function (TestContext $ctx) use ($client, $snapshot, $finding, $devices): void {
        $cid = $client($ctx);
        $key = 'devvuln:ninjaone:r-old:Mozilla Firefox';
        $f = $finding($ctx, $cid, $key);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $admin->submit('/findings/' . (int) $f['id'], '/findings/' . (int) $f['id'] . '/triage', ['status' => 'false_positive', 'note' => 'Test: vendor build checked.']);
        Assert::same('false_positive', $finding($ctx, $cid, $key)['status']);

        // Firefox updates from 3.6.11 to 3.6.10 data-wise (same CVEs, still in range): only the version changed.
        $devices['r-old'][2][0] = ['Mozilla Firefox', '3.6.10'];
        $snapshot($ctx, $cid, $devices);
        App::vulnMatcher()->matchSoftware(App::inventory(), $cid, 50);
        App::findingsEngine()->refreshClient($cid);
        $f = $finding($ctx, $cid, $key);
        Assert::same('false_positive', $f['status'], 'version-only change: the decision is kept');
        Assert::contains('Mozilla Firefox 3.6.10', (string) $f['evidence'], 'the evidence follows the version');
        Assert::same('version_changed', (string) $ctx->db->query('SELECT event FROM finding_events WHERE finding_id = ' . (int) $f['id'] . ' ORDER BY id DESC LIMIT 1')->fetchColumn());

        // Better data: a new CVE is listed for this version. The decision no longer covers it: reopened.
        $ctx->db->exec("INSERT INTO cpe_query_cves (query, cve_id, platforms, match_range) VALUES ('cpe:2.3:a:mozilla:firefox:3.6.10', 'CVE-2009-2935', '', 'in')");
        App::vulnMatcher()->matchSoftware(App::inventory(), $cid, 0);
        App::findingsEngine()->refreshClient($cid);
        $f = $finding($ctx, $cid, $key);
        Assert::same('open', $f['status'], 'a new CVE reopens it');
        Assert::same('evidence_changed', (string) $ctx->db->query('SELECT event FROM finding_events WHERE finding_id = ' . (int) $f['id'] . ' ORDER BY id DESC LIMIT 1')->fetchColumn());

        // Unit rules: confidence going up reopens; going down, or the same CVEs, keeps the decision.
        $row = ['evidence' => 'unverified|Example 1.0', 'cve_set' => 'CVE-2099-0001', 'detail' => '', 'cve_id' => 'CVE-2099-0001'];
        $now = ['evidence' => 'confirmed|Example 1.1', 'cves' => ['CVE-2099-0001'], 'cve_id' => 'CVE-2099-0001'];
        Assert::true(!FindingsEngine::decisionHolds('devvuln:x', $row, $now), 'unverified to confirmed reopens');
        Assert::true(FindingsEngine::decisionHolds('devvuln:x', ['evidence' => 'confirmed|Example 1.0'] + $row, ['evidence' => 'unverified|Example 1.1'] + $now), 'confirmed to unverified keeps it');
        Assert::true(!FindingsEngine::decisionHolds('port:x', ['evidence' => 'a'] + $row, ['evidence' => 'b'] + $now), 'other findings: any change reopens, as before');
        // Rows from before 1.85.1 (no CVE list): read from the details.
        $legacy = ['evidence' => 'confirmed|Google Chrome 159.0.8154.113', 'cve_set' => null, 'detail' => 'CVEs: CVE-2099-0001, CVE-2099-0002 Update Google Chrome.', 'cve_id' => 'CVE-2099-0001'];
        Assert::true(FindingsEngine::decisionHolds('devvuln:x', $legacy, ['evidence' => 'confirmed|Google Chrome 159.0.8154.120', 'cves' => ['CVE-2099-0002'], 'cve_id' => 'CVE-2099-0002']), 'legacy: same CVEs, new version: kept');
        Assert::true(!FindingsEngine::decisionHolds('devvuln:x', $legacy, ['evidence' => 'confirmed|Google Chrome 159.0.8154.120', 'cves' => ['CVE-2099-0003'], 'cve_id' => 'CVE-2099-0003']), 'legacy: a new CVE reopens');

        $ctx->db->exec("DELETE FROM kev_catalog WHERE cve_id IN ('CVE-2010-3765', 'CVE-2017-7494')");
    },
];
