<?php

declare(strict_types=1);

/**
 * End-to-end tests for the edge-device and admin-page checks (1.77).
 *
 * - The curated daily set: Sentinel's own templates only, GET only, every match needs content proof (a status code
 *   alone never counts), and at most 40 distinct requests per web service.
 * - The daily external scan against mock devices (tests/fixtures/sites/edge-*.json, served by the TLS/plain mock
 *   server through the suite's redirects): a FortiGate admin page (Fail, replacing the generic page-title finding),
 *   an Ivanti Connect Secure portal whose version is matched to a made-up CVE, an Exchange 2016 OWA past end of
 *   support, and a shop with the newer exposed files (content of those files is never stored).
 * - A partial run (no answer) keeps the previous results, so a hiccup never resolves a finding.
 *
 * Never scans real hosts: every connection goes to local mocks. Made-up names and addresses only.
 */

use Sentinel\Checks\Engine;
use Sentinel\Checks\Template;
use Sentinel\Checks\TemplatePack;
use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

/** A client with the four mock devices in scope, scanned once by the daily scan. */
$setup = static function (TestContext $ctx): int {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Edge Example'")->fetchColumn();
    if ($cid > 0) {
        return $cid;
    }
    $admin = $ctx->login('admin', 'Admin-Pass-0001!');
    $res = $admin->submit('/clients/new', '/clients', ['name' => 'Edge Example', 'itflow_client_id' => '', 'timezone' => 'UTC',
        'scan_window_start' => '00:00', 'scan_window_end' => '23:59', 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
    $cid = (int) basename((string) $res->location());
    $admin->submit('/clients/' . $cid . '/authorisations/new', '/clients/' . $cid . '/authorisations', [
        'approved_by_name' => 'Kim Example', 'approved_by_role' => 'Owner', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400),
        'valid_until' => gmdate('Y-m-d', time() + 86400 * 200), 'document_ref' => '', 'notes' => '',
        'scope' => "203.0.113.140\n203.0.113.141\n203.0.113.142\n203.0.113.143", 'confirm' => '1']);
    $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/scan', []);
    $job = (int) $ctx->db->query("SELECT MAX(id) FROM scan_jobs WHERE client_id = {$cid}")->fetchColumn();
    $ctx->cli('bin/worker.php', ['--no-schedule', '--job=' . $job]);
    return $cid;
};
$finding = static fn (TestContext $ctx, int $cid, string $key): ?array => $ctx->db->query("SELECT severity, status, finding_type, title, detail FROM findings WHERE client_id = {$cid} AND finding_key = " . $ctx->db->quote($key))->fetch() ?: null;

return [
    'the daily edge set is small, read-only and needs content proof' => function (TestContext $ctx): void {
        $pack = new TemplatePack();
        $daily = $pack->daily();
        Assert::true(count($daily) >= 30, 'daily set: ' . count($daily) . ' checks');
        $urls = [];
        foreach ($daily as $t) {
            Assert::true(str_starts_with($t['id'], 'sentinel-') && ($t['sentinel']['set'] ?? '') === 'daily', $t['id'] . ' is a Sentinel daily check');
            Assert::true(in_array($t['sentinel']['kind'], Template::KINDS, true), $t['id'] . ' has a known kind');
            foreach ($t['requests'] as $req) {
                foreach ($req['calls'] as $call) {
                    Assert::same('GET', $call['method'], $t['id'] . ' only reads');
                    $urls[$call['url']] = true;
                }
            }
        }
        Assert::true(count($urls) <= 40, 'at most 40 distinct requests per web service, got ' . count($urls));
        // Content proof: every request has a word, regex or dsl matcher (a 200 alone proves nothing).
        foreach (glob(dirname(__DIR__, 2) . '/src/Checks/curated/sentinel-*.json') as $file) {
            foreach (json_decode((string) file_get_contents($file), true)['templates'] as $raw) {
                foreach ($raw['http'] as $r) {
                    $types = array_column($r['matchers'], 'type');
                    Assert::true(array_intersect($types, ['word', 'regex', 'dsl']) !== [], $raw['id'] . ' needs content proof');
                }
            }
        }
        // A run against a service that answers nothing useful sends each distinct request once and finds nothing.
        $sent = [];
        $http = static function (string $method, string $url) use (&$sent): \Sentinel\Checks\Response {
            $sent[] = $method . ' ' . $url;
            return new \Sentinel\Checks\Response(404, ['Content-Type: text/html'], '<html><title>Not found</title></html>', 'HTTP/1.1 404 Not Found');
        };
        $run = (new Engine($daily, \Closure::fromCallable($http), \Closure::fromCallable(static fn (): ?string => null), 'test'))
            ->run('203.0.113.140', [['port' => 443, 'service' => 'https']], static fn (): bool => false);
        Assert::same([], $run['matches'], 'nothing matches a plain 404 site');
        Assert::true($run['complete'], 'the run is complete');
        Assert::same(count(array_unique($sent)), count($sent), 'each request is sent once');
        Assert::true(count($sent) <= 40, 'requests sent: ' . count($sent));
        // The engagement pack carries the curated checks too (both sets), ahead of the library pack.
        $ids = array_column($pack->templates(), 'id');
        Assert::true(in_array('sentinel-fortigate-admin', $ids, true) && in_array('sentinel-backup-archive', $ids, true), 'engagements run the curated checks');
        Assert::same(0, $pack->skipped(), 'no template skipped');
    },
    'the daily scan recognizes edge devices and their versions' => function (TestContext $ctx) use ($setup, $finding): void {
        $cid = $setup($ctx);
        $fg = $finding($ctx, $cid, 'edge:203.0.113.140:443:sentinel-fortigate-admin');
        Assert::true($fg !== null && $fg['severity'] === 'fail' && $fg['finding_type'] === 'web', 'FortiGate admin page is a Fail');
        Assert::contains('Fortinet FortiGate management page reachable from the internet', (string) $fg['title']);
        Assert::contains('no sign-in was tried', (string) $fg['detail']);
        Assert::same(null, $finding($ctx, $cid, 'web:203.0.113.140:443:firewall_admin'), 'the product finding replaces the generic page-title finding');

        $iv = $finding($ctx, $cid, 'edge:203.0.113.141:443:sentinel-ivanti-connect-secure');
        Assert::true($iv !== null && $iv['severity'] === 'warn', 'a VPN portal is a Warning');
        Assert::contains('Ivanti Connect Secure 22.7.1.1234', (string) $iv['title']);
        $comp = $ctx->db->query("SELECT wc.kind, wc.cpe FROM web_components wc JOIN web_pages w ON w.id = wc.web_page_id JOIN assets a ON a.id = w.asset_id
                                 WHERE a.ip = '203.0.113.141' AND wc.name = 'Ivanti Connect Secure'")->fetch();
        Assert::true($comp !== false && $comp['kind'] === 'edge' && $comp['cpe'] === 'cpe:/a:ivanti:connect_secure:22.7.1.1234', 'the version is stored as a component with its CPE');
        $ctx->cli('bin/feeds.php'); // fetches the pending match and re-grades
        $cve = $finding($ctx, $cid, 'webvuln:203.0.113.141:443:Ivanti Connect Secure:CVE-2099-0771');
        Assert::true($cve !== null && $cve['severity'] === 'fail' && $cve['finding_type'] === 'vuln', 'a critical CVE for the version is a Fail');

        $eol = $finding($ctx, $cid, 'edge:203.0.113.142:443:sentinel-exchange-eol');
        Assert::true($eol !== null && $eol['severity'] === 'fail', 'Exchange 2016 is past end of support: Fail');
        Assert::contains('Microsoft Exchange Server 15.1.2507.39', (string) $eol['title']);
        $owa = $finding($ctx, $cid, 'edge:203.0.113.142:443:sentinel-exchange-owa');
        Assert::true($owa !== null && $owa['severity'] === 'warn', 'the OWA portal itself is a Warning');

        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'edge:203.0.113.143:%'")->fetchColumn(),
            'a plain shop is not mistaken for a device');
        foreach (['exposed_htpasswd', 'exposed_config', 'exposed_actuator', 'exposed_svn'] as $code) {
            $f = $finding($ctx, $cid, 'site:203.0.113.143:80:' . $code);
            Assert::true($f !== null && $f['severity'] === 'fail', $code . ' is a Fail');
        }
        $stored = (string) $ctx->db->query("SELECT GROUP_CONCAT(checks) FROM web_pages w JOIN assets a ON a.id = w.asset_id WHERE a.client_id = {$cid}")->fetchColumn();
        Assert::notContains('made-up-test-password', $stored, 'content of exposed files is never stored');
        Assert::notContains('apr1', $stored);
    },
    'a run without answers keeps the previous edge results' => function (TestContext $ctx) use ($setup): void {
        $cid = $setup($ctx);
        $assetId = (int) $ctx->db->query("SELECT id FROM assets WHERE client_id = {$cid} AND ip = '203.0.113.141'")->fetchColumn();
        $store = new \Sentinel\Web\WebsiteRepository($ctx->db);
        $before = $store->previousChecks($assetId, 443)['edge'] ?? [];
        Assert::true(count($before) >= 1, 'the scan stored edge results');
        // A worker whose edge engine gets no answer at all (the device is down, or the network dropped).
        $dead = static fn (): Engine => new Engine((new TemplatePack())->daily(), \Closure::fromCallable(static fn (): ?\Sentinel\Checks\Response => null),
            \Closure::fromCallable(static fn (): ?string => null), 'test');
        $worker = (new \ReflectionClass(\Sentinel\Scanning\ScanWorker::class))->newInstanceWithoutConstructor();
        $checks = (function () use ($dead, $store, $assetId): array {
            $this->edgeEngine = $dead;
            $this->websiteStore = $store;
            return $this->edgeChecks(['issues' => []], '203.0.113.141', 443, 'https', $assetId, static fn (): bool => false);
        })->call($worker);
        Assert::same(array_column($before, 'id'), array_column($checks['edge'], 'id'), 'previous results kept');
        Assert::same('cpe:/a:ivanti:connect_secure', $checks['components'][0]['cpe'] ?? '', 'the component is kept too');
    },
];
