<?php

declare(strict_types=1);

/**
 * End-to-end tests for the dashboards: the command view and client consoles,
 * the risk score, the 60-second refresh fragments (signed-in only, marked
 * with X-Sentinel-Fragment, escaped), and the trend from recorded counts.
 * Runs late (file name) so earlier tests have created clients, scans and findings.
 */

use Sentinel\Dashboard\DashboardData;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

return [
    'risk score (1.74.1): four capped parts adding up to 100; each problem once per client; routine patching alone at most 17' => function (TestContext $ctx): void {
        // Made-up findings, scored directly (the same rule as the dashboard, reports and API).
        $f = static fn (string $key, string $sev, string $src, string $type, string $target, string $cve = '', bool $kev = false): array
            => ['finding_key' => $key, 'severity' => $sev, 'source' => $src, 'finding_type' => $type, 'target' => $target, 'cve_id' => $cve, 'in_kev' => $kev];
        Assert::same(0, DashboardData::rate([])['score'], 'nothing open: 0');
        // The same browser CVE on six computers is one problem (spread x1.65), not six: 6 of 17.
        $six = [];
        foreach (['PC-A', 'PC-B', 'PC-C', 'PC-D', 'PC-E', 'PC-F'] as $pc) {
            $six[] = $f('devvuln:ninjaone:' . $pc . ':Browser', 'fail', 'ninjaone', 'vuln', $pc, 'CVE-2099-0101');
        }
        $r = DashboardData::rate($six);
        Assert::same(['patching' => 6, 'score' => 6, 'level' => 'attention'], ['patching' => $r['parts']['patching'], 'score' => $r['score'], 'level' => $r['level']]);
        Assert::true(DashboardData::rate([$six[0]])['score'] < $r['score'], 'more computers add a little');
        // Routine patching alone never passes 17, however much there is: Needs attention at most, never At risk.
        $lots = [];
        for ($i = 0; $i < 400; $i++) {
            $lots[] = $f('devvuln:ninjaone:pc' . ($i % 40) . ':App' . $i, $i % 3 === 0 ? 'fail' : 'warn', 'ninjaone', $i % 5 === 0 ? 'patch' : 'vuln', 'pc' . ($i % 40), 'CVE-2099-' . (1000 + $i));
        }
        $r = DashboardData::rate($lots);
        Assert::true($r['score'] <= 17 && $r['score'] >= 15 && $r['level'] === 'attention', 'patching alone: ' . $r['score']);
        // A known-exploited CVE inside the network weighs heavily (its own part), the same CVE on two machines once.
        $kev = [$f('devvuln:ninjaone:SRV1:Samba', 'fail', 'agent', 'vuln', '10.1.2.12', 'CVE-2099-0102', true),
                $f('devvuln:ninjaone:SRV2:Samba', 'fail', 'agent', 'vuln', '10.1.1.25', 'CVE-2099-0102', true)];
        $r = DashboardData::rate($kev);
        Assert::same([0, 0, 0, 11], [$r['parts']['external'], $r['parts']['config'], $r['parts']['patching'], $r['parts']['exploited']]);
        Assert::same('attention', $r['level'], 'inside the network: not At risk on its own');
        // Risky configuration groups by check: SMBv1 on three servers is one problem.
        $smb = [];
        foreach (['S1', 'S2', 'S3'] as $s) {
            $smb[] = $f('proto:agent:' . $s . ':smb1', 'fail', 'agent', 'device', $s);
        }
        Assert::same(6, DashboardData::rate($smb)['parts']['config']);
        // Internet exposure: one service with twenty CVEs is one problem; an external known-exploited Fail is At risk.
        $svc = [];
        for ($i = 0; $i < 20; $i++) {
            $svc[] = $f('vuln:203.0.113.5:443:CVE-2099-2' . $i, 'fail', 'external', 'vuln', '203.0.113.5:443', 'CVE-2099-2' . $i);
        }
        Assert::same(9, DashboardData::rate($svc)['score'], 'one exposed service, not twenty problems');
        $svc[] = $f('vuln:203.0.113.5:443:CVE-2099-0103', 'fail', 'external', 'vuln', '203.0.113.5:443', 'CVE-2099-0103', true);
        $r = DashboardData::rate($svc);
        Assert::same([17, 'risk', 1], [$r['score'], $r['level'], $r['external_kev_fail']]);
        // 1.74 review: pen-test findings group by check, not by port (SMBv1 and SMB signing on port 445 are two problems);
        // the same software at different versions on different PCs is one problem.
        $pt = [$f('pentest:smb1:agent:10.1.1.5:445', 'fail', 'agent', 'pentest', '10.1.1.5:445'),
               $f('pentest:smb_signing:agent:10.1.1.6:445', 'warn', 'agent', 'pentest', '10.1.1.6:445')];
        Assert::same(6, DashboardData::rate($pt)['parts']['config'], 'two pen-test checks: two problems (10 + 2 points)');
        $versions = [$f('devvuln:ninjaone:PC-A:Browser', 'fail', 'ninjaone', 'vuln', 'PC-A', 'CVE-2099-0201'),
                     $f('devvuln:ninjaone:PC-B:Browser', 'fail', 'ninjaone', 'vuln', 'PC-B', 'CVE-2099-0202')];
        Assert::same(DashboardData::rate([$six[0], $six[1]])['parts']['patching'], DashboardData::rate($versions)['parts']['patching'], 'one product, two versions: one problem');
        // The parts always add up to the score shown.
        $all = array_merge($kev, $smb, $six, $pt);
        $r = DashboardData::rate($all);
        Assert::same($r['score'], array_sum($r['parts']));
        // 1.74.1: other internet-side checks group by check too: a self-signed certificate on four addresses is one problem.
        $self = [];
        foreach (['203.0.113.4', '203.0.113.5', '203.0.113.6', '203.0.113.7'] as $ip) {
            $self[] = $f('tls:' . $ip . ':443::self_signed', 'warn', 'external', 'tls', $ip . ':443');
        }
        Assert::same(3, DashboardData::rate($self)['parts']['external'], 'one problem on four addresses (2 points x 1.5)');
        // 1.74.1: internet exposure of 25 or more (about four serious internet-facing problems) is At risk on its own.
        $exposed = [];
        foreach ([3389, 445, 23, 21] as $port) {
            $exposed[] = $f('port:203.0.113.9:' . $port, 'fail', 'external', 'port', '203.0.113.9:' . $port);
        }
        Assert::same([27, 'risk'], [DashboardData::rate($exposed)['score'], DashboardData::rate($exposed)['level']], 'four serious ports open to the internet');
        Assert::same('attention', DashboardData::rate(array_slice($exposed, 0, 3))['level'], 'three: Needs attention');
        // The ceilings add up to 100.
        Assert::same(100, array_sum(array_column(DashboardData::PARTS, 'cap')));
        // Everything at once stays at or below 100.
        Assert::true(DashboardData::rate(array_merge($lots, $kev, $smb, $svc))['score'] <= 100, 'at most 100');
        // Accepted risks, false positives and Info findings never reach rate(); Info rows passed by mistake are skipped.
        Assert::same(0, DashboardData::rate([$f('x', 'info', 'external', 'port', 't')])['score']);
    },
    'count-based estimate (the 1.58 rule, used for history days without a score) and the levels' => function (TestContext $ctx): void {
        Assert::same(0, DashboardData::score([0, 0, 0]));
        Assert::same(3, DashboardData::score([0, 0, 1]), 'one external Warning');
        Assert::same(15, DashboardData::score([0, 1, 0]), 'one external Fail');
        Assert::same(28, DashboardData::score([1, 1, 0]), 'one external known-exploited Fail (counts 20, not 20 + 10)');
        Assert::same(63, DashboardData::score([3, 3, 0]), 'three of them');
        Assert::same(58, DashboardData::score([1, 3, 6]));
        Assert::same(6, DashboardData::score([0, 0, 0], [0, 1, 0]), 'the same Fail inside the network (a printer) counts 40%');
        Assert::same(81, DashboardData::score([0, 10, 0]), 'ten external Fails: high, not yet 100');
        Assert::same(98, DashboardData::score([5, 10, 50]), 'only a lot of serious exposure (5 known-exploited, 10 Fails, 50 Warnings) comes close to 100');
        Assert::same(['risk', 'risk', 'attention', 'attention', 'good'], [
            DashboardData::level(28, 1, 1),   // an external known-exploited Fail: At risk whatever the score
            DashboardData::level(55, 0, 6),   // 50+
            DashboardData::level(40, 0, 4),   // 15-49
            DashboardData::level(6, 0, 1),    // any Fail (e.g. inside the network)
            DashboardData::level(3, 0, 0),    // a Warning or two
        ]);
    },
    'command view and client console show the panels; refresh fragments are signed-in only' => function (TestContext $ctx): void {
        if ((int) $ctx->db->query('SELECT COUNT(*) FROM clients WHERE is_archived = 0')->fetchColumn() === 0) {
            $ctx->db->exec("INSERT INTO clients (name, timezone, created_at, updated_at) VALUES ('Dashboard Example', 'UTC', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        }
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $dash = $admin->get('/')->body;
        foreach (['Threat level', 'Client risk grid', 'Top exposures', 'Activity', 'Attack surface', 'Certificates, next 30 days', 'Worker', 'data-refresh-url="/dashboard/live"', 'class="gauge'] as $s) {
            Assert::contains($s, $dash);
        }
        // 1.57: the threat level is a sonar of every client: a dot per client, linking to it, its name escaped.
        Assert::contains('class="sonar"', $dash);
        $ctx->db->exec("INSERT INTO clients (name, timezone, created_at, updated_at) VALUES ('Sonar <b>Example</b>', 'UTC', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $sonarId = (int) $ctx->db->lastInsertId();
        // At risk (an internet-facing known-exploited Fail among them, 1.74.1), so it is drawn even when there are more clients than the sonar shows.
        $ctx->db->exec("INSERT IGNORE INTO kev_catalog (cve_id, vendor, product, name) VALUES ('CVE-2099-0577', 'Example', 'Example', 'Made-up test entry')");
        for ($i = 0; $i < 8; $i++) {
            $ctx->db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, status, first_seen, last_seen, opened_at, due_at)
                            VALUES ({$sonarId}, 'port:203.0.113.101:2{$i}', 'port', 'fail', 'Telnet open', '', '203.0.113.101:2{$i}', 'x', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        }
        $ctx->db->exec("UPDATE findings SET cve_id = 'CVE-2099-0577' WHERE client_id = {$sonarId} AND finding_key = 'port:203.0.113.101:20'");
        $dash = $admin->get('/')->body;
        $active = (int) $ctx->db->query('SELECT COUNT(*) FROM clients WHERE is_archived = 0')->fetchColumn();
        // Drawn when it is among the first SONAR_MAX of the dashboard's own ranking.
        $rank = array_search($sonarId, array_column((new \Sentinel\Dashboard\DashboardData(\Sentinel\Core\App::db(), \Sentinel\Core\App::settings(), null))->clients(), 'id'), true);
        if ($rank !== false && $rank < \Sentinel\Dashboard\Svg::SONAR_MAX) {
            Assert::contains('<a href="/clients/' . $sonarId . '" class="sn-dot sn-risk"', $dash, 'a dot links to its client');
            Assert::contains('<title>Sonar &lt;b&gt;Example&lt;/b&gt; · ', $dash, 'hover text escaped');
        }
        if ($active > \Sentinel\Dashboard\Svg::SONAR_MAX) {
            Assert::contains(($active - \Sentinel\Dashboard\Svg::SONAR_MAX) . ' more not drawn', $dash, 'the rest are counted');
        }
        Assert::notContains('Sonar <b>Example</b>', $dash);
        Assert::true(preg_match_all('/class="sn-dot /', $dash) === min(\Sentinel\Dashboard\Svg::SONAR_MAX, (int) $ctx->db->query('SELECT COUNT(*) FROM clients WHERE is_archived = 0')->fetchColumn()), 'one dot per active client, up to the limit');
        Assert::notContains('style="', substr($dash, (int) strpos($dash, '<svg class="sonar"'), (int) strpos($dash, '</svg>', (int) strpos($dash, '<svg class="sonar"')) - (int) strpos($dash, '<svg class="sonar"')), 'no inline style (strict CSP)');
        Assert::notContains('class="sn-dot sn-good">', $dash, 'dots are out of the tab order (1.57.1: tabindex -1)');
        // 1.57.1: 60 clients with the same score (all Good) never overlap: every pair of dots at least 12px apart.
        $many = array_map(static fn (int $i): array => ['id' => 1 + $i * 13, 'name' => 'Spread ' . $i . ' Example', 'score' => 0, 'level' => 'good'], range(0, 59));
        $svg = \Sentinel\Dashboard\Svg::sonar($many, 0, 'good', 'test', []);
        preg_match_all('/class="sn-blip" cx="([0-9.]+)" cy="([0-9.]+)"/', $svg, $mm, PREG_SET_ORDER);
        Assert::same(60, count($mm), 'sixty dots');
        $gap = INF;
        foreach ($mm as $i => $p) {
            foreach (array_slice($mm, $i + 1) as $q) {
                $gap = min($gap, hypot((float) $p[1] - (float) $q[1], (float) $p[2] - (float) $q[2]));
            }
        }
        Assert::true($gap >= 12, 'dots at least 12px apart (closest ' . round($gap, 1) . ')');
        $ctx->db->exec("DELETE FROM findings WHERE client_id = {$sonarId}");
        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$sonarId}");
        $live = $admin->get('/dashboard/live');
        Assert::same(200, $live->status);
        Assert::same('1', $live->header('x-sentinel-fragment'));
        Assert::notContains('<html', $live->body, 'a fragment, not a page');
        Assert::contains('Client risk grid', $live->body);
        Assert::notContains('<script', $live->body, 'scan data in the panels is escaped');

        $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE is_archived = 0 ORDER BY id LIMIT 1")->fetchColumn();
        $page = $ctx->clientPages($admin, (int) $cid);
        Assert::contains('data-refresh-url="/clients/' . $cid . '/overview?range=90"', $page);
        $scanned = (int) $ctx->db->query("SELECT COUNT(*) FROM scan_jobs WHERE client_id = {$cid} AND finished_at IS NOT NULL AND job_type <> 'verify'")->fetchColumn() > 0
            || (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND status = 'open'")->fetchColumn() > 0;
        Assert::contains($scanned ? 'RISK / 100' : 'Not scanned yet', $page, 'a score once scanned, never a "good" score before');
        $frag = $admin->get('/clients/' . $cid . '/overview');
        Assert::same('1', $frag->header('x-sentinel-fragment'));
        Assert::status(404, $admin->get('/clients/999999/overview'));

        $anon = $ctx->client();
        $res = $anon->get('/dashboard/live');
        Assert::true($res->status === 303 && $res->header('x-sentinel-fragment') === null, 'signed-out: redirected, never a fragment');
        Assert::same(null, $anon->get('/clients/' . $cid . '/overview')->header('x-sentinel-fragment'));

        // The trend uses recorded daily counts.
        $ctx->db->exec("INSERT IGNORE INTO finding_stats (client_id, day, fail_open, warn_open) VALUES ({$cid}, UTC_DATE() - INTERVAL 3 DAY, 7, 2), ({$cid}, UTC_DATE() - INTERVAL 2 DAY, 5, 4)");
        $page = $ctx->clientPages($admin, (int) $cid);
        Assert::contains('class="trend"', $page);
        Assert::notContains('The trend builds up day by day', substr($page, 0, (int) strpos($page, 'id="findings"')));
    },
    'background refreshes never keep a session alive; ranking: level, then score; internal findings weigh less (1.58)' => function (TestContext $ctx): void {
        $uid = (int) $ctx->db->query("SELECT id FROM users WHERE username = 'admin'")->fetchColumn();
        $sv = (int) $ctx->db->query("SELECT session_version FROM users WHERE id = {$uid}")->fetchColumn();
        $old = time() - 1000;
        $_SESSION = ['uid' => $uid, 'auth_at' => time() - 2000, 'seen_at' => $old, 'sv' => $sv];
        $passive = new \Sentinel\Auth\Auth(\Sentinel\Core\App::users(), \Sentinel\Core\App::limiter(), \Sentinel\Core\App::audit());
        $passive->markPassive();
        Assert::true($passive->user() !== null, 'still signed in');
        Assert::same($old, $_SESSION['seen_at'], 'a background refresh does not reset the idle timer');
        $active = new \Sentinel\Auth\Auth(\Sentinel\Core\App::users(), \Sentinel\Core\App::limiter(), \Sentinel\Core\App::audit());
        $active->user();
        Assert::true($_SESSION['seen_at'] > $old, 'a normal request does');
        $_SESSION = [];
        $router = require dirname(__DIR__, 2) . '/src/routes.php';
        Assert::same(true, $router->match('GET', '/dashboard/live')['opts']['passive']);
        Assert::same(true, $router->match('GET', '/clients/1/overview')['opts']['passive']);
        Assert::same(false, $router->match('GET', '/')['opts']['passive']);

        // Ranking (1.58): level first, then score. 50 external Warnings (score 39: internet exposure 25+ makes it At risk,
        // 1.74.1) rank above one external Fail (score 9, Needs attention); an external known-exploited Fail is At risk whatever its score.
        $db = $ctx->db;
        $db->exec("INSERT INTO clients (name, timezone, created_at, updated_at) VALUES ('Rank Warn Example', 'UTC', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $w = (int) $db->lastInsertId();
        for ($i = 0; $i < 50; $i++) {
            $db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, target, status, first_seen, last_seen) VALUES ({$w}, 'w{$i}', 'tls', 'warn', 'W', 't', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        }
        $db->exec("INSERT INTO clients (name, timezone, created_at, updated_at) VALUES ('Rank Fail Example', 'UTC', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $f = (int) $db->lastInsertId();
        $db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, target, status, first_seen, last_seen) VALUES ({$f}, 'f1', 'port', 'fail', 'F', 't', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $rows = (new \Sentinel\Dashboard\DashboardData(\Sentinel\Core\App::db(), \Sentinel\Core\App::settings(), null))->clients();
        $byId = array_column($rows, null, 'id');
        Assert::same([39, 'risk', 9, 'attention'], [$byId[$w]['score'], $byId[$w]['level'], $byId[$f]['score'], $byId[$f]['level']]);
        $order = array_column($rows, 'id');
        Assert::true(array_search($w, $order, true) < array_search($f, $order, true), 'At risk ranks above Needs attention');
        // The same Fail found by an agent inside the network (source 'agent'): risky configuration (1.74), score 5, Needs attention (any Fail).
        $db->exec("INSERT INTO clients (name, timezone, created_at, updated_at) VALUES ('Rank Internal Example', 'UTC', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $in = (int) $db->lastInsertId();
        $db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, target, status, source, first_seen, last_seen) VALUES ({$in}, 'p1', 'port', 'fail', 'F', 't', 'open', 'agent', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $byId = array_column((new \Sentinel\Dashboard\DashboardData(\Sentinel\Core\App::db(), \Sentinel\Core\App::settings(), null))->clients(), null, 'id');
        Assert::same([5, 'attention'], [$byId[$in]['score'], $byId[$in]['level']], 'an internal Fail weighs less than one on the internet');
        $db->exec("DELETE FROM findings WHERE client_id = {$in}");
        $db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$in}");
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $db->exec("UPDATE clients SET is_archived = 1 WHERE id IN ({$w}, {$f})");
        Assert::status(404, $admin->get('/clients/' . $f . '/overview'), 'archived clients have no overview');
        Assert::contains('data-refresh-toggle', $admin->get('/')->body, 'updates can be paused');
    },
];
