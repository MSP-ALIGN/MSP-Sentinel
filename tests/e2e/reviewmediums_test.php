<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.85.3: HTTPS on unusual ports, checks after a stop, default-password attempts that are never
 * repeated, honest "fixed" counts, EPSS for installed software, Microsoft sign-in after a reset, large uploads, a stuck
 * worker and old feeds, a failed upgrade, "localhost" names, duplicate devices, NVD outages and masked breach notes.
 * Mock servers on 127.0.0.1 only; documentation addresses, made-up names and CVE numbers.
 */

use Sentinel\Core\App;
use Sentinel\Scanning\DefaultCredentials;
use Sentinel\Scanning\NmapXmlParser;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

/** The suite's client (made once), its default site and an admin session. */
$client = static function (TestContext $ctx): array {
    $admin = $ctx->login('admin', 'Admin-Pass-0001!');
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Mediums Example'")->fetchColumn();
    if ($cid === 0) {
        $res = $admin->submit('/clients/new', '/clients', ['name' => 'Mediums Example', 'itflow_client_id' => '', 'timezone' => 'UTC', 'scan_window_start' => '00:00', 'scan_window_end' => '23:59',
            'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
        $cid = (int) basename((string) $res->location());
        $admin->submit('/clients/' . $cid . '/authorisations/new', '/clients/' . $cid . '/authorisations', ['approved_by_name' => 'Sam Example', 'approved_by_role' => 'Owner',
            'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400), 'valid_until' => gmdate('Y-m-d', time() + 86400 * 200), 'document_ref' => '', 'notes' => '',
            'scope' => "203.0.113.240\nmediums.example", 'confirm' => '1']);
    }
    return [$cid, (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn(), $admin];
};
$device = static function (TestContext $ctx, int $cid, int $site, string $source, string $sid, string $name, string $ip, int $contactAgo = 0, int $seenAgo = 0): int {
    $ctx->db->prepare("INSERT INTO devices (client_id, site_id, source, source_id, name, dns_name, device_class, os_name, ip_addresses, last_contact, first_seen, last_seen)
                       VALUES (:c, :s, :src, :sid, :n, '', 'workstation', '', :ip, UTC_TIMESTAMP() - INTERVAL :ca HOUR, UTC_TIMESTAMP(), UTC_TIMESTAMP() - INTERVAL :sa HOUR)")
        ->execute(['c' => $cid, 's' => $site, 'src' => $source, 'sid' => $sid, 'n' => $name, 'ip' => $ip, 'ca' => $contactAgo, 'sa' => $seenAgo]);
    return (int) $ctx->db->lastInsertId();
};
$one = static fn (TestContext $ctx, string $sql): mixed => $ctx->db->query($sql)->fetchColumn();
/** The health check's result for one key: [status, detail]. */
$health = static function (string $key): array {
    foreach (App::health()->run() as $r) {
        if ($r['key'] === $key) {
            return [$r['status'], $r['detail']];
        }
    }
    return ['missing', ''];
};

return [
    'scanning: HTTPS on an unusual port is stored as HTTPS' => function (TestContext $ctx): void {
        $service = static fn (string $attrs): string => (string) (NmapXmlParser::parse('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="203.0.113.240" addrtype="ipv4"/><ports>'
            . '<port protocol="tcp" portid="8006"><state state="open"/><service ' . $attrs . '/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>', '203.0.113.240')['open'][0]['service'] ?? '');
        Assert::same(['https', 'https-alt', 'ssl/imap', 'http', 'https', 'ms-wbt-server'], [$service('name="http" tunnel="ssl"'), $service('name="http-alt" tunnel="ssl"'), $service('name="imap" tunnel="ssl"'),
            $service('name="http"'), $service('name="https" tunnel="ssl"'), $service('name="ms-wbt-server"')]);
        foreach (['https', 'https-alt'] as $name) {
            Assert::true(\Sentinel\Scanning\EndpointRepository::isTls(8006, $name) && \Sentinel\Scanning\EndpointRepository::isWeb(8006, $name), $name . ' is tested as HTTPS');
        }
    },
    'scanning: no DNS or email checks after a stop' => function (TestContext $ctx) use ($client, $one): void {
        [$cid] = $client($ctx);
        $worker = App::scanWorker(static function (string $l): void {
        });
        $summary = [];
        $before = substr_count((string) @file_get_contents($ctx->dnsLog ?? ''), 'mediums.example');
        foreach (['checkDomains' => [$cid, &$summary, static fn (): bool => true], 'checkEmail' => [$cid, &$summary, null, static fn (): bool => true]] as $method => $args) {
            (new ReflectionMethod($worker, $method))->invokeArgs($worker, $args);
        }
        Assert::same($before, substr_count((string) @file_get_contents($ctx->dnsLog ?? ''), 'mediums.example'), 'nothing asked');
        Assert::same(0, (int) $one($ctx, "SELECT COUNT(*) FROM domain_checks WHERE client_id = {$cid}"));
        // The job itself: canceled while nmap runs.
        $src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Scanning/ScanWorker.php');
        Assert::same(2, preg_match_all('/if \(!\$shouldStop\(\)\) \{[^\n]*\n\s*\$this->checkEmail\([^\n]*\$shouldStop\);\n\s*\$this->checkDomains\([^\n]*\$shouldStop\);/', $src), 'both jobs ask first');
    },
    'scanning: without nmap nothing is queued, and one alert a day is enough' => function (TestContext $ctx) use ($client, $one): void {
        [$cid] = $client($ctx);
        $jobs = (int) $one($ctx, 'SELECT COUNT(*) FROM scan_jobs');
        $config = require $ctx->configPath;
        $config['scanner']['nmap_path'] = '/nonexistent/nmap';
        $file = dirname($ctx->configPath) . '/config-nonmap.php';
        file_put_contents($file, '<?php return ' . var_export($config, true) . ';');
        [$code, $out] = $ctx->cli('bin/worker.php', [], ['SENTINEL_CONFIG' => $file]);
        Assert::same(0, $code, $out);
        Assert::contains('nmap was not found', $out);
        Assert::same($jobs, (int) $one($ctx, 'SELECT COUNT(*) FROM scan_jobs'), 'no job made to fail');
        $count = static fn (): int => (int) $one($ctx, "SELECT COUNT(*) FROM notifications WHERE kind = 'scan_failed' AND link = '/clients/{$cid}/scans'");
        App::alerts()->scanFailed($cid, 990001, 'Example failure.');
        $first = $count();
        App::alerts()->scanFailed($cid, 990002, 'Example failure.');
        Assert::true($first > 0 && $count() === $first, 'the same failure is not repeated');
        App::alerts()->scanFailed($cid, 990003, 'Another failure.');
        Assert::true($count() > $first, 'another failure is told');
    },
    'default passwords: a lockout ends the logins on that host; an account tried by a dead run is never tried again' => function (TestContext $ctx) use ($client, $one): void {
        $dc = new DefaultCredentials(\Sentinel\Scanning\Connector::fromConfig(App::config()), 0.0);
        $ports = [['port' => 21, 'service' => 'ftp', 'product' => ''], ['port' => 5432, 'service' => 'postgresql', 'product' => ''], ['port' => 11211, 'service' => 'memcached', 'product' => '']];
        $told = [];
        $r = array_column($dc->check('10.89.0.30', $ports, static fn (): bool => false, before: function (string $u) use (&$told): void {
            $told[] = $u;
        }), 'result', 'service');
        Assert::same(['locked', null, 'no_auth'], [$r['ftp'] ?? null, $r['postgresql'] ?? null, $r['memcached'] ?? null], 'no login after the lockout; the no-password check guesses nothing');
        Assert::true($told !== [] && count($told) <= 2 && !$dc->complete, 'told before each attempt; the rest stays untested');
        $told = [];
        $dc->check('10.89.0.31', [$ports[1]], static fn (): bool => false, skip: ['postgres'], before: function (string $u) use (&$told): void {
            $told[] = $u;
        });
        Assert::true(!in_array('postgres', $told, true) && !$dc->complete, 'tried by an earlier run: skipped, and not called tested');

        // The plan: every result counts, not only the newest, and recorded attempts are handed to the next run.
        [$cid, $site] = $client($ctx);
        $cols = $ctx->db->query("SELECT COLUMN_NAME, DATA_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'engagements' AND IS_NULLABLE = 'NO' AND COLUMN_DEFAULT IS NULL AND EXTRA = ''")->fetchAll(PDO::FETCH_KEY_PAIR);
        $row = [];
        foreach ($cols as $c => $type) {
            $row[$c] = match (true) {
                $c === 'client_id' => $cid, str_contains((string) $type, 'int') => 1, in_array($type, ['datetime', 'date'], true) => gmdate('Y-m-d'), $type === 'enum' => 1, $type === 'longtext' && $c !== 'notes' => '[]', default => 'x',
            };
        }
        $ctx->db->prepare('INSERT INTO engagements (' . implode(',', array_keys($row)) . ') VALUES (' . implode(',', array_fill(0, count($row), '?')) . ')')->execute(array_values($row));
        $eid = (int) $ctx->db->lastInsertId();
        $add = $ctx->db->prepare("INSERT INTO engagement_results (engagement_id, origin, ip, ports, checks, complete, scanned_at) VALUES (:e, 'external', '203.0.113.240', '[]', :c, 1, UTC_TIMESTAMP())");
        $add->execute(['e' => $eid, 'c' => json_encode(['creds' => [['port' => 21, 'service' => 'ftp', 'result' => 'denied']], 'creds_complete' => true])]);
        $add->execute(['e' => $eid, 'c' => json_encode(['anon' => []])]); // a later run, stopped before the password test
        App::engagements()->recordCredAttempt($eid, '203.0.113.241', 'admin');
        App::engagements()->recordCredAttempt($eid, '203.0.113.241', 'admin');
        $plan = App::engagements()->credsPlan(['id' => $eid]);
        Assert::same('denied', $plan['done']['203.0.113.240'][0]['result'] ?? null, 'the earlier test is remembered');
        Assert::same([], $plan['incomplete']);
        Assert::same(['203.0.113.241' => ['admin']], $plan['tried']);
        $ctx->db->exec("DELETE FROM engagement_results WHERE engagement_id = {$eid}");
        $ctx->db->exec("DELETE FROM engagements WHERE id = {$eid}");
        Assert::same(0, (int) $one($ctx, "SELECT COUNT(*) FROM engagement_cred_attempts WHERE engagement_id = {$eid}"), 'gone with the engagement');
    },
    'reports count only real fixes, as the Metrics page does' => function (TestContext $ctx) use ($client): void {
        [$cid] = $client($ctx);
        $add = $ctx->db->prepare("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, status, resolved_reason, resolved_from, first_seen, last_seen, resolved_at)
            VALUES (:c, :k, 'port', 'fail', :t, '', '203.0.113.240', '', 'resolved', :r, :f, UTC_TIMESTAMP(), UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        foreach ([['Truly fixed', '', 'open'], ['Fixed long ago style', '', null], ['Device is gone', 'gone', 'open'], ['Was accepted', '', 'accepted']] as $i => [$t, $r, $f]) {
            $add->execute(['c' => $cid, 'k' => 'medium:' . $i, 't' => $t, 'r' => $r, 'f' => $f]);
        }
        $data = App::reportBuilder()->build(App::clients()->find($cid), 'technical', gmdate('Y-m-d', time() - 86400), gmdate('Y-m-d'), 'Test');
        $titles = array_column($data['fixed'], 'title');
        sort($titles);
        Assert::same(['Fixed long ago style', 'Truly fixed'], $titles);
        $ctx->db->exec("DELETE FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'medium:%'");
    },
    'EPSS scores are asked for CVEs in installed software and findings too' => function (TestContext $ctx) use ($client): void {
        [$cid] = $client($ctx);
        $ctx->db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, cve_id, status, first_seen, last_seen)
            VALUES ({$cid}, 'medium:epss', 'device', 'warn', 'Example', '', 'pc', '', 'CVE-2031-7001', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        Assert::true(in_array('CVE-2031-7001', App::vulns()->matchedCveIds(), true), 'named by an open finding');
        $ctx->db->exec("DELETE FROM findings WHERE client_id = {$cid} AND finding_key = 'medium:epss'");
        Assert::true(!in_array('CVE-2031-7001', App::vulns()->matchedCveIds(), true), 'and not once it is gone');
    },
    'users: a password or 2FA reset leaves a Microsoft-only user a way in, and says when a new link is needed' => function (TestContext $ctx) use ($client): void {
        [, , $admin] = $client($ctx);
        $uid = $ctx->createUser('medsso', 'technician', 'Medsso-Pass-0001!');
        foreach (['password', '2fa-reset'] as $i => $action) {
            $ctx->db->exec("UPDATE users SET password_login = 0, sso_subject = 'mediums:{$i}', sso_name = 'Med Example' WHERE id = {$uid}");
            App::settings()->set('sso_required', $i === 0 ? '0' : '1');
            try {
                $admin->submit('/users/' . $uid, '/users/' . $uid . '/' . $action, ['password' => 'Medsso-Pass-000' . ($i + 2) . '!', 'my_password' => 'Admin-Pass-0001!']);
                $row = $ctx->db->query("SELECT password_login, sso_subject FROM users WHERE id = {$uid}")->fetch(PDO::FETCH_NUM);
                Assert::same([1, null], [(int) $row[0], $row[1]], $action . ': unlinked, with password sign-in on');
                Assert::same($i === 1, str_contains($admin->get('/users/' . $uid)->body, 'link it again below'), 'said only while Microsoft sign-in is required');
            } finally {
                App::settings()->set('sso_required', '0');
            }
        }
        // The temporary password isn't asked from someone who can only sign in with Microsoft.
        $user = App::users()->find($uid);
        Assert::same(1, (int) $user['must_change_password']);
        App::settings()->set('sso_required', '1');
        try {
            Assert::true(!\Sentinel\Auth\SsoPolicy::passwordAllowed($user, App::settings()), 'their password signs nobody in');
        } finally {
            App::settings()->set('sso_required', '0');
        }
        // By a request: a signed-in session is only sent to the change form while passwords are allowed.
        $ctx->db->exec("UPDATE users SET must_change_password = 0 WHERE id = {$uid}");
        $web = $ctx->login('medsso', 'Medsso-Pass-0003!');
        $ctx->db->exec("UPDATE users SET must_change_password = 1 WHERE id = {$uid}");
        Assert::redirect('/profile/password', $web->get('/'));
        App::settings()->set('sso_required', '1');
        try {
            Assert::status(200, $web->get('/'));
        } finally {
            App::settings()->set('sso_required', '0');
        }
    },
    'a line break never passes the return path, a route or a Microsoft ID' => function (TestContext $ctx): void {
        Assert::same('/clients/1?a=b', \Sentinel\Auth\Auth::safeReturnPath('/clients/1?a=b'));
        Assert::same(null, \Sentinel\Auth\Auth::safeReturnPath("/clients/1\n"));
        Assert::true(!\Sentinel\Auth\EntraSso::validGuid("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n"), 'an ID with a line break');
        Assert::status(404, $ctx->login('admin', 'Admin-Pass-0001!')->get('/users%0A'));
    },
    'pen tests: a signed PDF over the server\'s limit is explained, and the installed limits allow 10 MB' => function (TestContext $ctx) use ($client): void {
        [$cid, , $admin] = $client($ctx);
        $pdf = dirname($ctx->configPath) . '/large.pdf';
        file_put_contents($pdf, "%PDF-1.4\n" . str_repeat('x', 3_000_000)); // PHP's own default limit is 2 MB
        $res = $admin->upload('/clients/' . $cid . '/engagements/new', '/clients/' . $cid . '/engagements', ['name' => 'Large'], 'document', $pdf, 'application/pdf');
        @unlink($pdf);
        Assert::status(422, $res);
        Assert::contains('larger than this server accepts', $res->body);
        $t = dirname(__DIR__, 2) . '/install/templates/';
        Assert::contains('upload_max_filesize] = 12M', (string) file_get_contents($t . 'php-fpm-pool.conf'));
        foreach (['nginx.conf', 'nginx-proxy.conf'] as $f) {
            Assert::contains('client_max_body_size 13m;', (string) file_get_contents($t . $f));
        }
    },
    'health: a worker that never finishes and old feeds fail the check' => function (TestContext $ctx) use ($health): void {
        $s = App::settings();
        $keep = [$s->fresh('worker_last_tick'), $s->fresh('worker_last_done')];
        $at = static fn (int $h): string => gmdate('Y-m-d H:i:s', time() - $h * 3600);
        $feeds = $ctx->db->query('SELECT name, last_success FROM feed_status')->fetchAll(PDO::FETCH_KEY_PAIR);
        try {
            $s->set('worker_last_tick', $at(0));
            $s->set('worker_last_done', $at(1));
            Assert::same('ok', $health('worker')[0]);
            $s->set('worker_last_done', $at(5));
            [$status, $detail] = $health('worker');
            Assert::same('fail', $status, 'starts, never finishes');
            Assert::contains('5 hours', $detail);
            $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Mediums Example'")->fetchColumn();
            $ctx->db->exec("INSERT INTO scan_jobs (client_id, status, payload, started_at, created_at) VALUES ({$cid}, 'running', '[]', UTC_TIMESTAMP() - INTERVAL 5 HOUR, UTC_TIMESTAMP())");
            $job = (int) $ctx->db->lastInsertId();
            Assert::same('ok', $health('worker')[0], 'a long scan is normal');
            $ctx->db->exec("UPDATE scan_jobs SET started_at = UTC_TIMESTAMP() - INTERVAL 30 HOUR WHERE id = {$job}");
            Assert::contains('Scan #' . $job, $health('worker')[1]);
            $ctx->db->exec("DELETE FROM scan_jobs WHERE id = {$job}");
            $age = static function (string $feed, int $hours) use ($ctx): void {
                $ctx->db->exec("INSERT INTO feed_status (name, last_attempt, last_success, message, item_count) VALUES ('{$feed}', UTC_TIMESTAMP(), UTC_TIMESTAMP() - INTERVAL {$hours} HOUR, '', 0)
                                ON DUPLICATE KEY UPDATE last_success = VALUES(last_success)");
            };
            $age('nvd', 1);
            Assert::same('ok', $health('feed_nvd')[0]);
            $age('nvd', 72);
            Assert::same('warn', $health('feed_nvd')[0]);
            $age('msrc', 9 * 24);
            Assert::same('fail', $health('feed_msrc')[0]);
        } finally {
            $s->set('worker_last_tick', $keep[0]);
            $s->set('worker_last_done', $keep[1]);
            $ctx->db->exec("DELETE FROM feed_status WHERE name IN ('nvd', 'msrc')");
            foreach (['nvd', 'msrc'] as $f) {
                if (array_key_exists($f, $feeds)) {
                    $ctx->db->prepare("INSERT INTO feed_status (name, last_attempt, last_success, message, item_count) VALUES (:n, UTC_TIMESTAMP(), :l, '', 0)")->execute(['n' => $f, 'l' => $feeds[$f]]);
                }
            }
        }
    },
    'installer: a failed upgrade keeps the jobs paused once the code was replaced, also when the second try stops early' => function (TestContext $ctx): void {
        $src = (string) file_get_contents(dirname(__DIR__, 2) . '/install/install.sh');
        $from = strpos($src, '  held=/etc/msp-sentinel/cron.held');
        $to = strpos($src, "  if [ \"\$dry\" -eq 0 ]; then\n    waited=0", (int) $from);
        Assert::true($from !== false && $to !== false, 'found');
        Assert::same(1, preg_match('/  if \[ "\$dry" -eq 0 \]; then\n    \[ -f "\$marker" \].*?\n  fi\n(?=  run rsync -a --delete)/s', $src, $replace), 'right before the code is replaced');
        $dir = dirname($ctx->configPath) . '/upgrade-test';
        @mkdir($dir);
        // The real script's parts, in a sandbox folder, stopping before or after the code is replaced.
        $upgrade = static function (string $old, bool $replaced, int $dry = 0) use ($src, $from, $to, $replace, $dir): string {
            $body = substr($src, (int) $from, $to - (int) $from) . ($replaced ? $replace[0] : '');
            file_put_contents($dir . '/t.sh', "set -euo pipefail\nrun() { [ \"\$dry\" -eq 1 ] || \"\$@\"; }\ndry={$dry} new_version=9.9.9 old_version={$old}\n"
                . str_replace(['/etc/msp-sentinel/', '/etc/cron.d/msp-sentinel'], [$dir . '/', $dir . '/active'], $body) . "false\n");
            $out = [];
            exec('bash ' . escapeshellarg($dir . '/t.sh') . ' 2>&1', $out, $code);
            clearstatcache();
            Assert::same(1, $code);
            return implode("\n", $out);
        };
        $active = static fn (): bool => is_file($dir . '/active');
        file_put_contents($dir . '/active', "jobs\n");
        Assert::notContains('PAUSED', $upgrade('9.9.8', false));
        Assert::true($active(), 'stopped before the code was replaced: jobs run again');
        $upgrade('9.9.8', true, 1);
        Assert::true($active() && !is_file($dir . '/upgrade.incomplete'), 'a dry run changes nothing');
        Assert::contains('stay PAUSED', $upgrade('9.9.8', true));
        Assert::true(!$active() && !is_file($dir . '/cron.paused'), 'paused, and not under the name "Update now" puts back');
        $second = $upgrade('9.9.9', false); // VERSION is the new one by now
        Assert::contains('stay PAUSED', $second);
        Assert::contains('To go back to 9.9.8', $second);
        Assert::true(!$active() && is_file($dir . '/cron.held'), 'a second try that stops early leaves them paused');
        rename($dir . '/cron.held', $dir . '/active'); // put back by hand
        $upgrade('9.9.9', false);
        Assert::true(!$active() && is_file($dir . '/cron.held'), 'paused again before anything else');
    },
    'devices: "localhost" is never a name; any address counts as no name' => function (TestContext $ctx) use ($client, $device, $one): void {
        [$cid, $site] = $client($ctx);
        $name = new ReflectionMethod(\Sentinel\Inventory\InventoryRepository::class, 'deviceName');
        $of = static fn (array $d, array $ips = []): string => $name->invoke(null, $d, $ips, '77');
        Assert::same(['PC-01', 'nas', '10.96.0.5', 'Device 77', ''], [$of(['name' => 'PC-01']), $of(['name' => 'localhost', 'dns_name' => 'nas.corp.example']), $of(['name' => 'localhost.localdomain'], ['10.96.0.5']),
            $of(['name' => 'localhost']), $of(['name' => ''])]);
        // An agent device stored under its address, which then moved: the old address is no name, and it is found by name.
        $agent = $device($ctx, $cid, $site, 'agent', 'med-a1', '10.96.0.20', '10.96.0.21');
        (new ReflectionMethod(App::agentService(), 'saveOsGuess'))->invoke(App::agentService(), $agent, ['major' => 10, 'minor' => 0, 'build' => 20348, 'netbios_name' => 'SRV-MED', 'dns_name' => '']);
        Assert::same('SRV-MED', (string) $one($ctx, "SELECT name FROM devices WHERE id = {$agent}"), 'the old address was replaced');
        // Two devices named after addresses in 10.x are not both called "10".
        $rmm = $device($ctx, $cid, $site, 'ninjaone', 'med-n2', '10.96.0.30', '10.96.0.30');
        $other = $device($ctx, $cid, $site, 'agent', 'med-a2', '10.96.0.31', '10.96.0.31');
        App::inventory()->refreshMerges($cid);
        Assert::same(null, $one($ctx, "SELECT merged_into FROM devices WHERE id = {$other}"), 'an address is not a name');
        $ctx->db->exec("DELETE FROM devices WHERE id IN ({$agent}, {$rmm}, {$other})");
    },
    'devices: a computer that is switched off for days stays one device' => function (TestContext $ctx) use ($client, $device, $one): void {
        [$cid, $site] = $client($ctx);
        $rmm = $device($ctx, $cid, $site, 'ninjaone', 'med-n3', 'PC-OFF', '10.96.0.40');
        $agent = $device($ctx, $cid, $site, 'agent', 'med-a3', 'PC-OFF', '10.96.0.40');
        $into = static fn (): mixed => $one($ctx, "SELECT merged_into FROM devices WHERE id = {$agent}");
        App::inventory()->refreshMerges($cid);
        Assert::same($rmm, (int) $into(), 'merged while both see it');
        $ctx->db->exec("UPDATE devices SET last_contact = UTC_TIMESTAMP() - INTERVAL 72 HOUR WHERE id = {$rmm}");
        $ctx->db->exec("UPDATE devices SET last_seen = UTC_TIMESTAMP() - INTERVAL 71 HOUR WHERE id = {$agent}");
        App::inventory()->refreshMerges($cid);
        Assert::same($rmm, (int) $into(), 'off for three days: still the same computer');
        // It answers again: the RMM gets the chance to report it first. A later sync still without contact: maybe another machine.
        $ctx->db->exec("INSERT INTO source_links (client_id, source, org_id, org_name, linked_by, linked_at, last_sync_at, last_sync_status) VALUES ({$cid}, 'ninjaone', 'med-org', 'Med Org', 1, UTC_TIMESTAMP(), UTC_TIMESTAMP() - INTERVAL 3 HOUR, 'ok')");
        $ctx->db->exec("UPDATE devices SET last_seen = UTC_TIMESTAMP() - INTERVAL 1 HOUR WHERE id = {$agent}");
        App::inventory()->refreshMerges($cid);
        Assert::same($rmm, (int) $into(), 'back on, before the next sync: one device');
        $ctx->db->exec("UPDATE source_links SET last_sync_at = UTC_TIMESTAMP() WHERE client_id = {$cid}");
        App::inventory()->refreshMerges($cid);
        Assert::same(null, $into(), 'came apart');
        $ctx->db->exec("DELETE FROM devices WHERE id IN ({$agent}, {$rmm})");
        $ctx->db->exec("DELETE FROM source_links WHERE client_id = {$cid}");
    },
    'NVD: a product it refuses is no outage, a refused key is; a port that is encrypted is the same port' => function (TestContext $ctx) use ($one): void {
        // Only this test's lookups are due.
        $ctx->db->exec('UPDATE cpe_queries SET last_needed = last_needed - INTERVAL 400 DAY');
        $nvd = $ctx->db->query("SELECT * FROM feed_status WHERE name = 'nvd'")->fetch(PDO::FETCH_ASSOC);
        $due = static function (int $n) use ($ctx): void {
            $ctx->db->exec("DELETE FROM cpe_queries WHERE query LIKE 'cpe:2.3:a:example:refused%'");
            for ($i = 1; $i <= $n; $i++) {
                $ctx->db->exec("INSERT INTO cpe_queries (query, status, last_needed, created_at) VALUES ('cpe:2.3:a:example:refused{$i}:1.0', 'pending', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
            }
        };
        $ok = static fn (): int => (int) $one($ctx, "SELECT last_success > '2000-01-02' FROM feed_status WHERE name = 'nvd'");
        try {
            $ctx->db->exec("REPLACE INTO feed_status (name, last_attempt, last_success, message, item_count) VALUES ('nvd', UTC_TIMESTAMP(), '2000-01-01', '', 0)");
            $due(1);
            Assert::same(0, App::feedUpdater()->refreshNvd(10)['failed'], 'one refused product');
            Assert::same(0, $ok(), 'nothing worked: not called fresh');
            $due(3);
            Assert::true(App::feedUpdater()->refreshNvd(10)['down'], 'all refused and nothing worked for long: the API key?');
            $ctx->db->exec("UPDATE feed_status SET last_success = UTC_TIMESTAMP() - INTERVAL 3 DAY WHERE name = 'nvd'");
            $due(3);
            Assert::true(!App::feedUpdater()->refreshNvd(10)['down'], 'a quiet week with only refused products is no outage');
        } finally {
            $due(0);
            $ctx->db->exec('UPDATE cpe_queries SET last_needed = last_needed + INTERVAL 400 DAY');
            $ctx->db->exec("DELETE FROM feed_status WHERE name = 'nvd'");
            if ($nvd !== false) {
                $ctx->db->prepare('INSERT INTO feed_status (' . implode(',', array_keys($nvd)) . ') VALUES (' . implode(',', array_fill(0, count($nvd), '?')) . ')')->execute(array_values($nvd));
            }
        }
        App::vulns()->recordFeed('msrc', true, []);
        Assert::true($one($ctx, "SELECT last_success FROM feed_status WHERE name = 'msrc'") !== null, 'recorded while needed');
        App::vulns()->recordFeed('msrc', false, []);
        Assert::same(0, (int) $one($ctx, "SELECT COUNT(*) FROM feed_status WHERE name = 'msrc'"), 'forgotten when not needed');
        $holds = static fn (string $key, string $was, string $now): bool => \Sentinel\Findings\FindingsEngine::decisionHolds($key, ['evidence' => $was], ['evidence' => $now]);
        Assert::same([true, true, true, false], [$holds('port:203.0.113.240:902', '902|vmware-auth', '902|ssl/vmware-auth'), $holds('port:203.0.113.240:5986', '5986|http', '5986|https'),
            $holds('pentest:exposed_902:203.0.113.240', 'vmware-auth', 'ssl/vmware-auth'), $holds('port:203.0.113.240:21', '21|ftp', '21|ssh')]);
        $r = (new DefaultCredentials(\Sentinel\Scanning\Connector::fromConfig(App::config()), 0.0))->check('203.0.113.72', [['port' => 6379, 'service' => 'ssl/redis', 'product' => '']], static fn (): bool => false);
        Assert::same(['redis', 'error'], [$r[0]['service'] ?? null, $r[0]['result'] ?? null], 'behind TLS: undecided, not fine');
        $pg = [['port' => 5432, 'service' => 'ssl/postgresql', 'product' => '']];
        Assert::same([], (new DefaultCredentials(\Sentinel\Scanning\Connector::fromConfig(App::config()), 0.0))->check('203.0.113.73', $pg, static fn (): bool => false, []), 'a retest skips what never worked');
    },
    'findings: breached addresses in notes are masked for people who may not see them' => function (TestContext $ctx) use ($client): void {
        [$cid] = $client($ctx);
        $ctx->db->exec("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, detail, target, evidence, status, triage_note, first_seen, last_seen)
            VALUES ({$cid}, 'medium:breach', 'breach', 'warn', 'Example breach', 'pat@mediums.example: ExampleLeak', 'mediums.example', '', 'open', 'Told pat@mediums.example', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $fid = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO finding_events (finding_id, event, note, created_at) VALUES ({$fid}, 'opened', 'Called pat@mediums.example twice', UTC_TIMESTAMP())");
        $ctx->createUser('medview', 'viewer', 'Medview-Pass-0001!');
        $body = $ctx->login('medview', 'Medview-Pass-0001!')->get('/findings/' . $fid)->body;
        Assert::contains('Called ', $body);
        Assert::notContains('pat@mediums.example', $body);
        Assert::contains('Told pat@mediums.example', $ctx->login('admin', 'Admin-Pass-0001!')->get('/findings/' . $fid)->body, 'an admin sees it');
        $ctx->db->exec("DELETE FROM finding_events WHERE finding_id = {$fid}");
        $ctx->db->exec("DELETE FROM findings WHERE id = {$fid}");
    },
];
