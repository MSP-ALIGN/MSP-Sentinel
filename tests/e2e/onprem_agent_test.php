<?php

declare(strict_types=1);

/**
 * End-to-end tests for the on-premises agent: a signed internal
 * authorisation, a one-time enrolment code, the real agent program enrolling
 * and running jobs against this test server (fake nmap, mock services
 * through redirects: no packets to real hosts), results turned into devices,
 * services, certificate findings and CVE findings, new-device alerts after
 * the baseline, the kill switch, and the security checks: scope refusals,
 * tampered authorisations, replays, revoked agents. Made-up data only.
 */

use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

$agentDir = static fn (TestContext $ctx): string => dirname($ctx->configPath) . '/agent';
$runAgent = static function (TestContext $ctx, array $args) use ($agentDir): array {
    return $ctx->cli('bin/sentinel-agent.php', array_merge($args, ['--config', $agentDir($ctx) . '/agent.json']));
};
$namePort = static function (): int {
    $sock = stream_socket_server('udp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND);
    $port = (int) substr(strrchr(stream_socket_get_name($sock, false), ':'), 1);
    fclose($sock);
    return $port;
};
$setup = static function (TestContext $ctx) use ($agentDir, $runAgent, $namePort): array {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Harbour Example'")->fetchColumn();
    if ($cid > 0) {
        return [$cid, (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn()];
    }
    $admin = $ctx->login('admin', 'Admin-Pass-0001!');
    $res = $admin->submit('/clients/new', '/clients', ['name' => 'Harbour Example', 'itflow_client_id' => '', 'timezone' => 'UTC', 'scan_window_start' => '00:00', 'scan_window_end' => '23:59', 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
    $cid = (int) basename((string) $res->location());
    $site = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn();
    $admin->submit('/clients/' . $cid . '/sites/' . $site . '/internal-authorisations/new', '/clients/' . $cid . '/sites/' . $site . '/internal-authorisations', [
        'approved_by_name' => 'Sam Example', 'approved_by_role' => 'IT Manager', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400),
        'valid_until' => gmdate('Y-m-d', time() + 86400 * 300), 'document_ref' => 'TICKET-2001', 'notes' => '', 'ranges' => "10.90.0.0/24", 'confirm' => '1']);
    $page = $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/enrol', [])->body;
    preg_match('/SNE(-[A-Z2-9]{5}){4}/', $page, $m);
    @mkdir($agentDir($ctx), 0700, true);
    [$code, $out] = $runAgent($ctx, ['enrol', '--server', $ctx->baseUrl, '--code', $m[0] ?? 'missing']);
    if ($code !== 0) {
        throw new RuntimeException('Agent enrollment failed: ' . $out);
    }
    // Test-only agent settings: the fake nmap and the mock services (honoured only with SENTINEL_TEST_MODE=1).
    $app = require $ctx->configPath;
    $c = json_decode((string) file_get_contents($agentDir($ctx) . '/agent.json'), true);
    $c['nmap_path'] = $app['scanner']['nmap_path'];
    $c['testing'] = ['allow_documentation_ranges' => true, 'redirect_connections' => $app['testing']['redirect_connections'], 'arp_file' => $agentDir($ctx) . '/arp',
        // Name requests are listened for on 127.0.0.1 and these high ports (no multicast) in the test suite.
        'names' => ['llmnr_port' => $namePort(), 'nbns_port' => $namePort()]];
    file_put_contents($agentDir($ctx) . '/agent.json', json_encode($c));
    file_put_contents($agentDir($ctx) . '/arp', "IP address       HW type     Flags       HW address            Mask     Device\n10.90.0.30       0x1         0x2         02:00:00:00:00:30     *        eth0\n");
    return [$cid, $site];
};
$scanNow = static function (TestContext $ctx, int $cid, int $site): int {
    $ctx->login('admin', 'Admin-Pass-0001!')->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/scan', ['reason' => 'Test scan']);
    return (int) $ctx->db->query("SELECT MAX(id) FROM agent_jobs WHERE site_id = {$site}")->fetchColumn();
};

return [
    'internal authorizations: private ranges only, signed, admin-only' => function (TestContext $ctx) use ($setup): void {
        [$cid, $site] = $setup($ctx);
        $a = $ctx->db->query("SELECT * FROM internal_authorisations WHERE site_id = {$site}")->fetch();
        Assert::same("10.90.0.0/24", $a['ranges']);
        Assert::true(\Sentinel\Agent\Signer::verify($a['signed_payload'], $a['signature'], App::agentSigner()->publicKey()), 'signed with the server key');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $bad = $admin->submit('/clients/' . $cid . '/sites/' . $site . '/internal-authorisations/new', '/clients/' . $cid . '/sites/' . $site . '/internal-authorisations', [
            'approved_by_name' => 'Sam Example', 'approved_by_role' => 'IT', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d'), 'valid_until' => gmdate('Y-m-d', time() + 86400),
            'document_ref' => '', 'notes' => '', 'ranges' => "203.0.113.0/24\n10.0.0.0/8", 'confirm' => '1']);
        Assert::status(422, $bad);
        Assert::contains('is not a private (internal) address', $bad->body);
        Assert::contains('is too large', $bad->body);
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'agtech'")->fetchColumn() === 0) {
            $ctx->createUser('agtech', 'technician', 'Agtech-Pass-0001!');
        }
        $tech = $ctx->login('agtech', 'Agtech-Pass-0001!');
        Assert::status(403, $tech->get('/clients/' . $cid . '/sites/' . $site . '/internal-authorisations/new'));
        Assert::status(403, $tech->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/enrol', []), 'only admins create enrollment codes');
        Assert::contains('10.90.0.0/24', $ctx->clientSection($admin, (int) $cid, 'agents'));
    },
    'enrollment: one-time code, token stored hashed, server key pinned' => function (TestContext $ctx) use ($setup, $agentDir): void {
        [$cid, $site] = $setup($ctx);
        // A site without an internal authorisation gets no enrolment code (the agent could never scan).
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/sites', ['name' => 'Unauthorized Annex', 'itflow_location_id' => '']);
        $bare = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND name = 'Unauthorized Annex'")->fetchColumn();
        $before = (int) $ctx->db->query('SELECT COUNT(*) FROM agent_enrolments')->fetchColumn();
        Assert::redirect('/clients/' . $cid . '/agents', $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $bare . '/enrol', []));
        Assert::same($before, (int) $ctx->db->query('SELECT COUNT(*) FROM agent_enrolments')->fetchColumn(), 'no code created');
        $agent = $ctx->db->query("SELECT * FROM agents WHERE site_id = {$site}")->fetch();
        $config = json_decode((string) file_get_contents($agentDir($ctx) . '/agent.json'), true);
        Assert::same('active', $agent['status']);
        Assert::same(App::agentSigner()->publicKey(), $config['server_public_key'], 'server key pinned');
        Assert::true(!str_contains((string) $agent['token_hash'], (string) $config['token']) && strlen((string) $agent['token_hash']) === 64, 'only a hash is stored');
        Assert::same('600', substr(sprintf('%o', fileperms($agentDir($ctx) . '/agent.json')), -3), 'config readable by the agent only');
        $used = (string) $ctx->db->query("SELECT COUNT(*) FROM agent_enrolments WHERE used_at IS NOT NULL AND agent_id = {$agent['id']}")->fetchColumn();
        Assert::same('1', $used);
        $res = $ctx->api('POST', '/agent/v1/enrol', null, ['code' => 'SNE-AAAAA-BBBBB-CCCCC-DDDDD']);
        Assert::status(403, $res, 'unknown code refused');
        Assert::status(401, $ctx->api('POST', '/agent/v1/poll', null, ['running' => []]), 'no token');
        Assert::status(401, $ctx->api('POST', '/agent/v1/poll', 'sna_000000000000_' . str_repeat('A', 43), ['running' => []]), 'wrong token');

        // The install steps: the guide on the Agents card, then the enrolment page with the commands for this Sentinel.
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        Assert::contains('How to add an agent', $ctx->clientSection($admin, $cid, 'agents'));
        $page = $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/enrol', [])->body;
        preg_match('/SNE(-[A-Z2-9]{5}){4}/', $page, $m);
        $server = rtrim((string) ((require $ctx->configPath)['app']['public_url'] ?? ''), '/');
        Assert::contains('install-agent.sh | sudo SENTINEL_SERVER=' . ($server !== '' ? $server : 'https://sentinel.example') . ' bash', html_entity_decode($page, ENT_QUOTES));
        Assert::contains('./install/agent-install.sh --server', $page);
        Assert::contains('data-copy="cmd-oneline"', $page);
        Assert::contains('install-agent.ps1))) -Server ', html_entity_decode($page, ENT_QUOTES));
        Assert::contains('data-copy="cmd-windows"', $page);
        Assert::contains('Check it worked', $page);
        Assert::notContains('--code ' . ($m[0] ?? 'missing'), $page, 'the code is never put on a command line');
        Assert::notContains('no internal authorization valid today', $page, 'this site has one');
        // A site without an authorisation: no code at all (1.34; earlier the page only warned).
        $res = $admin->submit('/clients/new', '/clients', ['name' => 'Unapproved Example', 'itflow_client_id' => '', 'timezone' => 'UTC', 'scan_window_start' => '00:00',
            'scan_window_end' => '23:59', 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
        $other = (int) basename((string) $res->location());
        $otherSite = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$other} AND is_default = 1")->fetchColumn();
        Assert::redirect('/clients/' . $other . '/agents', $admin->submit('/clients/' . $other, '/clients/' . $other . '/sites/' . $otherSite . '/enrol', []));
        $ctx->db->exec("UPDATE clients SET is_archived = 1 WHERE id = {$other}");
    },
    'a full scan by the real agent: devices, services, certificates, CVEs; baseline without alerts' => function (TestContext $ctx) use ($setup, $runAgent, $scanNow, $agentDir): void {
        [$cid, $site] = $setup($ctx);
        // 10.90.0.30 is off the network for the first scan (it appears later as a new device).
        file_put_contents(dirname($ctx->nmapLog) . '/nmap-down.json', json_encode(['10.90.0.30']));
        file_put_contents($ctx->nmapLog, '');
        $job = $scanNow($ctx, $cid, $site);
        [$code, $out] = $runAgent($ctx, ['run', '--once']);
        Assert::same(0, $code, 'agent ran: ' . $out);
        Assert::same('done', (string) $ctx->db->query("SELECT status FROM agent_jobs WHERE id = {$job}")->fetchColumn(), 'job done: ' . $out);
        $calls = array_map(static fn (string $l): array => json_decode($l, true), array_values(array_filter(explode("\n", (string) file_get_contents($ctx->nmapLog)))));
        Assert::same('10.90.0.0/24', end($calls[0]), 'discovery of exactly the signed range');
        Assert::true(in_array('-sn', $calls[0], true), 'discovery sweep first');
        foreach (array_slice($calls, 1) as $c) {
            Assert::true(in_array(end($c), ['10.90.0.10', '10.90.0.20'], true), 'port scans only on devices found: ' . end($c));
        }
        $devices = $ctx->db->query("SELECT source_id, name, mac FROM devices WHERE client_id = {$cid} AND source = 'agent' AND removed_at IS NULL ORDER BY source_id")->fetchAll(PDO::FETCH_UNIQUE);
        Assert::same([$site . ':10.90.0.10', $site . ':10.90.0.20'], array_keys($devices));
        Assert::same('02:00:00:00:00:10', $devices[$site . ':10.90.0.10']['mac']);
        $dev = (int) $ctx->db->query("SELECT id FROM devices WHERE source_id = '{$site}:10.90.0.10'")->fetchColumn();
        Assert::same([22, 443], array_map('intval', $ctx->db->query("SELECT port FROM device_ports WHERE device_id = {$dev} ORDER BY port")->fetchAll(PDO::FETCH_COLUMN)));
        Assert::same(1, (int) $ctx->db->query("SELECT distro FROM device_software WHERE device_id = {$dev} AND cpe LIKE 'cpe:/a:openbsd:openssh%'")->fetchColumn(), 'Ubuntu build: distro');
        // Certificate problems that matter inside a network: weak key and old TLS (self-signed is normal inside).
        $tls = $ctx->db->query("SELECT finding_key, severity FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'dport:%'")->fetchAll(PDO::FETCH_KEY_PAIR);
        Assert::same('warn', $tls["dport:agent:{$site}:10.90.0.10:443:cert_weak_key"] ?? null, 'weak key: ' . json_encode($tls));
        Assert::same('warn', $tls["dport:agent:{$site}:10.90.0.10:443:tls_old_protocol"] ?? null);
        Assert::true(!isset($tls["dport:agent:{$site}:10.90.0.10:443:cert_self_signed"]), 'self-signed is not a finding inside');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'new_device'")->fetchColumn(), 'first scan is the baseline');
        Assert::contains('starting point', (string) $ctx->db->query("SELECT summary FROM agent_jobs WHERE id = {$job}")->fetchColumn());
        Assert::contains('Example NAS Login', (string) $ctx->db->query("SELECT web FROM device_ports WHERE device_id = {$dev} AND port = 443")->fetchColumn());
        Assert::contains("10.90.0.10", $ctx->clientSection($ctx->login('admin', 'Admin-Pass-0001!'), (int) $cid, 'devices'));
        // The OS and type come from the network (1.38): an Ubuntu SSH banner on 10.90.0.10.
        $os = $ctx->db->query("SELECT os_name, device_class FROM devices WHERE client_id = {$cid} AND source = 'agent' AND ip_addresses = '10.90.0.10'")->fetch();
        Assert::same(['Ubuntu Linux', 'server'], [$os['os_name'] ?? null, $os['device_class'] ?? null], 'OS from the banner');
    },
    'a light sweep finds a new device and alerts; replays and other jobs are refused' => function (TestContext $ctx) use ($setup, $runAgent, $agentDir): void {
        [$cid, $site] = $setup($ctx);
        @unlink(dirname($ctx->nmapLog) . '/nmap-down.json');
        $agentId = (int) $ctx->db->query("SELECT id FROM agents WHERE site_id = {$site} AND status = 'active'")->fetchColumn();
        $auth = (int) $ctx->db->query("SELECT id FROM internal_authorisations WHERE site_id = {$site}")->fetchColumn();
        $job = App::agents()->queueJob($agentId, $cid, $site, $auth, 'light', 'scheduled', null, [], 12);
        [$code, $out] = $runAgent($ctx, ['run', '--once']);
        Assert::same('done', (string) $ctx->db->query("SELECT status FROM agent_jobs WHERE id = {$job}")->fetchColumn(), 'light job: ' . $out);
        $note = $ctx->db->query("SELECT title, body FROM notifications WHERE kind = 'new_device' ORDER BY id DESC LIMIT 1")->fetch();
        Assert::true($note !== false && str_contains($note['title'], '1 new device') && str_contains($note['body'], '10.90.0.30'), 'new device alert');
        Assert::contains('02:00:00:00:00:30', (string) $note['body'], 'MAC from the agent\'s ARP table');
        // The same job handed out again (e.g. re-queued in the database: a replay) is refused by the agent.
        $ctx->db->exec("UPDATE agent_jobs SET status = 'queued', expires_at = UTC_TIMESTAMP() + INTERVAL 1 HOUR WHERE id = {$job}");
        [$code, $out] = $runAgent($ctx, ['run', '--once']);
        Assert::contains('replay', $out, 'replay refused');
        $ctx->db->exec("UPDATE agent_jobs SET status = 'done' WHERE id = {$job}");
    },
    'scope is enforced by server and agent: out-of-range results, tampered authorizations, forged jobs' => function (TestContext $ctx) use ($setup, $agentDir): void {
        [$cid, $site] = $setup($ctx);
        $config = json_decode((string) file_get_contents($agentDir($ctx) . '/agent.json'), true);
        $agentId = (int) $config['agent_id'];
        $auth = (int) $ctx->db->query("SELECT id FROM internal_authorisations WHERE site_id = {$site}")->fetchColumn();
        // Results for an address outside the authorisation are dropped by the server.
        $job = App::agents()->queueJob($agentId, $cid, $site, $auth, 'light', 'manual', null, [], 12);
        $res = $ctx->api('POST', '/agent/v1/jobs/' . $job . '/results', $config['token'], ['status' => 'done', 'hosts' => [['ip' => '10.91.0.5'], ['ip' => '8.8.8.8'], ['ip' => '10.90.0.20']]]);
        Assert::status(200, $res);
        Assert::same(2, json_decode($res->body, true)['rejected'] ?? null);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM devices WHERE site_id = {$site} AND source_id LIKE '%10.91.0.5'")->fetchColumn(), 'nothing stored outside scope');
        // A tampered authorisation (ranges changed in the database, signature not) is never used.
        $ctx->db->exec("UPDATE internal_authorisations SET signed_payload = REPLACE(signed_payload, '10.90.0.0/24', '10.91.0.0/24') WHERE id = {$auth}");
        $job2 = App::agents()->queueJob($agentId, $cid, $site, $auth, 'light', 'manual', null, [], 12);
        $poll = json_decode($ctx->api('POST', '/agent/v1/poll', $config['token'], ['running' => []])->body, true);
        Assert::same([], $poll['jobs'], 'no job handed out');
        Assert::same('cancelled', (string) $ctx->db->query("SELECT status FROM agent_jobs WHERE id = {$job2}")->fetchColumn());
        $ctx->db->exec("UPDATE internal_authorisations SET signed_payload = REPLACE(signed_payload, '10.91.0.0/24', '10.90.0.0/24') WHERE id = {$auth}");
        // The agent refuses jobs signed by another key, for other agents, or with targets outside the signed ranges.
        $v = new \Sentinel\AgentClient\JobVerifier($config['server_public_key'], $agentId, $site, $cid);
        $signer = App::agentSigner();
        $a = $ctx->db->query("SELECT signed_payload, signature FROM internal_authorisations WHERE id = {$auth}")->fetch();
        $base = ['v' => 1, 'type' => 'agent_job', 'job_id' => 999001, 'agent_id' => $agentId, 'site_id' => $site, 'client_id' => $cid, 'kind' => 'light', 'ports' => [], 'targets' => ['10.90.0.0/24'],
                 'issued_at' => gmdate('Y-m-d\TH:i:s\Z'), 'expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600), 'authorisation' => ['payload' => $a['signed_payload'], 'signature' => $a['signature']]];
        $ok = $signer->sign($base);
        Assert::true(is_array($v->verify($ok['payload'], $ok['signature'], [])), 'a correct job is accepted');
        $other = \Sentinel\Agent\Signer::fromAppKey(random_bytes(32))->sign($base);
        Assert::same('bad signature', $v->verify($other['payload'], $other['signature'], []));
        $wide = $signer->sign(['targets' => ['10.90.0.0/16']] + $base);
        Assert::same('targets outside the signed authorization', $v->verify($wide['payload'], $wide['signature'], []));
        $forOther = $signer->sign(['agent_id' => $agentId + 1] + $base);
        Assert::same('job is for another agent', $v->verify($forOther['payload'], $forOther['signature'], []));
        $old = $signer->sign(['expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 60)] + $base);
        Assert::same('job expired', $v->verify($old['payload'], $old['signature'], []));
        $fakeAuth = \Sentinel\Agent\Signer::fromAppKey(random_bytes(32))->sign(json_decode($a['signed_payload'], true));
        $forged = $signer->sign(['authorisation' => $fakeAuth] + $base);
        Assert::same('authorization not signed by the server', $v->verify($forged['payload'], $forged['signature'], []));
        // Another client's site, with its own validly signed authorisation: refused by the server and by the agent.
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $res = $admin->submit('/clients/new', '/clients', ['name' => 'Inlet Example', 'itflow_client_id' => '', 'timezone' => 'UTC', 'scan_window_start' => '00:00', 'scan_window_end' => '23:59', 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
        $otherClient = (int) basename((string) $res->location());
        $otherSite = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$otherClient}")->fetchColumn();
        $admin->submit('/clients/' . $otherClient . '/sites/' . $otherSite . '/internal-authorisations/new', '/clients/' . $otherClient . '/sites/' . $otherSite . '/internal-authorisations', [
            'approved_by_name' => 'Lee Example', 'approved_by_role' => 'Owner', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d'), 'valid_until' => gmdate('Y-m-d', time() + 86400 * 30),
            'document_ref' => '', 'notes' => '', 'ranges' => '192.168.50.0/24', 'confirm' => '1']);
        $otherAuth = (int) $ctx->db->query("SELECT id FROM internal_authorisations WHERE site_id = {$otherSite}")->fetchColumn();
        $cross = App::agents()->queueJob($agentId, $otherClient, $otherSite, $otherAuth, 'light', 'manual', null, [], 12); // e.g. a changed database
        $poll = json_decode($ctx->api('POST', '/agent/v1/poll', $config['token'], ['running' => []])->body, true);
        Assert::same([], $poll['jobs'], 'never signed for another site');
        Assert::same('cancelled', (string) $ctx->db->query("SELECT status FROM agent_jobs WHERE id = {$cross}")->fetchColumn());
        $oa = $ctx->db->query("SELECT signed_payload, signature FROM internal_authorisations WHERE id = {$otherAuth}")->fetch();
        $x = $signer->sign(['site_id' => $otherSite, 'client_id' => $otherClient, 'targets' => ['192.168.50.0/24'], 'authorisation' => ['payload' => $oa['signed_payload'], 'signature' => $oa['signature']]] + $base);
        Assert::same('job is for another site or client', $v->verify($x['payload'], $x['signature'], []), 'the agent refuses it too');
    },
    'partial scans keep what they did not reach, resume in the next window, and respect the window' => function (TestContext $ctx) use ($setup, $agentDir): void {
        [$cid, $site] = $setup($ctx);
        $config = json_decode((string) file_get_contents($agentDir($ctx) . '/agent.json'), true);
        $agentId = (int) $config['agent_id'];
        $auth = (int) $ctx->db->query("SELECT id FROM internal_authorisations WHERE site_id = {$site}")->fetchColumn();
        $dev = (int) $ctx->db->query("SELECT id FROM devices WHERE source_id = '{$site}:10.90.0.10'")->fetchColumn();
        $ports = (int) $ctx->db->query("SELECT COUNT(*) FROM device_ports WHERE device_id = {$dev}")->fetchColumn();
        Assert::true($ports > 0, 'ports known from the first scan');
        $ctx->db->exec("UPDATE agent_jobs SET status = 'done' WHERE site_id = {$site} AND status IN ('queued','sent')");
        $job = App::agents()->queueJob($agentId, $cid, $site, $auth, 'full', 'manual', null, [22, 443], 12);
        $ctx->api('POST', '/agent/v1/poll', $config['token'], ['running' => []]);
        $res = $ctx->api('POST', '/agent/v1/jobs/' . $job . '/results', $config['token'], ['status' => 'partial', 'hosts' => [['ip' => '10.90.0.10', 'scanned' => false], ['ip' => '10.90.0.20', 'scanned' => true, 'ports' => []]], 'unscanned' => ['10.90.0.10']]);
        Assert::status(200, $res);
        Assert::same($ports, (int) $ctx->db->query("SELECT COUNT(*) FROM device_ports WHERE device_id = {$dev}")->fetchColumn(), 'an unscanned host keeps its ports');
        Assert::status(409, $ctx->api('POST', '/agent/v1/jobs/' . $job . '/results', $config['token'], ['status' => 'done', 'hosts' => []]), 'a second upload is not processed twice');
        // The next scheduled run resumes with the host it didn't reach.
        App::agentService()->scheduleDue();
        $resume = $ctx->db->query("SELECT kind, targets FROM agent_jobs WHERE site_id = {$site} AND status = 'queued' ORDER BY id DESC LIMIT 1")->fetch();
        Assert::same(['full', '10.90.0.10/32'], [$resume['kind'] ?? null, $resume['targets'] ?? null], 'resume job');
        // Scheduled jobs start only inside the window; a running scheduled job is stopped when it closes.
        $h = (int) gmdate('G');
        $ctx->db->exec("UPDATE clients SET scan_window_start = '" . sprintf('%02d:00:00', ($h + 2) % 24) . "', scan_window_end = '" . sprintf('%02d:00:00', ($h + 3) % 24) . "' WHERE id = {$cid}");
        $poll = json_decode($ctx->api('POST', '/agent/v1/poll', $config['token'], ['running' => []])->body, true);
        Assert::same([], $poll['jobs'], 'scheduled job waits for the window');
        $sched = (int) $ctx->db->query("SELECT id FROM agent_jobs WHERE site_id = {$site} AND status = 'queued' ORDER BY id DESC LIMIT 1")->fetchColumn();
        $ctx->db->exec("UPDATE agent_jobs SET status = 'sent', sent_at = UTC_TIMESTAMP(), expires_at = UTC_TIMESTAMP() + INTERVAL 1 HOUR WHERE id = {$sched}");
        $poll = json_decode($ctx->api('POST', '/agent/v1/poll', $config['token'], ['running' => [$sched]])->body, true);
        Assert::true(in_array($sched, $poll['stop'], true), 'window closed: stop');
        $ctx->db->exec("UPDATE clients SET scan_window_start = '00:00:00', scan_window_end = '23:59:00' WHERE id = {$cid}");
        $ctx->db->exec("UPDATE agent_jobs SET status = 'cancelled' WHERE id = {$sched}");
        // A running job's lease is renewed while the agent checks in about it.
        $run = App::agents()->queueJob($agentId, $cid, $site, $auth, 'light', 'manual', null, [], 12);
        App::agents()->markSent($run);
        $ctx->db->exec("UPDATE agent_jobs SET expires_at = UTC_TIMESTAMP() + INTERVAL 1 MINUTE WHERE id = {$run}");
        $ctx->api('POST', '/agent/v1/poll', $config['token'], ['running' => [$run]]);
        Assert::true((int) $ctx->db->query("SELECT TIMESTAMPDIFF(MINUTE, UTC_TIMESTAMP(), expires_at) FROM agent_jobs WHERE id = {$run}")->fetchColumn() >= 55, 'lease extended');
        // Revoked authorisation: results are ignored.
        $ctx->db->exec("UPDATE internal_authorisations SET revoked_at = UTC_TIMESTAMP() WHERE id = {$auth}");
        $r = json_decode($ctx->api('POST', '/agent/v1/jobs/' . $run . '/results', $config['token'], ['status' => 'done', 'hosts' => [['ip' => '10.90.0.77']]])->body, true);
        Assert::same('cancelled', $r['status'] ?? null);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM devices WHERE source_id = '{$site}:10.90.0.77'")->fetchColumn(), 'nothing stored after revocation');
        $ctx->db->exec("UPDATE internal_authorisations SET revoked_at = NULL WHERE id = {$auth}");
    },
    'devices (1.49): an address DHCP gives to another machine never carries the old one\'s record over' => function (TestContext $ctx) use ($setup, $agentDir): void {
        [$cid, $site] = $setup($ctx);
        $config = json_decode((string) file_get_contents($agentDir($ctx) . '/agent.json'), true);
        $agentId = (int) $config['agent_id'];
        $auth = (int) $ctx->db->query("SELECT id FROM internal_authorisations WHERE site_id = {$site}")->fetchColumn();
        $ctx->db->exec("UPDATE agent_jobs SET status = 'done' WHERE site_id = {$site} AND status IN ('queued','sent')");
        $sweep = static function (array $hosts) use ($ctx, $agentId, $cid, $site, $auth, $config): void {
            $job = App::agents()->queueJob($agentId, $cid, $site, $auth, 'light', 'manual', null, [], 12);
            App::agents()->markSent($job);
            Assert::status(200, $ctx->api('POST', '/agent/v1/jobs/' . $job . '/results', $config['token'], ['status' => 'done', 'hosts' => $hosts]));
        };
        $dev = static fn (string $mac): array => $ctx->db->query("SELECT id, name, ip_addresses, source_id FROM devices WHERE source = 'agent' AND site_id = {$site} AND mac = '{$mac}'")->fetch() ?: [];
        // A laptop at .31.
        $sweep([['ip' => '10.90.0.31', 'mac' => '00:1b:21:00:00:31', 'hostname' => 'laptop-a.example']]);
        $laptop = $dev('00:1b:21:00:00:31');
        Assert::same('10.90.0.31', $laptop['ip_addresses'] ?? null);
        // DHCP: a printer (no name) gets .31, the laptop moves to .39.
        $sweep([['ip' => '10.90.0.31', 'mac' => '00:1b:21:00:00:32'], ['ip' => '10.90.0.39', 'mac' => '00:1b:21:00:00:31', 'hostname' => 'laptop-a.example']]);
        $after = $dev('00:1b:21:00:00:31');
        $printer = $dev('00:1b:21:00:00:32');
        Assert::same([(int) $laptop['id'], '10.90.0.39', 'laptop-a.example'], [(int) $after['id'], $after['ip_addresses'], $after['name']], 'the laptop keeps its record at its new address');
        Assert::true($printer !== [] && (int) $printer['id'] !== (int) $laptop['id'], 'the printer gets its own record');
        Assert::same('10.90.0.31', $printer['name'], 'not named after the laptop');
        Assert::same($site . ':mac:00:1b:21:00:00:32', $printer['source_id'], 'keyed by its MAC (the address was first used by the laptop)');
        // The other order (printer reported first, laptop not yet moved in this sweep): the same result.
        $sweep([['ip' => '10.90.0.31', 'mac' => '00:1b:21:00:00:32']]);
        Assert::same((int) $printer['id'], (int) $dev('00:1b:21:00:00:32')['id'], 'the printer is found again by its MAC');
        Assert::same('laptop-a.example', $dev('00:1b:21:00:00:31')['name'], 'the laptop untouched');
        // 1.49.1: a phone rotating private (locally administered) MACs at one address stays one device.
        $sweep([['ip' => '10.90.0.50', 'mac' => '3a:11:22:33:44:01', 'hostname' => 'phone.example']]);
        $sweep([['ip' => '10.90.0.50', 'mac' => '3a:99:88:77:66:02', 'hostname' => 'phone.example']]);
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses = '10.90.0.50'")->fetchColumn(), 'private MACs: one record by address');
        // 1.50: one MAC on two addresses in one upload (a Wi-Fi extender): two records by address, not one flipping.
        $sweep([['ip' => '10.90.0.60', 'mac' => '00:1b:21:00:00:60', 'hostname' => 'tv.example'], ['ip' => '10.90.0.61', 'mac' => '00:1b:21:00:00:60', 'hostname' => 'speaker.example']]);
        $sweep([['ip' => '10.90.0.60', 'mac' => '00:1b:21:00:00:60', 'hostname' => 'tv.example'], ['ip' => '10.90.0.61', 'mac' => '00:1b:21:00:00:60', 'hostname' => 'speaker.example']]);
        Assert::same(2, (int) $ctx->db->query("SELECT COUNT(*) FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses IN ('10.90.0.60', '10.90.0.61')")->fetchColumn(), 'a shared MAC: one record per address');
        // 1.57.2: a host that answers "localhost" is named by its address (also one named so before, and by the migration).
        $sweep([['ip' => '10.90.0.70', 'mac' => '00:1b:21:00:00:70', 'hostname' => 'localhost']]);
        Assert::same(['10.90.0.70', ''], array_values($ctx->db->query("SELECT name, dns_name FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses = '10.90.0.70'")->fetch(PDO::FETCH_NUM)), 'not named localhost');
        $ctx->db->exec("UPDATE devices SET name = 'localhost.localdomain', dns_name = 'localhost.localdomain' WHERE source = 'agent' AND site_id = {$site} AND ip_addresses = '10.90.0.70'");
        $sweep([['ip' => '10.90.0.70', 'mac' => '00:1b:21:00:00:70', 'hostname' => 'localhost.localdomain']]);
        Assert::same(['10.90.0.70', ''], array_values($ctx->db->query("SELECT name, dns_name FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses = '10.90.0.70'")->fetch(PDO::FETCH_NUM)), 'an old localhost name is replaced');
        $ctx->db->exec("UPDATE devices SET name = 'localhost', dns_name = 'ip6-localhost' WHERE source = 'agent' AND site_id = {$site} AND ip_addresses = '10.90.0.70'");
        $migration = require dirname(__DIR__, 2) . '/migrations/0061_loopback_device_names.php';
        $m = new \Sentinel\Migrations\Migrator($ctx->db, dirname(__DIR__, 2) . '/migrations');
        $migration['up']($ctx->db, $m);
        $migration['up']($ctx->db, $m);
        Assert::same(['10.90.0.70', ''], array_values($ctx->db->query("SELECT name, dns_name FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses = '10.90.0.70'")->fetch(PDO::FETCH_NUM)), 'the migration renames existing ones (twice safely)');
        Assert::same('laptop-a.example', $dev('00:1b:21:00:00:31')['name'], 'real names untouched');
        // 1.57.3: any case, localhost6, and the agent itself skips a certificate made out to localhost.
        foreach (['LOCALHOST', 'localhost6', 'localhost6.localdomain6', 'ip6-loopback', 'Localhost.Localdomain'] as $loop) {
            Assert::same('', \Sentinel\Agent\AgentService::hostname($loop), $loop . ' names no machine');
        }
        Assert::same('nas-01.example', \Sentinel\Agent\AgentService::hostname('nas-01.example'));
        Assert::same('localhostess.example', \Sentinel\Agent\AgentService::hostname('localhostess.example'), 'only the loopback names themselves');
        $fromCert = new ReflectionMethod(\Sentinel\AgentClient\Runner::class, 'hostFromCert');
        Assert::same(['', 'nas-01.example'], [$fromCert->invoke(null, 'localhost'), $fromCert->invoke(null, 'NAS-01.example')], 'agent: no name from a localhost certificate');
        // A host without a MAC (routed subnet) is still found by its address.
        $sweep([['ip' => '10.90.0.45', 'hostname' => 'routed.example']]);
        $sweep([['ip' => '10.90.0.45']]);
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses = '10.90.0.45'")->fetchColumn(), 'no MAC: one record by address');
    },
    'a running scan stops when its authorization ends; large results arrive compressed (1.85.2)' => function (TestContext $ctx) use ($setup, $agentDir): void {
        [$cid, $site] = $setup($ctx);
        $config = json_decode((string) file_get_contents($agentDir($ctx) . '/agent.json'), true);
        $agentId = (int) $config['agent_id'];
        $auth = $ctx->db->query("SELECT id, valid_until FROM internal_authorisations WHERE site_id = {$site} AND revoked_at IS NULL ORDER BY id DESC LIMIT 1")->fetch();
        $jobId = App::agents()->queueJob($agentId, $cid, $site, (int) $auth['id'], 'full', 'manual', null, [22, 80], 24);
        App::agents()->markSent($jobId);
        $stop = static fn (): array => (array) (json_decode($ctx->api('POST', '/agent/v1/poll', $config['token'], ['running' => [$jobId], 'idle' => false])->body, true)['stop'] ?? []);
        Assert::true(!in_array($jobId, $stop(), true), "authorized today: it goes on");
        $ctx->db->exec("UPDATE internal_authorisations SET valid_until = UTC_DATE() - INTERVAL 1 DAY WHERE id = {$auth['id']}");
        Assert::true(in_array($jobId, $stop(), true), 'its last day is over: Sentinel stops it at the next check-in');
        $ctx->db->exec("UPDATE internal_authorisations SET valid_until = '{$auth['valid_until']}' WHERE id = {$auth['id']}");

        // The agent knows the end itself, from the signed authorization (Sentinel may be out of reach by then).
        $agent = App::agents()->authenticate('Bearer ' . $config['token']);
        $signed = App::agentService()->signedJob(App::agents()->job($agentId, $jobId), $agent);
        $verified = (new \Sentinel\AgentClient\JobVerifier(App::agentSigner()->publicKey(), $agentId, $site, $cid))->verify($signed['payload'], $signed['signature'], []);
        Assert::true(is_array($verified), is_string($verified) ? $verified : '');
        Assert::same(strtotime($auth['valid_until'] . ' 00:00:00 UTC') + 86400, $verified['authorised_until'], 'the end of the last day at the site');
        @unlink($ctx->nmapLog);
        $reflect = new ReflectionClass(\Sentinel\AgentClient\Runner::class);
        $runner = $reflect->newInstanceWithoutConstructor();
        $nmap = new \Sentinel\Scanning\NmapRunner((string) (require $ctx->configPath)['testing']['agent_nmap_path'], 60);
        foreach ($reflect->getConstructor()->getParameters() as $p) {
            if ($p->isPromoted() && $p->isDefaultValueAvailable()) {
                $reflect->getProperty($p->getName())->setValue($runner, null);
            }
        }
        foreach (['nmap' => $nmap, 'log' => static function (string $l): void {}] as $k => $v) {
            $reflect->getProperty($k)->setValue($runner, $v);
        }
        $r = $runner->run(['authorised_until' => time() - 1] + $verified);
        Assert::same(['partial', false], [$r['status'], is_file($ctx->nmapLog)], 'past the end: nothing is scanned');
        // A device nmap gives up on: nothing about it is replaced, and it isn't handed back to be scanned again right away.
        $r = $runner->run(['ranges' => ['10.99.0.0/24'], 'targets' => ['10.99.0.0/24'], 'listen' => 0, 'udp_ports' => []] + $verified);
        Assert::same(['done', false, []], [$r['status'], $r['hosts'][0]['scanned'] ?? null, $r['unscanned']], json_encode($r));

        // Results too large for the web server come compressed and are taken in like any others.
        $http = new \Sentinel\AgentClient\Http($ctx->baseUrl, $config['token'], null, true);
        $up = $http->post('/agent/v1/jobs/' . $jobId . '/results', ['status' => 'partial', 'messages' => [str_repeat('Large result. ', 200000)],
            'hosts' => [['ip' => '10.90.0.77', 'mac' => '', 'hostname' => 'gzip-host', 'scanned' => false, 'ports' => []]], 'unscanned' => []], 60, true);
        Assert::same([200, 1], [$up['status'], $up['data']['accepted'] ?? 0], json_encode($up['data']));
        // A small body that unpacks to more than the limit is refused, not unpacked into memory.
        $jobId = App::agents()->queueJob($agentId, $cid, $site, (int) $auth['id'], 'full', 'manual', null, [22], 24);
        App::agents()->markSent($jobId);
        $up = $http->post('/agent/v1/jobs/' . $jobId . '/results', ['status' => 'done', 'messages' => [str_repeat('x', 17000000)], 'hosts' => []], 60, true);
        Assert::same(413, $up['status'], 'over the limit once unpacked');
        App::agents()->finishJob($jobId, 'cancelled', []);

        // A device that answers nothing keeps its services until a second scan agrees; a certificate check that failed or was
        // skipped keeps the last result; an answer replaces both.
        $send = static function (array $host) use ($ctx, $http, $agentId, $cid, $site, $auth): void {
            $id = App::agents()->queueJob($agentId, $cid, $site, (int) $auth['id'], 'full', 'manual', null, [443], 24);
            App::agents()->markSent($id);
            $up = $http->post('/agent/v1/jobs/' . $id . '/results', ['status' => 'partial', 'messages' => [], 'unscanned' => [],
                'hosts' => [['ip' => '10.90.0.78', 'mac' => '', 'hostname' => 'silent-host', 'scanned' => true] + $host]], 60);
            Assert::same(200, $up['status']);
        };
        $row = static fn (): array => $ctx->db->query("SELECT p.port, p.tls IS NOT NULL AS tls, d.silent_since IS NOT NULL AS silent FROM devices d LEFT JOIN device_ports p ON p.device_id = d.id
                                                       WHERE d.site_id = {$site} AND d.ip_addresses = '10.90.0.78'")->fetch(PDO::FETCH_NUM) ?: [];
        $tls = ['port' => 443, 'service' => 'https', 'tls' => ['ok' => true, 'subject_cn' => 'silent-host.example', 'not_after' => '2020-01-01 00:00:00']];
        $send(['ports' => [$tls]]);
        Assert::same([443, 1, 0], array_map('intval', $row()), 'recorded');
        $send(['ports' => [['port' => 443, 'service' => 'https']]]);
        Assert::same([443, 1, 0], array_map('intval', $row()), 'no certificate result this time: the last one is kept');
        $send(['ports' => [['port' => 443, 'service' => 'ssh', 'product' => 'Example SSH']]]);
        Assert::same([443, 0, 0], array_map('intval', $row()), 'another service took the port: the old certificate is gone');
        $send(['ports' => [$tls]]);
        // Found in every scan, but nmap never finishes with it: it is not removed as "gone" after a month.
        $ctx->db->exec("UPDATE devices SET last_full_seen = UTC_TIMESTAMP() - INTERVAL 60 DAY WHERE site_id = {$site} AND ip_addresses = '10.90.0.78'");
        $id = App::agents()->queueJob($agentId, $cid, $site, (int) $auth['id'], 'full', 'manual', null, [443], 24);
        App::agents()->markSent($id);
        $http->post('/agent/v1/jobs/' . $id . '/results', ['status' => 'done', 'messages' => [], 'unscanned' => [], 'hosts' => [['ip' => '10.90.0.78', 'mac' => '', 'hostname' => 'silent-host', 'scanned' => false, 'ports' => []]]], 60);
        Assert::same(null, $ctx->db->query("SELECT removed_at FROM devices WHERE site_id = {$site} AND ip_addresses = '10.90.0.78'")->fetchColumn(), 'kept');
        $send(['ports' => [], 'silent' => true]);
        $send(['ports' => [], 'silent' => true]);
        Assert::same([443, 1, 1], array_map('intval', $row()), 'silent: kept');
        $ctx->db->exec("UPDATE devices SET silent_since = silent_since - INTERVAL 7 DAY WHERE site_id = {$site} AND ip_addresses = '10.90.0.78'");
        $send(['ports' => [], 'silent' => true]);
        Assert::same(null, $row()[0], 'silent again a week later: closed');

        // A scheduled full scan that failed is tried again after a day, not at every worker run; light sweeps go on.
        $ctx->db->exec("DELETE FROM agent_jobs WHERE site_id = {$site} AND kind = 'full' AND status IN ('done', 'partial')");
        $ctx->db->exec("UPDATE agent_jobs SET status = 'cancelled' WHERE site_id = {$site} AND status IN ('queued', 'sent')");
        $full = static fn (): int => (int) $ctx->db->query("SELECT COUNT(*) FROM agent_jobs WHERE site_id = {$site} AND kind = 'full' AND trigger_type = 'scheduled' AND status = 'queued'")->fetchColumn();
        App::agentService()->scheduleDue();
        Assert::same(1, $full(), 'due');
        $ctx->db->exec("UPDATE agent_jobs SET status = 'failed' WHERE site_id = {$site} AND kind = 'full' AND trigger_type = 'scheduled' AND status = 'queued'");
        App::agentService()->scheduleDue();
        Assert::same(0, $full(), 'just failed: not again at once');
        $ctx->db->exec("UPDATE agent_jobs SET status = 'cancelled' WHERE site_id = {$site} AND status = 'queued'");
        $ctx->db->exec("UPDATE agent_jobs SET created_at = created_at - INTERVAL 21 HOUR WHERE site_id = {$site} AND status = 'failed'");
        App::agentService()->scheduleDue();
        Assert::same(1, $full(), 'a day later: tried again');
        $ctx->db->exec("UPDATE agent_jobs SET status = 'cancelled' WHERE site_id = {$site} AND status = 'queued'");
    },
    'kill switch and revocation stop the agent' => function (TestContext $ctx) use ($setup, $agentDir, $runAgent): void {
        [$cid, $site] = $setup($ctx);
        $config = json_decode((string) file_get_contents($agentDir($ctx) . '/agent.json'), true);
        $tech = $ctx->login('agtech', 'Agtech-Pass-0001!');
        $tech->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/pause', []);
        $poll = json_decode($ctx->api('POST', '/agent/v1/poll', $config['token'], ['running' => [12345]])->body, true);
        Assert::true($poll['paused'] === true && in_array(12345, $poll['stop'], true), 'paused: running jobs told to stop');
        Assert::same(0, App::agents()->openJobs($site), 'pause cancels queued jobs, so resume is not blocked');
        Assert::status(403, $tech->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/resume', []), 'only admins resume');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/resume', []);
        $agentId = (int) $config['agent_id'];
        $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/agents/' . $agentId . '/revoke', []);
        Assert::status(401, $ctx->api('POST', '/agent/v1/poll', $config['token'], ['running' => []]), 'revoked token refused');
        [$code, $out] = $runAgent($ctx, ['run', '--once']);
        Assert::contains('no longer accepts this agent', $out);
        Assert::contains('agent.revoked', (string) $ctx->db->query("SELECT GROUP_CONCAT(action) FROM audit_log")->fetchColumn());
    },
];
