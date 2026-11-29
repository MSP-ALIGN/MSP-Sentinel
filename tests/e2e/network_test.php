<?php

declare(strict_types=1);

/**
 * End-to-end tests for network devices over SNMP (1.71): the SNMP client against published RFC 3414 values and the
 * mock devices (tests/mocks/snmp_server.php: a FortiGate and a SonicWall answering SNMPv3, a UniFi switch answering
 * SNMPv2c, at 10.93.0.x through redirects), the credentials sealed like the browser does and relayed by Sentinel
 * without being readable there, the real agent program collecting them and reading the devices during a full scan,
 * what is stored and shown, the findings (SNMPv2c in use, not restarted for over a year), and turning it off.
 * Nothing real is contacted. Made-up devices and passwords only.
 */

use Sentinel\AgentClient\AgentKey;
use Sentinel\Core\App;
use Sentinel\Snmp\SnmpClient;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

$netAgentDir = static fn (TestContext $ctx): string => dirname($ctx->configPath) . '/agent-network';
$netRun = static function (TestContext $ctx) use ($netAgentDir): array {
    return $ctx->cli('bin/sentinel-agent.php', ['run', '--once', '--config', $netAgentDir($ctx) . '/agent.json']);
};
$netSetup = static function (TestContext $ctx) use ($netAgentDir): array {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Network Example'")->fetchColumn();
    if ($cid > 0) {
        return [$cid, (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn()];
    }
    $admin = $ctx->login('admin', 'Admin-Pass-0001!');
    $res = $admin->submit('/clients/new', '/clients', ['name' => 'Network Example', 'itflow_client_id' => '', 'timezone' => 'UTC', 'scan_window_start' => '00:00', 'scan_window_end' => '23:59', 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
    $cid = (int) basename((string) $res->location());
    $site = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn();
    $admin->submit('/clients/' . $cid . '/sites/' . $site . '/internal-authorisations/new', '/clients/' . $cid . '/sites/' . $site . '/internal-authorisations', [
        'approved_by_name' => 'Sam Example', 'approved_by_role' => 'IT Manager', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400),
        'valid_until' => gmdate('Y-m-d', time() + 86400 * 300), 'document_ref' => 'TICKET-7101', 'notes' => '', 'ranges' => '10.93.0.0/24', 'confirm' => '1']);
    $page = $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/enrol', [])->body;
    preg_match('/SNE(-[A-Z2-9]{5}){4}/', $page, $m);
    @mkdir($netAgentDir($ctx), 0700, true);
    [$code, $out] = $ctx->cli('bin/sentinel-agent.php', ['enrol', '--server', $ctx->baseUrl, '--code', $m[0] ?? 'missing', '--config', $netAgentDir($ctx) . '/agent.json']);
    if ($code !== 0) {
        throw new RuntimeException('Agent enrollment failed: ' . $out);
    }
    $app = require $ctx->configPath;
    $c = json_decode((string) file_get_contents($netAgentDir($ctx) . '/agent.json'), true);
    $c['nmap_path'] = $app['scanner']['nmap_path'];
    $c['testing'] = ['allow_documentation_ranges' => true, 'redirect_connections' => $app['testing']['redirect_connections'], 'arp_file' => $netAgentDir($ctx) . '/arp'];
    file_put_contents($netAgentDir($ctx) . '/agent.json', json_encode($c));
    file_put_contents($netAgentDir($ctx) . '/arp', "IP address       HW type     Flags       HW address            Mask     Device\n");
    return [$cid, $site];
};
/** Seal like the browser does (the same steps as agent-seal.js, in PHP). */
$netSeal = static function (string $publicKey, string $aad, string $plaintext): string {
    $peer = openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split($publicKey, 64, "\n") . "-----END PUBLIC KEY-----\n");
    $mine = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $epk = base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', (string) openssl_pkey_get_details($mine)['key']));
    $key = hash_hkdf('sha256', (string) openssl_pkey_derive($peer, $mine, 32), 32, AgentKey::INFO, $epk);
    $iv = random_bytes(12);
    $ct = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
    return json_encode(['v' => 1, 'epk' => base64_encode($epk), 'iv' => base64_encode($iv), 'ct' => base64_encode($ct . $tag)]);
};
/** Submit the SNMP form the way the browser script does: the secrets only inside the sealed box. */
$netSubmit = static function (TestContext $ctx, \Sentinel\Tests\HttpClient $admin, int $cid, int $site, array $fields, ?array $secret) use ($netSeal) {
    $page = $ctx->clientSection($admin, $cid, 'agents');
    preg_match('/id="snmp-' . $site . '".*?data-agent-key="([^"]*)".*?data-aad-prefix="([^"]*)".*?name="nonce" value="([0-9a-f]{32})".*?name="agent_id" value="(\d+)"/s', $page, $m);
    $bind = ($fields['version'] ?? '3') === '3' ? trim($fields['username'] ?? '') : 'v2c';
    $sealed = $secret === null ? '' : $netSeal(html_entity_decode($m[1] ?? '', ENT_QUOTES | ENT_HTML5), html_entity_decode($m[2] ?? '', ENT_QUOTES | ENT_HTML5) . $bind, json_encode($secret));
    return $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/snmp',
        $fields + ['sealed' => $sealed, 'nonce' => $m[3] ?? '', 'agent_id' => $m[4] ?? '', 'seal_js' => '1', 'bind_name' => $secret === null ? '' : $bind]);
};
$netScan = static function (TestContext $ctx, int $cid, int $site) use ($netRun): string {
    $ctx->login('admin', 'Admin-Pass-0001!')->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/scan', ['reason' => 'Network test']);
    [$code, $out] = $netRun($ctx);
    Assert::same(0, $code, 'agent ran: ' . $out);
    return $out;
};

return [
    'network (1.71): the SNMP client matches RFC 3414 and reads SNMPv3 (SHA/AES) and SNMPv2c; wrong credentials are named' => function (TestContext $ctx): void {
        // RFC 3414 A.3.2: password "maplesyrup", engine ID 00..02, SHA.
        $ku = SnmpClient::passwordToKey('maplesyrup', 'sha1');
        Assert::same('9fb5cc0381497b3793528939ff788d5d79145211', bin2hex($ku));
        Assert::same('6695febc9288e36282235fc7151f128497b38f3f', bin2hex(SnmpClient::localizeKey($ku, hex2bin('000000000000000000000002'), 'sha1')));
        Assert::same('1.3.6.1.4.1.41112.1.6.3.6.0', SnmpClient::decodeOid(substr(SnmpClient::encodeOid('1.3.6.1.4.1.41112.1.6.3.6.0'), 2)));
        $app = require $ctx->configPath;
        $client = new SnmpClient(\Sentinel\Scanning\Connector::fromTesting($app['testing']), 1.0);
        $v3 = ['version' => '3', 'user' => 'sentinel-ro', 'auth' => 'SHA', 'auth_pass' => 'Made-Up-Auth-Pass-1', 'priv' => 'AES', 'priv_pass' => 'Made-Up-Priv-Pass-2'];
        $r = $client->get('10.93.0.50', $v3);
        Assert::true($r['ok'], 'read: ' . $r['error']);
        Assert::same('FortiGate-60F', $r['values']['descr']);
        Assert::same('v7.2.5,build1517,230606 (GA.F)', $r['values']['fortinet_version']);
        Assert::contains('authentication password', $client->get('10.93.0.50', ['auth_pass' => 'wrong-password'] + $v3)['error']);
        Assert::contains('privacy password', $client->get('10.93.0.50', ['priv_pass' => 'wrong-password'] + $v3)['error']);
        Assert::contains('user name', $client->get('10.93.0.50', ['user' => 'nobody'] + $v3)['error']);
        Assert::same('USW-24-POE, 6.5.59.14762, Linux 3.6.5', $client->get('10.93.0.52', ['version' => '2c', 'community' => 'Made-Up-Community-3'])['values']['descr'] ?? '');
        Assert::same(false, $client->get('10.93.0.52', ['version' => '2c', 'community' => 'public'])['ok'], 'a wrong community gets no answer');
        Assert::contains('Not allowed', $client->get('10.93.0.99', $v3)['error'], 'unmapped addresses are refused in test mode');
        // SHA-256 authentication without privacy.
        $r = $client->get('10.93.0.53', ['version' => '3', 'user' => 'sentinel-256', 'auth' => 'SHA256', 'auth_pass' => 'Made-Up-Auth-Pass-4', 'priv' => 'NONE']);
        Assert::true($r['ok'] && str_contains($r['values']['descr'] ?? '', 'CAT9K_IOSXE'), 'SHA-256: ' . $r['error']);
        Assert::true(ctype_digit($r['values']['engine_time'] ?? ''), 'SNMPv3 engine time for the uptime');
        // A malformed answer (negative engine boots) fails cleanly instead of breaking anything.
        [$msg] = SnmpClient::v3Message(7, 0x00, "\x80\x00\x1f\x88\x01", 0, 0, '', 0, '', \Sentinel\Directory\Ber::seq(\Sentinel\Directory\Ber::str(''), \Sentinel\Directory\Ber::str(''), SnmpClient::getPdu(1, [])));
        $bad = str_replace("\x02\x01\x00\x02\x01\x00", "\x02\x01\xFF\x02\x01\x00", $msg);
        try {
            SnmpClient::parseV3($bad, null, 'sha1', 0);
            Assert::true(false, 'negative boots refused');
        } catch (\Sentinel\Snmp\SnmpException $ex) {
            Assert::contains('engine boots or time', $ex->getMessage());
        }
    },
    'network (1.71): sealed SNMPv3 credentials reach the agent; a full scan reads model, firmware and uptime; findings' => function (TestContext $ctx) use ($netSetup, $netRun, $netSubmit, $netScan, $netAgentDir): void {
        [$cid, $site] = $netSetup($ctx);
        $netRun($ctx); // the agent sends its public key
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $ctx->clientSection($admin, $cid, 'agents');
        Assert::contains('Network devices (SNMP)', $page);
        Assert::contains('data-seal-json', $page);
        Assert::notContains('name="auth_pass"', $page, 'secret fields have no name: the browser never sends them');
        $fields = ['version' => '3', 'username' => 'sentinel-ro', 'auth' => 'SHA', 'priv' => 'AES', 'targets' => "10.93.0.50\n10.93.0.51\n10.93.0.52"];
        $secret = ['version' => '3', 'user' => 'sentinel-ro', 'auth' => 'SHA', 'auth_pass' => 'Made-Up-Auth-Pass-1', 'priv' => 'AES', 'priv_pass' => 'Made-Up-Priv-Pass-2'];
        // Validation: protocols from the lists; new settings need credentials; a box bound to another name is refused.
        $netSubmit($ctx, $admin, $cid, $site, ['auth' => 'MD5'] + $fields, $secret);
        Assert::contains('Choose the authentication and privacy protocols', $ctx->clientSection($admin, $cid, 'agents'));
        $netSubmit($ctx, $admin, $cid, $site, $fields, null);
        Assert::contains('Enter the SNMP credentials', $ctx->clientSection($admin, $cid, 'agents'));
        $netSubmit($ctx, $admin, $cid, $site, ['targets' => ''] + $fields, $secret);
        Assert::contains('List the addresses of the network devices', $ctx->clientSection($admin, $cid, 'agents'));
        $netSubmit($ctx, $admin, $cid, $site, ['targets' => '10.94.0.1'] + $fields, $secret);
        Assert::contains('must be inside the site', $ctx->clientSection($admin, $cid, 'agents'));
        // An agent older than 1.71 would ignore the box: refused up front.
        $ctx->db->exec("UPDATE agents SET version = '1.70.0' WHERE site_id = {$site}");
        $netSubmit($ctx, $admin, $cid, $site, $fields, $secret);
        Assert::contains('too old to read network devices', $ctx->clientSection($admin, $cid, 'agents'));
        $netRun($ctx); // reports its real version again
        Assert::same(null, App::snmpSettings()->find($site));
        // Technicians can't set them.
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'nettech'")->fetchColumn() === 0) {
            $ctx->createUser('nettech', 'technician', 'Nettech-Pass-0001!');
        }
        $tech = $ctx->login('nettech', 'Nettech-Pass-0001!');
        Assert::status(403, $tech->post('/clients/' . $cid . '/sites/' . $site . '/snmp', ['_csrf' => $tech->get('/')->csrf()] + $fields), 'admins only');

        $netSubmit($ctx, $admin, $cid, $site, $fields, $secret);
        $row = App::snmpSettings()->find($site);
        Assert::same('waiting', $row['cred_state']);
        Assert::notContains('Made-Up-Auth-Pass-1', json_encode($ctx->db->query('SELECT * FROM agent_secret_drops')->fetchAll()), 'Sentinel never holds the passwords');
        Assert::same('snmp', (string) $ctx->db->query("SELECT purpose FROM agent_secret_drops WHERE site_id = {$site}")->fetchColumn());
        [$code, $out] = $netRun($ctx);
        Assert::contains('SNMP credentials received and kept (sealed)', $out);
        Assert::same('held', App::snmpSettings()->find($site)['cred_state']);
        Assert::notContains('Made-Up-Auth-Pass-1', (string) file_get_contents($netAgentDir($ctx) . '/snmp-credential.json'), 'the agent keeps the box, not the passwords');
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'agent.snmp_credentials_received'")->fetchColumn());

        // A full scan reads the devices.
        $netScan($ctx, $cid, $site);
        $dev = static function (string $ip) use ($ctx, $site): array {
            $s = $ctx->db->query("SELECT snmp FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses LIKE '%{$ip}%'")->fetchColumn();
            return json_decode((string) $s, true) ?: [];
        };
        $forti = $dev('10.93.0.50');
        Assert::same(['Fortinet', 'FortiGate-60F', 'FortiOS 7.2.5 (build 1517)', '3'], [$forti['vendor'] ?? '', $forti['model'] ?? '', $forti['firmware'] ?? '', $forti['version'] ?? '']);
        $sonic = $dev('10.93.0.51');
        Assert::same(['SonicWall', 'TZ 370', 'SonicOS 7.0.1-5145'], [$sonic['vendor'] ?? '', $sonic['model'] ?? '', $sonic['firmware'] ?? '']);
        Assert::same([], $dev('10.93.0.52'), 'the UniFi switch only speaks SNMPv2c: no answer to SNMPv3');
        Assert::contains('2 device(s) answered, 1 did not', (string) App::snmpSettings()->find($site)['last_result']);
        // Findings: the SonicWall has run for 400 days.
        App::findingsEngine()->refreshClient($cid);
        $titles = $ctx->db->query("SELECT title FROM findings WHERE client_id = {$cid} AND status = 'open'")->fetchAll(PDO::FETCH_COLUMN);
        Assert::true(in_array('Not restarted for over a year (400 days)', $titles, true), 'long uptime: ' . implode(' | ', $titles));
        Assert::true(count(array_filter($titles, static fn (string $t): bool => str_contains($t, 'SNMPv2c'))) === 0, 'no SNMPv2c finding with SNMPv3');
        // The device page shows what it reported.
        $fid = (int) $ctx->db->query("SELECT id FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses LIKE '%10.93.0.50%'")->fetchColumn();
        $devPage = $admin->get('/clients/' . $cid . '/devices/' . $fid)->body;
        Assert::contains('FortiOS 7.2.5 (build 1517)', $devPage);
        Assert::contains('30 days', $devPage);

        // 1.72: the firmware is matched against the vulnerability feeds like installed software.
        $sw = $ctx->db->query("SELECT name, version, cpe FROM device_software WHERE device_id = {$fid} AND name_hash = '" . \Sentinel\Inventory\InventoryRepository::FIRMWARE_HASH . "'")->fetch(PDO::FETCH_ASSOC);
        Assert::same(['name' => 'FortiOS (firmware)', 'version' => '7.2.5', 'cpe' => 'cpe:/o:fortinet:fortios:7.2.5'], $sw);
        App::vulnMatcher()->matchSoftware(App::inventory(), $cid, 5);
        App::findingsEngine()->refreshClient($cid);
        $vuln = $ctx->db->query("SELECT title, severity FROM findings WHERE client_id = {$cid} AND status = 'open' AND title LIKE '%FortiOS 7.2.5%'")->fetch(PDO::FETCH_ASSOC);
        Assert::true($vuln !== false, 'firmware vulnerability finding: ' . implode(' | ', $ctx->db->query("SELECT title FROM findings WHERE client_id = {$cid}")->fetchAll(PDO::FETCH_COLUMN)));
        Assert::same('fail', $vuln['severity'], 'critical: a Fail');
        // The SonicWall's firmware has a product ID too; the switch's UniFi firmware has none (not matched, says so).
        Assert::same('cpe:/o:sonicwall:sonicos:7.0.1-5145', (string) $ctx->db->query("SELECT s.cpe FROM device_software s JOIN devices d ON d.id = s.device_id WHERE d.site_id = {$site} AND d.ip_addresses LIKE '%10.93.0.51%' AND s.name_hash = '" . \Sentinel\Inventory\InventoryRepository::FIRMWARE_HASH . "'")->fetchColumn());
        // End of life: the feed's FortiOS 7.2 line ended (made-up date in the past); the line is shown on the page.
        $ctx->db->exec('DELETE FROM eol_cycles'); // as before the feeds job first ran
        Assert::contains('not known yet', $admin->get('/clients/' . $cid . '/devices/' . $fid)->body, 'before the end-of-life data is loaded');
        Assert::true(App::eolFeed()->refresh() >= 6, 'release lines loaded (the bad one skipped)');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM eol_cycles WHERE cycle LIKE '%<%'")->fetchColumn(), 'invalid cycles are dropped');
        App::findingsEngine()->refreshClient($cid);
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND status = 'open' AND title = 'Firmware no longer supported (FortiOS 7.2, support ended 2025-09-28)'")->fetchColumn() === 1, 'end-of-life finding');
        $devPage = $admin->get('/clients/' . $cid . '/devices/' . $fid)->body;
        Assert::contains('ended 2025-09-28 (FortiOS 7.2)', $devPage);
        $sonicId = (int) $ctx->db->query("SELECT id FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses LIKE '%10.93.0.51%'")->fetchColumn();
        Assert::contains('not known for this firmware', $admin->get('/clients/' . $cid . '/devices/' . $sonicId)->body, 'SonicOS is not in the end-of-life feed: said so, never guessed');
        Assert::same('7.2', App::eolFeed()->lookup('fortios', '7.2.5')['cycle']);
        Assert::same(true, App::eolFeed()->lookup('fortios', '7.0.3')['ended'], 'ended without a date');
        Assert::same(false, App::eolFeed()->lookup('cisco-ios-xe', '17.12.2')['ended']);
        Assert::same(null, App::eolFeed()->lookup('fortios', '6.4.1'), 'an unlisted line is not known');
    },
    'network (1.71): SNMPv2c reads the switch and is flagged; turning SNMP off tells the agent and clears the findings' => function (TestContext $ctx) use ($netSetup, $netRun, $netSubmit, $netScan, $netAgentDir): void {
        [$cid, $site] = $netSetup($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        // Changing the protocol alone needs the credentials again (the agent takes them from the sealed box).
        $netSubmit($ctx, $admin, $cid, $site, ['version' => '3', 'username' => 'sentinel-ro', 'auth' => 'SHA256', 'priv' => 'AES', 'targets' => "10.93.0.50\n10.93.0.51\n10.93.0.52"], null);
        Assert::contains('Enter the SNMP credentials', $ctx->clientSection($admin, $cid, 'agents'));
        // Only the listed devices get the credentials: with just the switch listed, nothing else is read.
        $netSubmit($ctx, $admin, $cid, $site, ['version' => '2c', 'targets' => '10.93.0.52'], ['version' => '2c', 'community' => 'Made-Up-Community-3']);
        Assert::same('2c', App::snmpSettings()->find($site)['version']);
        $netRun($ctx);
        Assert::same('held', App::snmpSettings()->find($site)['cred_state']);
        $netScan($ctx, $cid, $site);
        $unifi = json_decode((string) $ctx->db->query("SELECT snmp FROM devices WHERE source = 'agent' AND site_id = {$site} AND ip_addresses LIKE '%10.93.0.52%'")->fetchColumn(), true) ?: [];
        Assert::same(['Ubiquiti', 'USW-24-POE', 'UniFi 6.5.59.14762', '2c'], [$unifi['vendor'] ?? '', $unifi['model'] ?? '', $unifi['firmware'] ?? '', $unifi['version'] ?? '']);
        App::findingsEngine()->refreshClient($cid);
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND status = 'open' AND title LIKE 'SNMPv2c in use%'")->fetchColumn() >= 1, 'SNMPv2c flagged');
        $mockLog = (string) @file_get_contents(dirname($ctx->feedsLog) . '/mock-snmp.log');
        Assert::notContains('Made-Up-Community-3', $mockLog);
        Assert::same(1, substr_count((string) App::snmpSettings()->find($site)['last_result'], 'answered'), 'one read: ' . App::snmpSettings()->find($site)['last_result']);
        Assert::contains('1 device(s) answered.', (string) App::snmpSettings()->find($site)['last_result'], 'only the listed switch was read');
        // Off: settings and what devices reported go; the agent deletes what it holds.
        $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/snmp/remove', []);
        Assert::same(null, App::snmpSettings()->find($site));
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM devices WHERE site_id = {$site} AND snmp IS NOT NULL")->fetchColumn());
        [$code, $out] = $netRun($ctx);
        Assert::contains('SNMP credentials deleted, as Sentinel asked', $out);
        Assert::notContains('"sealed"', (string) file_get_contents($netAgentDir($ctx) . '/snmp-credential.json'));
        App::findingsEngine()->refreshClient($cid);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND status = 'open' AND (title LIKE 'SNMPv2c in use%' OR title LIKE 'Not restarted%' OR title LIKE 'Firmware no longer%' OR title LIKE 'FortiOS%')")->fetchColumn(), 'findings closed');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM device_software s JOIN devices d ON d.id = s.device_id WHERE d.site_id = {$site} AND s.name_hash = '" . \Sentinel\Inventory\InventoryRepository::FIRMWARE_HASH . "'")->fetchColumn(), 'firmware rows removed');
    },
    'network (1.72 review): firmware versions are read whole; ASA and NX-OS are not IOS; a read without firmware keeps the row; upgrades clear old matches' => function (TestContext $ctx): void {
        $fw = static fn (string $descr): ?array => \Sentinel\Agent\NetworkDevices::firmware(\Sentinel\Agent\NetworkDevices::identify(['descr' => $descr], '3'));
        Assert::same('', $fw('Cisco Adaptive Security Appliance Version 9.12(4)26')['cpe'], 'ASA: no IOS product ID');
        Assert::same('Cisco ASA', $fw('Cisco Adaptive Security Appliance Version 9.12(4)26')['name']);
        Assert::same('Cisco NX-OS', $fw('Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(8), RELEASE SOFTWARE')['name']);
        Assert::same('cpe:/o:cisco:ios_xe:16.9.4', $fw('Cisco IOS Software [Fuji], ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 16.9.4, RELEASE SOFTWARE')['cpe'], 'ISR on IOS XE');
        Assert::same('cpe:/o:cisco:ios_xe:3.6.6e', $fw('Cisco IOS XE Software, Version 03.06.06E - Extended Support Release')['cpe'], 'NVD form: no leading zeros, lower case');
        Assert::same('', $fw('Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E0a, RELEASE SOFTWARE')['cpe'], 'classic IOS shown, not matched');
        $sonic = static fn (string $f): string => \Sentinel\Agent\NetworkDevices::firmware(['firmware' => $f])['cpe'];
        Assert::same('cpe:/o:sonicwall:sonicos:6.5.4.15-110n', $sonic('SonicOS 6.5.4.15-110n'), 'SonicOS 6: the whole four-part version');
        Assert::same('cpe:/o:sonicwall:sonicos:6.5.4.4-44n', $sonic('SonicOS Enhanced 6.5.4.4-44n'));
        Assert::same('cpe:/o:sonicwall:sonicos:7.0.1-5145', $sonic('SonicOS 7.0.1-5145-R5175'));
        Assert::same('', $sonic('SonicOS 6.5.4'), 'a cut-short version is never matched');
        Assert::same('', \Sentinel\Agent\NetworkDevices::firmware(['firmware' => 'FortiOS 7.2'])['cpe']);

        // The firmware row: kept on a read without the firmware value; an upgrade clears the old version's matches.
        $ctx->db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, notes, created_at, updated_at) VALUES ('Firmware Row Co', 'UTC', '22:00', '06:00', '', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO sites (client_id, name, is_default, created_at, updated_at) VALUES ({$cid}, 'Main site', 1, UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $site = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO devices (client_id, site_id, source, source_id, name, ip_addresses, first_seen, last_seen) VALUES ({$cid}, {$site}, 'agent', '{$site}:10.93.0.60', 'fw-test', '10.93.0.60', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $did = (int) $ctx->db->lastInsertId();
        $inv = App::inventory();
        $inv->setFirmware($did, ['name' => 'FortiOS', 'version' => '7.2.5', 'cpe' => 'cpe:/o:fortinet:fortios:7.2.5', 'eol' => 'fortios']);
        $sid = (int) $ctx->db->query("SELECT id FROM device_software WHERE device_id = {$did}")->fetchColumn();
        $ctx->db->exec("INSERT IGNORE INTO cves (cve_id, summary, cvss_score, cvss_severity, fetched_at) VALUES ('CVE-2099-0799', 'Made-up', 9.8, 'CRITICAL', UTC_TIMESTAMP())");
        $ctx->db->exec("INSERT INTO software_vulns (software_id, cve_id, confidence, cpe, first_seen, last_seen) VALUES ({$sid}, 'CVE-2099-0799', 'confirmed', 'cpe:/o:fortinet:fortios:7.2.5', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $inv->setFirmware($did, ['name' => 'FortiOS', 'version' => '7.2.5', 'cpe' => 'cpe:/o:fortinet:fortios:7.2.5', 'eol' => 'fortios']);
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM software_vulns WHERE software_id = {$sid}")->fetchColumn(), 'same firmware: matches kept');
        $inv->setFirmware($did, ['name' => 'FortiOS', 'version' => '7.2.9', 'cpe' => 'cpe:/o:fortinet:fortios:7.2.9', 'eol' => 'fortios']);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM software_vulns WHERE software_id = {$sid}")->fetchColumn(), 'upgrade: the old version\'s matches go at once');
        Assert::same(['7.2.9', 1], array_values(array_map(static fn ($v) => is_numeric($v) && !str_contains((string) $v, '.') ? (int) $v : $v, $ctx->db->query("SELECT version, match_pending FROM device_software WHERE id = {$sid}")->fetch(PDO::FETCH_ASSOC))));
        // End-of-life evidence names the release line, so a decision is reviewed when it changes.
        $ctx->db->exec("UPDATE devices SET snmp = '" . json_encode(['vendor' => 'Fortinet', 'model' => 'FortiGate-60F', 'firmware' => 'FortiOS 7.0.12', 'version' => '3']) . "', snmp_seen_at = UTC_TIMESTAMP() - INTERVAL 60 DAY WHERE id = {$did}");
        App::eolFeed()->refresh();
        $issues = \Sentinel\Agent\ProtocolRules::issues($ctx->db->query("SELECT * FROM devices WHERE id = {$did}")->fetch(), [], App::eolFeed());
        $eol = array_values(array_filter($issues, static fn (array $i): bool => $i['code'] === 'firmware_eol'));
        Assert::same('firmware_eol|FortiOS|7.0', $eol[0]['evidence'] ?? '', 'evidence with the release line; kept even when the last read is 60 days old');
    },
];
