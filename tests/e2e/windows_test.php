<?php

declare(strict_types=1);

/**
 * End-to-end tests for signed-in Windows inventory over WinRM (1.79): admins list servers inside the site's
 * authorization and seal a Windows account in the browser for the site's agent; the real agent reads each server's
 * certificate without signing in, pins it, and signs in with NTLM over HTTPS (curl) to mock WinRM servers
 * (tests/mocks/winrm_server.php: NTLMv2 checked against a made-up account, nothing on the network); a changed
 * certificate stops sign-in until an admin accepts it; the build is compared with made-up Microsoft security update
 * documents from the mock MSRC API, and the programs are matched like an RMM's software list. Made-up names,
 * addresses and CVEs only.
 */

use Sentinel\AgentClient\WinRmInventory;
use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

const WIN_PASSWORD = 'Win-Svc-Pass-79!';

$winDir = static fn (TestContext $ctx): string => dirname($ctx->configPath) . '/agent-winrm';
/** What one mock server was asked (one JSON line per request or bare TLS connection). */
$winLog = static fn (TestContext $ctx, string $ip): array => array_map(static fn (string $l): array => (array) json_decode($l, true),
    array_values(array_filter(explode("\n", (string) @file_get_contents(dirname($ctx->configPath) . '/winrm-' . $ip . '.log')))));
$winClear = static function (TestContext $ctx): void {
    foreach (['10.90.0.20', '10.90.0.30', '10.90.0.40'] as $ip) {
        @file_put_contents(dirname($ctx->configPath) . '/winrm-' . $ip . '.log', '');
    }
};
$winSetup = static function (TestContext $ctx) use ($winDir): array {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'WinRM Example'")->fetchColumn();
    if ($cid > 0) {
        return [$cid, (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn()];
    }
    $admin = $ctx->login('admin', 'Admin-Pass-0001!');
    $res = $admin->submit('/clients/new', '/clients', ['name' => 'WinRM Example', 'itflow_client_id' => '', 'timezone' => 'UTC', 'scan_window_start' => '00:00', 'scan_window_end' => '23:59', 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
    $cid = (int) basename((string) $res->location());
    $site = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn();
    $admin->submit('/clients/' . $cid . '/sites/' . $site . '/internal-authorisations/new', '/clients/' . $cid . '/sites/' . $site . '/internal-authorisations', [
        'approved_by_name' => 'Sam Example', 'approved_by_role' => 'IT Manager', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400),
        'valid_until' => gmdate('Y-m-d', time() + 86400 * 300), 'document_ref' => 'TICKET-7901', 'notes' => '', 'ranges' => '10.90.0.0/24', 'confirm' => '1']);
    $page = $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/enrol', [])->body;
    preg_match('/SNE(-[A-Z2-9]{5}){4}/', $page, $m);
    $dir = $winDir($ctx);
    @mkdir($dir, 0700, true);
    [$code, $out] = $ctx->cli('bin/sentinel-agent.php', ['enrol', '--server', $ctx->baseUrl, '--code', $m[0] ?? 'missing', '--config', $dir . '/agent.json']);
    if ($code !== 0) {
        throw new RuntimeException('Agent enrollment failed: ' . $out);
    }
    $app = require $ctx->configPath;
    $c = json_decode((string) file_get_contents($dir . '/agent.json'), true);
    $c['nmap_path'] = $app['scanner']['nmap_path'];
    $c['testing'] = ['allow_documentation_ranges' => true, 'redirect_connections' => $app['testing']['redirect_connections'], 'arp_file' => $dir . '/arp'];
    file_put_contents($dir . '/agent.json', json_encode($c));
    file_put_contents($dir . '/arp', "IP address       HW type     Flags       HW address            Mask     Device\n");
    return [$cid, $site];
};
$winRun = static function (TestContext $ctx, int $cid, int $site, bool $scan = true) use ($winDir, $winClear): string {
    if ($scan) {
        $ctx->login('admin', 'Admin-Pass-0001!')->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/scan', ['reason' => 'Windows test']);
    }
    $winClear($ctx);
    [$code, $out] = $ctx->cli('bin/sentinel-agent.php', ['run', '--once', '--config', $winDir($ctx) . '/agent.json']);
    Assert::same(0, $code, 'agent ran: ' . $out);
    return $out;
};
$target = static fn (TestContext $ctx, int $site, string $ip): array => (array) $ctx->db->query("SELECT * FROM winrm_targets WHERE site_id = {$site} AND ip = " . $ctx->db->quote($ip))->fetch();
/** Seal like the browser does (same steps as agent-seal.js: ECDH P-256, HKDF-SHA-256, AES-256-GCM bound to the AAD). */
$seal = static function (string $publicKey, string $aad, string $password): string {
    $peer = openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split($publicKey, 64, "\n") . "-----END PUBLIC KEY-----\n");
    $mine = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $epk = base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', (string) openssl_pkey_get_details($mine)['key']));
    $key = hash_hkdf('sha256', (string) openssl_pkey_derive($peer, $mine, 32), 32, \Sentinel\AgentClient\AgentKey::INFO, $epk);
    $iv = random_bytes(12);
    $ct = openssl_encrypt($password, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
    return json_encode(['v' => 1, 'epk' => base64_encode($epk), 'iv' => base64_encode($iv), 'ct' => base64_encode($ct . $tag)]);
};
/** Seal and save the site's Windows account from the Agents page form. */
$saveAccount = static function (TestContext $ctx, int $cid, int $site, string $user, string $password) use ($seal): void {
    $admin = $ctx->login('admin', 'Admin-Pass-0001!');
    $page = $ctx->clientSection($admin, $cid, 'agents');
    preg_match('~action="[^"]*/winrm/account"[^>]*data-agent-key="([^"]+)"[^>]*data-aad-prefix="([^"]+)"~s', $page, $m);
    preg_match('~/winrm/account".*?name="nonce" value="([0-9a-f]{32})".*?name="agent_id" value="(\d+)"~s', $page, $n);
    $aad = html_entity_decode($m[2] ?? '', ENT_QUOTES | ENT_HTML5);
    $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/winrm/account', ['username' => $user, 'nonce' => $n[1] ?? '', 'agent_id' => $n[2] ?? '',
        'seal_js' => '1', 'sealed' => $seal(html_entity_decode($m[1] ?? '', ENT_QUOTES | ENT_HTML5), $aad . $user, $password)]);
};

return [
    'windows: admins list servers inside the authorization; technicians only see them' => function (TestContext $ctx) use ($winSetup): void {
        [$cid, $site] = $winSetup($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $ctx->clientSection($admin, $cid, 'agents');
        Assert::contains('Windows servers (signed in over WinRM)', $page);
        Assert::contains('Remote Management Users', $page, 'how to prepare a server');
        $add = static fn (array $f) => $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/winrm/targets', $f + ['port' => '5986']);
        foreach ([['ip' => '8.8.8.8'], ['ip' => '10.80.0.5'], ['ip' => '10.90.0.0/28'], ['ip' => 'fs01.example'], ['ip' => '10.90.0.30', 'port' => '70000']] as $bad) {
            $add($bad);
        }
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM winrm_targets WHERE site_id = {$site}")->fetchColumn(), 'public, outside, ranges, names and bad ports refused');
        foreach (['10.90.0.30', '10.90.0.20', '10.90.0.40', '10.90.0.30'] as $ip) {
            $add(['ip' => $ip]);
        }
        Assert::contains('already listed', $ctx->clientSection($admin, $cid, 'agents'));
        Assert::same(['10.90.0.20', '10.90.0.30', '10.90.0.40'], array_column($ctx->db->query("SELECT ip FROM winrm_targets WHERE site_id = {$site} ORDER BY ip")->fetchAll(), 'ip'));
        Assert::same(3, (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'site.winrm_target_added' AND target_id = {$site}")->fetchColumn(), 'audited');
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'wintech'")->fetchColumn() === 0) {
            $ctx->createUser('wintech', 'technician', 'Wintech-Pass-0001!');
        }
        $tech = $ctx->login('wintech', 'Wintech-Pass-0001!');
        Assert::status(403, $tech->post('/clients/' . $cid . '/sites/' . $site . '/winrm/targets', ['_csrf' => $tech->get('/')->csrf(), 'ip' => '10.90.0.50']), 'admins only');
        Assert::status(403, $tech->post('/clients/' . $cid . '/sites/' . $site . '/winrm/account', ['_csrf' => $tech->get('/')->csrf(), 'username' => 'x']), 'admins only');
        $techPage = $ctx->clientSection($tech, $cid, 'agents');
        Assert::contains('10.90.0.30', $techPage);
        Assert::notContains('/winrm/targets', $techPage, 'no forms for technicians');
        Assert::true(in_array($admin->post('/clients/' . $cid . '/sites/' . $site . '/winrm/targets', ['ip' => '10.90.0.50'])->status, [400, 403, 419], true), 'CSRF checked');
    },
    'windows: the account is sealed in the browser; the agent pins each certificate, signs in with NTLM and reads the servers' => function (TestContext $ctx) use ($winSetup, $winRun, $winLog, $target, $seal, $saveAccount, $winDir): void {
        [$cid, $site] = $winSetup($ctx);
        $winRun($ctx, $cid, $site, false); // an idle check-in sends the agent's sealing key
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $ctx->clientSection($admin, $cid, 'agents');
        Assert::true(preg_match('~action="[^"]*/winrm/account"[^>]*data-agent-key="([^"]+)"[^>]*data-aad-prefix="([^"]+)"~s', $page, $m) === 1, 'sealed account form');
        $aad = html_entity_decode($m[2], ENT_QUOTES | ENT_HTML5);
        Assert::true(str_starts_with($aad, 'msp-sentinel-winrm-v1|agent='), 'its own binding: ' . $aad);
        preg_match('~/winrm/account".*?name="nonce" value="([0-9a-f]{32})".*?name="agent_id" value="(\d+)"~s', $page, $n);
        $post = static fn (array $f) => $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/winrm/account', $f + ['nonce' => $n[1], 'agent_id' => $n[2], 'seal_js' => '1']);
        $post(['username' => 'EXAMPLE\\svc-sentinel', 'sealed' => WIN_PASSWORD]);
        Assert::contains('could not be sent sealed', $ctx->clientSection($admin, $cid, 'agents'), 'a plain password is refused');
        $post(['username' => 'EXAMPLE\\svc:sentinel', 'sealed' => $seal(html_entity_decode($m[1], ENT_QUOTES | ENT_HTML5), $aad . 'EXAMPLE\\svc:sentinel', WIN_PASSWORD)]);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM site_winrm WHERE site_id = {$site}")->fetchColumn(), 'an account name curl could misread is refused');
        $saveAccount($ctx, $cid, $site, 'EXAMPLE\\svc-sentinel', WIN_PASSWORD);
        Assert::same(['waiting', 'EXAMPLE\\svc-sentinel'], array_values((array) $ctx->db->query("SELECT cred_state, username FROM site_winrm WHERE site_id = {$site}")->fetch(PDO::FETCH_NUM)));
        Assert::notContains(WIN_PASSWORD, (string) $ctx->db->query("SELECT sealed FROM agent_secret_drops WHERE site_id = {$site} AND purpose = 'winrm'")->fetchColumn(), 'only the sealed box is stored');
        // First run: the agent collects the account (the job was made before it held it: no Windows servers in it).
        $winRun($ctx, $cid, $site);
        Assert::same('held', (string) $ctx->db->query("SELECT cred_state FROM site_winrm WHERE site_id = {$site}")->fetchColumn());
        Assert::same(null, $ctx->db->query("SELECT winrm_sent FROM agent_jobs WHERE site_id = {$site} AND kind = 'full' ORDER BY id DESC LIMIT 1")->fetchColumn(), 'no servers before the account is held');
        Assert::same([], $winLog($ctx, '10.90.0.30'), 'not contacted yet');
        $out = $winRun($ctx, $cid, $site);
        $sent = json_decode((string) $ctx->db->query("SELECT winrm_sent FROM agent_jobs WHERE site_id = {$site} AND kind = 'full' ORDER BY id DESC LIMIT 1")->fetchColumn(), true);
        Assert::same(['10.90.0.20|5986', '10.90.0.30|5986', '10.90.0.40|5986'], array_keys((array) $sent), 'the job records the servers it carries');
        $t = $target($ctx, $site, '10.90.0.30');
        Assert::same(['ok', 20348, 2700, 'Windows Server 2022 Standard', 'Server', 'EXAMPLE-FS01', 4], [$t['status'], (int) $t['build'], (int) $t['ubr'], $t['product'], $t['install_type'], $t['computer_name'], (int) $t['program_count']],
            'read: ' . $out . ' ' . json_encode($t));
        Assert::true(WinRmInventory::validPin((string) $t['cert_pin']) && preg_match('/^[0-9A-F]{40}$/', (string) $t['cert_thumbprint']) === 1, 'the certificate key is pinned, with its thumbprint');
        Assert::true($t['device_id'] !== null, 'linked to the device the scan found at that address');
        Assert::same(['KB5032198', 'KB5034129'], App::winrmInventory()->hotfixes((int) $t['id']));
        $log = $winLog($ctx, '10.90.0.30');
        Assert::same('tls_only', $log[0]['action'] ?? '', 'first contact: the certificate is read with no request and no credentials');
        Assert::same(['signin', 'svc-sentinel', 'EXAMPLE', true], [$log[1]['action'] ?? '', $log[1]['user'] ?? '', $log[1]['domain'] ?? '', $log[1]['ok'] ?? null], 'NTLMv2 checked by the mock');
        $command = array_values(array_filter($log, static fn (array $l): bool => ($l['action'] ?? '') === 'Command'))[0] ?? [];
        Assert::same(['powershell.exe', hash('sha256', WinRmInventory::SCRIPT), true], [$command['command'] ?? '', $command['script_sha256'] ?? '', $command['shell_ok'] ?? null], 'only the fixed read-only script');
        Assert::same(['Create', 'Command', 'Receive', 'Receive', 'Receive', 'Signal', 'Delete'], array_values(array_map(static fn (array $l): string => (string) $l['action'],
            array_filter($log, static fn (array $l): bool => !in_array($l['action'] ?? '', ['tls_only', 'signin'], true)))), 'a "no output yet" answer is retried; the shell is deleted');
        $w11 = $target($ctx, $site, '10.90.0.20');
        Assert::same(['ok', 26100, 'Client', '24H2', 1], [$w11['status'], (int) $w11['build'], $w11['install_type'], $w11['display_version'], (int) $w11['program_count']], 'one program: read as a list');
        Assert::true($w11['cert_pin'] !== $t['cert_pin'], 'each server has its own pin');
        $denied = $target($ctx, $site, '10.90.0.40');
        Assert::same('auth_failed', (string) $denied['status'], 'an account outside Remote Management Users: refused');
        Assert::true(WinRmInventory::validPin((string) $denied['cert_pin']), 'sign-in got past TLS: the key is pinned');
        // The password never appears anywhere but the sealed box.
        foreach (glob(dirname($ctx->configPath) . '/winrm-*.log') ?: [] as $f) {
            Assert::notContains(WIN_PASSWORD, (string) file_get_contents($f));
        }
        foreach (glob($winDir($ctx) . '/*') ?: [] as $f) {
            if (is_file($f)) {
                Assert::notContains(WIN_PASSWORD, (string) file_get_contents($f), basename($f));
            }
        }
        Assert::true(is_string(json_decode((string) file_get_contents($winDir($ctx) . '/winrm-credential.json'), true)['sealed'] ?? null), 'the agent keeps the sealed box');
    },
    'windows: Microsoft\'s update data turns a server\'s build into findings; programs are matched like an RMM\'s' => function (TestContext $ctx) use ($winSetup, $target): void {
        [$cid, $site] = $winSetup($ctx);
        $t = $target($ctx, $site, '10.90.0.30');
        Assert::same('no_data', (string) $t['match_state'], 'nothing guessed before the data is downloaded');
        Assert::true(App::settings()->fresh('feeds_requested_at') !== null, 'feeds requested');
        [, $feeds] = $ctx->cli('bin/feeds.php');
        Assert::true($ctx->db->query("SELECT last_success FROM feed_status WHERE name = 'msrc'")->fetchColumn() !== false, 'the health check can see it (1.85.3)');
        Assert::contains('Microsoft security updates: 2 document(s), 2 updated', $feeds);
        Assert::contains('Windows servers matched: 2', $feeds);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM msrc_documents WHERE doc_id LIKE '%evil%'")->fetchColumn(), 'a document ID that is not one is skipped');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM msrc_products WHERE name LIKE '%Office%'")->fetchColumn(), 'only Windows products kept');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM msrc_fixes WHERE kb = 'KB5099022'")->fetchColumn(), 'hotpatch updates left out');
        $missing = $ctx->db->query("SELECT cve, kb, severity, exploited FROM winrm_missing WHERE target_id = {$t['id']} ORDER BY cve")->fetchAll(PDO::FETCH_NUM);
        Assert::same([['CVE-2099-21002', 'KB5099011', 'critical', 0], ['CVE-2099-21003', 'KB5099021', 'important', 1], ['CVE-2099-21004', 'KB5099021', 'moderate', 0]],
            array_map(static fn (array $r): array => [$r[0], $r[1], $r[2], (int) $r[3]], $missing), 'fixes the build already has (KB5099001) are not reported');
        $t = $target($ctx, $site, '10.90.0.30');
        Assert::same(['matched', 'Windows Server 2022', '10.0.20348.2900', 'KB5099021', 2], [$t['match_state'], $t['match_product'], $t['latest_build'], $t['latest_kb'], (int) $t['months_behind']]);
        $w11 = $target($ctx, $site, '10.90.0.20');
        Assert::same(['matched', 'Windows 11 Version 24H2 for x64-based Systems', 0], [$w11['match_state'], $w11['match_product'], (int) $w11['months_behind']], 'up to date');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM winrm_missing WHERE target_id = {$w11['id']}")->fetchColumn());
        $f = $ctx->db->query("SELECT * FROM findings WHERE client_id = {$cid} AND finding_key = 'windows:{$t['id']}:windows_updates'")->fetch();
        Assert::true($f !== false, 'one finding for the server');
        Assert::same('fail', $f['severity'], 'exploited and critical fixes missing');
        Assert::contains('Known exploited', $f['title']);
        Assert::contains('2 monthly updates behind, 3 CVEs', $f['title']);
        Assert::contains('KB5099021', $f['detail']);
        Assert::same((int) $t['device_id'], (int) $f['device_id']);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key = 'windows:{$w11['id']}:windows_updates'")->fetchColumn(), 'no finding when up to date');
        // The programs are on the server's device, identified by the software catalog for vulnerability matching.
        $sw = $ctx->db->query("SELECT name, product FROM device_software WHERE device_id = " . (int) $t['device_id'] . " ORDER BY name")->fetchAll(PDO::FETCH_KEY_PAIR);
        Assert::same(4, count($sw), json_encode($sw));
        Assert::same('7-Zip', $sw['7-Zip 19.00 (x64)'] ?? '', 'a catalog program is identified');
        // The device page shows what was read and what is missing.
        $page = $ctx->login('admin', 'Admin-Pass-0001!')->get('/clients/' . $cid . '/devices/' . (int) $t['device_id'])->body;
        Assert::contains('Windows server (signed in over WinRM)', $page);
        Assert::contains('10.0.20348.2700', $page);
        Assert::contains('CVE-2099-21003', $page);
        Assert::contains('2 monthly updates behind', $page);
        [, $again] = $ctx->cli('bin/feeds.php');
        Assert::contains('0 updated, 2 unchanged', $again);
    },
    'windows: a failed or partial download of Microsoft\'s data never makes a server look patched' => function (TestContext $ctx) use ($winSetup, $target): void {
        [$cid, $site] = $winSetup($ctx);
        $t = $target($ctx, $site, '10.90.0.30');
        $key = "windows:{$t['id']}:windows_updates";
        $open = static fn (): string => (string) $ctx->db->query("SELECT severity FROM findings WHERE client_id = {$cid} AND finding_key = '{$key}' AND status <> 'resolved'")->fetchColumn();
        $missing = static fn (): int => (int) $ctx->db->query("SELECT COUNT(*) FROM winrm_missing WHERE target_id = {$t['id']}")->fetchColumn();
        Assert::same(['fail', 3], [$open(), $missing()], 'starting point');
        // A month later: January left Microsoft's list and the new March document arrives cut short.
        $tmp = dirname($ctx->configPath) . '/msrc-tmp';
        @mkdir($tmp, 0700);
        $next = new \Sentinel\Vulns\MsrcFeed($ctx->db, new \Sentinel\Vulns\FeedHttp(30), $ctx->feedsUrl . '/msrc-next', $tmp);
        $r = $next->refresh();
        Assert::same(1, count($r['errors']), json_encode($r));
        Assert::contains('2026-Mar: The document is cut short', $r['errors'][0]);
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM msrc_documents WHERE doc_id = '2026-Jan' AND ok = 1")->fetchColumn(), 'January kept while March is missing');
        Assert::same(0, (int) $ctx->db->query("SELECT ok FROM msrc_documents WHERE doc_id = '2026-Mar'")->fetchColumn(), 'March recorded as not read');
        Assert::true($next->incomplete(), 'the data is not current');
        Assert::same('stale', $next->matchTarget((int) $t['id']));
        App::findingsEngine()->refreshClient($cid);
        Assert::same(['fail', 3], [$open(), $missing()], 'the finding stays');
        $page = $ctx->login('admin', 'Admin-Pass-0001!')->get('/clients/' . $cid . '/devices/' . (int) $t['device_id'])->body;
        Assert::contains('could not be downloaded yet', $page);
        Assert::notContains('up to date', $page);
        // A server that didn't report its update revision is not compared, and keeps what it was known to lack.
        $ctx->db->exec("UPDATE winrm_targets SET ubr = 0 WHERE id = {$t['id']}");
        Assert::same('unknown_build', $next->matchTarget((int) $t['id']));
        Assert::same(3, $missing(), 'kept');
        // Once the server has the newest build, the kept fixes go: it has them.
        $ctx->db->exec("UPDATE winrm_targets SET ubr = 2900 WHERE id = {$t['id']}");
        $ctx->db->exec("DELETE FROM msrc_documents WHERE doc_id = '2026-Mar'");
        Assert::same('matched', $next->matchTarget((int) $t['id']));
        Assert::same(0, $missing(), 'patched');
        // Back to how the server was read, for the next tests.
        $ctx->db->exec("UPDATE winrm_targets SET ubr = 2700 WHERE id = {$t['id']}");
        Assert::same('matched', $next->matchTarget((int) $t['id']));
        App::findingsEngine()->refreshClient($cid);
        Assert::same(['fail', 3], [$open(), $missing()]);
    },
    'windows: a changed certificate stops sign-in and alerts until an admin accepts the new one' => function (TestContext $ctx) use ($winSetup, $winRun, $winLog, $target): void {
        [$cid, $site] = $winSetup($ctx);
        $t = $target($ctx, $site, '10.90.0.30');
        $real = (string) $t['cert_pin'];
        // Pretend another key was pinned: the server's real key is then "changed".
        $other = 'sha256//' . base64_encode(str_repeat("\x41", 32));
        $ctx->db->prepare('UPDATE winrm_targets SET cert_pin = :p WHERE id = :id')->execute(['p' => $other, 'id' => (int) $t['id']]);
        $winRun($ctx, $cid, $site);
        $t = $target($ctx, $site, '10.90.0.30');
        Assert::same(['cert_changed', $other, $real], [$t['status'], $t['cert_pin'], $t['pending_pin']], 'the pin stays; the new key waits');
        Assert::same([], array_values(array_filter($winLog($ctx, '10.90.0.30'), static fn (array $l): bool => ($l['action'] ?? '') !== 'tls_only')), 'no request and no credentials sent to the new key');
        Assert::same(4, (int) $t['program_count'], 'what was read before stays');
        Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'winrm_cert_changed' AND title LIKE '%10.90.0.30%'")->fetchColumn() > 0, 'admins alerted');
        $alerts = (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'winrm_cert_changed'")->fetchColumn();
        Assert::same('warn', (string) $ctx->db->query("SELECT severity FROM findings WHERE client_id = {$cid} AND finding_key = 'windows:{$t['id']}:winrm_cert_changed' AND status <> 'resolved'")->fetchColumn());
        Assert::true($ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key = 'windows:{$t['id']}:windows_updates' AND status <> 'resolved'")->fetchColumn() > 0, 'update finding kept');
        $winRun($ctx, $cid, $site);
        Assert::same([], $winLog($ctx, '10.90.0.30'), 'no contact at all while blocked');
        Assert::same($alerts, (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'winrm_cert_changed'")->fetchColumn(), 'alerted once');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        Assert::contains((string) $t['pending_thumbprint'], $ctx->clientSection($admin, $cid, 'agents'), 'the new thumbprint shown');
        $accept = '/clients/' . $cid . '/sites/' . $site . '/winrm/targets/' . (int) $t['id'] . '/accept-pin';
        $admin->submit('/clients/' . $cid . '/agents', $accept, ['pin' => 'sha256//' . base64_encode(str_repeat("\x42", 32))]);
        Assert::same($other, (string) $target($ctx, $site, '10.90.0.30')['cert_pin'], 'another key is refused');
        $admin->submit('/clients/' . $cid . '/agents', $accept, ['pin' => $real]);
        $t = $target($ctx, $site, '10.90.0.30');
        Assert::same([$real, null], [$t['cert_pin'], $t['pending_pin']], 'new key pinned');
        $winRun($ctx, $cid, $site);
        Assert::same('ok', (string) $target($ctx, $site, '10.90.0.30')['status'], 'signs in again');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key = 'windows:{$t['id']}:winrm_cert_changed' AND status <> 'resolved'")->fetchColumn(), 'certificate finding resolved');
    },
    'windows: a wrong password is refused by the server; removing the account and a server' => function (TestContext $ctx) use ($winSetup, $winRun, $target, $saveAccount, $winDir): void {
        [$cid, $site] = $winSetup($ctx);
        $saveAccount($ctx, $cid, $site, 'EXAMPLE\\svc-sentinel', 'Not-The-Password-1');
        $winRun($ctx, $cid, $site); // collects the new box
        $winRun($ctx, $cid, $site);
        $t = $target($ctx, $site, '10.90.0.30');
        Assert::same('auth_failed', (string) $t['status'], 'wrong password refused (NTLMv2 checked)');
        Assert::same(4, (int) $t['program_count'], 'a refused sign-in is not evidence of a fix');
        Assert::true($ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key = 'windows:{$t['id']}:windows_updates' AND status <> 'resolved'")->fetchColumn() > 0, 'finding stays open');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $held = static fn (): bool => is_string(json_decode((string) @file_get_contents($winDir($ctx) . '/winrm-credential.json'), true)['sealed'] ?? null);
        Assert::true($held(), 'the agent holds the sealed account');
        $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/winrm/account/remove', []);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM site_winrm WHERE site_id = {$site}")->fetchColumn());
        $winRun($ctx, $cid, $site, false);
        Assert::true(!$held(), 'the agent deleted the account (only its replay list stays)');
        $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/winrm/targets/' . (int) $t['id'] . '/remove', []);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM winrm_programs WHERE target_id = {$t['id']}")->fetchColumn(), 'its programs went with it');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key = 'windows:{$t['id']}:windows_updates' AND status <> 'resolved'")->fetchColumn(), 'its finding resolved');
    },
];
