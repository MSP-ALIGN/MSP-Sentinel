<?php

declare(strict_types=1);

/**
 * End-to-end tests for signed-in Linux inventory over SSH (1.78): admins list servers inside the site's authorization,
 * the real agent signs in with its own key (or a password sealed in the browser) through fake ssh, ssh-keygen and
 * ssh-keyscan programs (tests/mocks/fake_ssh.php: nothing is sent on the network), the host key is pinned at first
 * contact and a changed one stops sign-in until an admin accepts it, and the installed packages are matched against
 * made-up distribution security data from the mock OSV.dev download. Made-up names, addresses and CVEs only.
 */

use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

const LINUX_PASSWORD = 'Svc-Linux-Pass-42!';

$lxDir = static fn (TestContext $ctx): string => dirname($ctx->configPath) . '/agent-linux';
/** A made-up ed25519 host key (a valid known_hosts shape; not a real key). */
$hostKey = static fn (string $byte): string => 'ssh-ed25519 ' . base64_encode("\0\0\0\x0bssh-ed25519\0\0\0 " . str_repeat($byte, 32));
/** The fake servers the fake ssh answers for (rewritten by tests that change a host key). */
$writeHosts = static function (TestContext $ctx, array $over = []) use ($lxDir, $hostKey): void {
    $hosts = [
        // It also offers an RSA key (listed first by the fake ssh-keyscan): only the strongest key is pinned.
        '10.90.0.10:22' => ['host_key' => $hostKey("\x11"), 'extra_keys' => ['ssh-rsa ' . base64_encode("\0\0\0\x07ssh-rsa" . str_repeat("\x33", 80))],
                            'users' => ['sentinel' => ['key' => true]], 'output' => 'ubuntu-2204.txt'],
        '10.90.0.20:2222' => ['host_key' => $hostKey("\x22"), 'users' => ['svc' => ['password' => LINUX_PASSWORD]], 'output' => 'rocky-9.txt'],
    ];
    file_put_contents($lxDir($ctx) . '/ssh-hosts.json', json_encode(array_replace_recursive($hosts, $over)));
};
$lxSetup = static function (TestContext $ctx) use ($lxDir, $writeHosts): array {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Linux Example'")->fetchColumn();
    if ($cid > 0) {
        return [$cid, (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn()];
    }
    $admin = $ctx->login('admin', 'Admin-Pass-0001!');
    $res = $admin->submit('/clients/new', '/clients', ['name' => 'Linux Example', 'itflow_client_id' => '', 'timezone' => 'UTC', 'scan_window_start' => '00:00', 'scan_window_end' => '23:59', 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
    $cid = (int) basename((string) $res->location());
    $site = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn();
    $admin->submit('/clients/' . $cid . '/sites/' . $site . '/internal-authorisations/new', '/clients/' . $cid . '/sites/' . $site . '/internal-authorisations', [
        'approved_by_name' => 'Sam Example', 'approved_by_role' => 'IT Manager', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400),
        'valid_until' => gmdate('Y-m-d', time() + 86400 * 300), 'document_ref' => 'TICKET-7801', 'notes' => '', 'ranges' => '10.90.0.0/24', 'confirm' => '1']);
    $page = $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/enrol', [])->body;
    preg_match('/SNE(-[A-Z2-9]{5}){4}/', $page, $m);
    $dir = $lxDir($ctx);
    @mkdir($dir, 0700, true);
    [$code, $out] = $ctx->cli('bin/sentinel-agent.php', ['enrol', '--server', $ctx->baseUrl, '--code', $m[0] ?? 'missing', '--config', $dir . '/agent.json']);
    if ($code !== 0) {
        throw new RuntimeException('Agent enrollment failed: ' . $out);
    }
    // The fake OpenSSH programs: wrappers that hand the fake its servers and a log, then the real arguments.
    $writeHosts($ctx);
    foreach (['ssh' => 'ssh', 'keygen' => 'keygen', 'keyscan' => 'keyscan'] as $file => $mode) {
        file_put_contents($dir . '/fake-' . $file . '.sh', "#!/bin/sh\nexec " . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($ctx->root . '/tests/mocks/fake_ssh.php') . ' ' . $mode . ' '
            . escapeshellarg($dir . '/ssh-hosts.json') . ' ' . escapeshellarg($dir . '/ssh-calls.log') . " \"\$@\"\n");
        chmod($dir . '/fake-' . $file . '.sh', 0700);
    }
    $app = require $ctx->configPath;
    $c = json_decode((string) file_get_contents($dir . '/agent.json'), true);
    $c['nmap_path'] = $app['scanner']['nmap_path'];
    $c['testing'] = ['allow_documentation_ranges' => true, 'redirect_connections' => $app['testing']['redirect_connections'], 'arp_file' => $dir . '/arp',
        'ssh' => ['ssh' => $dir . '/fake-ssh.sh', 'keygen' => $dir . '/fake-keygen.sh', 'keyscan' => $dir . '/fake-keyscan.sh']];
    file_put_contents($dir . '/agent.json', json_encode($c));
    file_put_contents($dir . '/arp', "IP address       HW type     Flags       HW address            Mask     Device\n");
    return [$cid, $site];
};
$lxRun = static function (TestContext $ctx, int $cid, int $site, bool $scan = true) use ($lxDir): string {
    if ($scan) {
        $ctx->login('admin', 'Admin-Pass-0001!')->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/scan', ['reason' => 'Linux test']);
    }
    file_put_contents($lxDir($ctx) . '/ssh-calls.log', '');
    [$code, $out] = $ctx->cli('bin/sentinel-agent.php', ['run', '--once', '--config', $lxDir($ctx) . '/agent.json']);
    Assert::same(0, $code, 'agent ran: ' . $out);
    return $out;
};
/** What the fake OpenSSH programs were asked to do in the last agent run. */
$calls = static fn (TestContext $ctx): array => array_map(static fn (string $l): array => (array) json_decode($l, true),
    array_values(array_filter(explode("\n", (string) @file_get_contents($lxDir($ctx) . '/ssh-calls.log')))));
$target = static fn (TestContext $ctx, int $site, string $ip): array => (array) $ctx->db->query("SELECT * FROM ssh_targets WHERE site_id = {$site} AND ip = " . $ctx->db->quote($ip))->fetch();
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

return [
    'linux: admins list servers inside the authorization; the agent\'s key is shown, limited to the read-only command' => function (TestContext $ctx) use ($lxSetup, $lxRun): void {
        [$cid, $site] = $lxSetup($ctx);
        // An idle check-in sends the agent's own SSH public key (created on first use with the fake ssh-keygen).
        $lxRun($ctx, $cid, $site, false);
        $pub = (string) $ctx->db->query("SELECT a.ssh_public_key FROM agents a WHERE a.site_id = {$site} AND a.status = 'active'")->fetchColumn();
        Assert::true(preg_match('~^ssh-ed25519 [A-Za-z0-9+/]{60,100}={0,2} msp-sentinel-agent-\d+$~', $pub) === 1, 'public key stored: ' . $pub);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $ctx->clientSection($admin, $cid, 'agents');
        Assert::contains('Linux servers (signed in over SSH)', $page);
        Assert::contains(htmlspecialchars('restrict,command="cat /etc/os-release', ENT_QUOTES), $page, 'authorized_keys line with the forced command');
        Assert::contains(htmlspecialchars(explode(' ', $pub)[1], ENT_QUOTES), $page);
        $add = static fn (array $f) => $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/ssh/targets', $f + ['port' => '22', 'auth' => 'key']);
        foreach ([['ip' => '8.8.8.8', 'username' => 'sentinel'], ['ip' => '10.80.0.5', 'username' => 'sentinel'], ['ip' => '10.90.0.0/28', 'username' => 'sentinel'],
                  ['ip' => 'nas.example', 'username' => 'sentinel'], ['ip' => '10.90.0.10', 'username' => '-oProxyCommand=sh'], ['ip' => '10.90.0.10', 'username' => 'Root User'],
                  ['ip' => '10.90.0.10', 'username' => 'sentinel', 'port' => '70000']] as $bad) {
            $add($bad);
        }
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM ssh_targets WHERE site_id = {$site}")->fetchColumn(), 'public, outside, ranges, names, odd users and ports refused');
        $add(['ip' => '10.90.0.10', 'username' => 'sentinel']);
        $add(['ip' => '10.90.0.10', 'username' => 'sentinel']);
        Assert::contains('already listed', $ctx->clientSection($admin, $cid, 'agents'));
        $add(['ip' => '10.90.0.20', 'username' => 'svc', 'port' => '2222', 'auth' => 'password']);
        Assert::same([['10.90.0.10', 22, 'key'], ['10.90.0.20', 2222, 'password']], array_map(static fn (array $r): array => [$r['ip'], (int) $r['port'], $r['auth']],
            $ctx->db->query("SELECT ip, port, auth FROM ssh_targets WHERE site_id = {$site} ORDER BY ip")->fetchAll()));
        Assert::same(2, (int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'site.ssh_target_added' AND target_id = {$site}")->fetchColumn(), 'audited');
        // Technicians see the servers but can't change them.
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'lxtech'")->fetchColumn() === 0) {
            $ctx->createUser('lxtech', 'technician', 'Lxtech-Pass-0001!');
        }
        $tech = $ctx->login('lxtech', 'Lxtech-Pass-0001!');
        Assert::status(403, $tech->post('/clients/' . $cid . '/sites/' . $site . '/ssh/targets', ['_csrf' => $tech->get('/')->csrf(), 'ip' => '10.90.0.30', 'username' => 'sentinel']), 'admins only');
        $techPage = $ctx->clientSection($tech, $cid, 'agents');
        Assert::contains('10.90.0.10', $techPage);
        Assert::notContains('/ssh/targets', $techPage, 'no forms for technicians');
        // A POST without the form's token is refused.
        Assert::true(in_array($admin->post('/clients/' . $cid . '/sites/' . $site . '/ssh/targets', ['ip' => '10.90.0.30', 'username' => 'sentinel'])->status, [400, 403, 419], true), 'CSRF checked');
    },
    'linux: the first scan pins the host key and reads the packages; distribution data turns them into findings' => function (TestContext $ctx) use ($lxSetup, $lxRun, $calls, $target, $hostKey, $writeHosts): void {
        [$cid, $site] = $lxSetup($ctx);
        $out = $lxRun($ctx, $cid, $site);
        $t = $target($ctx, $site, '10.90.0.10');
        Assert::same(['ok', 5, 'dpkg', 'ubuntu', '22.04'], [$t['status'], (int) $t['package_count'], $t['manager'], $t['os_id'], $t['os_version']], 'read: ' . $out . ' ' . json_encode($t));
        Assert::same($hostKey("\x11"), (string) $t['host_key'], 'the key presented at first contact is pinned');
        Assert::true($t['device_id'] !== null, 'linked to the device the scan found at that address');
        Assert::same('new', (string) $target($ctx, $site, '10.90.0.20')['status'], 'password server waits: the agent does not hold the password');
        $sent = json_decode((string) $ctx->db->query("SELECT ssh_sent FROM agent_jobs WHERE site_id = {$site} AND kind = 'full' ORDER BY id DESC LIMIT 1")->fetchColumn(), true);
        Assert::same(['10.90.0.10|22'], array_keys((array) $sent), 'the job records the servers it carries; results for any other are ignored');
        $names = array_column($ctx->db->query("SELECT name FROM ssh_packages WHERE target_id = {$t['id']} ORDER BY name")->fetchAll(), 'name');
        Assert::same(['bash', 'libexample1', 'libssl3', 'openssl', 'sudo'], $names, 'installed packages only (not removed ones)');
        $ssh = array_values(array_filter($calls($ctx), static fn (array $c): bool => $c['mode'] === 'ssh'));
        Assert::same(1, count($ssh), 'one sign-in, to the listed key server only');
        foreach (['StrictHostKeyChecking=yes', 'BatchMode=yes', 'PreferredAuthentications=publickey', 'IdentitiesOnly=yes', 'ControlMaster=no', 'HostKeyAlgorithms=ssh-ed25519'] as $opt) {
            Assert::true(in_array($opt, $ssh[0]['args'], true), 'ssh option ' . $opt);
        }
        Assert::same(hash('sha256', \Sentinel\AgentClient\SshInventory::COMMAND), $ssh[0]['command_sha256'], 'only the fixed read-only command');
        Assert::same(['--', '10.90.0.10'], array_slice($ssh[0]['args'], -2), 'the address comes after "--"');
        // No distribution data yet: nothing is guessed, and the feeds job is asked to run soon.
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM ssh_vulns WHERE target_id = {$t['id']}")->fetchColumn());
        Assert::true(App::settings()->fresh('feeds_requested_at') !== null, 'feeds requested for the new release');
        [$code, $feeds] = $ctx->cli('bin/feeds.php');
        Assert::contains('Linux distribution data: 1 release(s), 1 updated', $feeds);
        $vulns = $ctx->db->query("SELECT cve, package, installed, fixed, severity FROM ssh_vulns WHERE target_id = {$t['id']} ORDER BY cve")->fetchAll();
        Assert::same([['CVE-2099-1001', 'openssl', '3.0.2-0ubuntu1.10', '3.0.2-0ubuntu1.15', 'high'], ['CVE-2099-1003', 'example-tools', '2.4.1-1ubuntu0.3', '2.4.1-1ubuntu0.5', 'critical'],
                      ['CVE-2099-1008', 'bash', '5.1-6ubuntu1.1', '5.1-6ubuntu1.2', 'medium']], array_map('array_values', $vulns),
            'fixed versions not installed; already fixed, later ranges, Ubuntu Pro and unfixed ones are not reported');
        Assert::same('USN-9001-1', (string) $ctx->db->query("SELECT advisory FROM ssh_vulns WHERE target_id = {$t['id']} AND cve = 'CVE-2099-1001'")->fetchColumn(), 'the advisory named, once');
        $f = $ctx->db->query("SELECT * FROM findings WHERE client_id = {$cid} AND finding_key = 'linux:{$t['id']}:linux_updates'")->fetch();
        Assert::true($f !== false, 'one finding for the server');
        Assert::same('fail', $f['severity'], 'a known-exploited CVE (and a critical one) fails');
        Assert::contains('Known exploited', $f['title']);
        Assert::contains('3 package(s), 3 CVE(s)', $f['title']);
        Assert::contains('example-tools 2.4.1-1ubuntu0.3 → 2.4.1-1ubuntu0.5', $f['detail']);
        Assert::same((int) $t['device_id'], (int) $f['device_id']);
        // The device page shows what was read and what is missing.
        $page = $ctx->login('admin', 'Admin-Pass-0001!')->get('/clients/' . $cid . '/devices/' . (int) $t['device_id'])->body;
        Assert::contains('Linux server (signed in over SSH)', $page);
        Assert::contains('Ubuntu 22.04.4 LTS', $page);
        Assert::contains('CVE-2099-1003', $page);
        // The next refresh downloads nothing new (the file didn't change).
        [, $again] = $ctx->cli('bin/feeds.php');
        Assert::contains('0 updated, 1 unchanged', $again);
        // A read cut short (no end marker: a dropped connection, a timeout, a stopped scan) never replaces the package
        // list, or missing packages would close real findings.
        foreach ([['output' => 'ubuntu-2204-cut.txt'], ['exit' => 1]] as $broken) {
            $writeHosts($ctx, ['10.90.0.10:22' => $broken]);
            $lxRun($ctx, $cid, $site);
            $t2 = $target($ctx, $site, '10.90.0.10');
            Assert::same(['error', 5], [(string) $t2['status'], (int) $t2['package_count']], json_encode($broken) . ': ' . (string) $t2['error']);
            Assert::same(5, (int) $ctx->db->query("SELECT COUNT(*) FROM ssh_packages WHERE target_id = {$t['id']}")->fetchColumn(), 'previous packages kept');
            Assert::same(3, (int) $ctx->db->query("SELECT COUNT(*) FROM ssh_vulns WHERE target_id = {$t['id']}")->fetchColumn(), 'previous matches kept');
            Assert::same('open', (string) $ctx->db->query("SELECT status FROM findings WHERE id = " . (int) $f['id'])->fetchColumn(), 'finding stays open');
        }
        $writeHosts($ctx);
    },
    'linux: password sign-in once the agent holds the sealed password; Rocky packages matched with rpm rules' => function (TestContext $ctx) use ($lxSetup, $lxRun, $calls, $target, $seal, $lxDir): void {
        [$cid, $site] = $lxSetup($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $ctx->clientSection($admin, $cid, 'agents');
        Assert::true(preg_match('~action="[^"]*/ssh/password"[^>]*data-agent-key="([^"]+)"[^>]*data-aad-prefix="([^"]+)"~s', $page, $m) === 1, 'sealed password form');
        preg_match('~/ssh/password".*?name="nonce" value="([0-9a-f]{32})".*?name="agent_id" value="(\d+)"~s', $page, $n);
        $aad = html_entity_decode($m[2], ENT_QUOTES | ENT_HTML5);
        Assert::true(str_starts_with($aad, 'msp-sentinel-ssh-v1|agent='), 'its own binding: ' . $aad);
        $post = static fn (array $f) => $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/ssh/password', $f + ['nonce' => $n[1], 'agent_id' => $n[2], 'seal_js' => '1']);
        $post(['username' => 'svc', 'sealed' => LINUX_PASSWORD]);
        Assert::contains('could not be sent sealed', $ctx->clientSection($admin, $cid, 'agents'), 'a plain password is refused');
        $post(['username' => 'svc', 'sealed' => $seal(html_entity_decode($m[1], ENT_QUOTES | ENT_HTML5), $aad . 'svc', LINUX_PASSWORD)]);
        Assert::same('waiting', (string) $ctx->db->query("SELECT cred_state FROM site_ssh WHERE site_id = {$site}")->fetchColumn());
        Assert::notContains(LINUX_PASSWORD, (string) $ctx->db->query("SELECT sealed FROM agent_secret_drops WHERE site_id = {$site} AND purpose = 'ssh'")->fetchColumn(), 'only the sealed box is stored');
        // First run: the agent collects the password (the job was made before it held it); the second signs in with it.
        $lxRun($ctx, $cid, $site);
        Assert::same('held', (string) $ctx->db->query("SELECT cred_state FROM site_ssh WHERE site_id = {$site}")->fetchColumn());
        $lxRun($ctx, $cid, $site);
        $t = $target($ctx, $site, '10.90.0.20');
        Assert::same(['ok', 5, 'rpm', 'rocky'], [$t['status'], (int) $t['package_count'], $t['manager'], $t['os_id']], json_encode($t));
        $ssh = array_values(array_filter($calls($ctx), static fn (array $c): bool => $c['mode'] === 'ssh' && in_array('10.90.0.20', $c['args'], true)));
        Assert::same(1, count($ssh));
        Assert::true($ssh[0]['askpass'] === true && in_array('PubkeyAuthentication=no', $ssh[0]['args'], true), 'password through the askpass helper');
        Assert::notContains(LINUX_PASSWORD, (string) file_get_contents($lxDir($ctx) . '/ssh-calls.log'), 'never on a command line');
        Assert::notContains(LINUX_PASSWORD, (string) file_get_contents($lxDir($ctx) . '/ssh-askpass.sh'), 'never in the helper');
        [, $feeds] = $ctx->cli('bin/feeds.php');
        Assert::contains('Linux distribution data: 2 release(s), 1 updated, 1 unchanged', $feeds);
        $vulns = $ctx->db->query("SELECT cve, package, installed, fixed, severity FROM ssh_vulns WHERE target_id = {$t['id']} ORDER BY cve")->fetchAll();
        Assert::same([['CVE-2099-1101', 'openssl-libs', '1:3.0.7-24.el9', '1:3.0.7-27.el9', 'high']], array_map('array_values', $vulns), 'equal versions, other releases and old kernels kept beside a fixed one are not reported');
        Assert::same('warn', (string) $ctx->db->query("SELECT severity FROM findings WHERE client_id = {$cid} AND finding_key = 'linux:{$t['id']}:linux_updates'")->fetchColumn(), 'high: a warning');
    },
    'linux: a changed host key stops sign-in and alerts until an admin accepts the new fingerprint' => function (TestContext $ctx) use ($lxSetup, $lxRun, $calls, $target, $writeHosts, $hostKey): void {
        [$cid, $site] = $lxSetup($ctx);
        $writeHosts($ctx, ['10.90.0.10:22' => ['host_key' => $hostKey("\x33")]]);
        $lxRun($ctx, $cid, $site);
        $t = $target($ctx, $site, '10.90.0.10');
        Assert::same(['host_key_changed', $hostKey("\x11"), $hostKey("\x33")], [$t['status'], $t['host_key'], $t['pending_key']], 'the pin stays; the new key waits');
        Assert::same(5, (int) $t['package_count'], 'what was read before stays (no answer is not a fix)');
        Assert::same(1, (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'ssh_key_changed' AND title LIKE '%10.90.0.10%'")->fetchColumn() > 0 ? 1 : 0, 'admins alerted');
        $alerts = (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'ssh_key_changed'")->fetchColumn();
        Assert::same('warn', (string) $ctx->db->query("SELECT severity FROM findings WHERE client_id = {$cid} AND finding_key = 'linux:{$t['id']}:ssh_host_key_changed' AND status <> 'resolved'")->fetchColumn());
        Assert::true($ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key = 'linux:{$t['id']}:linux_updates' AND status <> 'resolved'")->fetchColumn() > 0, 'update finding kept');
        // The next scan doesn't sign in to it at all, and doesn't alert again.
        $lxRun($ctx, $cid, $site);
        Assert::same([], array_values(array_filter($calls($ctx), static fn (array $c): bool => in_array('10.90.0.10', $c['args'], true))), 'no contact while blocked');
        Assert::same($alerts, (int) $ctx->db->query("SELECT COUNT(*) FROM notifications WHERE kind = 'ssh_key_changed'")->fetchColumn());
        // Accepting needs the exact fingerprint shown.
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $ctx->clientSection($admin, $cid, 'agents');
        $fp = \Sentinel\Agent\SshRepository::fingerprint($hostKey("\x33"));
        Assert::contains(htmlspecialchars($fp, ENT_QUOTES), $page, 'new fingerprint shown');
        $accept = '/clients/' . $cid . '/sites/' . $site . '/ssh/targets/' . (int) $t['id'] . '/accept-key';
        $admin->submit('/clients/' . $cid . '/agents', $accept, ['fingerprint' => \Sentinel\Agent\SshRepository::fingerprint($hostKey("\x44"))]);
        Assert::same($hostKey("\x11"), (string) $target($ctx, $site, '10.90.0.10')['host_key'], 'another fingerprint is refused');
        $admin->submit('/clients/' . $cid . '/agents', $accept, ['fingerprint' => $fp]);
        $t = $target($ctx, $site, '10.90.0.10');
        Assert::same([$hostKey("\x33"), null], [$t['host_key'], $t['pending_key']], 'new key pinned');
        $lxRun($ctx, $cid, $site);
        Assert::same('ok', (string) $target($ctx, $site, '10.90.0.10')['status'], 'signs in again');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key = 'linux:{$t['id']}:ssh_host_key_changed' AND status <> 'resolved'")->fetchColumn(), 'key finding resolved');
    },
    'linux: removing the password and a server; the agent deletes the password' => function (TestContext $ctx) use ($lxSetup, $lxRun, $target, $lxDir): void {
        [$cid, $site] = $lxSetup($ctx);
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $held = static fn (): bool => is_string(json_decode((string) @file_get_contents($lxDir($ctx) . '/ssh-credential.json'), true)['sealed'] ?? null);
        Assert::true($held(), 'agent holds the sealed password');
        $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/ssh/password/remove', []);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM site_ssh WHERE site_id = {$site}")->fetchColumn());
        $lxRun($ctx, $cid, $site, false);
        Assert::true(!$held(), 'the agent deleted it (only its replay list stays)');
        $t = $target($ctx, $site, '10.90.0.10');
        $admin->submit('/clients/' . $cid . '/agents', '/clients/' . $cid . '/sites/' . $site . '/ssh/targets/' . (int) $t['id'] . '/remove', []);
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM ssh_packages WHERE target_id = {$t['id']}")->fetchColumn(), 'its packages went with it');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key = 'linux:{$t['id']}:linux_updates' AND status <> 'resolved'")->fetchColumn(), 'its finding resolved');
    },
];
