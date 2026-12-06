<?php

declare(strict_types=1);

/**
 * Unit tests for 1.79's signed-in Windows inventory: what the agent accepts from the fixed script, account names and
 * certificate pins, the signed job's Windows server list, reading Microsoft's CVRF documents (DTDs refused), naming a
 * server's Windows the way Microsoft's data does, and how missing fixes are graded. Made-up values only.
 */

use Sentinel\Agent\Signer;
use Sentinel\Agent\WindowsRules;
use Sentinel\AgentClient\WinRmInventory;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;
use Sentinel\Vulns\MsrcFeed;

return [
    'the script\'s answer is read only when whole, and checked field by field' => function (TestContext $ctx): void {
        $wrap = static fn (array $j): string => "#< CLIXML\r\n@@SENTINEL-BEGIN@@\r\n" . json_encode($j) . "\r\n@@SENTINEL-END@@\r\n";
        $base = ['build' => '20348', 'ubr' => '2700', 'product' => "Windows Server\x07 2022", 'install' => 'Server', 'boot' => '2099-01-10T06:30:00',
                 'programs' => [['n' => 'Example App', 'v' => '1.0', 'p' => 'Example Co'], ['n' => '', 'v' => '2'], 'junk'], 'hotfixes' => ['KB5034129', 'KB5034129', 'kb1', 'KB12; rm']];
        $p = WinRmInventory::parse($wrap($base));
        Assert::same('Windows Server  2022', $p['os']['product'] ?? null, 'control characters removed');
        Assert::same([['name' => 'Example App', 'version' => '1.0', 'publisher' => 'Example Co']], $p['programs'], 'empty names and non-objects dropped');
        Assert::same(['KB5034129'], $p['hotfixes'], 'only KB numbers, once');
        Assert::same(null, WinRmInventory::parse(substr($wrap($base), 0, -20)), 'no end marker: cut short, never used');
        Assert::same(null, WinRmInventory::parse($wrap(['build' => '20348; x'] + $base)), 'a build that is not a number');
        Assert::same('', WinRmInventory::parse($wrap(['boot' => 'yesterday'] + $base))['os']['boot'], 'odd dates dropped');
        Assert::same(1, count(WinRmInventory::parse($wrap(['programs' => ['n' => 'Only One', 'v' => '1']] + $base))['programs']), 'one program: PowerShell writes the object');
        $many = array_fill(0, WinRmInventory::MAX_PROGRAMS + 1, ['n' => 'App', 'v' => '1']);
        Assert::same(null, WinRmInventory::parse($wrap(['programs' => $many] + $base)), 'more programs than kept: treated as incomplete');
        // The command line carries the fixed script only, encoded so nothing is quoted.
        $args = WinRmInventory::commandArguments();
        Assert::true(preg_match('/-EncodedCommand ([A-Za-z0-9+\/=]+)$/', $args, $m) === 1, 'encoded command');
        Assert::same(WinRmInventory::SCRIPT, mb_convert_encoding(base64_decode($m[1]), 'UTF-8', 'UTF-16LE'), 'exactly the fixed script');
        foreach (['Set-', 'Remove-', 'New-Item', 'Invoke-WebRequest', 'Start-Process'] as $verb) {
            Assert::notContains($verb, WinRmInventory::SCRIPT, 'read-only: no ' . $verb);
        }
    },
    'account names and certificate pins' => function (TestContext $ctx): void {
        foreach (['EXAMPLE\\svc-sentinel', 'svc-sentinel@corp.example', 'sentinel', 'EXAMPLE\\svc.read_only'] as $ok) {
            Assert::true(WinRmInventory::validUser($ok), 'valid: ' . $ok);
        }
        foreach (['', 'EXAMPLE\\svc:x', "svc\nx", '\\svc', 'EXAMPLE\\', str_repeat('a', 105), '-oops'] as $bad) {
            Assert::true(!WinRmInventory::validUser($bad), 'refused: ' . json_encode($bad));
        }
        Assert::true(WinRmInventory::validPin('sha256//' . base64_encode(str_repeat("\x01", 32))), 'pin');
        foreach (['', 'sha256//abc=', 'sha1//' . base64_encode(str_repeat("\x01", 32)), 'sha256//' . base64_encode(str_repeat("\x01", 32)) . ';sha256//x'] as $bad) {
            Assert::true(!WinRmInventory::validPin($bad), 'pin refused: ' . $bad);
        }
        // The pin is the SHA-256 of the certificate's public key (curl's form).
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $cert = openssl_csr_sign(openssl_csr_new(['commonName' => 'winsrv.example'], $key), null, $key, 1);
        openssl_x509_export($cert, $pem);
        $der = base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', (string) openssl_pkey_get_details($key)['key']));
        Assert::same('sha256//' . base64_encode(hash('sha256', $der, true)), WinRmInventory::pinOf($pem));
        Assert::same('', WinRmInventory::pinOf('not a certificate'));
    },
    'the agent takes Windows servers only in full jobs, inside the signed ranges, with a valid pin' => function (TestContext $ctx): void {
        $s = Signer::fromAppKey(str_repeat("\x04", 32));
        $auth = $s->sign(['v' => 1, 'type' => 'internal_authorisation', 'site_id' => 1, 'client_id' => 1, 'timezone' => 'UTC',
            'valid_from' => gmdate('Y-m-d', time() - 86400), 'valid_until' => gmdate('Y-m-d', time() + 86400), 'ranges' => ['10.0.0.0/24']]);
        $job = static fn (array $extra, string $kind = 'full'): array => $s->sign($extra + ['v' => 1, 'type' => 'agent_job', 'job_id' => 9, 'agent_id' => 1, 'site_id' => 1, 'client_id' => 1,
            'kind' => $kind, 'ports' => [22], 'targets' => ['10.0.0.0/24'], 'udp_ports' => [], 'issued_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600), 'authorisation' => $auth]);
        $v = new \Sentinel\AgentClient\JobVerifier($s->publicKey(), 1, 1, 1);
        $pin = 'sha256//' . base64_encode(str_repeat("\x05", 32));
        $ok = $job(['winrm' => [['ip' => '10.0.0.30', 'port' => 5986, 'cert_pin' => ''], ['ip' => '10.0.0.31', 'port' => 5986, 'cert_pin' => $pin]]]);
        Assert::same([['ip' => '10.0.0.30', 'port' => 5986, 'cert_pin' => ''], ['ip' => '10.0.0.31', 'port' => 5986, 'cert_pin' => $pin]], $v->verify($ok['payload'], $ok['signature'], [])['winrm'] ?? null);
        Assert::same([], $v->verify($job([])['payload'], $job([])['signature'], [])['winrm'] ?? null, 'none: empty');
        foreach ([[['ip' => '10.0.1.30', 'port' => 5986, 'cert_pin' => '']], [['ip' => '8.8.8.8', 'port' => 5986, 'cert_pin' => '']], [['ip' => '10.0.0.0/30', 'port' => 5986, 'cert_pin' => '']],
                  [['ip' => '10.0.0.30', 'port' => 0, 'cert_pin' => '']], [['ip' => '10.0.0.30', 'port' => 5986, 'cert_pin' => 'sha256//nope']], [['ip' => '10.0.0.30', 'port' => '5986', 'cert_pin' => '']],
                  'x', array_fill(0, 65, ['ip' => '10.0.0.30', 'port' => 5986, 'cert_pin' => ''])] as $bad) {
            $j = $job(['winrm' => $bad]);
            Assert::same('invalid WinRM targets', $v->verify($j['payload'], $j['signature'], []), 'refused: ' . substr(json_encode($bad), 0, 80));
        }
    },
    'Microsoft documents: DTDs refused; fixes kept only for Windows products and security updates' => function (TestContext $ctx): void {
        $dir = sys_get_temp_dir() . '/sentinel-msrc-' . bin2hex(random_bytes(4));
        mkdir($dir, 0700);
        $doc = MsrcFeed::readDocument($ctx->root . '/tests/fixtures/msrc/2026-Feb.xml');
        Assert::same('February 2026 Security Updates', $doc['title']);
        Assert::same([11923, 11924, 12390], array_keys($doc['products']), 'Office left out');
        Assert::same(5, count($doc['fixes']), 'hotpatch left out');
        $evil = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><cvrfdoc><DocumentTitle>&e;</DocumentTitle></cvrfdoc>';
        file_put_contents($dir . '/evil.xml', $evil);
        $threw = '';
        try {
            MsrcFeed::readDocument($dir . '/evil.xml');
        } catch (\RuntimeException $ex) {
            $threw = $ex->getMessage();
        }
        Assert::contains('DTD', $threw, 'refused');
        file_put_contents($dir . '/html.xml', '<html><body>Service unavailable</body></html>');
        $threw = '';
        try {
            MsrcFeed::readDocument($dir . '/html.xml');
        } catch (\RuntimeException $ex) {
            $threw = $ex->getMessage();
        }
        Assert::contains('Not a security update document', $threw, 'an error page is not data');
        $refused = static function (string $xml) use ($dir): string {
            file_put_contents($dir . '/t.xml', $xml);
            try {
                MsrcFeed::readDocument($dir . '/t.xml');
            } catch (\RuntimeException $ex) {
                return $ex->getMessage();
            }
            return '';
        };
        $feb = (string) file_get_contents($ctx->root . '/tests/fixtures/msrc/2026-Feb.xml');
        Assert::contains('cut short', $refused(substr($feb, 0, (int) (strlen($feb) * 0.6))), 'a download cut short is refused, not stored as fewer fixes');
        Assert::contains('no Windows security updates', $refused((string) preg_replace('/>Windows (Server|11)/', '>Example Product', $feb)), 'no Windows products (a changed format)');
        Assert::contains('no Windows security updates', $refused(str_replace('vuln/1.1', 'vuln/9.9', $feb)), 'a changed namespace');
        Assert::same(0, $doc['skipped']);
        array_map('unlink', glob($dir . '/*') ?: []);

        rmdir($dir);
    },
    'a server\'s Windows named as Microsoft\'s data names it' => function (TestContext $ctx): void {
        Assert::same(['6.2.9200.25000', '6.3.9600.21000', '10.0.20348.2700'], [MsrcFeed::buildLabel(9200, 25000), MsrcFeed::buildLabel(9600, 21000), MsrcFeed::buildLabel(20348, 2700)]);
        $name = static fn (int $b, string $i, string $d = '', string $a = 'AMD64'): ?string => MsrcFeed::productName(['build' => $b, 'install_type' => $i, 'display_version' => $d, 'arch' => $a]);
        Assert::same('Windows Server 2022', $name(20348, 'Server', '21H2'));
        Assert::same('Windows Server 2019 (Server Core installation)', $name(17763, 'Server Core'));
        Assert::same('Windows Server 2012 R2', $name(9600, 'Server'));
        Assert::same('Windows Server 2025', $name(26100, 'Server', '24H2'), 'same build as Windows 11 24H2, told apart by the installation type');
        Assert::same('Windows 11 Version 24H2 for x64-based Systems', $name(26100, 'Client', '24H2'));
        Assert::same('Windows 10 Version 22H2 for 32-bit Systems', $name(19045, 'Client', '22H2', 'x86'));
        Assert::same('Windows 10 Version 1809 for ARM64-based Systems', $name(17763, 'Client', '', 'ARM64'));
        Assert::same(null, $name(7601, 'Server'), 'out of support: not matched');
        Assert::same(null, $name(22631, 'Client', '', 'AMD64'), 'no release: no guess');
        Assert::same(null, $name(22631, 'Client', '23H2', 'IA64'), 'unknown architecture: no guess');
    },
    'missing fixes are graded by the worst, and by how many monthly updates are missing' => function (TestContext $ctx): void {
        $t = ['ip' => '10.0.0.30', 'build' => 20348, 'ubr' => 2700, 'match_state' => 'matched', 'match_product' => 'Windows Server 2022', 'product' => '', 'latest_build' => '10.0.20348.2900',
              'latest_kb' => 'KB5099021', 'months_behind' => 1, 'pending_pin' => null];
        $m = static fn (string $cve, string $sev, int $exp = 0): array => ['cve' => $cve, 'kb' => 'KB5099021', 'severity' => $sev, 'score' => 5.0, 'exploited' => $exp];
        Assert::same(null, WindowsRules::updatesIssue($t, [$m('CVE-2099-1', 'moderate'), $m('CVE-2099-2', 'low')], []), 'moderate and low alone: no finding');
        Assert::same('warn', WindowsRules::updatesIssue($t, [$m('CVE-2099-1', 'important')], [])['severity'] ?? null);
        Assert::same('fail', WindowsRules::updatesIssue($t, [$m('CVE-2099-1', 'critical')], [])['severity'] ?? null);
        Assert::same('fail', WindowsRules::updatesIssue($t, [$m('CVE-2099-1', 'moderate', 1)], [])['severity'] ?? null, 'exploited per Microsoft');
        Assert::same('fail', WindowsRules::updatesIssue($t, [$m('CVE-2099-1', 'moderate')], ['CVE-2099-1' => true])['severity'] ?? null, 'in KEV');
        Assert::same('fail', WindowsRules::updatesIssue(['months_behind' => 2] + $t, [$m('CVE-2099-1', 'moderate')], [])['severity'] ?? null, 'two monthly updates behind');
        Assert::same(null, WindowsRules::updatesIssue(['match_state' => ''] + $t, [$m('CVE-2099-1', 'critical')], []), 'never read: nothing');
        $kept = WindowsRules::updatesIssue(['match_state' => 'stale'] + $t, [$m('CVE-2099-1', 'critical')], []);
        Assert::same('fail', $kept['severity'] ?? null, 'fixes kept while the data is incomplete still count');
        Assert::contains('could not be fully compared', $kept['detail']);
        Assert::contains('6.3.9600.21000', WindowsRules::updatesIssue(['build' => 9600, 'ubr' => 21000] + $t, [$m('CVE-2099-1', 'critical')], [])['evidence']);
        $a = WindowsRules::updatesIssue($t, [$m('CVE-2099-1', 'important')], []);
        $b = WindowsRules::updatesIssue($t, [$m('CVE-2099-1', 'important'), $m('CVE-2099-3', 'important')], []);
        Assert::same($a['evidence'], $b['evidence'], 'a newly published CVE does not reopen the finding; a changed build does');
        Assert::same(null, WindowsRules::certificateIssue($t));
        Assert::same('warn', WindowsRules::certificateIssue(['pending_pin' => 'sha256//x'] + $t)['severity'] ?? null);
    },
];
