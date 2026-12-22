<?php

declare(strict_types=1);

/**
 * Unit tests for EngagementFindings: evidence from engagement tests (ports, nmap script results, UDP checks) turned
 * into pen-test findings with the right severity. Made-up addresses only.
 */

use Sentinel\Engagements\EngagementFindings;
use Sentinel\Engagements\EngagementReport;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

return [
    'engagement findings: anonymous access, old protocols, SNMP and exposure' => function (TestContext $ctx): void {
        $udp = static fn (array $v): array => array_map(static fn ($x): string => (string) json_encode($x), $v);
        $results = [
            ['ip' => '203.0.113.3', 'origin' => 'external', 'ports_list' => [
                ['port' => 21, 'service' => 'ftp', 'scripts' => [['id' => 'ftp-anon', 'output' => "Anonymous FTP login allowed (FTP code 230)"]]],
                ['port' => 3389, 'service' => 'ms-wbt-server', 'scripts' => []],
                ['port' => 443, 'service' => 'https', 'scripts' => []]],
             'checks_list' => ['udp' => $udp(['snmp_public' => true, 'snmp_private' => false, 'ntp' => false, 'ssdp' => ['server' => 'Example UPnP/1.0']])]],
            ['ip' => '10.97.0.20', 'origin' => 'internal', 'ports_list' => [['port' => 23, 'service' => 'telnet'], ['port' => 111, 'service' => 'rpcbind',
                'scripts' => [['id' => 'nfs-showmount', 'output' => "/export/backups *\n/export/home 10.97.0.0/24"]]]],
             'checks_list' => ['hostscripts' => [
                ['id' => 'smb-protocols', 'output' => "dialects:\n  NT LM 0.12 (SMBv1) [dangerous, but default]\n  2.1"],
                ['id' => 'smb2-security-mode', 'output' => "3.1.1:\n  Message signing enabled but not required"]],
              'udp' => $udp(['snmp_public' => true, 'snmp_private' => true, 'ntp' => true, 'ssdp' => null])]],
        ];
        $f = EngagementFindings::analyse($results);
        $by = [];
        foreach ($f as $x) {
            $by[$x['key'] . '@' . $x['target']] = $x['severity'];
        }
        $expect = [
            'ftp_anon@203.0.113.3:21' => 'fail', 'exposed_3389@203.0.113.3:3389' => 'fail', 'snmp_public@203.0.113.3:161/udp' => 'fail', 'ssdp@203.0.113.3:1900/udp' => 'warn',
            'ftp@203.0.113.3:21' => 'warn', 'open_443@203.0.113.3:443' => 'info',
            'telnet@10.97.0.20:23' => 'fail', 'nfs_exports@10.97.0.20:111' => 'fail', 'smb1@10.97.0.20' => 'fail', 'smb_signing@10.97.0.20' => 'warn',
'snmp_private@10.97.0.20:161/udp' => 'fail', 'snmp_public@10.97.0.20:161/udp' => 'warn',
            'ntp@10.97.0.20:123/udp' => 'info',
        ];
        foreach ($expect as $k => $sev) {
            Assert::same($sev, $by[$k] ?? 'missing', $k);
        }
        Assert::true(!isset($by['ntp@203.0.113.3:123/udp']), 'no NTP answer, no finding');
        Assert::same('fail', $f[0]['severity'], 'fails first');
        $c = EngagementFindings::counts($f);
        Assert::true($c['fail'] === 7 && $c['warn'] === 4 && $c['info'] === 3, json_encode($c)); // 443, rpcbind (111) and NTP
    },
    'retest comparison: fixed only when the same test ran again and the host was tested to the end' => function (TestContext $ctx): void {
        $f = static fn (string $key, string $target, string $host): array => ['key' => $key, 'severity' => 'fail', 'title' => $key, 'target' => $target, 'host' => $host,
            'test' => EngagementFindings::testFor($key)];
        $before = [$f('smb1', '2001:db8::5', '2001:db8::5'), $f('ftp_anon', '203.0.113.3:21', '203.0.113.3'), $f('telnet', '203.0.113.4:23', '203.0.113.4'),
            $f('snmp_private', '203.0.113.6:161/udp', '203.0.113.6')];
        $c = EngagementReport::compare($before, [], ['2001:db8::5' => ['' => true, 'nse_safe' => true], '203.0.113.3' => ['' => true], '203.0.113.4' => ['' => false], '203.0.113.6' => ['' => true, 'udp_common' => false]], ['nse_safe', 'tcp_full'], ['nse_safe', 'anon_access', 'udp_common', 'tcp_full']);
        $s = array_column($c['items'], 'status', 'title');
        Assert::same('fixed', $s['smb1'], 'IPv6 host without a port, same test ran again');
        Assert::same('not_retested', $s['ftp_anon'], 'anonymous access was not tested again');
        Assert::same('not_retested', $s['telnet'], 'host not tested to the end');
        Assert::same('not_retested', $s['snmp_private'], 'no UDP checks in the retest');
        $open = EngagementReport::compare($before, [$f('smb1', '2001:db8::5', '2001:db8::5')], ['2001:db8::5' => ['' => true, 'nse_safe' => true]], ['nse_safe'], ['nse_safe']);
        Assert::same('open', array_column($open['items'], 'status', 'title')['smb1']);
        $ports = EngagementReport::compare([$f('telnet', '203.0.113.4:23', '203.0.113.4')], [], ['203.0.113.4' => ['' => true]], [], ['tcp_full']);
        Assert::same('not_retested', $ports['items'][0]['status'], 'all ports first, fewer in the retest: not retested');
        // 1.85.2: a chosen test that never ran, or didn't finish, on the host proves nothing: from the results themselves.
        $before = [$f('default_login', '203.0.113.7:21', '203.0.113.7'), $f('tpl:example-cve', '203.0.113.7:443', '203.0.113.7'), $f('telnet', '203.0.113.7:23', '203.0.113.7')];
        $tests = ['tcp_full', 'default_creds', 'templates'];
        $letter = static function (array $checks, int $complete = 1) use ($before, $tests): array {
            $ran = EngagementFindings::testsRan(['ip' => '203.0.113.7', 'complete' => $complete, 'ports_list' => [['port' => 443]], 'checks_list' => $checks], $tests);
            return array_column(EngagementReport::compare($before, [], ['203.0.113.7' => $ran], $tests, $tests)['items'], 'status', 'title');
        };
        $creds = static fn (string $result): array => [['port' => 21, 'service' => 'ftp', 'result' => $result]];
        Assert::same(['default_login' => 'not_retested', 'tpl:example-cve' => 'not_retested', 'telnet' => 'fixed'], $letter([]), 'canceled after the port scan: only the port is judged');
        Assert::same(['default_login' => 'fixed', 'tpl:example-cve' => 'fixed', 'telnet' => 'fixed'], $letter(['creds' => $creds('denied'), 'templates' => [], 'templates_complete' => true]), 'everything ran');
        Assert::same('not_retested', $letter(['templates' => [], 'templates_complete' => false])['tpl:example-cve'], 'template run cut short');
        foreach (['error', 'locked'] as $r) {
            Assert::same('not_retested', $letter(['creds' => $creds($r)])['default_login'], 'a password test that ended in ' . $r);
        }
        Assert::same('not_retested', $letter(['creds' => [], 'creds_complete' => false])['default_login'], 'a password test stopped before its turn');
        Assert::same('fixed', $letter(['creds' => []])['default_login'], 'finished: the service is gone');
        Assert::same(['not_retested'], array_values(array_unique($letter(['creds' => [], 'templates' => [], 'templates_complete' => true], 0))), 'host scan not finished: nothing is judged');
    },
];
