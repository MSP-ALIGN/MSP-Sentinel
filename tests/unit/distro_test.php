<?php

declare(strict_types=1);

/**
 * Unit tests for 1.78's distribution security data: package version order per package manager (dpkg, rpm, apk), the
 * CVSS v3 base score, which release a server runs, and what an OSV record contributes (fixed ranges only).
 */

use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;
use Sentinel\Vulns\DistroFeed;
use Sentinel\Vulns\PackageVersion;

return [
    'package versions compare like dpkg, rpm and apk' => function (TestContext $ctx): void {
        $cases = [
            ['dpkg', '1.0', '1.0', 0], ['dpkg', '1.0~rc1', '1.0', -1], ['dpkg', '1:1.0', '2.0', 1], ['dpkg', '1.0-1', '1.0-2', -1],
            ['dpkg', '1:9.2p1-2+deb12u2', '1:9.2p1-2+deb12u3', -1], ['dpkg', '1:8.9p1-3ubuntu0.10', '1:8.9p1-3ubuntu0.6', 1],
            ['dpkg', '1.0a', '1.0', 1], ['dpkg', '1.0', '1.0+b1', -1], ['dpkg', '2.36-9+deb12u4', '2.36-9+deb12u10', -1], ['dpkg', '1.0~', '1.0~~', 1],
            ['dpkg', '3.0.11-1~deb12u2', '3.0.11-1', -1], ['dpkg', '1.2.3', '1.2.3-0', 0],
            ['rpm', '8.7p1-38.el9_4.1', '0:8.7p1-38.el9', 1], ['rpm', '8.7p1-38.el9', '8.7p1-38.el9_4.1', -1], ['rpm', '1:3.0.7-27.el9', '3.0.7-28.el9', 1],
            ['rpm', '1.0~rc1-1', '1.0-1', -1], ['rpm', '1.0^git1-1', '1.0-1', 1], ['rpm', '1.0^git1-1', '1.0.1-1', -1], ['rpm', '2.0-1', '10.0-1', -1],
            ['rpm', '1.0a-1', '1.0-1', 1], ['rpm', '5.14.0-427.13.1.el9_4', '5.14.0-427.20.1.el9_4', -1],
            ['apk', '9.6_p1-r1', '9.6_p1-r0', 1], ['apk', '9.6_p1-r0', '9.6-r0', 1], ['apk', '1.2_rc1', '1.2', -1], ['apk', '1.2', '1.2.1', -1],
            ['apk', '3.1.4-r5', '3.1.4-r10', -1], ['apk', '1.2a', '1.2', 1], ['apk', '1.36.1-r2', '1.36.1-r15', -1],
        ];
        foreach ($cases as [$m, $a, $b, $want]) {
            Assert::same($want, PackageVersion::compare($m, $a, $b), "{$m}: {$a} vs {$b}");
            Assert::same(-$want, PackageVersion::compare($m, $b, $a), "{$m}: {$b} vs {$a}");
        }
        // Unreadable versions are never guessed: no answer, so nothing is reported.
        foreach ([['dpkg', '1.0 ; rm', '1.0'], ['rpm', '', '1.0'], ['apk', 'not-a-version', '1.0-r0'], ['msi', '1.0', '1.0']] as [$m, $a, $b]) {
            Assert::same(null, PackageVersion::compare($m, $a, $b), "{$m}: {$a}");
        }
    },
    'CVSS v3 base scores and ratings' => function (TestContext $ctx): void {
        foreach (['CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H' => 8.1, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' => 9.8,
                  'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' => 6.1, 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' => 5.5,
                  'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' => 10.0, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N' => 0.0] as $v => $want) {
            Assert::same($want, (float) DistroFeed::cvss3($v), $v);
        }
        Assert::same(null, DistroFeed::cvss3('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), 'v4 vectors are not v3');
        Assert::same(['critical', 'high', 'medium', 'low', 'unknown'], array_map([DistroFeed::class, 'rating'], [9.8, 7.0, 4.0, 0.1, null]));
        Assert::same(['high', 7.5], DistroFeed::severity(['severity' => [['type' => 'CVSS_V3', 'score' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N']]]));
        Assert::same(['low', 9.8], DistroFeed::severity(['severity' => [['type' => 'CVSS_V3', 'score' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'], ['type' => 'Ubuntu', 'score' => 'negligible']]]),
            'the distribution\'s own rating wins over the generic score');
        Assert::same(['high', null], DistroFeed::severity(['summary' => 'Important: openssl security update']));
        Assert::same(['unknown', null], DistroFeed::severity(['summary' => 'openssl - security update']));
    },
    'which release a server runs, and where its data is' => function (TestContext $ctx): void {
        Assert::same('Debian:12', DistroFeed::release('debian', '12')['key']);
        Assert::same(['Ubuntu:22.04:LTS', 'Ubuntu:23.10', 'Ubuntu:24.04:LTS'], [DistroFeed::release('ubuntu', '22.04')['key'], DistroFeed::release('ubuntu', '23.10')['key'], DistroFeed::release('ubuntu', '24.04')['key']]);
        Assert::same(['Alpine:v3.19', 'apk'], [DistroFeed::release('alpine', '3.19.1')['key'], DistroFeed::release('alpine', '3.19.1')['manager']]);
        $rh = DistroFeed::release('rhel', '9.4');
        Assert::same(['RHEL:9', 'Red Hat', 'Red Hat:enterprise_linux:9::', true], [$rh['key'], $rh['folder'], $rh['eco'], $rh['prefix']]);
        Assert::same(['Rocky Linux:9', 'Rocky Linux'], [DistroFeed::release('rocky', '9.3')['key'], DistroFeed::release('rocky', '9.3')['folder']]);
        Assert::same('AlmaLinux:8', DistroFeed::release('almalinux', '8.10')['key']);
        foreach ([['debian', ''], ['linuxmint', '21.3'], ['ubuntu', '22'], ['arch', ''], ['opensuse-leap', '15.5']] as [$id, $v]) {
            Assert::same(null, DistroFeed::release($id, $v), "{$id} {$v}: not covered");
        }
    },
    'an OSV record gives fixed ranges for its release only' => function (TestContext $ctx): void {
        $ubuntu = DistroFeed::release('ubuntu', '22.04');
        $rec = ['id' => 'UBUNTU-CVE-2099-0001', 'upstream' => ['CVE-2099-0001', 'not-a-cve'], 'severity' => [['type' => 'Ubuntu', 'score' => 'high']],
                'affected' => [
                    ['package' => ['name' => 'openssl', 'ecosystem' => 'Ubuntu:22.04:LTS'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '3.0.2-0ubuntu1.15']]]]],
                    ['package' => ['name' => 'openssl', 'ecosystem' => 'Ubuntu:Pro:22.04:LTS'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '9']]]]],
                    ['package' => ['name' => 'openssl', 'ecosystem' => 'Ubuntu:24.04:LTS'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '9']]]]],
                    ['package' => ['name' => 'bash', 'ecosystem' => 'Ubuntu:22.04:LTS'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0']]]]], // no fix yet
                    ['package' => ['name' => 'curl', 'ecosystem' => 'Ubuntu:22.04:LTS'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '7.0'], ['fixed' => '7.5'], ['introduced' => '8.0'], ['fixed' => '8.2']]]]],
                    ['package' => ['name' => '-bad name', 'ecosystem' => 'Ubuntu:22.04:LTS'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['fixed' => '1']]]]],
                    ['package' => ['name' => 'git', 'ecosystem' => 'Ubuntu:22.04:LTS'], 'ranges' => [['type' => 'GIT', 'events' => [['fixed' => 'abc123']]]]],
                ]];
        $rows = DistroFeed::parseRecord($rec, $ubuntu);
        Assert::same([['openssl', '0', '3.0.2-0ubuntu1.15'], ['curl', '7.0', '7.5'], ['curl', '8.0', '8.2']],
            array_map(static fn (array $r): array => [$r['package'], $r['introduced'], $r['fixed']], $rows));
        Assert::same(['CVE-2099-0001', 'high'], [$rows[0]['cves'], $rows[0]['severity']]);
        Assert::same([], DistroFeed::parseRecord(['withdrawn' => '2099-01-01T00:00:00Z'] + $rec, $ubuntu), 'withdrawn records count for nothing');
        Assert::same([], DistroFeed::parseRecord(['id' => '<script>'] + $rec, $ubuntu), 'odd identifiers are refused');
        // Red Hat: one release covers every repository of it ("::appstream", "::baseos").
        $rhRows = DistroFeed::parseRecord(['id' => 'RHSA-2099:0001', 'summary' => 'Critical: kernel update', 'affected' => [
            ['package' => ['name' => 'kernel', 'ecosystem' => 'Red Hat:enterprise_linux:9::baseos'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '0:5.14.0-427.el9']]]]],
            ['package' => ['name' => 'kernel', 'ecosystem' => 'Red Hat:enterprise_linux:8::baseos'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [['introduced' => '0'], ['fixed' => '0:4.18.0-1.el8']]]]],
        ]], DistroFeed::release('rhel', '9.2'));
        Assert::same([['kernel', '0:5.14.0-427.el9', 'critical', '']], array_map(static fn (array $r): array => [$r['package'], $r['fixed'], $r['severity'], $r['cves']], $rhRows));
    },
    'kernels installed side by side; only the strongest host key is pinned; only whole answers count' => function (TestContext $ctx): void {
        foreach ([['rpm', 'kernel', true], ['rpm', 'kernel-core', true], ['rpm', 'kernelshark', false], ['dpkg', 'linux', true], ['dpkg', 'linux-signed-hwe-6.5', true],
                  ['dpkg', 'linux-firmware', false], ['dpkg', 'openssl', false], ['apk', 'linux-lts', true], ['apk', 'musl', false]] as [$m, $name, $want]) {
            Assert::same($want, DistroFeed::isKernel($m, $name), "{$m} {$name}");
        }
        $ed = 'ssh-ed25519 ' . base64_encode(str_repeat('e', 51));
        $ec = 'ecdsa-sha2-nistp256 ' . base64_encode(str_repeat('c', 104));
        $rsa = 'ssh-rsa ' . base64_encode(str_repeat('r', 279));
        Assert::same([$ed], \Sentinel\AgentClient\SshInventory::strongestKey([$rsa, $ec, $ed]));
        Assert::same([$ec], \Sentinel\AgentClient\SshInventory::strongestKey([$rsa, $ec]));
        Assert::same('rsa-sha2-512,rsa-sha2-256', \Sentinel\AgentClient\SshInventory::hostKeyAlgorithms([$rsa]));
        Assert::same('ssh-ed25519', \Sentinel\AgentClient\SshInventory::hostKeyAlgorithms([$ed]));
        $whole = "ID=debian\nVERSION_ID=\"12\"\n@@SENTINEL-KERNEL@@\n6.1.0-18-amd64\n@@SENTINEL-PACKAGES@@\ndpkg\nbash\t5.2.15-2+b2\tbash\t5.2.15-2\tii \tamd64\n@@SENTINEL-END@@\n";
        $p = \Sentinel\AgentClient\SshInventory::parse($whole);
        Assert::same([true, false, 1, 'dpkg'], [$p['complete'], $p['truncated'], count($p['packages']), $p['manager']]);
        Assert::same(false, \Sentinel\AgentClient\SshInventory::parse(substr($whole, 0, -18))['complete'], 'no end marker: cut short');
        Assert::true(\Sentinel\AgentClient\SshInventory::validVersion('1.0^git1-1.el9'), 'rpm caret versions are read');
    },
];
