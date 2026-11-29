<?php

declare(strict_types=1);

/**
 * End-to-end tests for Mac and Linux detection (1.73): the network-card maker registry (mock IEEE CSV), the two-sign
 * rules for macOS and Linux desktops, unmanaged Macs and Linux desktops, the reason on the device pages, and the counts
 * per operating system on the Overview and in the technical report. Made-up devices; never a real host.
 */

use Sentinel\Core\App;
use Sentinel\Inventory\DeviceRules;
use Sentinel\Inventory\OsGuess;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

return [
    'os detection (1.73): the IEEE registry; Macs and Linux desktops only with two signs; appliances stay out' => function (TestContext $ctx): void {
        $vendors = App::macVendors();
        Assert::same(11, $vendors->refresh(), 'valid rows only (a bad prefix is dropped)');
        Assert::same('Apple, Inc.', $vendors->lookup('f0:18:98:12:34:56'));
        Assert::same('Dell Inc.', $vendors->lookup('D4-81-D7-AA-BB-CC'));
        Assert::same('', $vendors->lookup('f2:18:98:12:34:56'), 'a randomized (locally administered) address has no maker');
        Assert::same('', $vendors->lookup('not a mac'));
        Assert::same(null, $vendors->refreshIfDue(), 'monthly: not due again');

        $p = static fn (int $port, string $product, string $version = '', string $extra = ''): array => ['port' => $port, 'product' => $product, 'version' => $version, 'extra_info' => $extra, 'web' => null];
        // macOS: Apple card and a Mac-only service.
        $mac = OsGuess::guess(null, [$p(5900, 'Apple remote desktop vnc')], 'Apple, Inc.');
        Assert::same(['macOS', 'workstation'], [$mac['os_name'], $mac['device_class']]);
        Assert::contains('Screen Sharing', $mac['reason']);
        Assert::same('macOS', OsGuess::guess(null, [$p(22, 'OpenSSH', '9.0')], 'Apple, Inc.')['os_name'], 'Remote Login');
        Assert::same('macOS', OsGuess::guess(['major' => 6, 'minor' => 1, 'build' => 0], [$p(445, ''), $p(5900, 'Apple remote desktop vnc')], 'Apple, Inc.')['os_name'], 'file sharing with Screen Sharing');
        // File sharing alone: a Time Capsule or AirPort Extreme serves AFP and SMB with an Apple card too.
        Assert::same('other', OsGuess::guess(null, [$p(548, 'Apple AFP'), $p(445, '')], 'Apple, Inc.')['device_class'], 'Time Capsule is not a Mac');
        // An Apple card alone could be an iPhone or an Apple TV: not a computer.
        $apple = OsGuess::guess(null, [$p(7000, 'Apple AirTunes rtspd')], 'Apple, Inc.');
        Assert::same(['Apple device (Mac, iPhone, iPad or Apple TV)', 'other'], [$apple['os_name'], $apple['device_class']]);
        // Linux desktop: distribution banner, PC maker, no server services.
        $ubuntu = OsGuess::guess(null, [$p(22, 'OpenSSH', '8.9p1', 'Ubuntu 3ubuntu0.4')], 'Dell Inc.');
        Assert::same(['Ubuntu Linux', 'workstation'], [$ubuntu['os_name'], $ubuntu['device_class']]);
        Assert::contains('Dell Inc.', $ubuntu['reason']);
        Assert::same('server', OsGuess::guess(null, [$p(22, 'OpenSSH', '8.9p1', 'Ubuntu'), $p(443, 'nginx')], 'Dell Inc.')['device_class'], 'a web server is not a desktop');
        Assert::same('server', OsGuess::guess(null, [$p(22, 'OpenSSH', '8.9p1', 'Ubuntu')], '')['device_class'], 'no maker: not sure');
        Assert::same('server', OsGuess::guess(null, [$p(22, 'OpenSSH', '8.9p1', 'Ubuntu')], 'PEGATRON CORPORATION')['device_class'], 'not a PC maker');
        // Servers and virtual machines (1.73 review): any port but remote access, server-card makers, appliances.
        Assert::same('server', OsGuess::guess(null, [$p(22, 'OpenSSH', '9.2p1', 'Debian'), $p(8006, 'Proxmox VE')], 'Dell Inc.')['device_class'], 'Proxmox host');
        Assert::same('server', OsGuess::guess(null, [$p(22, 'OpenSSH', '8.9p1', 'Ubuntu')], 'Microsoft Corporation')['device_class'], 'Hyper-V virtual machine');
        Assert::same('server', OsGuess::guess(null, [$p(22, 'OpenSSH', '8.9p1', 'Ubuntu')], 'Hewlett Packard Enterprise')['device_class'], 'HPE server card');
        Assert::same('server', OsGuess::guess(null, [$p(22, 'OpenSSH', '8.9p1', 'Ubuntu'), $p(111, 'rpcbind')], 'Dell Inc.')['device_class'], 'rpcbind open');
        Assert::same('server', OsGuess::guess(null, [$p(22, 'OpenSSH', '8.9p1', 'Ubuntu'), $p(10000, 'MiniServ', '', 'Webmin')], 'Dell Inc.')['device_class'], 'Webmin open');
        Assert::same('workstation', OsGuess::guess(null, [$p(22, 'OpenSSH', '8.9p1', 'Ubuntu'), $p(3389, 'xrdp')], 'HP Inc.')['device_class'], 'remote access only');
        Assert::same('Raspberry Pi', OsGuess::guess(null, [$p(22, 'OpenSSH', '9.2p1', 'Debian')], 'Raspberry Pi Trading Ltd')['os_name']);
        Assert::same('Synology DSM (NAS)', OsGuess::guess(null, [$p(5000, 'Synology DiskStation')], 'Dell Inc.')['os_name'], 'appliances still named by their banners');
        // Which count as computers.
        Assert::true(DeviceRules::isComputer('macOS', 'workstation'), 'Mac');
        Assert::true(DeviceRules::isComputer('Ubuntu Linux', 'workstation'), 'Linux desktop');
        Assert::true(!DeviceRules::isComputer('Ubuntu Linux', 'server'), 'Linux server');
        Assert::true(!DeviceRules::isComputer('Apple device (Mac, iPhone, iPad or Apple TV)', 'other'), 'Apple device');
        Assert::true(!DeviceRules::isComputer('macOS', 'other'), 'only when the guess was sure');
        Assert::same(['Windows', 'macOS', 'macOS', 'Linux', 'Network device', 'Printer', 'NAS', 'Apple device', 'Apple device', 'Unknown'], array_map([DeviceRules::class, 'osFamily'],
            ['Windows 11 23H2', 'macOS', 'OS X 10.11', 'Ubuntu Linux', 'Fortinet FortiOS (firewall)', 'Printer', 'Synology DSM (NAS)', 'Apple device (Mac, iPhone, iPad or Apple TV)', 'iPadOS 17', '']));
        // A download much smaller than the real registry keeps the previous copy.
        $small = new \Sentinel\Inventory\MacVendors($ctx->db, new \Sentinel\Vulns\FeedHttp(10), (string) (require $ctx->configPath)['oui']['url'], null, 10000);
        try {
            $small->refresh();
            Assert::true(false, 'too few rows refused');
        } catch (\RuntimeException $ex) {
            Assert::contains('too few entries', $ex->getMessage());
        }
        Assert::same('Apple, Inc.', $vendors->lookup('f0:18:98:12:34:56'), 'previous copy kept');
        // A failing download is retried a day later, not every hourly feeds run.
        $ctx->db->exec("UPDATE feed_status SET last_success = UTC_TIMESTAMP() - INTERVAL 40 DAY, last_attempt = UTC_TIMESTAMP() - INTERVAL 1 HOUR WHERE name = 'oui'");
        Assert::same(null, $vendors->refreshIfDue(), 'recent failed attempt: wait');
    },
    'os detection (1.73): unmanaged Macs and Linux desktops; the reason on the pages; counts on the Overview and in the report' => function (TestContext $ctx): void {
        $ctx->db->exec("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, notes, created_at, updated_at) VALUES ('Mac Linux Example', 'UTC', '22:00', '06:00', '', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO source_links (client_id, source, org_id, org_name, linked_at, last_sync_at, last_sync_status) VALUES ({$cid}, 'ninjaone', 'org-macl-1', 'Mac Linux Org', UTC_TIMESTAMP(), UTC_TIMESTAMP(), 'ok')");
        $dev = static function (string $name, string $os, string $class, string $reason) use ($ctx, $cid): int {
            $ctx->db->prepare("INSERT INTO devices (client_id, source, source_id, name, os_name, device_class, os_reason, ip_addresses, first_seen, last_seen)
                               VALUES (:c, 'agent', :sid, :n, :o, :cl, :r, :ip, UTC_TIMESTAMP() - INTERVAL 10 DAY, UTC_TIMESTAMP())")
                ->execute(['c' => $cid, 'sid' => 'agent-' . $name, 'n' => $name, 'o' => $os, 'cl' => $class, 'r' => $reason, 'ip' => '10.21.0.' . random_int(2, 250)]);
            return (int) $ctx->db->lastInsertId();
        };
        $macId = $dev('ML-MAC-01', 'macOS', 'workstation', 'Apple network card and Screen Sharing answering');
        $dev('ML-UBU-02', 'Ubuntu Linux', 'workstation', 'Ubuntu Linux in the SSH banner, a Dell Inc. network card, and no server services');
        $dev('ML-SRV-03', 'Ubuntu Linux', 'server', 'service banners');
        $dev('ML-TV-04', 'Apple device (Mac, iPhone, iPad or Apple TV)', 'other', 'Apple network card, no Mac-only service seen');
        $dev('ML-WIN-05', 'Windows 11 23H2', 'workstation', 'Windows version from the SMB handshake');
        Assert::same(['ML-MAC-01', 'ML-UBU-02', 'ML-WIN-05'], array_column(App::inventory()->unmanaged($cid), 'name'), 'Macs and Linux desktops count; servers and Apple devices don\'t');
        App::findingsEngine()->refreshClient($cid);
        Assert::same(3, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key LIKE '%:unmanaged' AND status = 'open'")->fetchColumn());
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $page = $admin->get('/clients/' . $cid . '/devices/' . $macId)->body;
        Assert::contains('Worked out from the network: Apple network card and Screen Sharing answering.', $page);
        Assert::contains('a Dell Inc. network card', $admin->get('/clients/' . $cid . '/devices')->body, 'the reason in the list');
        $ov = $admin->get('/clients/' . $cid)->body;
        Assert::contains('Devices by operating system', $ov);
        Assert::contains('class="hud hud-os"', $ov, 'the full-width panel (1.73.1)');
        Assert::notContains(' style="', $ov, 'no inline styles');
        $snap = App::reportBuilder()->build(App::clients()->find($cid), 'technical', gmdate('Y-m-d', time() - 30 * 86400), gmdate('Y-m-d'), 'admin');
        $fam = $snap['os_families'];
        ksort($fam);
        Assert::same(['Apple device' => 1, 'Linux' => 2, 'Windows' => 1, 'macOS' => 1], $fam);
        Assert::contains('Devices by operating system', App::reportRenderer()->render($snap));
    },
];
