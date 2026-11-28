<?php

declare(strict_types=1);

/**
 * End-to-end tests for unmanaged computers (1.65): computers the on-premises agent finds on the network that the
 * client's RMM (NinjaOne) doesn't manage become a Warning finding after 3 days, with a badge and filter on the Devices
 * page, a count on the Overview and a table in the technical report. Only while the RMM's sync is healthy. Made-up
 * clients, devices and addresses only; nothing is scanned.
 */

use Sentinel\Core\App;
use Sentinel\Inventory\DeviceRules;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

return [
    'unmanaged (1.65): which operating systems count as computers' => function (TestContext $ctx): void {
        foreach (['Windows 11 Pro', 'Windows', 'Windows 10 or Windows Server 2016', 'macOS', 'Ubuntu Linux', 'Debian Linux', 'Red Hat family Linux', 'FreeBSD'] as $os) {
            Assert::true(DeviceRules::isComputer($os), 'computer: ' . $os);
        }
        foreach (['Printer', 'NAS', 'Linux or Unix (Samba)', 'Linux or Unix', 'VMware ESXi', 'Proxmox VE', 'Firewall', 'Raspberry Pi OS', '', 'Hypervisor'] as $os) {
            Assert::true(!DeviceRules::isComputer($os), 'not a computer: ' . $os);
        }
    },
    'unmanaged (1.65): agent-found computers not in the RMM, after 3 days, only while the RMM sync is healthy' => function (TestContext $ctx): void {
        $ctx->db->exec("INSERT INTO clients (name, timezone, created_at, updated_at) VALUES ('Unmanaged Example', 'UTC', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        try {
            $ctx->db->exec("INSERT INTO source_links (client_id, source, org_id, org_name, linked_at, last_sync_at, last_sync_status) VALUES ({$cid}, 'ninjaone', 'org-unmanaged-1', 'Unmanaged Example Org', UTC_TIMESTAMP(), UTC_TIMESTAMP(), 'ok')");
            $dev = static function (string $source, string $name, string $os, int $firstDaysAgo, int $lastDaysAgo, ?int $mergedInto = null) use ($ctx, $cid): int {
                $ctx->db->prepare("INSERT INTO devices (client_id, source, source_id, name, os_name, ip_addresses, first_seen, last_seen, merged_into, merge_state)
                                   VALUES (:c, :s, :sid, :n, :o, :ip, UTC_TIMESTAMP() - INTERVAL :f DAY, UTC_TIMESTAMP() - INTERVAL :l DAY, :m, :ms)")
                    ->execute(['c' => $cid, 's' => $source, 'sid' => $source . '-' . $name, 'n' => $name, 'o' => $os, 'ip' => '10.20.0.' . random_int(2, 250),
                               'f' => $firstDaysAgo, 'l' => $lastDaysAgo, 'm' => $mergedInto, 'ms' => $mergedInto === null ? null : 'auto']);
                return (int) $ctx->db->lastInsertId();
            };
            $ninja = $dev('ninjaone', 'EX-PC-01', 'Windows 11 Pro', 30, 0);
            $dev('agent', 'EX-PC-01', 'Windows 11 Pro', 30, 0, $ninja);   // the same machine: managed
            $rogue = $dev('agent', 'EX-ROGUE-02', 'Windows 10 or Windows Server 2016', 5, 0); // unmanaged
            $dev('agent', 'EX-MAC-07', 'macOS', 4, 1);                     // unmanaged
            $dev('agent', 'EX-NEW-03', 'Windows', 1, 0);                   // too new to judge
            $dev('agent', 'EX-PRINTER-04', 'Printer', 9, 0);               // not a computer
            $dev('agent', 'EX-NAS-05', 'Linux or Unix (Samba)', 9, 0);     // not a computer (NAS)
            $dev('agent', 'EX-GONE-06', 'Windows', 20, 6);                 // left the network

            $names = static fn (): array => array_column(App::inventory()->unmanaged($cid), 'name');
            Assert::same(['EX-MAC-07', 'EX-ROGUE-02'], $names());
            Assert::same('NinjaOne', App::inventory()->unmanaged($cid)[0]['unmanaged'] ?? '', 'named after the RMM');

            // A Warning finding per unmanaged computer, with the RMM's name and the advice.
            App::findingsEngine()->refreshClient($cid);
            $f = $ctx->db->query("SELECT severity, title, detail, status, finding_type FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'dev:agent:%:unmanaged' ORDER BY target")->fetchAll();
            Assert::same(2, count($f), 'two findings');
            Assert::same(['warn', 'open', 'device'], [$f[1]['severity'], $f[1]['status'], $f[1]['finding_type']]);
            Assert::contains('Computer not managed by NinjaOne', $f[1]['title']);
            Assert::contains('Install the NinjaOne agent', $f[1]['detail']);

            // Devices page: badge and filter; the Overview count links there.
            $admin = $ctx->login('admin', 'Admin-Pass-0001!');
            $all = $admin->get('/clients/' . $cid . '/devices')->body;
            Assert::contains('Unmanaged computers (2)', $all);
            Assert::contains('>Unmanaged</span>', $all);
            $only = $admin->get('/clients/' . $cid . '/devices?show=unmanaged')->body;
            Assert::contains('EX-ROGUE-02', $only);
            Assert::true(!str_contains($only, 'EX-PRINTER-04') && !str_contains($only, 'EX-NEW-03'), 'only unmanaged computers listed');
            Assert::contains('Unmanaged', $admin->get('/clients/' . $cid . '/devices/' . $rogue)->body, 'the device page says so too');
            $ov = $admin->get('/clients/' . $cid)->body;
            Assert::contains('Unmanaged computers', $ov);
            Assert::contains('devices?show=unmanaged', $ov);

            // Technical report: the table.
            $id = App::reportService()->generate(App::clients()->find($cid), 'technical', gmdate('Y-m-d', time() - 30 * 86400), gmdate('Y-m-d'), null, 'Test');
            $html = (string) $ctx->db->query("SELECT html FROM reports WHERE id = {$id}")->fetchColumn();
            Assert::contains('Unmanaged computers', $html);
            Assert::contains('EX-ROGUE-02', $html);
            Assert::contains('NinjaOne does not manage', $html);

            // A failed (or partial, or old) RMM sync: nothing is reported as unmanaged, and the findings resolve.
            foreach (["last_sync_status = 'error'", "last_sync_status = 'partial'", "last_sync_status = 'ok', last_sync_at = UTC_TIMESTAMP() - INTERVAL 3 DAY"] as $set) {
                $ctx->db->exec("UPDATE source_links SET {$set} WHERE client_id = {$cid}");
                Assert::same([], $names(), 'no RMM data to compare: ' . $set);
            }
            App::findingsEngine()->refreshClient($cid);
            Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'dev:agent:%:unmanaged' AND status = 'open'")->fetchColumn(), 'resolved while the RMM data is not trustworthy');
            Assert::true(!str_contains($admin->get('/clients/' . $cid . '/devices')->body, '>Unmanaged</span>'), 'no badges either');
            // No RMM linked at all: no Overview count.
            $ctx->db->exec("DELETE FROM source_links WHERE client_id = {$cid}");
            Assert::true(!str_contains($admin->get('/clients/' . $cid)->body, 'Unmanaged computers'), 'no count without an RMM');
        } finally {
            $ctx->db->exec("DELETE FROM reports WHERE client_id = {$cid}");
            $ctx->db->exec("DELETE fe FROM finding_events fe JOIN findings f ON f.id = fe.finding_id WHERE f.client_id = {$cid}");
            $ctx->db->exec("DELETE FROM findings WHERE client_id = {$cid}");
            $ctx->db->exec("DELETE FROM source_links WHERE client_id = {$cid}");
            $ctx->db->exec("UPDATE devices SET merged_into = NULL WHERE client_id = {$cid}");
            $ctx->db->exec("DELETE FROM devices WHERE client_id = {$cid}");
            $ctx->db->exec("DELETE FROM clients WHERE id = {$cid}");
        }
    },
];
