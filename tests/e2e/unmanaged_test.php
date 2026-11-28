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
        // What the agent's network guess (OsGuess) produces for Windows identified over SMB.
        foreach (['Windows 11 23H2', 'Windows 10 22H2', 'Windows Server 2022', 'Windows 10/11 or Server', 'Windows 7 or Server 2008 R2', 'Windows XP'] as $os) {
            Assert::true(DeviceRules::isComputer($os), 'computer: ' . $os);
        }
        // A bare "Windows" (only file-sharing ports seen: NAS boxes and printers too), Linux/BSD guesses (NAS, Raspberry
        // Pi, phone systems, firewalls), Samba, hypervisors, printers: not judged.
        foreach (['Windows', 'Printer', 'NAS', 'Linux or Unix (Samba)', 'Linux or Unix', 'Debian Linux', 'Ubuntu Linux', 'Red Hat family Linux', 'FreeBSD', 'VMware ESXi', 'Proxmox VE', 'Firewall', 'Raspberry Pi OS', '', 'Hypervisor'] as $os) {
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
            $dev('agent', 'EX-PC-01', 'Windows 11 23H2', 30, 0, $ninja);   // the same machine: managed
            $rogue = $dev('agent', 'EX-ROGUE-02', 'Windows 10 22H2', 5, 0); // unmanaged
            $dev('agent', 'EX-SRV-07', 'Windows Server 2022', 4, 1);       // unmanaged
            $dev('agent', 'EX-NEW-03', 'Windows 11 23H2', 1, 0);           // too new to judge
            $dev('agent', 'EX-PRINTER-04', 'Printer', 9, 0);               // not a computer
            $dev('agent', 'EX-NAS-05', 'Linux or Unix (Samba)', 9, 0);     // not a computer (NAS)
            $dev('agent', 'EX-SMB-08', 'Windows', 9, 0);                   // bare guess from SMB ports: not judged
            $dev('agent', 'EX-GONE-06', 'Windows 10 22H2', 20, 6);         // left the network

            $names = static fn (): array => array_column(App::inventory()->unmanaged($cid), 'name');
            Assert::same(['EX-ROGUE-02', 'EX-SRV-07'], $names());
            Assert::same('NinjaOne', App::inventory()->unmanaged($cid)[0]['unmanaged'] ?? '', 'named after the RMM');

            // A Warning finding per unmanaged computer, with the RMM's name and the advice.
            App::findingsEngine()->refreshClient($cid);
            $f = $ctx->db->query("SELECT severity, title, detail, status, finding_type, evidence FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'dev:agent:%:unmanaged' ORDER BY target")->fetchAll();
            Assert::same(2, count($f), 'two findings');
            Assert::same(['warn', 'open', 'device'], [$f[0]['severity'], $f[0]['status'], $f[0]['finding_type']]);
            Assert::contains('Computer not managed by NinjaOne', $f[0]['title']);
            Assert::contains('Install the NinjaOne agent', $f[0]['detail']);
            Assert::same('unmanaged|NinjaOne', $f[0]['evidence'], 'no address in the evidence');
            // A decision survives a new address (DHCP): marked false positive, the PC gets another IP, still decided.
            $ctx->db->exec("UPDATE findings SET status = 'false_positive' WHERE client_id = {$cid} AND target = 'EX-ROGUE-02' AND finding_key LIKE '%:unmanaged'");
            $ctx->db->exec("UPDATE devices SET ip_addresses = '10.20.9.99' WHERE id = {$rogue}");
            App::findingsEngine()->refreshClient($cid);
            Assert::same('false_positive', (string) $ctx->db->query("SELECT status FROM findings WHERE client_id = {$cid} AND target = 'EX-ROGUE-02' AND finding_key LIKE '%:unmanaged'")->fetchColumn(), 'kept after an address change');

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

            // A failed (or partial, or old) RMM sync: nothing new is judged, and existing findings are held (not closed
            // as fixed, then reopened with alerts when the sync recovers).
            foreach (["last_sync_status = 'error'", "last_sync_status = 'partial'", "last_sync_status = 'ok', last_sync_at = UTC_TIMESTAMP() - INTERVAL 3 DAY"] as $set) {
                $ctx->db->exec("UPDATE source_links SET {$set} WHERE client_id = {$cid}");
                Assert::same([], $names(), 'no RMM data to compare: ' . $set);
                App::findingsEngine()->refreshClient($cid);
                Assert::same(2, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'dev:agent:%:unmanaged' AND status <> 'resolved'")->fetchColumn(), 'held while the RMM data is not current: ' . $set);
            }
            Assert::contains('RMM data not current', $admin->get('/clients/' . $cid)->body, 'the Overview says so instead of a 0');
            // Unlinked from the RMM: they close.
            $ctx->db->exec("DELETE FROM source_links WHERE client_id = {$cid}");
            App::findingsEngine()->refreshClient($cid);
            Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM findings WHERE client_id = {$cid} AND finding_key LIKE 'dev:agent:%:unmanaged' AND status <> 'resolved'")->fetchColumn(), 'closed once there is no RMM');
            Assert::true(!str_contains($admin->get('/clients/' . $cid . '/devices')->body, '>Unmanaged</span>'), 'no badges either');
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
    'rmm exempt (1.66): computers marked not in the RMM by design are not reported, with a note; undo checks again' => function (TestContext $ctx): void {
        $ctx->db->exec("INSERT INTO clients (name, timezone, created_at, updated_at) VALUES ('Exempt Example', 'UTC', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $cid = (int) $ctx->db->lastInsertId();
        $ctx->db->exec("INSERT INTO clients (name, timezone, created_at, updated_at) VALUES ('Exempt Other Example', 'UTC', UTC_TIMESTAMP(), UTC_TIMESTAMP())");
        $other = (int) $ctx->db->lastInsertId();
        try {
            $ctx->db->exec("INSERT INTO source_links (client_id, source, org_id, org_name, linked_at, last_sync_at, last_sync_status) VALUES ({$cid}, 'ninjaone', 'org-exempt-1', 'Exempt Example Org', UTC_TIMESTAMP(), UTC_TIMESTAMP(), 'ok')");
            $add = static function (int $client, string $name) use ($ctx): int {
                $ctx->db->prepare("INSERT INTO devices (client_id, source, source_id, name, os_name, ip_addresses, first_seen, last_seen)
                                   VALUES (:c, 'agent', :sid, :n, 'Windows 10 22H2', '10.30.0.5', UTC_TIMESTAMP() - INTERVAL 6 DAY, UTC_TIMESTAMP())")
                    ->execute(['c' => $client, 'sid' => 'agent-' . $name, 'n' => $name]);
                return (int) $ctx->db->lastInsertId();
            };
            $lab = $add($cid, 'EX-LAB-01');
            $kiosk = $add($cid, 'EX-KIOSK-02');
            $foreign = $add($other, 'EX-OTHER-03');
            App::findingsEngine()->refreshClient($cid);
            $status = static fn (int $dev): string => (string) $ctx->db->query("SELECT CONCAT(status, '/', resolved_reason) FROM findings WHERE device_id = {$dev} AND finding_key LIKE '%:unmanaged'")->fetchColumn();
            Assert::same('open/', $status($lab));

            // A viewer can't; the note is required; another client's device never changes.
            if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'exemptviewer'")->fetchColumn() === 0) {
                $ctx->createUser('exemptviewer', 'viewer', 'Exemptviewer-Pass-01!');
                $ctx->createUser('exempttech', 'technician', 'Exempttech-Pass-001!');
            }
            $viewer = $ctx->login('exemptviewer', 'Exemptviewer-Pass-01!');
            Assert::status(403, $viewer->post('/clients/' . $cid . '/devices/rmm-exempt', ['_csrf' => $viewer->get('/')->csrf(), 'device_ids' => [(string) $lab], 'note' => 'Lab machine']));
            $tech = $ctx->login('exempttech', 'Exempttech-Pass-001!');
            Assert::contains('Mark as not in RMM by design', $tech->get('/clients/' . $cid . '/devices/' . $lab)->body);
            $tech->post('/clients/' . $cid . '/devices/rmm-exempt', ['_csrf' => $tech->get('/')->csrf(), 'device_ids' => [(string) $lab], 'note' => 'x']);
            Assert::same('open/', $status($lab), 'a note is required');
            $tech->post('/clients/' . $cid . '/devices/rmm-exempt', ['_csrf' => $tech->get('/')->csrf(), 'device_ids' => [(string) $foreign], 'note' => 'Not mine to mark']);
            Assert::same(null, $ctx->db->query("SELECT rmm_exempt_at FROM devices WHERE id = {$foreign}")->fetchColumn(), 'another client\'s device is untouched');

            // Marked (bulk, from the Devices page): no longer unmanaged; the finding closes as exempt, not as fixed.
            $res = $tech->post('/clients/' . $cid . '/devices/rmm-exempt', ['_csrf' => $tech->get('/clients/' . $cid . '/devices?show=unmanaged')->csrf(),
                'device_ids' => [(string) $lab, (string) $kiosk], 'note' => 'Lab and kiosk machines <b>offline</b>', 'back' => '/clients/' . $cid . '/devices?show=unmanaged']);
            Assert::redirect('/clients/' . $cid . '/devices?show=unmanaged', $res);
            Assert::same([], array_column(App::inventory()->unmanaged($cid), 'name'));
            Assert::same('resolved/exempt', $status($lab));
            Assert::contains('marked as not in the RMM by design', (string) $ctx->db->query("SELECT e.note FROM finding_events e JOIN findings f ON f.id = e.finding_id WHERE f.device_id = {$lab} ORDER BY e.id DESC LIMIT 1")->fetchColumn());
            Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'device.rmm_exempt' AND username = 'exempttech'")->fetchColumn() >= 1, 'audited');
            $page = $tech->get('/clients/' . $cid . '/devices/' . $lab)->body;
            Assert::contains('Not in RMM by design', $page);
            Assert::contains('Lab and kiosk machines &lt;b&gt;offline&lt;/b&gt;', $page, 'the note, escaped');
            Assert::contains('Not in RMM by design (2)', $tech->get('/clients/' . $cid . '/devices')->body);
            $ex = $tech->get('/clients/' . $cid . '/devices?show=exempt')->body;
            Assert::true(str_contains($ex, 'EX-LAB-01') && str_contains($ex, 'EX-KIOSK-02'), 'listed under Not in RMM by design');
            // Not a fix in reports.
            $id = App::reportService()->generate(App::clients()->find($cid), 'technical', gmdate('Y-m-d', time() - 30 * 86400), gmdate('Y-m-d'), null, 'Test');
            $snap = json_decode((string) $ctx->db->query("SELECT snapshot FROM reports WHERE id = {$id}")->fetchColumn(), true);
            Assert::same([], $snap['fixed'], 'exempt computers are not shown as fixed');

            // Undo: checked again, reported again.
            $tech->post('/clients/' . $cid . '/devices/rmm-exempt/undo', ['_csrf' => $tech->get('/')->csrf(), 'device_ids' => [(string) $lab]]);
            Assert::same(['EX-LAB-01'], array_column(App::inventory()->unmanaged($cid), 'name'));
            Assert::true(str_starts_with($status($lab), 'open/'), 'reopened');
            Assert::same('0', (string) $ctx->db->query("SELECT reappeared FROM findings WHERE device_id = {$lab} AND finding_key LIKE '%:unmanaged'")->fetchColumn(), 'undoing a mark is not "reappeared after a fix"');
            // ITFlow treats the exempt closure as not a fix (honest note, ticket left for a technician).
            $nf = new ReflectionMethod(\Sentinel\Itflow\ItflowTickets::class, 'notFixed');
            Assert::true($nf->invoke(null, ['f_status' => 'resolved', 'f_reason' => 'exempt']), 'ITFlow: exempt is not a fix');
            Assert::true((int) $ctx->db->query("SELECT COUNT(*) FROM audit_log WHERE action = 'device.rmm_exempt_cleared'")->fetchColumn() >= 1, 'undo audited');
            // A tampered "back" never leaves this client's pages.
            Assert::redirect('/clients/' . $cid . '/devices', $tech->post('/clients/' . $cid . '/devices/rmm-exempt/undo', ['_csrf' => $tech->get('/')->csrf(), 'device_ids' => [(string) $kiosk], 'back' => 'https://evil.example/']));
            Assert::redirect('/clients/' . $cid . '/devices', $tech->post('/clients/' . $cid . '/devices/rmm-exempt/undo', ['_csrf' => $tech->get('/')->csrf(), 'device_ids' => [(string) $kiosk], 'back' => '/clients/' . $cid . "/devices\n"]), 'a trailing newline is refused too');
        } finally {
            foreach ([$cid, $other] as $c) {
                $ctx->db->exec("DELETE FROM reports WHERE client_id = {$c}");
                $ctx->db->exec("DELETE fe FROM finding_events fe JOIN findings f ON f.id = fe.finding_id WHERE f.client_id = {$c}");
                $ctx->db->exec("DELETE FROM findings WHERE client_id = {$c}");
                $ctx->db->exec("DELETE FROM source_links WHERE client_id = {$c}");
                $ctx->db->exec("DELETE FROM devices WHERE client_id = {$c}");
                $ctx->db->exec("DELETE FROM clients WHERE id = {$c}");
            }
        }
    },
];
