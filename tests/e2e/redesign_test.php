<?php

declare(strict_types=1);

/**
 * End-to-end tests for 1.86.0 "A cleaner, faster interface": the client header with tabs and the client switch, the finding
 * side panel (access, roles, masking, the fragment marker, coming back to the list) and the Findings views and filters.
 * Findings are inserted directly; nothing is scanned and no outside service is contacted. Made-up names, *.example only.
 */

use Sentinel\Core\App;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

/** Two clients with one open finding each, and a technician who may see only the first; [client A, client B, finding A, finding B]. */
$setup = static function (TestContext $ctx): array {
    $out = [];
    foreach (['Panel Alpha Example', 'Panel <b>Beta</b> Example'] as $i => $name) {
        $cid = (int) $ctx->db->query('SELECT id FROM clients WHERE name = ' . $ctx->db->quote($name))->fetchColumn();
        if ($cid === 0) {
            $ctx->db->prepare("INSERT INTO clients (name, timezone, scan_window_start, scan_window_end, created_at, updated_at) VALUES (:n, 'UTC', '00:00:00', '23:59:00', UTC_TIMESTAMP(), UTC_TIMESTAMP())")->execute(['n' => $name]);
            $cid = (int) $ctx->db->lastInsertId();
            $ctx->db->prepare("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, target, detail, status, first_seen, last_seen)
                               VALUES (:c, :k, 'port', 'fail', :t, :g, 'Made-up detail <i>x</i>', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP())")
                ->execute(['c' => $cid, 'k' => 'port:203.0.113.' . (60 + $i) . ':23', 't' => 'Panel problem ' . $i . ' <script>x</script>', 'g' => '203.0.113.' . (60 + $i) . ':23']);
        }
        $out['c' . $i] = $cid;
        $out['f' . $i] = (int) $ctx->db->query("SELECT id FROM findings WHERE client_id = {$cid} ORDER BY id LIMIT 1")->fetchColumn();
    }
    if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = 'panltech'")->fetchColumn() === 0) {
        App::users()->setClients($ctx->createUser('panltech', 'technician', 'Panltech-Pass-0001!'), [$out['c0']]);
        $ctx->createUser('panlview', 'viewer', 'Panlview-Pass-0001!');
    }
    return [$out['c0'], $out['c1'], $out['f0'], $out['f1']];
};
$tech = static fn (TestContext $ctx) => $ctx->login('panltech', 'Panltech-Pass-0001!');

return [
    'redesign (1.86): the side panel is a marked fragment, escaped, for signed-in users who may see the client' => function (TestContext $ctx) use ($setup, $tech): void {
        [$a, , $fa, $fb] = $setup($ctx);
        $out = $ctx->client()->get("/findings/{$fa}/panel");
        Assert::redirect('/login', $out);
        Assert::true($out->header('X-Sentinel-Fragment') === null, 'signed out: no fragment');
        $u = $tech($ctx);
        $res = $u->get("/findings/{$fa}/panel");
        Assert::status(200, $res);
        Assert::same('1', (string) $res->header('X-Sentinel-Fragment'));
        Assert::notContains('<html', $res->body, 'only the finding, no page around it');
        Assert::contains('Panel problem 0 &lt;script&gt;', $res->body);
        Assert::notContains('<script', $res->body);
        Assert::notContains('style="', $res->body, 'no inline styles (CSP)');
        Assert::contains('data-panel-return', $res->body);
        Assert::contains('action="/findings/' . $fa . '/triage"', $res->body);
        Assert::status(404, $u->get("/findings/{$fb}/panel"), 'another client\'s finding does not exist for them');
        Assert::status(404, $u->get('/findings/999999999/panel'));
        $v = $ctx->login('panlview', 'Panlview-Pass-0001!')->get("/findings/{$fa}/panel");
        Assert::status(200, $v);
        Assert::notContains('/triage"', $v->body, 'viewers read, they do not decide');
        Assert::notContains('/assign"', $v->body);
    },
    'redesign (1.86): a breached address stays masked in the panel for users who may not see it' => function (TestContext $ctx) use ($setup, $tech): void {
        [$a] = $setup($ctx);
        $ctx->db->prepare("INSERT INTO findings (client_id, finding_key, finding_type, severity, title, target, detail, status, first_seen, last_seen)
                           VALUES (:c, 'breach:panel', 'breach', 'warn', 'Breached account', 'panel.example', 'jordan.sample@panel.example: in a made-up breach', 'open', UTC_TIMESTAMP(), UTC_TIMESTAMP())")->execute(['c' => $a]);
        $id = (int) $ctx->db->lastInsertId();
        Assert::contains('jordan.sample@panel.example', $ctx->login('admin', 'Admin-Pass-0001!')->get("/findings/{$id}/panel")->body);
        $body = $ctx->login('panlview', 'Panlview-Pass-0001!')->get("/findings/{$id}/panel")->body;
        Assert::contains('Breached account', $body);
        Assert::notContains('jordan.sample@', $body);
        $ctx->db->exec("DELETE FROM findings WHERE id = {$id}");
    },
    'redesign (1.86): actions from the panel come back to the list; other addresses are never followed' => function (TestContext $ctx) use ($setup, $tech): void {
        [$a, , $fa] = $setup($ctx);
        $u = $tech($ctx);
        $csrf = $u->get('/findings')->csrf();
        $me = (int) $ctx->db->query("SELECT id FROM users WHERE username = 'panltech'")->fetchColumn();
        // Each call really changes the owner (them, then nobody), so the redirect after a saved change is what is checked.
        $to = '';
        $assign = static function (string $return) use ($ctx, $u, $csrf, $fa, $me, &$to) {
            $to = $to === '' ? (string) $me : '';
            $res = $u->post("/findings/{$fa}/assign", ['_csrf' => $csrf, 'assignee' => $to, 'return' => $return]);
            Assert::same($to, (string) $ctx->db->query("SELECT assigned_to FROM findings WHERE id = {$fa}")->fetchColumn(), 'owner saved');
            return $res;
        };
        foreach (['/findings?severity=fail&q=a+b%20c&page=2', '/', '/findings', '/clients/' . $a, '/clients/' . $a . '/findings', '/clients/' . $a . '/devices/12'] as $ok) {
            Assert::redirect($ok . '#finding-' . $fa, $assign($ok));
        }
        foreach (['//evil.example', 'https://evil.example/', '/\\evil.example', "/findings\r\nX-Bad: 1", '/findings?x=//evil.example"', '/admin/system', '/logout', 'javascript:alert(1)', '/findings/../admin', ''] as $bad) {
            Assert::redirect('/findings/' . $fa, $assign($bad));
        }
        $res = $u->post("/findings/{$fa}/triage", ['_csrf' => $csrf, 'status' => 'accepted', 'note' => 'Known and accepted for the test.', 'return' => '/findings?status=open']);
        Assert::redirect('/findings?status=open#finding-' . $fa, $res);
        Assert::same('accepted', $ctx->db->query("SELECT status FROM findings WHERE id = {$fa}")->fetchColumn());
        // A decision without a note: the page shows the error and still leads back to the list once corrected.
        $err = $u->post("/findings/{$fa}/triage", ['_csrf' => $csrf, 'status' => 'open', 'note' => '', 'return' => '/findings?status=open&q=a']);
        Assert::status(422, $err);
        Assert::contains('name="return" value="/findings?status=open&amp;q=a"', $err->body);
        Assert::notContains('evil.example', $u->post("/findings/{$fa}/triage", ['_csrf' => $csrf, 'status' => 'open', 'note' => '', 'return' => '//evil.example'])->body);
        Assert::status(400, $u->post("/findings/{$fa}/triage", ['status' => 'open', 'note' => 'x', 'return' => '/findings']), 'CSRF still checked');
        $ctx->db->exec("UPDATE findings SET status = 'open' WHERE id = {$fa}");
    },
    'redesign (1.86): the client header: tabs, the switch lists only the user\'s clients, actions by role' => function (TestContext $ctx) use ($setup, $tech): void {
        [$a, $b] = $setup($ctx);
        $page = $ctx->login('admin', 'Admin-Pass-0001!')->get("/clients/{$a}/vulnerabilities")->body;
        Assert::contains('href="/clients" class="nav-link active"', $page, 'the main menu stays, on Clients');
        Assert::contains('href="/clients/' . $b . '/vulnerabilities">Panel &lt;b&gt;Beta&lt;/b&gt; Example</a>', $page, 'the switch keeps the section and escapes names');
        Assert::notContains('<b>Beta</b>', $page);
        Assert::true(preg_match('#href="/clients/' . $a . '/vulnerabilities" class="nav-link active" aria-current="page"#', $page) === 1, 'its tab is marked');
        Assert::contains('/clients/' . $a . '/authorisations/new', $page, 'no authorization yet: that is the next step');
        Assert::notContains('action="/clients/' . $a . '/scan"', $page, 'and no Scan now without one');
        $mine = $tech($ctx)->get("/clients/{$a}")->body;
        Assert::notContains('Beta', $mine, 'clients the user may not see are not in the switch');
        Assert::notContains('/clients/' . $a . '/edit', $mine, 'Edit client only with the permission');
        $v = $ctx->login('panlview', 'Panlview-Pass-0001!')->get("/clients/{$a}/findings")->body;
        Assert::notContains('Create report', $v);
        Assert::notContains('Record authorization', $v);
    },
    'redesign (1.86): findings views, filter chips and links that open the panel' => function (TestContext $ctx) use ($setup): void {
        [$a, , $fa] = $setup($ctx);
        $u = $ctx->login('admin', 'Admin-Pass-0001!');
        $all = $u->get('/findings')->body;
        foreach (['All open', 'Fix first', 'Assigned to me', 'Unassigned', 'Overdue', 'Accepted risks', 'False positives'] as $view) {
            Assert::contains($view, $all);
        }
        Assert::notContains('class="filter-chip"', $all, 'no filter in use, no chips');
        $f = $u->get('/findings?client=' . $a . '&q=Panel&status=open')->body;
        Assert::contains('data-peek="' . $fa . '"', $f);
        Assert::same(2, substr_count($f, 'class="filter-chip"'), 'client and text');
        Assert::contains('data-peek="' . $fa . '"', $u->get("/clients/{$a}/findings")->body);
    },
    'redesign (1.86): System opens in tabs whose addresses match the pages the forms return to' => function (TestContext $ctx): void {
        $body = $ctx->login('admin', 'Admin-Pass-0001!')->get('/admin/system')->body;
        foreach (['health', 'updates', 'agents', 'backups', 'retention'] as $id) {
            Assert::contains('data-bs-target="#' . $id . '"', $body);
            Assert::same(1, substr_count($body, ' id="' . $id . '"'), $id . ' once');
        }
        Assert::contains('id="demo"', $body);
        Assert::same(substr_count($body, '<div'), substr_count($body, '</div>'), 'balanced');
    },
];
