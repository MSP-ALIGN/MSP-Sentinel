<?php

declare(strict_types=1);

/**
 * End-to-end tests for check templates (1.76): the safety rules every template must pass (GET/HEAD only, no unsafe
 * tags, no callbacks or credentials, no path traversal), the vetted pack that ships with each release, and the
 * engagement test both ways: from Sentinel against an internet address and through the site agent inside, against a
 * made-up intranet with an exposed .git/config, .env and server status (tests/fixtures/sites/tpl-exposed.json, served
 * by the TLS/plain mock server). Agent results are trusted only for the template id, target and evidence.
 *
 * Never scans real hosts: every connection goes through the suite's redirects to local mocks.
 */

use Sentinel\Checks\Dsl;
use Sentinel\Checks\Engine;
use Sentinel\Checks\Template;
use Sentinel\Checks\TemplatePack;
use Sentinel\Checks\UnsupportedTemplate;
use Sentinel\Checks\Versions;
use Sentinel\Core\App;
use Sentinel\Engagements\EngagementFindings;
use Sentinel\Tests\Assert;
use Sentinel\Tests\TestContext;

/** The engagement client, its site and a signed PDF (the same client the engagement tests use). */
$setup = static function (TestContext $ctx): array {
    $cid = (int) $ctx->db->query("SELECT id FROM clients WHERE name = 'Engagement Example'")->fetchColumn();
    if ($cid === 0) {
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $res = $admin->submit('/clients/new', '/clients', ['name' => 'Engagement Example', 'itflow_client_id' => '', 'timezone' => 'UTC',
            'scan_window_start' => '00:00', 'scan_window_end' => '23:59', 'notes' => '', 'ports_extra' => '', 'ports_excluded' => '']);
        $cid = (int) basename((string) $res->location());
        $admin->submit('/clients/' . $cid . '/authorisations/new', '/clients/' . $cid . '/authorisations', [
            'approved_by_name' => 'Robin Example', 'approved_by_role' => 'Owner', 'approved_on' => gmdate('Y-m-d'),
            'valid_from' => gmdate('Y-m-d', time() - 86400), 'valid_until' => gmdate('Y-m-d', time() + 86400 * 200),
            'document_ref' => '', 'notes' => '', 'scope' => "203.0.113.0/28\nportal.engagement.example\n", 'confirm' => '1']);
        $site = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn();
        $admin->submit('/clients/' . $cid . '/sites/' . $site . '/internal-authorisations/new', '/clients/' . $cid . '/sites/' . $site . '/internal-authorisations', [
            'approved_by_name' => 'Sam Example', 'approved_by_role' => 'IT Manager', 'approved_on' => gmdate('Y-m-d'), 'valid_from' => gmdate('Y-m-d', time() - 86400),
            'valid_until' => gmdate('Y-m-d', time() + 86400 * 300), 'document_ref' => 'TICKET-9001', 'notes' => '', 'ranges' => '10.97.0.0/24', 'confirm' => '1']);
    }
    foreach (['engtech' => 'technician', 'engadmin2' => 'admin'] as $u => $role) {
        if ((int) $ctx->db->query("SELECT COUNT(*) FROM users WHERE username = '{$u}'")->fetchColumn() === 0) {
            $ctx->createUser($u, $role, ucfirst($u) . '-Pass-0001!');
        }
    }
    $site = (int) $ctx->db->query("SELECT id FROM sites WHERE client_id = {$cid} AND is_default = 1")->fetchColumn();
    $pdf = dirname($ctx->configPath) . '/signed-authorisation.pdf';
    file_put_contents($pdf, "%PDF-1.4\n% made-up signed authorization for the test suite\n%%EOF\n");
    return [$cid, $site, $pdf];
};
/** Create and approve an engagement with the check templates test; returns its id. */
$engagement = static function (TestContext $ctx, int $cid, int $site, string $pdf, string $name, string $external, string $internal): int {
    $tech = $ctx->login('engtech', 'Engtech-Pass-0001!');
    $admin2 = $ctx->login('engadmin2', 'Engadmin2-Pass-0001!');
    $res = $tech->upload('/clients/' . $cid . '/engagements/new', '/clients/' . $cid . '/engagements', [
        'name' => $name, 'signer_name' => 'Robin Example', 'signer_role' => 'Owner', 'signed_on' => gmdate('Y-m-d'),
        'window_start' => gmdate('Y-m-d\TH:i', time() - 3600), 'window_end' => gmdate('Y-m-d\TH:i', time() + 86400), 'intensity' => 'normal',
        'tests[0]' => 'tcp_full', 'tests[1]' => 'templates', 'external' => $external, 'internal_' . $site => $internal, 'exclusions' => '', 'notes' => '', 'confirm' => '1',
    ], 'document', $pdf, 'application/pdf');
    Assert::status(303, $res, 'engagement created: ' . mb_substr($res->body, 0, 400));
    $id = (int) $ctx->db->query("SELECT MAX(id) FROM engagements WHERE client_id = {$cid}")->fetchColumn();
    $admin2->post('/engagements/' . $id . '/approve', ['_csrf' => $admin2->get('/engagements/' . $id)->csrf(), 'password' => 'Engadmin2-Pass-0001!']);
    Assert::true(App::engagements()->isActive($id), 'approved');
    return $id;
};
/** The pen-test findings of an engagement by key ("tpl:<id>" for templates). */
$findings = static function (int $id): array {
    $out = [];
    foreach (EngagementFindings::analyse(App::engagements()->results($id)) as $f) {
        $out[$f['key']] = $f;
    }
    return $out;
};
/** A minimal valid template, with changes. */
$tpl = static fn (array $over = [], array $req = []): array => $over + [
    'id' => 'example-check', 'info' => ['name' => 'Example check', 'severity' => 'medium', 'tags' => 'exposure'],
    'http' => [$req + ['method' => 'GET', 'path' => ['{{BaseURL}}/status'], 'matchers' => [['type' => 'word', 'words' => ['ok']]]]],
];

return [
    'checks: templates must be read-only and safe; anything else is refused' => function (TestContext $ctx) use ($tpl): void {
        $refused = static function (array $t, string $why): void {
            try {
                Template::compile($t);
            } catch (UnsupportedTemplate) {
                return;
            }
            throw new \Sentinel\Tests\AssertionFailed('should be refused: ' . $why);
        };
        $ok = Template::compile($tpl());
        Assert::same('http', $ok['kind']);
        Assert::same('medium', $ok['severity']);
        $refused($tpl([], ['method' => 'POST']), 'POST');
        $refused($tpl([], ['method' => 'PUT']), 'PUT');
        $refused($tpl([], ['body' => 'a=1']), 'a request body');
        $refused($tpl(['info' => ['name' => 'x', 'severity' => 'high', 'tags' => 'cve,rce']]), 'an intrusive tag');
        $refused($tpl(['info' => ['name' => 'x', 'severity' => 'high', 'tags' => 'sqli']]), 'injection');
        $refused($tpl([], ['path' => ['{{BaseURL}}/?u={{interactsh-url}}']]), 'an out-of-band callback');
        $refused($tpl([], ['path' => ['{{BaseURL}}/login?u={{username}}&p={{password}}']]), 'credentials');
        $refused($tpl(['headless' => [['steps' => []]]]), 'a browser');
        $refused($tpl(['code' => [['engine' => ['sh']]]]), 'code');
        $refused($tpl([], ['raw' => ["POST / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"]]), 'raw requests');
        $refused($tpl([], ['path' => ['{{BaseURL}}{{p}}'], 'payloads' => ['p' => ['/../../etc/passwd']]]), 'path traversal');
        $refused($tpl([], ['path' => ['{{BaseURL}}{{p}}'], 'payloads' => ['p' => ['/%2e%2e/etc/passwd']]]), 'encoded traversal');
        $refused($tpl([], ['path' => ['{{BaseURL}}{{p}}'], 'payloads' => ['p' => 'wordlists/big.txt']]), 'a word list file');
        $refused($tpl([], ['path' => ['{{BaseURL}}{{p}}'], 'payloads' => ['p' => array_map(static fn (int $i): string => '/f' . $i, range(1, 26))]]), 'more than 25 paths');
        $refused($tpl([], ['path' => ['{{BaseURL}}{{p}}'], 'attack' => 'clusterbomb', 'payloads' => ['p' => ['/a', '/b']]]), 'clusterbomb');
        $refused($tpl([], ['path' => ['http://198.51.100.9/']]), 'a fixed other host');
        // 1.76 review: file reads, logins and access-control bypasses, however they are written or tagged.
        $refused($tpl([], ['path' => ['{{BaseURL}}/view?file=../../etc/passwd']]), 'traversal in a plain path');
        $refused($tpl([], ['path' => ['{{BaseURL}}/static/%252e%252e/web.config']]), 'double-encoded traversal');
        $refused($tpl([], ['path' => ['{{BaseURL}}/%u002e%u002e/win.ini']]), 'unicode-encoded traversal');
        $refused($tpl([], ['path' => ['{{BaseURL}}/files/..%5cwin.ini']]), 'backslash traversal');
        $refused($tpl([], ['path' => ['{{BaseURL}}/login?username=admin&password=admin']]), 'a literal login');
        $refused($tpl([], ['path' => ['{{BaseURL}}/api?token=abc']]), 'a literal token');
        $refused($tpl([], ['headers' => ['Cookie' => 'session=1']]), 'a session cookie');
        $refused($tpl([], ['headers' => ['Authorization' => 'Bearer x']]), 'an authorization header');
        $refused($tpl([], ['headers' => ['X-Forwarded-For' => '127.0.0.1']]), 'a spoofed client address');
        $refused($tpl([], ['headers' => ['X-Original-URL' => '/admin']]), 'a rewrite header');
        $refused($tpl([], ['headers' => ['Transfer-Encoding' => 'chunked']]), 'framing headers');
        $refused($tpl([], ['path' => ['{{BaseURL}}/?t=eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.x']]), 'a literal signed token');
        $refused($tpl(['info' => ['name' => 'x', 'severity' => 'high', 'tags' => 'cve,path-traversal']]), 'a traversal tag');
        $refused($tpl(['info' => ['name' => 'x', 'severity' => 'high', 'tags' => 'cve,authbypass']]), 'an auth bypass tag');
        $refused($tpl(['info' => ['name' => 'x', 'severity' => 'high', 'tags' => 'cve,php-injection']]), 'any injection tag');
        $refused($tpl(['id' => 'example-backdoor', 'info' => ['name' => 'x', 'severity' => 'high', 'tags' => 'cve']]), 'a backdoor by id');
        $refused($tpl(['info' => ['name' => 'Example CMS - Arbitrary File Read', 'severity' => 'high', 'tags' => 'cve']]), 'a file read by name');
        $refused($tpl(['info' => ['name' => 'Example Router - Authentication Bypass', 'severity' => 'high', 'tags' => 'cve']]), 'an auth bypass by name');
        $refused($tpl([], ['matchers' => [['type' => 'word', 'words' => ['ok'], 'internal' => true]]]), 'an internal gate');
        $refused($tpl([], ['matchers' => [['type' => 'dsl', 'dsl' => ['contains(body_2, "ok")']]]]), 'a multi-request variable');
        $refused($tpl([], ['matchers' => [['type' => 'word', 'part' => 'body_1', 'words' => ['ok']]]]), 'a multi-request part');
        $refused($tpl([], ['extractors' => [['type' => 'regex', 'name' => 'baseurl', 'regex' => ['(.*)']]]]), 'an extractor overwriting a placeholder');
        // A short literal path list is allowed: each path becomes one GET.
        $list = Template::compile($tpl([], ['path' => ['{{BaseURL}}{{p}}'], 'payloads' => ['p' => ['/.env', '/api/.env']]]));
        Assert::true(count($list['requests']) >= 1, 'path list compiled');
        // Expressions: only whitelisted functions; versions compared safely.
        try {
            Dsl::compile('system("id")');
            throw new \Sentinel\Tests\AssertionFailed('unknown functions must be refused');
        } catch (UnsupportedTemplate) {
        }
        Assert::true(Dsl::truthy(Dsl::evaluate(Dsl::compile('contains(tolower(body), "index of") && status_code == 200'), ['body' => 'Index Of /', 'status_code' => 200])), 'dsl');
        Assert::true(Versions::satisfies('2.4.49', ['>= 2.4.0, < 2.4.51']), 'in range');
        Assert::true(!Versions::satisfies('2.4.58', ['<= 2.4.50']), 'outside');
        Assert::true(!Versions::satisfies('', ['<= 9']), 'an unknown version never matches');
        // Evaluation: errors never match (also negative matchers), extracted secrets never become evidence.
        $req = static fn (array $over): array => Template::compile($tpl([], $over))['requests'][0];
        $vars = (new \Sentinel\Checks\Response(200, ['Body: forged', 'Server: Apache/2.4.29'], str_repeat('a', 50000) . 'b'))->vars();
        $carry = [];
        Assert::same(null, Engine::evaluateRequest($req(['matchers' => [['type' => 'regex', 'regex' => ['(a+)+$'], 'negative' => true]]]), $vars, $carry), 'a regex limit is no match, even negated');
        Assert::same(null, Engine::evaluateRequest($req(['matchers' => [['type' => 'dsl', 'dsl' => ['!contains(x_missing_header, "y")']]]]), $vars, $carry), 'a missing variable is no match');
        Assert::true(str_starts_with((string) $vars['body'], 'aaa') && $vars['status_code'] === 200, 'a header named Body or Status-Code changes nothing');
        $env = (new \Sentinel\Checks\Response(200, [], "APP_KEY=base64:secretsecret\nAPP_VERSION=5.8.38\n"))->vars();
        $ev = (string) Engine::evaluateRequest($req(['matchers' => [['type' => 'word', 'words' => ['APP_KEY=']]],
            'extractors' => [['type' => 'regex', 'group' => 1, 'regex' => ['APP_KEY=(\S+)']], ['type' => 'regex', 'group' => 1, 'regex' => ['APP_VERSION=(\S+)']]]]), $env, $carry);
        Assert::contains('5.8.38', $ev, 'a version is evidence');
        Assert::notContains('secretsecret', $ev, 'a secret is not');
        // The run: a stop inside the last template, a host that never answers, values with line breaks never sent.
        $sent = [];
        $http = static function (string $m, string $u, array $h, int $r) use (&$sent): ?\Sentinel\Checks\Response {
            $sent[] = $u . ' ' . json_encode($h);
            return new \Sentinel\Checks\Response(200, [], "token=a\r\nX-Evil: 1\nok");
        };
        $none = static fn (): ?string => null;
        $one = [Template::compile($tpl())];
        $calls = 0;
        $run = (new Engine($one, \Closure::fromCallable($http), \Closure::fromCallable($none), 'test'))->run('10.97.0.200', [['port' => 80, 'service' => 'http']], static function () use (&$calls): bool {
            return ++$calls > 1;
        });
        Assert::true($run['stopped'] && !$run['complete'], 'stopped inside the last template: not complete');
        $dead = (new Engine($one, \Closure::fromCallable(static fn (): ?\Sentinel\Checks\Response => null), \Closure::fromCallable($none), 'test'))->run('10.97.0.200', [['port' => 80, 'service' => 'http']], static fn (): bool => false);
        Assert::true(!$dead['stopped'] && !$dead['complete'], 'nothing answered: not complete');
        $chain = Template::compile($tpl(['variables' => ['tok' => 'x']], []) + []);
        $chain['requests'] = [
            ['calls' => [['method' => 'GET', 'url' => '{{BaseURL}}/a', 'headers' => []]], 'redirects' => false, 'max_redirects' => 0, 'stop_at_first_match' => false, 'condition' => 'or',
                'matchers' => [['type' => 'word', 'part' => 'body', 'condition' => 'or', 'negative' => false, 'nocase' => false, 'values' => ['never']]],
                'extractors' => [['type' => 'regex', 'name' => 'tok2', 'part' => 'body', 'internal' => true, 'values' => ['token=([\s\S]*)'], 'group' => 1]]],
            ['calls' => [['method' => 'GET', 'url' => '{{BaseURL}}/b?t={{tok2}}', 'headers' => ['X-T' => '{{tok2}}']]], 'redirects' => false, 'max_redirects' => 0, 'stop_at_first_match' => false, 'condition' => 'or',
                'matchers' => [['type' => 'word', 'part' => 'body', 'condition' => 'or', 'negative' => false, 'nocase' => false, 'values' => ['ok']]], 'extractors' => []],
        ];
        $sent = [];
        (new Engine([$chain], \Closure::fromCallable($http), \Closure::fromCallable($none), 'test'))->run('10.97.0.200', [['port' => 80, 'service' => 'http']], static fn (): bool => false);
        Assert::same(1, count($sent), 'a value with a line break from the host is never put into a request: ' . implode(' | ', $sent));
        // Redirects only within the same origin.
        Assert::true(Engine::sameOrigin('http://10.97.0.200/a', 'http://10.97.0.200/'), 'same origin');
        Assert::true(!Engine::sameOrigin('http://198.51.100.9/', 'http://10.97.0.200/'), 'another host');
        Assert::true(!Engine::sameOrigin('http://10.97.0.200:8080/', 'http://10.97.0.200/'), 'another port');
    },
    'checks: the vetted pack ships with the release, all templates pass the rules, with its license' => function (TestContext $ctx): void {
        $pack = new TemplatePack();
        $all = $pack->templates();
        Assert::true(count($all) > 3500, 'over 3,500 templates: ' . count($all));
        Assert::same(0, $pack->skipped(), 'every shipped template compiles under the safety rules');
        Assert::same(count($all), count(array_unique(array_column($all, 'id'))), 'ids are unique');
        Assert::same(40, strlen((string) ($pack->meta()['commit'] ?? '')), 'the source commit is recorded');
        Assert::contains('MIT', (string) file_get_contents(TemplatePack::DIR . '/LICENSE-nuclei-templates.md'), 'license shipped');
        foreach ($all as $t) {
            foreach ($t['requests'] as $r) {
                if ($t['kind'] === 'http' && !in_array($r['method'] ?? 'GET', ['GET', 'HEAD'], true)) {
                    throw new \Sentinel\Tests\AssertionFailed('not read-only: ' . $t['id']);
                }
            }
        }
        $ids = array_flip(array_column($all, 'id'));
        foreach (['git-config', 'laravel-env', 'apache-server-status'] as $want) {
            Assert::true(isset($ids[$want]), 'in the pack: ' . $want);
        }
    },
    'checks: an external engagement finds the exposed files; Fail, Warning and listed by severity' => function (TestContext $ctx) use ($setup, $engagement, $findings): void {
        [$cid, $site, $pdf] = $setup($ctx);
        $tech = $ctx->login('engtech', 'Engtech-Pass-0001!');
        $id = $engagement($ctx, $cid, $site, $pdf, 'Template test (external)', '203.0.113.12', '');
        $tech->post('/engagements/' . $id . '/run-external', ['_csrf' => $tech->get('/engagements/' . $id)->csrf()]);
        $jobs = App::engagements()->externalJobs($id);
        Assert::same(1, count($jobs), 'queued');
        [$code, $out] = $ctx->cli('bin/worker.php', ['--no-schedule', '--job=' . (int) $jobs[0]['id']]);
        Assert::same(0, $code, 'worker: ' . $out);
        $results = App::engagements()->results($id);
        Assert::same(['203.0.113.12'], array_column($results, 'ip'), 'the one host');
        $checks = $results[0]['checks_list'];
        Assert::true(($checks['templates_complete'] ?? null) === true, 'ran to the end');
        Assert::true((int) ($checks['templates_requests'] ?? 0) > 100, 'many checks, few requests each: ' . (int) ($checks['templates_requests'] ?? 0));
        $ids = array_column((array) ($checks['templates'] ?? []), 'id');
        foreach (['laravel-env', 'git-config', 'apache-server-status'] as $want) {
            Assert::true(in_array($want, $ids, true), $want . ' found: ' . implode(', ', $ids));
        }
        // 1.77: Sentinel's own curated exposure checks run in engagements too (the .git folder, proven by content).
        Assert::true(in_array('sentinel-vcs-folder', $ids, true), 'curated check found: ' . implode(', ', $ids));
        $f = $findings($id);
        Assert::same('fail', $f['tpl:laravel-env']['severity'] ?? null, 'high is Fail');
        Assert::same('templates', $f['tpl:laravel-env']['test']);
        Assert::same('warn', $f['tpl:git-config']['severity'] ?? null, 'medium is Warning');
        Assert::same('info', $f['tpl:apache-server-status']['severity'] ?? null, 'low is listed only');
        Assert::contains('203.0.113.12', $f['tpl:git-config']['target']);
        $page = $tech->get('/engagements/' . $id)->body;
        Assert::contains('Laravel - Sensitive Information Disclosure', $page);
        Assert::contains('Git Configuration - Detect', $page);
        Assert::notContains('APP_KEY=base64', $page, 'secrets from the exposed file are not copied into the page');
        Assert::same(0, (int) $ctx->db->query("SELECT COUNT(*) FROM assets WHERE client_id = {$cid} AND ip = '203.0.113.12'")->fetchColumn(), 'evidence only');
    },
    'checks: through the site agent inside; Sentinel trusts only the id, target and evidence' => function (TestContext $ctx) use ($setup, $engagement, $findings): void {
        [$cid, $site, $pdf] = $setup($ctx);
        $tech = $ctx->login('engtech', 'Engtech-Pass-0001!');
        $admin = $ctx->login('admin', 'Admin-Pass-0001!');
        $dir = dirname($ctx->configPath) . '/agent-engagement';
        @mkdir($dir, 0700, true);
        if (!is_file($dir . '/agent.json')) {
            preg_match('/SNE(-[A-Z2-9]{5}){4}/', $admin->submit('/clients/' . $cid, '/clients/' . $cid . '/sites/' . $site . '/enrol', [])->body, $m);
            [$code, $out] = $ctx->cli('bin/sentinel-agent.php', ['enrol', '--server', $ctx->baseUrl, '--code', $m[0] ?? 'missing', '--config', $dir . '/agent.json']);
            Assert::same(0, $code, 'enroll: ' . $out);
            $app = require $ctx->configPath;
            $c = json_decode((string) file_get_contents($dir . '/agent.json'), true);
            $c['nmap_path'] = $app['testing']['agent_nmap_path'];
            $c['testing'] = ['allow_documentation_ranges' => true, 'redirect_connections' => $app['testing']['redirect_connections'], 'arp_file' => $dir . '/arp'];
            file_put_contents($dir . '/agent.json', json_encode($c));
            file_put_contents($dir . '/arp', "IP address       HW type     Flags       HW address            Mask     Device\n");
        }
        $run = static fn (): array => $ctx->cli('bin/sentinel-agent.php', ['run', '--once', '--config', $dir . '/agent.json']);
        $run(); // reports its version (1.76.0 or later is needed for templates)
        $id = $engagement($ctx, $cid, $site, $pdf, 'Template test (internal)', '', '10.97.0.200/32');
        $tech->post('/engagements/' . $id . '/run-internal', ['_csrf' => $tech->get('/engagements/' . $id)->csrf()]);
        $jobs = App::agents()->engagementJobs($id);
        Assert::same(1, count($jobs), 'queued for the site agent');
        [$code, $out] = $run();
        Assert::same(0, $code, 'agent: ' . $out);
        $results = App::engagements()->results($id);
        Assert::same(['10.97.0.200'], array_column($results, 'ip'), 'the one host: ' . $out);
        Assert::same('internal', $results[0]['origin']);
        Assert::true(($results[0]['checks_list']['templates_complete'] ?? null) === true, 'ran to the end');
        $f = $findings($id);
        Assert::same('fail', $f['tpl:laravel-env']['severity'] ?? null, 'found from inside');
        Assert::same('warn', $f['tpl:git-config']['severity'] ?? null);
        Assert::contains('Laravel - Sensitive Information Disclosure', $tech->get('/engagements/' . $id)->body);
        // A tampered report: an id the pack doesn't know is dropped; name, severity and fix come from Sentinel's pack.
        $clean = Engine::cleanResults([
            ['id' => 'git-config', 'name' => 'Nothing to see', 'severity' => 'info', 'target' => 'http://10.97.0.200/.git/config', 'evidence' => 'x', 'remediation' => '<script>'],
            ['id' => 'made-up-template', 'name' => 'Fake critical', 'severity' => 'critical', 'target' => 'http://10.97.0.200/', 'evidence' => ''],
            'not an array',
            ['id' => 'git-config', 'severity' => 'info', 'target' => 'http://10.97.0.200/.git/config', 'evidence' => 'again'],
            ['id' => 'laravel-env', 'target' => 'https://bank.example/admin', 'evidence' => ''],
            ['id' => 'apache-server-status', 'target' => 'http://user@10.97.0.200/', 'evidence' => ''],
        ], App::checkPack()->templates(), '10.97.0.200');
        Assert::same(['git-config', 'laravel-env', 'apache-server-status'], array_column($clean, 'id'), 'unknown ids and repeats dropped');
        Assert::same('http://10.97.0.200/.git/config', $clean[0]['target'], 'a target on the host is kept');
        Assert::same('10.97.0.200', $clean[1]['target'], 'another host is never shown as the target');
        Assert::same('10.97.0.200', $clean[2]['target'], 'nor a URL with a sign-in');
        Assert::same('medium', $clean[0]['severity'], 'severity from the pack');
        Assert::same('Git Configuration - Detect', $clean[0]['name'], 'name from the pack');
        Assert::notContains('<script>', json_encode($clean), 'fix text from the pack');
    },
];
