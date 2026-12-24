<?php

declare(strict_types=1);

/**
 * Mock threat feeds for tests (router for PHP's built-in server on 127.0.0.1).
 * Never used in production. Made-up CVE IDs only, except the nvd_range_*.json fixtures (1.85.1): real, public NVD
 * records, trimmed, so the version-range tests check against NVD's actual ranges.
 *
 * - GET /rest/json/cves/2.0?virtualMatchString=...  NVD CVE API 2.0 (fixtures by match string;
 *   "cpe:2.3:a:example:bigproduct:1.0" generates 2500 results to exercise pagination)
 * - GET /kev.json, /kev-broken.json                 CISA KEV catalog / an HTML error page
 * - GET /data/v1/epss?cve=A,B                       FIRST EPSS
 * - GET /api/fortios.json, /api/cisco-ios-xe.json   endoflife.date release lines (1.72)
 * - GET /osv/<folder>/all.zip                       OSV.dev distribution security data, built from fixtures (1.78)
 * - GET /msrc/cvrf/v3.0/updates, /msrc/cvrf/v3.0/cvrf/<id>  Microsoft security update documents (1.79, made-up CVEs)
 * - GET /msrc-next/...                              the same, a month later: January left the list and March is cut short
 * Each request is logged (path, query, whether an apiKey header was present) to $FEEDS_LOG.
 */

$path = (string) parse_url((string) $_SERVER['REQUEST_URI'], PHP_URL_PATH);
$log = getenv('FEEDS_LOG');
if (is_string($log) && $log !== '') {
    file_put_contents($log, json_encode(['path' => $path, 'query' => $_GET, 'apikey_header' => isset($_SERVER['HTTP_APIKEY'])]) . "\n", FILE_APPEND);
}
$fixtures = __DIR__ . '/../fixtures/feeds/';
header('Content-Type: application/json');
if (str_starts_with($path, '/itflow/')) {
    require __DIR__ . '/itflow_mock.php'; // mock ITFlow API (exits)
}
if (str_starts_with($path, '/align/')) {
    require __DIR__ . '/align_mock.php'; // mock MSP Align API (exits)
}
if (str_starts_with($path, '/xon/')) {
    require __DIR__ . '/xon_mock.php'; // mock XposedOrNot API (exits)
}
if (str_starts_with($path, '/graph/')) {
    require __DIR__ . '/graph_mock.php'; // mock Microsoft Graph for "Connect to Microsoft 365" (exits)
}
if (str_starts_with($path, '/entra/')) {
    require __DIR__ . '/entra_mock.php'; // mock Microsoft Entra sign-in (exits)
}
if (str_starts_with($path, '/ninja/')) {
    require __DIR__ . '/ninjaone_mock.php'; // mock NinjaOne Public API (exits)
}

if ($path === '/rest/json/cves/2.0') {
    $match = (string) ($_GET['virtualMatchString'] ?? '');
    $start = (int) ($_GET['startIndex'] ?? 0);
    if ($match === 'cpe:2.3:a:example:bigproduct') {
        $items = [];
        for ($i = $start; $i < min($start + 2000, 2500); $i++) {
            $items[] = ['cve' => ['id' => sprintf('CVE-2099-%05d', 10000 + $i), 'descriptions' => [['lang' => 'en', 'value' => 'Bulk test entry']], 'metrics' => [],
                'configurations' => [['nodes' => [['cpeMatch' => [['vulnerable' => true, 'criteria' => 'cpe:2.3:a:example:bigproduct:1.0:*:*:*:*:*:*:*']]]]]]]];
        }
        echo json_encode(['totalResults' => 2500, 'startIndex' => $start, 'vulnerabilities' => $items]);
        exit;
    }
    // 1.85.2: HTTP 200 without CVE data, and a list shorter than its own count: both are failures, never "no CVEs".
    if ($match === 'cpe:2.3:a:example:brokenanswer') {
        echo '{"message":"temporarily unavailable"}';
        exit;
    }
    if ($match === 'cpe:2.3:a:example:shortanswer') {
        echo json_encode(['totalResults' => 5, 'startIndex' => 0, 'vulnerabilities' => [['cve' => ['id' => 'CVE-2097-0101', 'descriptions' => [], 'metrics' => [], 'configurations' => []]]]]);
        exit;
    }
    if ($match === 'cpe:2.3:a:example:ratelimited') {
        http_response_code(429);
        header('Retry-After: 120');
        echo '{"message":"slow down"}';
        exit;
    }
    // 1.85.3: products NVD doesn't accept.
    if (preg_match('/^cpe:2\.3:a:example:refused\d$/', $match) === 1) {
        http_response_code(404);
        exit;
    }
    // 1.85.4: Sentinel asks for ALL of a product's CVEs and compares versions itself. Asked for one exact version, the live
    // service leaves out most CVEs that give a range; here it finds nothing, so a test that relied on it would fail.
    // The nvd_range_* files are real NVD records (public data, trimmed) for the CVE range tests.
    $map = ['a:openbsd:openssh' => ['nvd_openssh.json', 'nvd_openssh_split.json'], 'a:example:webserver' => ['nvd_webserver.json'], 'a:jquery:jquery' => ['nvd_jquery.json'],
            'a:google:chrome' => ['nvd_chrome.json', 'nvd_range_chrome.json'], 'a:wordpress:wordpress' => ['nvd_wordpress.json'], 'o:fortinet:fortios' => ['nvd_fortios.json'],
            'a:connectwise:screenconnect' => ['nvd_screenconnect.json'], 'a:mozilla:firefox' => ['nvd_range_firefox.json'], 'a:git-scm:git' => ['nvd_range_git.json'],
            'a:microsoft:edge_chromium' => ['nvd_range_edge.json'], 'a:samba:samba' => ['nvd_range_samba.json']];
    $all = [];
    foreach ($map[substr($match, 8)] ?? [] as $file) {
        foreach (json_decode((string) file_get_contents($fixtures . $file), true)['vulnerabilities'] as $v) {
            $all[(string) ($v['cve']['id'] ?? 'malformed-' . count($all))] = $v;
        }
    }
    echo json_encode(['totalResults' => count($all), 'startIndex' => 0, 'vulnerabilities' => array_values($all)]);
    exit;
}
// Microsoft security update data (1.79): the document list and the monthly documents as XML, from tests/fixtures/msrc.
if ($path === '/msrc/cvrf/v3.0/updates') {
    readfile($fixtures . '../msrc/updates.json');
    exit;
}
if ($path === '/msrc-next/cvrf/v3.0/updates') {
    $list = json_decode((string) file_get_contents($fixtures . '../msrc/updates.json'), true);
    $list['value'] = [$list['value'][1], ['ID' => '2026-Mar', 'DocumentTitle' => 'March 2026 Security Updates',
        'InitialReleaseDate' => '2026-03-10T08:00:00Z', 'CurrentReleaseDate' => '2026-03-10T08:00:00Z']];
    echo json_encode($list);
    exit;
}
if ($path === '/msrc-next/cvrf/v3.0/cvrf/2026-Mar') {
    header('Content-Type: application/xml');
    $doc = (string) file_get_contents($fixtures . '../msrc/2026-Feb.xml');
    echo substr($doc, 0, (int) (strlen($doc) * 0.7)); // a download cut short mid-document
    exit;
}
if (preg_match('#^/msrc-next/cvrf/v3\.0/cvrf/(2026-Feb)$#', $path, $m) === 1) {
    header('Content-Type: application/xml');
    readfile($fixtures . '../msrc/' . $m[1] . '.xml');
    exit;
}
if (preg_match('#^/msrc/cvrf/v3\.0/cvrf/([A-Za-z0-9-]{3,40})$#', $path, $m) === 1 && is_file($fixtures . '../msrc/' . $m[1] . '.xml')) {
    header('Content-Type: application/xml');
    readfile($fixtures . '../msrc/' . $m[1] . '.xml');
    exit;
}
// Distribution security data (1.78): OSV.dev's bulk download for one folder ("/osv/Ubuntu:22.04:LTS/all.zip"), built
// from tests/fixtures/osv/<folder with : and spaces as _>/*.json (made-up advisories). The ETag is the files' hash, so
// a second download answers 304; "/osv/<folder>/all.zip" for a folder without fixtures is 404.
if (preg_match('#^/osv/([^/]{1,60})/all\.zip$#', $path, $m) === 1) {
    $dir = __DIR__ . '/../fixtures/osv/' . preg_replace('/[^A-Za-z0-9.]+/', '_', rawurldecode($m[1]));
    $files = is_dir($dir) ? (glob($dir . '/*.json') ?: []) : [];
    if ($files === []) {
        http_response_code(404);
        exit;
    }
    sort($files);
    $etag = '"' . sha1(implode('', array_map('file_get_contents', $files))) . '"';
    header('ETag: ' . $etag);
    if (($_SERVER['HTTP_IF_NONE_MATCH'] ?? '') === $etag) {
        http_response_code(304);
        exit;
    }
    $tmp = tempnam(sys_get_temp_dir(), 'osvmock');
    $zip = new ZipArchive();
    $zip->open($tmp, ZipArchive::OVERWRITE);
    foreach ($files as $f) {
        $zip->addFromString(basename($f), (string) file_get_contents($f));
    }
    $zip->close();
    header('Content-Type: application/zip');
    readfile($tmp);
    unlink($tmp);
    exit;
}
// Network-card makers (1.73): a few rows in the IEEE registry's CSV layout.
if ($path === '/oui.csv') {
    header('Content-Type: text/csv');
    echo file_get_contents($fixtures . 'oui.csv');
    exit;
}
// Firmware end-of-life (1.72): endoflife.date's per-product lists (made-up dates).
if (preg_match('#^/api/(fortios|cisco-ios-xe)\.json$#', $path, $m) === 1) {
    echo file_get_contents($fixtures . 'eol_' . $m[1] . '.json');
    exit;
}
if ($path === '/webhook') {
    // Fake webhook receiver: record the posted JSON body.
    $log = getenv('FEEDS_LOG');
    if (is_string($log) && $log !== '') {
        file_put_contents(dirname($log) . '/webhook-posts.log', file_get_contents('php://input') . "\n", FILE_APPEND);
    }
    echo '{"ok":true}';
    exit;
}
if ($path === '/releases/latest') {
    // Fake releases feed for the update check.
    header('Content-Type: application/json');
    echo json_encode(['tag_name' => 'v9.9.9', 'prerelease' => false, 'draft' => false, 'html_url' => 'javascript:alert(1)']);
    exit;
}
if (preg_match('#^/compare/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/([0-9a-f]{40})\.\.\.([A-Za-z0-9._%-]+)$#', $path, $m) === 1) {
    // Fake GitHub compare API: the branch is 3 commits ahead of any installed commit, except one marked current.
    header('Content-Type: application/json');
    $current = $m[2] === str_repeat('c', 40);
    echo json_encode(['status' => $current ? 'identical' : 'ahead', 'ahead_by' => $current ? 0 : 3, 'behind_by' => 0,
        'commits' => $current ? [] : [['sha' => str_repeat('1', 40)], ['sha' => str_repeat('2', 40)], ['sha' => 'abcdef0123456789abcdef0123456789abcdef01', 'html_url' => 'javascript:alert(1)']]]);
    exit;
}
if ($path === '/releases/pre') {
    header('Content-Type: application/json');
    echo json_encode(['tag_name' => 'v10.0.0', 'prerelease' => true]);
    exit;
}
if ($path === '/events') {
    // Fake event receiver: record the signature, event header and exact body (one JSON line each).
    $log = getenv('FEEDS_LOG');
    if (is_string($log) && $log !== '') {
        file_put_contents(dirname($log) . '/event-posts.log', json_encode([
            'event' => $_SERVER['HTTP_X_SENTINEL_EVENT'] ?? '', 'signature' => $_SERVER['HTTP_X_SENTINEL_SIGNATURE'] ?? '', 'body' => file_get_contents('php://input'),
        ]) . "\n", FILE_APPEND);
    }
    echo '{"ok":true}';
    exit;
}
if ($path === '/kev.json') {
    echo file_get_contents($fixtures . 'kev.json');
    exit;
}
if ($path === '/kev-broken.json') {
    http_response_code(503);
    header('Content-Type: text/html');
    echo '<html>Maintenance</html>';
    exit;
}
if ($path === '/data/v1/epss') {
    $data = [];
    foreach (explode(',', (string) ($_GET['cve'] ?? '')) as $id) {
        if (preg_match('/^CVE-\d{4}-\d+$/', $id)) {
            $n = (int) substr($id, -2);
            $data[] = ['cve' => $id, 'epss' => sprintf('%.5f', $n === 1 ? 0.97123 : 0.0123), 'percentile' => sprintf('%.5f', $n === 1 ? 0.99950 : 0.4), 'date' => '2099-03-05'];
        }
    }
    echo json_encode(['status' => 'OK', 'data' => $data]);
    exit;
}
http_response_code(404);
echo '{}';
