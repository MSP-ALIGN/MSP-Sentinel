<?php

declare(strict_types=1);

/**
 * Mock Sentinel for the agent's result uploads and updates (router for PHP's built-in server on 127.0.0.1): refuses bodies
 * over 2,000 bytes with 413, as a web server's size limit does. Job 3 is refused whatever its size until its results are
 * the short "too large" report. /agent/v1/update/file answers 429 once, then the file. Requests are logged to $UPLOAD_LOG.
 * Never used in production.
 */

$raw = (string) file_get_contents('php://input');
$gzip = ($_SERVER['HTTP_CONTENT_ENCODING'] ?? '') === 'gzip';
$data = json_decode($gzip ? (string) gzdecode($raw) : $raw, true);
$log = (string) getenv('UPLOAD_LOG');
$path = (string) parse_url((string) $_SERVER['REQUEST_URI'], PHP_URL_PATH);
$seen = is_file($log) ? substr_count((string) file_get_contents($log), '"' . $path . '"') : 0;
if ($path === '/agent/v1/update/file') {
    http_response_code($seen === 0 ? 429 : 200);
} else {
    http_response_code(strlen($raw) > 2000 || ($path === '/agent/v1/jobs/3/results' && ($data['status'] ?? '') !== 'failed') ? 413 : 200);
}
file_put_contents($log, json_encode([$path, http_response_code(), $gzip, $data['status'] ?? ''], JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND);
header('Content-Type: application/json');
echo json_encode(['content' => base64_encode('file')]);
