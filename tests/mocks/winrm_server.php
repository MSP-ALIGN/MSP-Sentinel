<?php

declare(strict_types=1);

/**
 * Mock Windows Remote Management server for the tests (1.79), on 127.0.0.1 only. Never used in production.
 *
 * Usage: php tests/mocks/winrm_server.php <port> <pem> <mode> <account> <password> <fixture.json> <log>
 *   mode: ok (signs in, runs the command, returns the fixture), denied (every sign-in refused with 401),
 *         noaccess (signs in, then answers "access denied" as WinRM does for an account outside Remote Management Users)
 *   account: DOMAIN\user (the domain may be empty: "\user")
 *
 * Speaks HTTPS with NTLM like a real server: it challenges, then checks the NTLMv2 answer against the account and
 * password it was given (NTOWFv2 / NTProofStr), so a wrong password or user really fails. A connection stays signed in
 * (keep-alive), as WinRM's does. WS-Management: Create shell, Command, Receive (the first Receive answers "no output yet",
 * like a real server, then the fixture's JSON in two parts between the script's markers), Signal and Delete.
 *
 * Each request is logged as one JSON line: the action, the user name and domain the client sent, whether sign-in
 * succeeded, the command line (decoded) for Command, and "tls_only" for connections that closed without any request
 * (reading the certificate). The password is never logged.
 */

if (PHP_SAPI !== 'cli' || $argc < 8) {
    exit(2);
}
[, $port, $pem, $mode, $account, $password, $fixture, $logFile] = $argv;
[$wantDomain, $wantUser] = str_contains($account, '\\') ? explode('\\', $account, 2) : ['', $account];
$log = static function (array $entry) use ($logFile): void {
    file_put_contents($logFile, json_encode($entry, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
};

$ctx = stream_context_create(['ssl' => ['local_cert' => $pem, 'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_SERVER | STREAM_CRYPTO_METHOD_TLSv1_3_SERVER]]);
$server = stream_socket_server("tcp://127.0.0.1:{$port}", $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
if ($server === false) {
    fwrite(STDERR, "mock winrm: cannot bind {$port}: {$errstr}\n");
    exit(1);
}

/** UTF-16LE of a string. */
function u16(string $s): string
{
    return (string) mb_convert_encoding($s, 'UTF-16LE', 'UTF-8');
}

/** One NTLM security buffer of a message: [length, offset] read at $at. */
function secbuf(string $msg, int $at): string
{
    if (strlen($msg) < $at + 8) {
        return '';
    }
    ['len' => $len, 'off' => $off] = unpack('vlen/vmax/Voff', substr($msg, $at, 8));
    return $off + $len <= strlen($msg) ? substr($msg, $off, $len) : '';
}

/** An NTLM challenge (type 2) with target info, so the client answers with NTLMv2. */
function challenge(string $serverChallenge): string
{
    $target = u16('EXAMPLE');
    $info = pack('vv', 2, strlen($target)) . $target . pack('vv', 1, strlen(u16('WINSRV'))) . u16('WINSRV') . pack('vv', 0, 0);
    $flags = 0x00000001 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00010000 | 0x00080000 | 0x00800000;
    $head = 48;
    return "NTLMSSP\0" . pack('V', 2) . pack('vvV', strlen($target), strlen($target), $head) . pack('V', $flags) . $serverChallenge . str_repeat("\0", 8)
        . pack('vvV', strlen($info), strlen($info), $head + strlen($target)) . $target . $info;
}

/** Check an NTLMv2 answer (type 3). Returns [user, domain, ok]. */
function verify(string $msg, string $serverChallenge, string $wantUser, string $wantDomain, string $password): array
{
    if (!str_starts_with($msg, "NTLMSSP\0") || unpack('V', substr($msg, 8, 4))[1] !== 3) {
        return ['', '', false];
    }
    $nt = secbuf($msg, 20);
    $domain = (string) mb_convert_encoding(secbuf($msg, 28), 'UTF-8', 'UTF-16LE');
    $user = (string) mb_convert_encoding(secbuf($msg, 36), 'UTF-8', 'UTF-16LE');
    if (strlen($nt) < 48 || strcasecmp($user, $wantUser) !== 0 || strcasecmp($domain, $wantDomain) !== 0) {
        return [$user, $domain, false];
    }
    $ntowf = hash_hmac('md5', u16(strtoupper($user) . $domain), hash('md4', u16($password), true), true);
    $proof = substr($nt, 0, 16);
    $blob = substr($nt, 16);
    return [$user, $domain, hash_equals(hash_hmac('md5', $serverChallenge . $blob, $ntowf, true), $proof)];
}

/** A SOAP answer for an action. */
function envelope(string $action, string $body): string
{
    return '<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
        . ' xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
        . '<s:Header><a:Action>' . $action . '</a:Action></s:Header><s:Body>' . $body . '</s:Body></s:Envelope>';
}

/** A WS-Management fault (HTTP 500), e.g. "no output yet" or "access denied". */
function fault(string $subcode, string $code, string $text): string
{
    return '<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">'
        . '<s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:' . $subcode . '</s:Value></s:Subcode></s:Code>'
        . '<s:Reason><s:Text xml:lang="en-US">' . htmlspecialchars($text, ENT_XML1) . '</s:Text></s:Reason>'
        . '<s:Detail><w:WSManFault Code="' . $code . '"/></s:Detail></s:Fault></s:Body></s:Envelope>';
}

$data = json_decode((string) file_get_contents($fixture), true);
$stdout = "#< CLIXML\r\n@@SENTINEL-BEGIN@@\r\n" . json_encode($data, JSON_UNESCAPED_SLASHES) . "\r\n@@SENTINEL-END@@\r\n";
$shellId = '';
$commandId = '';
$receives = 0;

while (true) {
    $conn = @stream_socket_accept($server, 60);
    if ($conn === false) {
        continue;
    }
    stream_set_timeout($conn, 5);
    if (@stream_socket_enable_crypto($conn, true, STREAM_CRYPTO_METHOD_TLSv1_2_SERVER | STREAM_CRYPTO_METHOD_TLSv1_3_SERVER) !== true) {
        fclose($conn);
        continue;
    }
    $authed = false;
    $serverChallenge = '';
    $requests = 0;
    while (!feof($conn)) {
        // One HTTP request: headers, then Content-Length bytes.
        $head = '';
        while (!str_contains($head, "\r\n\r\n") && strlen($head) < 65536) {
            $c = fread($conn, 1);
            if ($c === false || $c === '') {
                break 2;
            }
            $head .= $c;
        }
        $requests++;
        $len = preg_match('/^Content-Length:\s*(\d+)/mi', $head, $m) ? (int) $m[1] : 0;
        $body = '';
        while (strlen($body) < $len) {
            $c = fread($conn, $len - strlen($body));
            if ($c === false || $c === '') {
                break 2;
            }
            $body .= $c;
        }
        $send = static function (int $status, array $headers, string $out) use ($conn): void {
            $h = 'HTTP/1.1 ' . $status . " X\r\nServer: Microsoft-HTTPAPI/2.0\r\nContent-Length: " . strlen($out) . "\r\n";
            foreach ($headers as $line) {
                $h .= $line . "\r\n";
            }
            fwrite($conn, $h . "\r\n" . $out);
        };
        if (!$authed) {
            $auth = preg_match('/^Authorization:\s*NTLM\s+([A-Za-z0-9+\/=]+)/mi', $head, $am) ? (string) base64_decode($am[1]) : '';
            if ($auth === '' ) {
                $send(401, ['WWW-Authenticate: Negotiate', 'WWW-Authenticate: NTLM'], '');
                continue;
            }
            $type = strlen($auth) >= 12 ? unpack('V', substr($auth, 8, 4))[1] : 0;
            if ($type === 1) {
                $serverChallenge = random_bytes(8);
                $send(401, ['WWW-Authenticate: NTLM ' . base64_encode(challenge($serverChallenge))], '');
                continue;
            }
            [$u, $d, $ok] = $serverChallenge !== '' ? verify($auth, $serverChallenge, $wantUser, $wantDomain, $password) : ['', '', false];
            $ok = $ok && $mode !== 'denied';
            $log(['action' => 'signin', 'user' => $u, 'domain' => $d, 'ok' => $ok]);
            if (!$ok) {
                $send(401, ['WWW-Authenticate: Negotiate', 'WWW-Authenticate: NTLM'], '');
                $serverChallenge = '';
                continue;
            }
            $authed = true;
        }
        $action = preg_match('#<a:Action[^>]*>([^<]+)</a:Action>#', $body, $mm) ? basename($mm[1]) : '';
        $entry = ['action' => $action];
        if ($mode === 'noaccess') {
            $log($entry + ['refused' => true]);
            $send(500, ['Content-Type: application/soap+xml;charset=UTF-8'], fault('AccessDenied', '5', 'Access is denied.'));
            continue;
        }
        $xml = '';
        switch ($action) {
            case 'Create':
                $shellId = strtoupper(bin2hex(random_bytes(4))) . '-1111-2222-3333-' . strtoupper(bin2hex(random_bytes(6)));
                $receives = 0;
                $xml = envelope('http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse', '<rsp:Shell><rsp:ShellId>' . $shellId . '</rsp:ShellId></rsp:Shell>');
                break;
            case 'Command':
                $cmd = preg_match('#<rsp:Command>([^<]*)</rsp:Command>#', $body, $c1) ? html_entity_decode($c1[1], ENT_XML1) : '';
                $args = preg_match('#<rsp:Arguments>([^<]*)</rsp:Arguments>#', $body, $c2) ? html_entity_decode($c2[1], ENT_XML1) : '';
                $script = preg_match('/-EncodedCommand (\S+)/', $args, $c3) ? (string) mb_convert_encoding((string) base64_decode($c3[1]), 'UTF-8', 'UTF-16LE') : '';
                $entry += ['command' => $cmd, 'script_sha256' => hash('sha256', $script), 'shell_ok' => str_contains($body, $shellId)];
                $commandId = strtoupper(bin2hex(random_bytes(4))) . '-4444-5555-6666-' . strtoupper(bin2hex(random_bytes(6)));
                $xml = envelope('http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse', '<rsp:CommandResponse><rsp:CommandId>' . $commandId . '</rsp:CommandId></rsp:CommandResponse>');
                break;
            case 'Receive':
                $receives++;
                if ($receives === 1) {
                    $log($entry + ['wait' => true]);
                    $send(500, ['Content-Type: application/soap+xml;charset=UTF-8'], fault('TimedOut', '2150858793', 'The WS-Management service cannot complete the operation within the time specified in OperationTimeout.'));
                    continue 2;
                }
                $half = intdiv(strlen($stdout), 2);
                $part = $receives === 2 ? substr($stdout, 0, $half) : substr($stdout, $half);
                $done = $receives >= 3;
                $xml = envelope('http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse', '<rsp:ReceiveResponse>'
                    . '<rsp:Stream Name="stdout" CommandId="' . $commandId . '">' . base64_encode($part) . '</rsp:Stream>'
                    . '<rsp:Stream Name="stderr" CommandId="' . $commandId . '">' . base64_encode('') . '</rsp:Stream>'
                    . '<rsp:CommandState CommandId="' . $commandId . '" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/' . ($done ? 'Done' : 'Running') . '">'
                    . ($done ? '<rsp:ExitCode>0</rsp:ExitCode>' : '') . '</rsp:CommandState></rsp:ReceiveResponse>');
                break;
            case 'Signal':
                $xml = envelope('http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse', '<rsp:SignalResponse/>');
                break;
            case 'Delete':
                $entry['shell_ok'] = str_contains($body, $shellId);
                $xml = envelope('http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse', '');
                break;
            default:
                $log($entry + ['unknown' => true]);
                $send(500, ['Content-Type: application/soap+xml;charset=UTF-8'], fault('ActionNotSupported', '1', 'Unknown action.'));
                continue 2;
        }
        $log($entry);
        $send(200, ['Content-Type: application/soap+xml;charset=UTF-8'], $xml);
    }
    if ($requests === 0) {
        $log(['action' => 'tls_only']);
    }
    fclose($conn);
}
