<?php

declare(strict_types=1);

/**
 * Fake OpenSSH programs for the test suite (1.78): ssh, ssh-keygen and ssh-keyscan in one script, chosen by the first
 * argument. Nothing is ever sent on the network: made-up servers come from a JSON file.
 *
 *   fake_ssh.php MODE HOSTS_JSON LOG_FILE [real program arguments...]
 *
 * HOSTS_JSON: {"10.97.0.50:22": {"host_key": "ssh-ed25519 AAAA...", "users": {"sentinel": {"key": true, "password": ""}},
 *              "extra_keys": ["ssh-rsa AAAA..."], "output": "fixture file name", "exit": 0}}
 * extra_keys: more host keys the server offers (ssh-keyscan lists them all; ssh presents the first key whose type
 * HostKeyAlgorithms allows, like a real server negotiating).
 * Every call is logged (arguments, one JSON line; never the password). The fake ssh refuses to run without the safety
 * options Sentinel must pass (strict host-key checking, its own known_hosts, no config file), so the suite proves
 * they are always there; a host key missing from the known_hosts file it was given fails like real ssh does.
 */

[$self, $mode, $hostsFile, $logFile] = array_pad($argv, 4, '');
$args = array_slice($argv, 4);
$hosts = json_decode((string) @file_get_contents($hostsFile), true) ?: [];
$log = static function (array $entry) use ($logFile): void {
    file_put_contents($logFile, json_encode($entry, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
};

if ($mode === 'keygen') {
    $log(['mode' => 'keygen', 'args' => $args]);
    $i = array_search('-f', $args, true);
    $c = array_search('-C', $args, true);
    if ($i === false || !in_array('ed25519', $args, true)) {
        fwrite(STDERR, "fake ssh-keygen: expected -t ed25519 -f FILE\n");
        exit(1);
    }
    $file = $args[$i + 1];
    file_put_contents($file, "-----BEGIN OPENSSH PRIVATE KEY-----\nmade-up-test-key-not-real\n-----END OPENSSH PRIVATE KEY-----\n");
    chmod($file, 0600);
    file_put_contents($file . '.pub', 'ssh-ed25519 ' . base64_encode("\0\0\0\x0bssh-ed25519\0\0\0 " . random_bytes(32)) . ' ' . ($c !== false ? $args[$c + 1] : 'agent') . "\n");
    exit(0);
}

/** The value after a flag ('' when absent). */
$opt = static function (string $flag) use ($args): string {
    $i = array_search($flag, $args, true);
    return $i === false ? '' : (string) ($args[$i + 1] ?? '');
};
$sep = array_search('--', $args, true);
$host = $sep === false ? '' : (string) ($args[$sep + 1] ?? '');
$port = (int) ($opt('-p') ?: 22);
$entry = $hosts[$host . ':' . $port] ?? null;
$hostField = $port === 22 ? $host : "[{$host}]:{$port}";

if ($mode === 'keyscan') {
    $log(['mode' => 'keyscan', 'args' => $args]);
    if (is_array($entry)) {
        echo "# {$host}:{$port} SSH-2.0-OpenSSH_9.6 Example\n";
        foreach (array_merge((array) ($entry['extra_keys'] ?? []), [$entry['host_key']]) as $k) {
            echo "{$hostField} {$k}\n";
        }
    }
    exit(0);
}

// ssh
$o = [];
foreach ($args as $k => $a) {
    if ($a === '-o' && isset($args[$k + 1])) {
        [$name, $value] = array_pad(explode('=', $args[$k + 1], 2), 2, '');
        $o[$name] = $value;
    }
}
$command = $sep === false ? '' : (string) ($args[$sep + 2] ?? '');
$log(['mode' => 'ssh', 'args' => array_slice($args, 0, $sep === false ? count($args) : $sep + 2), 'command_sha256' => hash('sha256', $command),
    'askpass' => getenv('SSH_ASKPASS') !== false, 'password_in_args' => false]);
if (($o['StrictHostKeyChecking'] ?? '') !== 'yes' || ($o['UserKnownHostsFile'] ?? '') === '' || $opt('-F') === '' || ($o['ControlMaster'] ?? '') !== 'no') {
    fwrite(STDERR, "fake ssh: refused, unsafe options\n");
    exit(255);
}
if (!is_array($entry)) {
    fwrite(STDERR, "ssh: connect to host {$host} port {$port}: Connection refused\n");
    exit(255);
}
// The key the server presents: the first it has of a type the client allows.
$allowed = ($o['HostKeyAlgorithms'] ?? '') === '' ? null : explode(',', $o['HostKeyAlgorithms']);
$presented = null;
foreach (array_merge([$entry['host_key']], (array) ($entry['extra_keys'] ?? [])) as $k) {
    $type = (string) strtok((string) $k, ' ');
    $types = $type === 'ssh-rsa' ? ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa'] : [$type];
    if ($allowed === null || array_intersect($types, $allowed) !== []) {
        $presented = (string) $k;
        break;
    }
}
if ($presented === null) {
    fwrite(STDERR, "Unable to negotiate with {$host} port {$port}: no matching host key type found.\n");
    exit(255);
}
$known = (string) @file_get_contents($o['UserKnownHostsFile']);
if (!str_contains($known, $hostField . ' ' . $presented)) {
    fwrite(STDERR, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed.\n");
    exit(255);
}
$user = $opt('-l');
$u = $entry['users'][$user] ?? null;
$ok = false;
if (is_array($u)) {
    if (($o['PreferredAuthentications'] ?? '') === 'publickey') {
        $ok = !empty($u['key']) && is_file($opt('-i'));
    } elseif (($u['password'] ?? '') !== '' && getenv('SSH_ASKPASS') !== false) {
        // Like real ssh: ask the helper, which reads the password from this process's environment.
        $given = rtrim((string) shell_exec(escapeshellarg((string) getenv('SSH_ASKPASS'))), "\n");
        $ok = hash_equals((string) $u['password'], $given);
    }
}
if (!$ok) {
    fwrite(STDERR, "{$user}@{$host}: Permission denied (publickey,password).\n");
    exit(255);
}
readfile(dirname(__DIR__) . '/fixtures/ssh/' . basename((string) $entry['output']));
exit((int) ($entry['exit'] ?? 0));
