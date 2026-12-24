<?php

declare(strict_types=1);

namespace Sentinel\AgentClient;

/**
 * Signed-in Linux inventory over SSH (1.78): the agent signs in to servers an admin listed for its site and reads
 * the OS release, the running kernel and the installed packages (dpkg, rpm or apk). Read-only: one fixed command,
 * never sudo, nothing is written on the server.
 *
 * It drives the machine's own OpenSSH programs (ssh, ssh-keygen, ssh-keyscan) with an argument array and no shell,
 * so no SSH protocol code of our own handles keys or encryption:
 * - The agent's key pair (ed25519) is made here with ssh-keygen and never leaves the agent's state folder; Sentinel
 *   only ever sees the public key, which admins install for a dedicated user on each server.
 * - Host keys: with a key Sentinel pinned, ssh runs with StrictHostKeyChecking=yes against a known_hosts file holding
 *   only that key. Without one (first contact), ssh-keyscan reads the server's keys WITHOUT signing in, those become
 *   the pin for this run and are reported so Sentinel pins them. A server whose key no longer matches is not signed
 *   in to: its new keys are read with ssh-keyscan (again without signing in) and reported as changed.
 * - An optional password (sealed for this agent, Credentials purpose 'ssh') reaches ssh through SSH_ASKPASS (a
 *   helper script in the state folder that prints an environment variable of the ssh process only), never a command
 *   line or file. Linux agents only: Windows agents use the key.
 *
 * Untrusted: everything the server prints (parsed with fixed patterns, capped in size and count) and the job's
 * target list (verified and signed by JobVerifier; addresses, ports and user names are re-checked here before they
 * become arguments). Security assumptions: the job came through JobVerifier; the state folder is the agent's own
 * (0700); OpenSSH is the system's.
 */
final class SshInventory
{
    /** What the agent runs on each server (also the forced command admins may pin in authorized_keys). */
    public const COMMAND = "cat /etc/os-release 2>/dev/null; echo '@@SENTINEL-KERNEL@@'; uname -r; echo '@@SENTINEL-PACKAGES@@'; "
        . "if command -v dpkg-query >/dev/null 2>&1; then echo dpkg; dpkg-query -W -f='\${Package}\\t\${Version}\\t\${source:Package}\\t\${source:Version}\\t\${db:Status-Abbrev}\\t\${Architecture}\\n'; "
        . "elif command -v rpm >/dev/null 2>&1; then echo rpm; rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\t%{ARCH}\\n'; "
        . "elif command -v apk >/dev/null 2>&1; then echo apk; apk list -I 2>/dev/null; fi; echo '@@SENTINEL-END@@'";

    /** Most bytes read from one server, packages kept, and seconds for one sign-in. */
    public const MAX_OUTPUT = 16_777_216;
    public const MAX_PACKAGES = 20000;
    public const TIMEOUT = 120;

    public function __construct(private readonly string $stateDir, private readonly bool $windows, private readonly int $agentId, private readonly string $ssh = 'ssh',
        private readonly string $keygen = 'ssh-keygen', private readonly string $keyscan = 'ssh-keyscan')
    {
    }

    /** Delete the agent's SSH key pair (a revoked agent): the private half can sign in to every server that lists the key. */
    public function forgetKey(): void
    {
        @unlink($this->keyFile());
        @unlink($this->keyFile() . '.pub');
    }

    /** Where the private key lives (the public key is next to it, ".pub"). */
    private function keyFile(): string
    {
        return $this->stateDir . '/ssh-ed25519';
    }

    /**
     * The agent's SSH public key ("ssh-ed25519 AAAA... comment"), made on first use; '' when OpenSSH isn't installed or
     * the key can't be made (signed-in checks are then off, everything else goes on).
     */
    public function publicKey(): string
    {
        $pub = $this->keyFile() . '.pub';
        if (!is_file($this->keyFile()) || !is_file($pub)) {
            @unlink($this->keyFile());
            @unlink($pub);
            [$code] = $this->exec([$this->keygen, '-q', '-t', 'ed25519', '-N', '', '-C', 'msp-sentinel-agent-' . $this->agentId, '-f', $this->keyFile()], [], 30, 65536);
            if ($code !== 0 || !is_file($pub)) {
                return '';
            }
            @chmod($this->keyFile(), 0600);
        }
        $line = trim((string) @file_get_contents($pub, false, null, 0, 4096));
        return preg_match('~^ssh-ed25519 [A-Za-z0-9+/]{60,100}={0,2}( [\w.@-]{1,64})?$~', $line) === 1 ? $line : '';
    }

    /**
     * Sign in to one server and read its inventory.
     *
     * @param array{ip:string, port:int, user:string, host_key:string, auth:string} $t a target from the signed job
     * @param string $password the sealed password, opened in memory ('' for key sign-in)
     * @return array{ip:string, port:int, status:string, host_keys:list<string>, os:array<string,string>, kernel:string, manager:string,
     *               packages:list<array{name:string, version:string, source:string, source_version:string, arch:string}>, error:string}
     *         status: ok, host_key_changed, auth_failed, unreachable, no_package_manager, not_ready or error
     */
    public function collect(array $t, string $password, callable $stop): array
    {
        $out = ['ip' => $t['ip'], 'port' => $t['port'], 'status' => 'error', 'host_keys' => [], 'os' => [], 'kernel' => '', 'manager' => '', 'packages' => [], 'error' => ''];
        if (filter_var($t['ip'], FILTER_VALIDATE_IP) === false || $t['port'] < 1 || $t['port'] > 65535 || !self::validUser($t['user'])) {
            $out['error'] = 'invalid target';
            return $out;
        }
        $usePassword = $t['auth'] === 'password';
        if ($usePassword && ($password === '' || $this->windows)) {
            $out['status'] = 'not_ready';
            $out['error'] = $this->windows ? 'password sign-in needs a Linux agent' : 'no password held';
            return $out;
        }
        if (!$usePassword && $this->publicKey() === '') {
            $out['status'] = 'not_ready';
            $out['error'] = 'no SSH key (is OpenSSH installed on the agent?)';
            return $out;
        }
        $pinned = self::hostKeys($t['host_key']);
        if ($pinned === []) {
            // First contact: read the host keys without signing in; they are this run's pin and are reported.
            $pinned = $this->scanKeys($t['ip'], $t['port']);
            if ($pinned === []) {
                $out['status'] = 'unreachable';
                $out['error'] = 'no SSH host key could be read';
                return $out;
            }
            $out['host_keys'] = $pinned;
        }
        if ($stop()) {
            $out['error'] = 'stopped';
            return $out;
        }
        $known = tempnam($this->stateDir, 'kh');
        $askpass = null;
        try {
            $hostField = $t['port'] === 22 ? $t['ip'] : '[' . $t['ip'] . ']:' . $t['port'];
            file_put_contents($known, implode('', array_map(static fn (string $k): string => $hostField . ' ' . $k . "\n", $pinned)));
            $null = $this->windows ? 'NUL' : '/dev/null';
            $args = [$this->ssh, '-F', $null, '-T', '-x', '-a',
                '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' . $known, '-o', 'GlobalKnownHostsFile=' . $null,
                '-o', 'CheckHostIP=no', '-o', 'UpdateHostKeys=no', '-o', 'HashKnownHosts=no', '-o', 'ConnectTimeout=10',
                '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=2', '-o', 'ClearAllForwardings=yes', '-o', 'PermitLocalCommand=no',
                '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'LogLevel=ERROR', '-o', 'HostKeyAlgorithms=' . self::hostKeyAlgorithms($pinned),
                '-p', (string) $t['port'], '-l', $t['user']];
            $env = [];
            if ($usePassword) {
                $askpass = $this->askpassHelper();
                $args = array_merge($args, ['-o', 'BatchMode=no', '-o', 'PreferredAuthentications=password,keyboard-interactive', '-o', 'PubkeyAuthentication=no',
                    '-o', 'NumberOfPasswordPrompts=1']);
                // Only the ssh process (and its askpass child) sees the password, in memory.
                $env = ['SSH_ASKPASS' => $askpass, 'SSH_ASKPASS_REQUIRE' => 'force', 'DISPLAY' => 'sentinel:0', 'SENTINEL_SSH_SECRET' => $password];
            } else {
                $args = array_merge($args, ['-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=publickey', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
                    '-i', $this->keyFile()]);
            }
            $args = array_merge($args, ['--', $t['ip'], self::COMMAND]);
            [$code, $stdout, $stderr] = $this->exec($args, $env, self::TIMEOUT, self::MAX_OUTPUT, $stop);
        } finally {
            @unlink($known);
        }
        if ($code !== 0 && preg_match('/host key verification failed|remote host identification has changed|host key for .* has changed/i', $stderr) === 1) {
            $out['status'] = 'host_key_changed';
            $out['host_keys'] = $this->scanKeys($t['ip'], $t['port']); // the new keys, read without signing in
            $out['error'] = 'the server\'s host key is not the pinned one';
            return $out;
        }
        if ($code !== 0 && preg_match('/permission denied|authentication failed|too many authentication failures/i', $stderr) === 1) {
            $out['status'] = 'auth_failed';
            $out['error'] = 'sign-in refused';
            return $out;
        }
        if ($code === 255 && trim($stdout) === '') {
            $out['status'] = 'unreachable';
            $out['error'] = self::clean($stderr, 200);
            return $out;
        }
        $parsed = self::parse($stdout);
        if ($parsed['os'] === [] && $parsed['manager'] === '') {
            $out['error'] = $code === -1 ? 'timed out' : 'unexpected answer (' . self::clean($stderr !== '' ? $stderr : $stdout, 120) . ')';
            return $out;
        }
        // Only a whole answer counts: a read cut short (timeout, size cap, stop, dropped connection) or one with more
        // packages than are kept would look like packages were removed and close real findings. It is reported as an
        // error instead, so Sentinel keeps the previous package list.
        if ($code !== 0 || !$parsed['complete'] || $parsed['truncated']) {
            $out['error'] = match (true) {
                $code === -1 => 'timed out or stopped before the package list was complete',
                $parsed['truncated'] => 'more than ' . self::MAX_PACKAGES . ' packages',
                default => 'incomplete answer (exit code ' . $code . ')',
            };
            return $out;
        }
        unset($parsed['complete'], $parsed['truncated']);
        return array_merge($out, $parsed, ['status' => $parsed['manager'] === '' ? 'no_package_manager' : 'ok', 'error' => '']);
    }

    /**
     * What the fixed command printed: os-release fields, kernel, package manager and packages. complete: the end
     * marker arrived (the command ran to its last line); truncated: more packages than MAX_PACKAGES were listed.
     *
     * @return array{os:array<string,string>, kernel:string, manager:string, packages:list<array{name:string, version:string, source:string, source_version:string, arch:string}>, complete:bool, truncated:bool}
     */
    public static function parse(string $output): array
    {
        $complete = preg_match('/^@@SENTINEL-END@@\s*$/m', $output, $em, PREG_OFFSET_CAPTURE) === 1;
        if ($complete) {
            $output = substr($output, 0, (int) $em[0][1]);
        }
        $parts = preg_split('/^@@SENTINEL-(KERNEL|PACKAGES)@@\s*$/m', $output, -1, PREG_SPLIT_DELIM_CAPTURE) ?: [$output];
        $os = [];
        foreach (preg_split('/\R/', (string) $parts[0]) ?: [] as $line) {
            if (preg_match('/^(ID|ID_LIKE|VERSION_ID|VERSION_CODENAME|PRETTY_NAME|NAME)=(.*)$/', trim($line), $m) === 1) {
                $os[strtolower($m[1])] = self::clean(trim($m[2], "\"' "), 100);
            }
        }
        $kernel = '';
        $pkgText = '';
        for ($i = 1; $i + 1 < count($parts); $i += 2) {
            if ($parts[$i] === 'KERNEL') {
                $kernel = self::clean(trim((string) strtok($parts[$i + 1], "\n")), 100);
            } else {
                $pkgText = $parts[$i + 1];
            }
        }
        $lines = preg_split('/\R/', ltrim($pkgText)) ?: [];
        $manager = in_array(trim((string) ($lines[0] ?? '')), ['dpkg', 'rpm', 'apk'], true) ? trim((string) $lines[0]) : '';
        $packages = [];
        $truncated = false;
        foreach (array_slice($lines, 1) as $line) {
            if (count($packages) >= self::MAX_PACKAGES) {
                $truncated = true;
                break;
            }
            $p = match ($manager) {
                'dpkg' => self::dpkgLine($line),
                'rpm' => self::rpmLine($line),
                'apk' => self::apkLine($line),
                default => null,
            };
            if ($p !== null) {
                $packages[] = $p;
            }
        }
        return ['os' => $os, 'kernel' => $kernel, 'manager' => $manager, 'packages' => $packages, 'complete' => $complete, 'truncated' => $truncated];
    }

    /** @return array{name:string, version:string, source:string, source_version:string, arch:string}|null */
    private static function dpkgLine(string $line): ?array
    {
        $f = explode("\t", rtrim($line, "\r"));
        // Installed (or held) packages only: "ii"/"hi"; removed ones with config left ("rc") are not on the system.
        if (count($f) < 5 || preg_match('/^[ih]i/', $f[4]) !== 1 || !self::validName($f[0]) || !self::validVersion($f[1])) {
            return null;
        }
        $source = self::validName($f[2]) ? $f[2] : $f[0];
        $sourceVersion = self::validVersion($f[3]) ? $f[3] : $f[1];
        return ['name' => $f[0], 'version' => $f[1], 'source' => $source, 'source_version' => $sourceVersion, 'arch' => self::clean($f[5] ?? '', 20)];
    }

    /** @return array{name:string, version:string, source:string, source_version:string, arch:string}|null */
    private static function rpmLine(string $line): ?array
    {
        $f = explode("\t", rtrim($line, "\r"));
        if (count($f) < 4 || $f[0] === 'gpg-pubkey' || !self::validName($f[0]) || preg_match('/^\d{1,10}:/', $f[1]) !== 1 || !self::validVersion($f[1])) {
            return null;
        }
        // "openssl-3.0.7-27.el9.src.rpm" → source package "openssl" (name, then version and release without hyphens).
        $source = preg_match('/^(.+)-[^-]+-[^-]+\.(?:no)?src\.rpm$/', $f[2], $m) === 1 && self::validName($m[1]) ? $m[1] : $f[0];
        $version = str_starts_with($f[1], '0:') ? substr($f[1], 2) : $f[1]; // epoch 0 is the default: written without it
        return ['name' => $f[0], 'version' => $version, 'source' => $source, 'source_version' => $version, 'arch' => self::clean($f[3], 20)];
    }

    /** @return array{name:string, version:string, source:string, source_version:string, arch:string}|null */
    private static function apkLine(string $line): ?array
    {
        // "musl-1.2.4-r2 x86_64 {musl} (MIT) [installed]"
        if (preg_match('/^(\S+)-(\d[^\s-]*-r\d+)\s+(\S+)\s+\{([^}]*)\}/', trim($line), $m) !== 1 || !self::validName($m[1]) || !self::validVersion($m[2])) {
            return null;
        }
        return ['name' => $m[1], 'version' => $m[2], 'source' => self::validName($m[4]) ? $m[4] : $m[1], 'source_version' => $m[2], 'arch' => self::clean($m[3], 20)];
    }

    /** Package names as distributions allow them (letters, digits, + - . _ and ~), at most 200 characters. */
    public static function validName(string $n): bool
    {
        return preg_match('/^[A-Za-z0-9][A-Za-z0-9+._~-]{0,199}$/', $n) === 1;
    }

    /** Package versions (epoch, upstream, revision; letters, digits and . + ~ : - _), at most 200 characters. */
    public static function validVersion(string $v): bool
    {
        return preg_match('/^[A-Za-z0-9][A-Za-z0-9.+~^:_-]{0,199}$/', $v) === 1; // "^": rpm's after-release marker
    }

    /** POSIX-style user names only, so a name can never be read as an ssh option. */
    public static function validUser(string $u): bool
    {
        return preg_match('/^[a-z_][a-z0-9_.-]{0,31}$/', $u) === 1;
    }

    /**
     * Host keys in known_hosts form ("type base64"), one per line, from a pin or a scan; anything else is dropped.
     *
     * @return list<string>
     */
    public static function hostKeys(string $text): array
    {
        $keys = [];
        foreach (preg_split('/\R/', $text) ?: [] as $line) {
            if (preg_match('~(?:^|\s)((?:ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|rsa-sha2-(?:256|512)|ssh-rsa) [A-Za-z0-9+/]{40,2800}={0,2})\s*$~', trim($line), $m) === 1) {
                $keys[$m[1]] = true;
            }
        }
        return array_slice(array_keys($keys), 0, 4);
    }

    /**
     * The server's host keys read with ssh-keyscan (no sign-in), in known_hosts form.
     *
     * @return list<string>
     */
    private function scanKeys(string $ip, int $port): array
    {
        [, $stdout] = $this->exec([$this->keyscan, '-T', '10', '-p', (string) $port, '-t', 'ed25519,ecdsa,rsa', '--', $ip], [], 40, 65536);
        return self::strongestKey(self::hostKeys($stdout));
    }

    /**
     * Only the strongest key type (ed25519, then ECDSA, then RSA). ssh-keyscan opens one connection per key type, but the
     * strict sign-in afterwards proves only the key it negotiated; pinning just one key, and allowing only its type
     * (HostKeyAlgorithms), means the pin is exactly what the sign-in checked. Otherwise someone answering only the RSA
     * keyscan connection at first contact could get a key of their own pinned beside the real one.
     *
     * @param list<string> $keys known_hosts-form keys
     * @return list<string> at most one key
     */
    public static function strongestKey(array $keys): array
    {
        foreach (['ssh-ed25519 ', 'ecdsa-sha2-nistp521 ', 'ecdsa-sha2-nistp384 ', 'ecdsa-sha2-nistp256 ', 'rsa-sha2-512 ', 'rsa-sha2-256 ', 'ssh-rsa '] as $type) {
            foreach ($keys as $k) {
                if (str_starts_with($k, $type)) {
                    return [$k];
                }
            }
        }
        return [];
    }

    /**
     * The HostKeyAlgorithms value that allows exactly the pinned keys' types (an RSA key: its SHA-2 signatures).
     *
     * @param list<string> $keys known_hosts-form keys (already validated by hostKeys())
     */
    public static function hostKeyAlgorithms(array $keys): string
    {
        $algs = [];
        foreach ($keys as $k) {
            $type = (string) strtok($k, ' ');
            foreach (in_array($type, ['ssh-rsa', 'rsa-sha2-256', 'rsa-sha2-512'], true) ? ['rsa-sha2-512', 'rsa-sha2-256'] : [$type] as $a) {
                $algs[$a] = true;
            }
        }
        return implode(',', array_keys($algs));
    }

    /** The askpass helper: prints the password from its own environment, nothing else (state folder, 0700). */
    private function askpassHelper(): string
    {
        $file = $this->stateDir . '/ssh-askpass.sh';
        $body = "#!/bin/sh\n# MSP Sentinel agent: hands ssh the password from its own environment (never stored).\nprintf '%s\\n' \"\$SENTINEL_SSH_SECRET\"\n";
        if (@file_get_contents($file) !== $body) {
            file_put_contents($file, $body);
        }
        @chmod($file, 0700);
        return $file;
    }

    /**
     * Run a program (argument array, no shell) with a deadline and an output cap.
     *
     * @param list<string> $args
     * @param array<string,string> $env added to a minimal environment (PATH only)
     * @return array{0:int, 1:string, 2:string} exit code (-1: timed out, stopped or too much output), stdout, stderr
     */
    private function exec(array $args, array $env, int $timeout, int $maxBytes, ?callable $stop = null): array
    {
        $proc = @proc_open($args, [0 => ['file', $this->windows ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null,
            ['PATH' => (string) getenv('PATH')] + ($this->windows ? ['SystemRoot' => (string) getenv('SystemRoot')] : []) + $env, ['bypass_shell' => true]);
        if (!is_resource($proc)) {
            return [-1, '', 'could not start ' . basename($args[0])];
        }
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        $out = '';
        $err = '';
        $deadline = microtime(true) + $timeout;
        $killed = false;
        while (true) {
            $read = [$pipes[1], $pipes[2]];
            $w = $e = null;
            if (@stream_select($read, $w, $e, 1) === false) {
                break;
            }
            foreach ($read as $r) {
                $chunk = (string) fread($r, 65536);
                if ($r === $pipes[1]) {
                    $out .= $chunk;
                } elseif (strlen($err) < 65536) {
                    $err .= $chunk;
                }
            }
            if (feof($pipes[1]) && feof($pipes[2])) {
                break;
            }
            if (strlen($out) > $maxBytes || microtime(true) > $deadline || ($stop !== null && $stop())) {
                proc_terminate($proc, 9);
                $killed = true;
                break;
            }
        }
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);
        return [$killed ? -1 : $code, $killed ? substr($out, 0, $maxBytes) : $out, $err];
    }

    /** Printable text only, cut short (for error messages and fields shown in Sentinel). */
    private static function clean(string $s, int $max): string
    {
        return mb_substr(trim((string) preg_replace('/[^\P{C}\t]+/u', ' ', mb_convert_encoding($s, 'UTF-8', 'UTF-8'))), 0, $max);
    }
}
