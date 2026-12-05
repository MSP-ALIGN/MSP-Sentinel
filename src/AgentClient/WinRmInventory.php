<?php

declare(strict_types=1);

namespace Sentinel\AgentClient;

use Sentinel\Scanning\Connector;

/**
 * Signed-in Windows inventory over WinRM (1.79): the agent signs in to the Windows servers an admin listed for its site
 * and reads the Windows version and build (with its update revision), the installed programs and the installed updates.
 * Read-only: one fixed PowerShell script that only reads the registry and two WMI classes, never admin rights, nothing
 * is changed on the server.
 *
 * Transport: WS-Management over HTTPS only (port 5986), NTLM through curl (no NTLM code of our own), a WinRS shell that
 * runs the fixed script and is deleted afterwards.
 * - Certificate pinning: at first contact the server's certificate is read over TLS WITHOUT any request or credential,
 *   and its public key (curl's "sha256//" pin) becomes this run's pin, reported so Sentinel pins it. Every sign-in runs
 *   with CURLOPT_PINNEDPUBLICKEY, so the password is only ever sent to the pinned key (self-signed certificates are
 *   normal for WinRM, so the chain itself isn't checked; the pin is). A different key stops sign-in: the new key is
 *   read (again without credentials) and reported as changed.
 * - The password (sealed for this agent, Credentials purpose 'winrm') is handed to curl in memory only (CURLOPT_PASSWORD),
 *   never a command line, file or log.
 *
 * Untrusted: everything the server sends (XML parsed with entity loading off, sizes capped, the script's JSON validated
 * field by field) and the job's target list (verified and signed by JobVerifier; re-checked here). Security assumptions:
 * the job came through JobVerifier; the Connector only redirects in the test suite.
 */
final class WinRmInventory
{
    public const PORT = 5986;
    /** Most bytes read from one server, programs and updates kept, and seconds for one server. */
    public const MAX_OUTPUT = 8_388_608;
    public const MAX_PROGRAMS = 5000;
    public const MAX_HOTFIXES = 1000;
    public const TIMEOUT = 120;

    /**
     * What the agent runs on each server (fixed; read-only): the Windows version keys, the OS caption and last restart,
     * the installed programs (both registry views, without system components and child updates) and the installed
     * updates, printed as one JSON object between markers.
     */
    public const SCRIPT = <<<'PS'
$ErrorActionPreference='SilentlyContinue';$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8
$k=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$o=[ordered]@{product=[string]$k.ProductName;edition=[string]$k.EditionID;install=[string]$k.InstallationType;build=[string]$k.CurrentBuildNumber;ubr=[string]$k.UBR;display=[string]$k.DisplayVersion;arch=[string]$env:PROCESSOR_ARCHITECTURE;name=[string]$env:COMPUTERNAME}
$s=Get-CimInstance Win32_OperatingSystem;if($s){$o.caption=[string]$s.Caption;$o.boot=$s.LastBootUpTime.ToUniversalTime().ToString('s')}
$p=New-Object Collections.ArrayList
foreach($r in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'){foreach($i in Get-ItemProperty $r){if($i.DisplayName -and $i.SystemComponent -ne 1 -and -not $i.ParentKeyName){[void]$p.Add(@{n=[string]$i.DisplayName;v=[string]$i.DisplayVersion;p=[string]$i.Publisher})}}}
$o.programs=$p.ToArray();$o.hotfixes=@(Get-HotFix|ForEach-Object{[string]$_.HotFixID})
'@@SENTINEL-BEGIN@@';ConvertTo-Json -InputObject $o -Compress -Depth 4;'@@SENTINEL-END@@'
PS;

    /** @param Connector $connector the agent's connector (where each address really connects: the server, or a local mock in the test suite) */
    public function __construct(private readonly Connector $connector)
    {
    }

    /** The command line the shell runs: PowerShell with the fixed script, encoded (UTF-16LE, base64) so nothing is quoted. */
    public static function commandArguments(): string
    {
        return '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' . base64_encode((string) mb_convert_encoding(self::SCRIPT, 'UTF-16LE', 'UTF-8'));
    }

    /**
     * Account names as Windows writes them: "DOMAIN\user", "user@domain.example" or "user". No ":" or control characters
     * (they could be read as something else by curl), at most 104 characters.
     */
    public static function validUser(string $u): bool
    {
        return preg_match('/^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,62}\\\\)?[A-Za-z0-9][A-Za-z0-9._ $-]{0,63}(?:@[A-Za-z0-9.-]{1,100})?$/', $u) === 1 && strlen($u) <= 104;
    }

    /** A certificate pin in curl's form: "sha256//" and the base64 SHA-256 of the public key (SubjectPublicKeyInfo). */
    public static function validPin(string $pin): bool
    {
        return preg_match('~^sha256//[A-Za-z0-9+/]{43}=$~', $pin) === 1;
    }

    /** The pin of a PEM certificate, or '' when it can't be read. */
    public static function pinOf(string $pem): string
    {
        $key = @openssl_pkey_get_public($pem);
        $details = $key !== false ? openssl_pkey_get_details($key) : false;
        if (!is_array($details) || !is_string($details['key'] ?? null)) {
            return '';
        }
        $der = base64_decode((string) preg_replace('/-----[^-]+-----|\s+/', '', $details['key']), true);
        return $der === false || $der === '' ? '' : 'sha256//' . base64_encode(hash('sha256', $der, true));
    }

    /**
     * Read the server's certificate over TLS only: no HTTP request and no credential is sent. Returns its pin and its
     * SHA-1 thumbprint (what Windows shows, for an admin to compare; only the pin is trusted), both '' when there is no
     * TLS answer.
     *
     * @return array{pin:string, thumbprint:string}
     */
    public function readCertificate(string $ip, int $port): array
    {
        $none = ['pin' => '', 'thumbprint' => ''];
        try {
            [$host, $realPort] = $this->connector->endpoint($ip, $port);
        } catch (\RuntimeException) {
            return $none;
        }
        $ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true, 'capture_peer_cert' => true,
                                               'SNI_enabled' => false]]);
        $s = @stream_socket_client('ssl://' . Connector::hostPort($host, $realPort), $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $ctx);
        if (!is_resource($s)) {
            return $none;
        }
        $cert = stream_context_get_params($s)['options']['ssl']['peer_certificate'] ?? null;
        fclose($s);
        if ($cert === null || !@openssl_x509_export($cert, $pem)) {
            return $none;
        }
        $pin = self::pinOf((string) $pem);
        return ['pin' => $pin, 'thumbprint' => $pin === '' ? '' : strtoupper((string) openssl_x509_fingerprint($cert, 'sha1'))];
    }

    /**
     * Sign in to one server and read its inventory.
     *
     * @param array{ip:string, port:int, cert_pin:string} $t a target from the signed job
     * @param string $user the account (from the sealed credential)
     * @param string $password the sealed password, opened in memory
     * @return array{ip:string, port:int, status:string, cert_pin:string, cert_thumbprint:string, os:array<string,string>, programs:list<array{name:string, version:string, publisher:string}>,
     *               hotfixes:list<string>, error:string}
     *         status: ok, cert_changed, auth_failed, unreachable, not_ready or error
     */
    public function collect(array $t, string $user, string $password, callable $stop): array
    {
        $out = ['ip' => $t['ip'], 'port' => $t['port'], 'status' => 'error', 'cert_pin' => '', 'cert_thumbprint' => '', 'os' => [], 'programs' => [], 'hotfixes' => [], 'error' => ''];
        if (filter_var($t['ip'], FILTER_VALIDATE_IP) === false || $t['port'] < 1 || $t['port'] > 65535 || ($t['cert_pin'] !== '' && !self::validPin($t['cert_pin']))) {
            $out['error'] = 'invalid target';
            return $out;
        }
        if ($password === '' || !self::validUser($user)) {
            $out['status'] = 'not_ready';
            $out['error'] = 'no Windows sign-in account held';
            return $out;
        }
        if ((curl_version()['features'] & CURL_VERSION_NTLM) === 0) {
            $out['status'] = 'not_ready';
            $out['error'] = 'this agent\'s curl has no NTLM support';
            return $out;
        }
        $pin = $t['cert_pin'];
        if ($pin === '') {
            // First contact: the certificate is read without signing in; it is this run's pin and is reported.
            ['pin' => $pin, 'thumbprint' => $out['cert_thumbprint']] = $this->readCertificate($t['ip'], $t['port']);
            if ($pin === '') {
                $out['status'] = 'unreachable';
                $out['error'] = 'no TLS answer on the WinRM HTTPS port';
                return $out;
            }
            $out['cert_pin'] = $pin;
        }
        if ($stop()) {
            $out['error'] = 'stopped';
            return $out;
        }
        try {
            [$host, $realPort] = $this->connector->endpoint($t['ip'], $t['port']);
        } catch (\RuntimeException $ex) {
            $out['status'] = 'unreachable';
            $out['error'] = mb_substr($ex->getMessage(), 0, 200);
            return $out;
        }
        $session = new WinRmSession('https://' . Connector::hostPort($host, $realPort) . '/wsman', 'https://' . Connector::hostPort($t['ip'], $t['port']) . '/wsman',
            $pin, $user, $password, time() + self::TIMEOUT, \Closure::fromCallable($stop));
        $password = '';
        try {
            $stdout = $session->run('powershell.exe', self::commandArguments(), self::MAX_OUTPUT);
        } catch (WinRmError $e) {
            if ($e->kind === 'pin') {
                $out['status'] = 'cert_changed';
                // The new key, read without credentials.
                ['pin' => $out['cert_pin'], 'thumbprint' => $out['cert_thumbprint']] = $this->readCertificate($t['ip'], $t['port']);
                $out['error'] = 'the server\'s certificate key is not the pinned one';
                return $out;
            }
            $out['status'] = match ($e->kind) {
                'auth' => 'auth_failed',
                'connect' => 'unreachable',
                default => 'error',
            };
            $out['error'] = mb_substr($e->getMessage(), 0, 200);
            return $out;
        } finally {
            $session->close();
        }
        $parsed = self::parse($stdout);
        if ($parsed === null) {
            $out['error'] = 'incomplete or unexpected answer';
            return $out;
        }
        return array_merge($out, $parsed, ['status' => 'ok', 'error' => '']);
    }

    /**
     * What the fixed script printed: the JSON object between the markers, validated. null when the answer isn't whole
     * (no end marker: a cut-short read never replaces a server's program list) or can't be read.
     *
     * @return array{os:array<string,string>, programs:list<array{name:string, version:string, publisher:string}>, hotfixes:list<string>}|null
     */
    public static function parse(string $stdout): ?array
    {
        if (preg_match('/@@SENTINEL-BEGIN@@\s*(\{.*\})\s*@@SENTINEL-END@@/s', $stdout, $m) !== 1) {
            return null;
        }
        $j = json_decode($m[1], true, 8);
        if (!is_array($j) || !is_string($j['build'] ?? null) || preg_match('/^\d{4,6}$/', $j['build']) !== 1) {
            return null;
        }
        $os = ['build' => $j['build'], 'ubr' => is_string($j['ubr'] ?? null) && preg_match('/^\d{1,7}$/', $j['ubr']) === 1 ? $j['ubr'] : ''];
        foreach (['product' => 100, 'edition' => 60, 'install' => 30, 'display' => 20, 'arch' => 20, 'name' => 64, 'caption' => 150, 'boot' => 25] as $field => $max) {
            $os[$field] = self::clean($j[$field] ?? '', $max);
        }
        if ($os['boot'] !== '' && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/', $os['boot']) !== 1) {
            $os['boot'] = '';
        }
        $programs = [];
        $list = $j['programs'] ?? [];
        if (is_array($list) && isset($list['n'])) {
            $list = [$list]; // one program: PowerShell writes the object, not a list
        }
        foreach (is_array($list) ? $list : [] as $p) {
            if (count($programs) >= self::MAX_PROGRAMS) {
                return null; // more than kept: treated as incomplete, like a cut-short read
            }
            $name = is_array($p) ? self::clean($p['n'] ?? '', 200) : '';
            if ($name === '') {
                continue;
            }
            $programs[] = ['name' => $name, 'version' => self::clean($p['v'] ?? '', 100), 'publisher' => self::clean($p['p'] ?? '', 150)];
        }
        $hotfixes = [];
        foreach (is_array($j['hotfixes'] ?? null) ? $j['hotfixes'] : (is_string($j['hotfixes'] ?? null) ? [$j['hotfixes']] : []) as $h) {
            if (is_string($h) && preg_match('/^KB\d{6,8}$/', $h) === 1 && count($hotfixes) < self::MAX_HOTFIXES) {
                $hotfixes[$h] = true;
            }
        }
        return ['os' => $os, 'programs' => $programs, 'hotfixes' => array_keys($hotfixes)];
    }

    /** A line of untrusted text: printable, single-line, cut short. */
    public static function clean(mixed $v, int $max): string
    {
        return is_string($v) ? mb_substr(trim((string) preg_replace('/[\x00-\x1f\x7f]+/u', ' ', (string) mb_convert_encoding($v, 'UTF-8', 'UTF-8'))), 0, $max) : '';
    }
}
