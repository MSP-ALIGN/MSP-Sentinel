<?php

declare(strict_types=1);

namespace Sentinel\System;

use Sentinel\Core\Config;

/**
 * Backups and restores: the database (mysqldump), the config file and the
 * storage folder, in one .tar.gz, optionally encrypted.
 *
 * Archive layout: manifest.json (version, time, SHA-256 of each file),
 * database.sql, config.json (the config as data, never PHP), storage/...
 * Only files listed in the manifest are ever restored. For unencrypted
 * backups the checksums only catch accidental damage; encryption also
 * proves the file was not changed by someone without the passphrase.
 *
 * Encryption (".enc"): a passphrase is stretched with Argon2id
 * (sodium_crypto_pwhash, random salt), then the archive is encrypted with
 * libsodium secretstream (XChaCha20-Poly1305) in 64 KB chunks. Any change to
 * the file makes decryption fail. File: "MSPSBK1\n" + salt + stream header + chunks.
 *
 * Security assumptions:
 * - A backup holds the app key and the database password (in config.php)
 *   and all client data. Files and folders are created 0600/0700; encrypting
 *   is strongly recommended for copies kept off the server.
 * - Database credentials are passed to mysqldump/mysql in a temporary 0600
 *   options file, never on the command line (visible to other users in ps).
 * - Restoring checks every file against the manifest before touching anything,
 *   and only writes into the configured database, config/ and storage/.
 * - The passphrase comes from the SENTINEL_BACKUP_PASSPHRASE environment
 *   variable or the terminal; it is never logged.
 */
final class Backup
{
    /** Config entries kept from this server on a --with-config restore (programs, folders, trust, update sources). */
    private const LOCAL_ONLY_CONFIG = [
        ['scanner', 'nmap_path'], ['web_update', 'state_dir'], ['tls', 'ca_file'], ['updates', 'url'], ['updates', 'compare_url'],
        ['app', 'trusted_proxies'],
    ];

    private const MAGIC = "MSPSBK1\n";
    private const CHUNK = 65536;

    /** @param string $root Install folder. */
    public function __construct(private readonly Config $config, private readonly string $root, private readonly string $version)
    {
    }

    /**
     * Create a backup in $dir. Returns the file path. Every write is checked and the finished file is read back before
     * it gets its name (1.85.2), so a full disk ends in an error, never in a broken file that looks like a backup.
     *
     * @throws \RuntimeException with a safe message.
     */
    public function create(string $dir, ?string $passphrase): string
    {
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
            throw new \RuntimeException('Cannot create the backup folder ' . $dir);
        }
        @chmod($dir, 0700);
        // Work next to the backups, not in /tmp (often kept in memory): the space needed is where backups are kept anyway.
        // Folders a killed run left behind are removed after a day.
        foreach (glob($dir . '/.msp-sentinel-backup-*', GLOB_ONLYDIR) ?: [] as $left) {
            if (!is_link($left) && (int) @filemtime($left) < time() - 86400) {
                $this->removeTree($left);
            }
        }
        $staging = $this->tempDir($dir);
        $work = $staging . '/work';
        $old = umask(0077);
        try {
            if (!mkdir($work, 0700)) {
                throw new \RuntimeException('Could not create a temporary folder.');
            }
            $this->dump($work . '/database.sql');
            $configPath = getenv('SENTINEL_CONFIG') ?: $this->root . '/config/config.php';
            // The config is stored as DATA (JSON), so restoring never runs code from a backup file.
            $cfg = (static fn (string $p): mixed => require $p)($configPath);
            if (!is_array($cfg) || file_put_contents($work . '/config.json', json_encode($cfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)) === false) {
                throw new \RuntimeException('Could not read the config file.');
            }
            if (is_dir($this->root . '/storage')) {
                // Not earlier backups (they'd nest) and not the CA bundle cache (rebuilt automatically).
                $this->copyTree($this->root . '/storage', $work . '/storage', ['backups/', 'ca/']);
            }
            $files = [];
            foreach ($this->listFiles($work) as $rel) {
                $files[$rel] = hash_file('sha256', $work . '/' . $rel);
            }
            if (file_put_contents($work . '/manifest.json', json_encode(['product' => 'msp-sentinel', 'version' => $this->version, 'created_at' => gmdate('Y-m-d\TH:i:s\Z'), 'files' => $files], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)) === false) {
                throw new \RuntimeException('Could not write the backup (is the disk full?).');
            }
            // The system's tar (1.85.2), not PharData: that silently kept only size modulo 4 GB of a larger database dump.
            $gz = $staging . '/backup.tar.gz';
            $top = array_values(array_diff(scandir($work) ?: [], ['.', '..']));
            $this->run([$this->findBinary(['tar'], 'tar'), '--create', '--gzip', '--file=' . $gz, '--directory=' . $work, '--owner=0', '--group=0', '--numeric-owner', '--', ...$top],
                null, 'Could not write the backup (is the disk full?)');
            $this->removeTree($work); // free the space before the next copy is written
            $name = 'msp-sentinel-backup-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(3)) . '.tar.gz';
            $ready = $gz;
            if ($passphrase !== null) {
                $name .= '.enc';
                $ready = $gz . '.enc';
                self::encryptFile($gz, $ready, $passphrase);
                // Read the finished file back: it must decrypt to exactly what was packed.
                if (!hash_equals((string) hash_file('sha256', $gz), self::decryptedHash($ready, $passphrase))) {
                    throw new \RuntimeException('The encrypted backup did not read back correctly.');
                }
                @unlink($gz);
            } else {
                $this->run([$this->findBinary(['gzip'], 'gzip'), '--test', $gz], null, 'The backup did not read back correctly');
            }
            self::sync($ready);
            @chmod($ready, 0600);
            // Only a finished, checked file gets a backup's name; both are in one folder, so this is a plain rename.
            if (!@rename($ready, $dir . '/' . $name)) {
                throw new \RuntimeException('Could not put the backup in ' . $dir . '.');
            }
            return $dir . '/' . $name;
        } finally {
            umask($old);
            $this->removeTree($staging);
        }
    }

    /**
     * Keep only the newest $keep backups in $dir. Returns how many were removed.
     */
    public static function prune(string $dir, int $keep): int
    {
        $files = glob($dir . '/msp-sentinel-backup-*.tar.gz*') ?: [];
        rsort($files); // names sort by time
        $removed = 0;
        foreach (array_slice($files, max(1, $keep)) as $f) {
            if (@unlink($f)) {
                $removed++;
            }
        }
        return $removed;
    }

    /**
     * Check and unpack a backup into a temporary folder. Returns [folder, manifest].
     *
     * @return array{0:string, 1:array<string,mixed>}
     * @throws \RuntimeException if it is damaged, the passphrase is wrong, or a file doesn't match the manifest.
     */
    public function open(string $file, ?string $passphrase): array
    {
        if (!is_file($file)) {
            throw new \RuntimeException('Backup file not found.');
        }
        // Next to the backup file when that folder is writable (it can be larger than /tmp), else the system's.
        $work = $this->tempDir(is_writable(dirname($file)) ? dirname($file) : null);
        try {
            $gz = $work . '/backup.tar.gz';
            if (str_ends_with($file, '.enc')) {
                if ($passphrase === null) {
                    throw new \RuntimeException('This backup is encrypted: set SENTINEL_BACKUP_PASSPHRASE or enter the passphrase.');
                }
                self::decryptFile($file, $gz, $passphrase);
            } elseif (!copy($file, $gz)) {
                throw new \RuntimeException('Could not copy the backup (is the disk full?).');
            }
            $out = $work . '/files';
            mkdir($out, 0700);
            $tar = $this->findBinary(['tar'], 'tar');
            // Only plain files and folders with safe names, checked before anything is unpacked: no links, no paths that
            // would escape the folder.
            foreach (explode("\n", trim($this->output([$tar, '--list', '--verbose', '--gzip', '--numeric-owner', '--file=' . $gz], 'The backup could not be read'))) as $line) {
                if (preg_match('~^([-d])\S*\s+\S+\s+\d+\s+\S+\s+\S+\s(.+)$~', $line, $m) !== 1 || str_starts_with($m[2], '/') || self::climbs($m[2])) {
                    throw new \RuntimeException('The backup contains an unsafe path.');
                }
            }
            $this->run([$tar, '--extract', '--gzip', '--file=' . $gz, '--directory=' . $out, '--no-same-owner', '--no-same-permissions', '--keep-old-files'], null, 'The backup could not be unpacked');
            $manifest = json_decode((string) @file_get_contents($out . '/manifest.json'), true);
            if (!is_array($manifest) || ($manifest['product'] ?? '') !== 'msp-sentinel' || !is_array($manifest['files'] ?? null)) {
                throw new \RuntimeException('This is not an MSP Sentinel backup (no valid manifest).');
            }
            foreach ($manifest['files'] as $rel => $sha) {
                if (!is_string($rel) || self::climbs($rel) || !is_file($out . '/' . $rel) || !hash_equals((string) $sha, (string) hash_file('sha256', $out . '/' . $rel))) {
                    throw new \RuntimeException('The backup is damaged: ' . (is_string($rel) ? $rel : '?') . ' does not match its checksum.');
                }
            }
            if (!isset($manifest['files']['database.sql'])) {
                throw new \RuntimeException('The backup has no database dump.');
            }
            return [$work, $manifest];
        } catch (\Throwable $ex) {
            $this->removeTree($work);
            throw $ex instanceof \RuntimeException ? $ex : new \RuntimeException('The backup could not be read: ' . $ex->getMessage());
        }
    }

    /**
     * Restore an opened backup into the configured database (and optionally config and storage).
     *
     * @param string $work Folder returned by open().
     */
    public function restore(string $work, array $manifest, bool $withConfig, bool $withStorage): void
    {
        $files = $work . '/files';
        try {
            $this->import($files . '/database.sql');
            if ($withStorage) {
                // Only files listed (and checked) in the manifest, written fresh: an existing file or a
                // symlink at the destination is removed first, so nothing is written through a link.
                foreach (array_keys($manifest['files']) as $rel) {
                    if (!str_starts_with($rel, 'storage/') || self::climbs($rel) || str_starts_with(basename($rel), '.')) {
                        continue;
                    }
                    $dest = $this->root . '/' . $rel;
                    $this->safeDir(dirname($dest));
                    if (is_link($dest) || file_exists($dest)) {
                        if (is_dir($dest) && !is_link($dest)) {
                            throw new \RuntimeException('Cannot restore ' . $rel . ': a folder is in the way.');
                        }
                        @unlink($dest);
                    }
                    // The folder must still be where it should be (no link swapped in after safeDir) right before
                    // the file is created and again after (1.34 audit): storage/ is writable by the web server's
                    // group while the restore runs as root. A mismatch stops the restore before anything is written
                    // or, after creating, before content or permissions go anywhere.
                    $expectedDir = (realpath($this->root) ?: $this->root) . substr(dirname($dest), strlen($this->root));
                    if (realpath(dirname($dest)) !== $expectedDir) {
                        throw new \RuntimeException('Refusing to restore ' . $rel . ': its folder changed during the restore.');
                    }
                    $in = fopen($files . '/' . $rel, 'rb');
                    $out = @fopen($dest, 'xb'); // fails if anything (including a link) appeared meanwhile
                    if ($out !== false && realpath(dirname($dest)) !== $expectedDir) {
                        fclose($out);
                        throw new \RuntimeException('Refusing to restore ' . $rel . ': its folder changed during the restore (an empty file may have been left; check storage/).');
                    }
                    if ($in === false || $out === false || stream_copy_to_stream($in, $out) === false) {
                        throw new \RuntimeException('Could not write ' . $rel . '.');
                    }
                    fclose($in);
                    fclose($out);
                    if (!is_link($dest)) {
                        @chmod($dest, 0660); // group "sentinel": both the web server and the worker can use it
                    }
                }
            }
            if ($withConfig) {
                $configPath = getenv('SENTINEL_CONFIG') ?: $this->root . '/config/config.php';
                $restored = $this->backupConfig($work);
                $current = is_file($configPath) ? (static fn (string $p): mixed => require $p)($configPath) : [];
                if ($restored === null) {
                    throw new \RuntimeException('The backup has no valid config.');
                }
                // Keep THIS server's database connection (a new server has its own database password);
                // everything else, above all the app key, comes from the backup.
                if (is_array($current) && isset($current['db'])) {
                    $restored['db'] = $current['db'];
                }
                // Settings that name programs, folders or trust on THIS server are never taken from a backup file
                // (1.34 audit): a tampered backup could otherwise point the scanner at another program, or the update
                // helper (root) at another folder. This server's values are kept; missing ones fall back to defaults.
                foreach (self::LOCAL_ONLY_CONFIG as [$section, $key]) {
                    if (is_array($current) && is_array($current[$section] ?? null) && array_key_exists($key, $current[$section])) {
                        $restored[$section][$key] = $current[$section][$key];
                    } elseif (is_array($restored[$section] ?? null)) {
                        unset($restored[$section][$key]);
                    }
                }
                unset($restored['testing']);
                if (is_file($configPath) && !@copy($configPath, $configPath . '.before-restore-' . gmdate('Ymd-His'))) {
                    throw new \RuntimeException('Could not keep a copy of the current config (run the restore as root for --with-config).');
                }
                // Writing into the existing file keeps its owner and group. var_export only writes literals.
                if (@file_put_contents($configPath, "<?php\n\n// Restored from a backup on " . gmdate('Y-m-d') . " (database settings kept from this server).\n\nreturn "
                    . var_export($restored, true) . ";\n", LOCK_EX) === false) {
                    throw new \RuntimeException('Could not write the config file (run the restore as root for --with-config).');
                }
                @chmod($configPath, 0640);
            }
        } finally {
            $this->removeTree($work);
        }
    }

    /** True if the backup's app key differs from the current one (2FA and secrets would not decrypt). */
    public function appKeyDiffers(string $work): bool
    {
        $cfg = $this->backupConfig($work);
        return $cfg === null || ($cfg['app_key'] ?? null) !== $this->config->get('app_key');
    }

    /**
     * The config stored in an opened backup, as data (decoded JSON; never executed), or null.
     *
     * @return array<string,mixed>|null
     */
    private function backupConfig(string $work): ?array
    {
        $raw = @file_get_contents($work . '/files/config.json');
        $cfg = is_string($raw) ? json_decode($raw, true, 16) : null;
        return is_array($cfg) && is_string($cfg['app_key'] ?? null) ? $cfg : null;
    }

    /** Create a folder (and parents) inside the install as 2770, refusing symlinks along the way. */
    private function safeDir(string $dir): void
    {
        $rootStorage = $this->root . '/storage';
        if ($dir !== $rootStorage && !str_starts_with($dir, $rootStorage . '/')) {
            throw new \RuntimeException('Refusing to write outside storage/.');
        }
        $path = $this->root;
        foreach (explode('/', substr($dir, strlen($this->root) + 1)) as $part) {
            $path .= '/' . $part;
            if (is_link($path)) {
                throw new \RuntimeException('Refusing to restore through a symbolic link: ' . substr($path, strlen($this->root) + 1));
            }
            if (!is_dir($path)) {
                if (!@mkdir($path, 02770) && !is_dir($path)) {
                    throw new \RuntimeException('Could not create ' . substr($path, strlen($this->root) + 1) . '.');
                }
                @chmod($path, 02770); // mkdir's mode is reduced by the umask; the web server's group needs write access
            }
        }
    }

    /** True when a path has a ".." folder in it (a name like "v1..2.txt" is fine). */
    private static function climbs(string $path): bool
    {
        return preg_match('~(^|/)\.\.(/|$)~', $path) === 1;
    }

    /** Remove an opened backup's temporary folder (when not restoring). */
    public function discard(string $work): void
    {
        $this->removeTree($work);
    }

    /** Encrypt a file with a passphrase (see class notes). */
    public static function encryptFile(string $in, string $out, string $passphrase): void
    {
        $salt = random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $key = sodium_crypto_pwhash(SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES, $passphrase, $salt,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE, SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
        [$state, $header] = sodium_crypto_secretstream_xchacha20poly1305_init_push($key);
        $src = fopen($in, 'rb');
        $dst = fopen($out, 'wb');
        if ($src === false || $dst === false) {
            throw new \RuntimeException('Cannot open files for encryption.');
        }
        self::write($dst, self::MAGIC . $salt . $header);
        $chunk = fread($src, self::CHUNK);
        while (true) {
            $next = feof($src) ? '' : fread($src, self::CHUNK);
            $last = $next === '' || $next === false;
            self::write($dst, sodium_crypto_secretstream_xchacha20poly1305_push($state, (string) $chunk, '',
                $last ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE));
            if ($last) {
                break;
            }
            $chunk = $next;
        }
        fclose($src);
        if (!fflush($dst) || !fclose($dst)) {
            throw new \RuntimeException('Could not write the file (is the disk full?).');
        }
        sodium_memzero($key);
    }

    /**
     * Write all of $data, or throw: a full disk makes fwrite() write less without an exception (1.85.2).
     *
     * @param resource $fh
     */
    private static function write($fh, string $data): void
    {
        if (@fwrite($fh, $data) !== strlen($data)) {
            throw new \RuntimeException('Could not write the file (is the disk full?).');
        }
    }

    /** Flush a finished file to the disk itself, so an error that only shows then is caught. */
    private static function sync(string $file): void
    {
        $fh = @fopen($file, 'r+b');
        if ($fh === false || !@fsync($fh) || !fclose($fh)) {
            throw new \RuntimeException('Could not write the backup to the disk.');
        }
    }

    /** SHA-256 of what an encrypted backup decrypts to, without writing it anywhere. Throws like decryptFile(). */
    private static function decryptedHash(string $in, string $passphrase): string
    {
        $hash = hash_init('sha256');
        self::decryptTo($in, $passphrase, static function (string $data) use ($hash): void {
            hash_update($hash, $data);
        });
        return hash_final($hash);
    }

    /** Decrypt a file made by encryptFile(). Throws on a wrong passphrase, any tampering or a full disk; $out is then removed. */
    public static function decryptFile(string $in, string $out, string $passphrase): void
    {
        $dst = fopen($out, 'wb');
        if ($dst === false) {
            throw new \RuntimeException('Cannot write the decrypted file.');
        }
        try {
            self::decryptTo($in, $passphrase, static function (string $data) use ($dst): void {
                self::write($dst, $data);
            });
            if (!fflush($dst)) {
                throw new \RuntimeException('Could not write the file (is the disk full?).');
            }
            fclose($dst);
        } catch (\Throwable $ex) {
            fclose($dst);
            @unlink($out);
            throw $ex;
        }
    }

    /**
     * Decrypt a file made by encryptFile(), handing each checked piece to $sink. Pieces come before the end of the file is
     * known to be intact, so the caller must discard them when this throws (wrong passphrase, tampering, a cut-off file).
     *
     * @param callable(string):void $sink
     */
    private static function decryptTo(string $in, string $passphrase, callable $sink): void
    {
        $src = @fopen($in, 'rb');
        if ($src === false) {
            throw new \RuntimeException('Cannot open the backup.');
        }
        $length = strlen(self::MAGIC) + SODIUM_CRYPTO_PWHASH_SALTBYTES + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES;
        $head = fread($src, $length);
        if (!is_string($head) || !str_starts_with($head, self::MAGIC) || strlen($head) !== $length) {
            throw new \RuntimeException('Not an encrypted MSP Sentinel backup.');
        }
        $salt = substr($head, strlen(self::MAGIC), SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $header = substr($head, strlen(self::MAGIC) + SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $key = sodium_crypto_pwhash(SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES, $passphrase, $salt,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE, SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
        $state = sodium_crypto_secretstream_xchacha20poly1305_init_pull($header, $key);
        sodium_memzero($key);
        $final = false;
        while (!feof($src)) {
            $c = fread($src, self::CHUNK + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES);
            if ($c === '' || $c === false) {
                break;
            }
            $r = sodium_crypto_secretstream_xchacha20poly1305_pull($state, $c);
            if ($r === false || $final) {
                throw new \RuntimeException('Wrong passphrase, or the backup file is damaged.');
            }
            $sink($r[0]);
            $final = $r[1] === SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL;
        }
        fclose($src);
        if (!$final) {
            throw new \RuntimeException('The backup file is incomplete (truncated).');
        }
    }

    /** Run mysqldump (or mariadb-dump) into $file. */
    private function dump(string $file): void
    {
        $bin = $this->findBinary(['mariadb-dump', 'mysqldump']);
        $opts = $this->optionsFile();
        try {
            $cmd = [$bin, '--defaults-extra-file=' . $opts, '--single-transaction', '--quick', '--hex-blob', '--no-tablespaces',
                    '--default-character-set=utf8mb4', '--skip-comments', '--result-file=' . $file, (string) $this->config->get('db.name')];
            $this->run($cmd, null, 'Database dump failed');
        } finally {
            @unlink($opts);
        }
        if (!is_file($file) || filesize($file) === 0) {
            throw new \RuntimeException('Database dump is empty.');
        }
    }

    /** Import an SQL file with the mysql/mariadb client. */
    private function import(string $file): void
    {
        $bin = $this->findBinary(['mariadb', 'mysql']);
        $opts = $this->optionsFile();
        try {
            // --binary-mode turns off the client's own commands (\! shell, \. source, system, ...) when reading a
            // file, so a tampered dump can only run SQL against Sentinel's own database (1.34 audit); --sandbox (newer
            // MariaDB clients) also refuses file access. The dump is checked for client commands first as well.
            $this->refuseClientCommands($file);
            $cmd = [$bin, '--defaults-extra-file=' . $opts, '--default-character-set=utf8mb4', '--binary-mode'];
            if ($this->clientSupports($bin, '--sandbox')) {
                $cmd[] = '--sandbox';
            }
            $cmd[] = (string) $this->config->get('db.name');
            $this->run($cmd, $file, 'Database restore failed');
        } finally {
            @unlink($opts);
        }
    }

    /**
     * Refuse a dump with a line that starts with a mysql client command (a dump written by mariadb-dump never has
     * one: every line is SQL or a comment). Defence in depth next to --binary-mode.
     */
    private function refuseClientCommands(string $file): void
    {
        $fh = fopen($file, 'rb');
        if ($fh === false) {
            throw new \RuntimeException('Could not read the database dump.');
        }
        try {
            // Long rows (a report's HTML) are read in chunks: only a chunk that starts a new line is checked, since a
            // chunk from the middle of a row can begin with anything (1.34 review).
            $atLineStart = true;
            while (($line = fgets($fh, 1048576)) !== false) {
                $startsLine = $atLineStart;
                $atLineStart = str_ends_with($line, "\n");
                if ($startsLine && preg_match('/^\s*(\\\\[^\s]|(system|source|connect|pager|tee|use)\b)/i', $line) === 1) {
                    throw new \RuntimeException('The database dump contains client commands, which a Sentinel backup never has. It was not restored.');
                }
            }
        } finally {
            fclose($fh);
        }
    }

    /** Whether the database client knows an option (from its --help text). */
    private function clientSupports(string $bin, string $option): bool
    {
        $proc = proc_open([$bin, '--help'], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        if (!is_resource($proc)) {
            return false;
        }
        $help = (string) stream_get_contents($pipes[1]);
        proc_close($proc);
        return preg_match('/^\s*' . preg_quote($option, '/') . '\s/m', $help) === 1;
    }

    /**
     * Run a command without a shell. $stdinFile is fed to stdin.
     *
     * @param list<string> $cmd
     */
    private function run(array $cmd, ?string $stdinFile, string $what): void
    {
        $proc = proc_open($cmd, [0 => $stdinFile !== null ? ['file', $stdinFile, 'r'] : ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) {
            throw new \RuntimeException($what . ': could not start ' . basename($cmd[0]) . '.');
        }
        $err = (string) stream_get_contents($pipes[2]);
        $code = proc_close($proc);
        if ($code !== 0) {
            throw new \RuntimeException($what . ': ' . mb_substr(trim($err), 0, 300));
        }
    }

    /**
     * Like run(), returning what the command printed (at most 64 MB).
     *
     * @param list<string> $cmd
     */
    private function output(array $cmd, string $what): string
    {
        $proc = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        if (!is_resource($proc)) {
            throw new \RuntimeException($what . ': could not start ' . basename($cmd[0]) . '.');
        }
        $out = (string) stream_get_contents($pipes[1], 67108864);
        fclose($pipes[1]);
        if (proc_close($proc) !== 0) {
            throw new \RuntimeException($what . '.');
        }
        return $out;
    }

    /** A temporary 0600 client options file with the database credentials. */
    private function optionsFile(): string
    {
        $path = sys_get_temp_dir() . '/msp-sentinel-db-' . bin2hex(random_bytes(8)) . '.cnf';
        $old = umask(0077);
        $q = static fn (string $v): string => '"' . addcslashes($v, "\\\"") . '"';
        file_put_contents($path, "[client]\nhost=" . $q((string) $this->config->get('db.host')) . "\nport=" . (int) $this->config->get('db.port', 3306)
            . "\nuser=" . $q((string) $this->config->get('db.user')) . "\npassword=" . $q((string) $this->config->get('db.pass', '')) . "\n");
        umask($old);
        return $path;
    }

    /** First binary found on PATH (or in /usr/bin). */
    private function findBinary(array $names, string $package = 'the MariaDB client'): string
    {
        foreach ($names as $n) {
            foreach (array_merge(explode(':', (string) getenv('PATH')), ['/usr/bin', '/usr/local/bin']) as $d) {
                if ($d !== '' && is_executable($d . '/' . $n)) {
                    return $d . '/' . $n;
                }
            }
        }
        throw new \RuntimeException('Not found: ' . implode(' or ', $names) . ' (install ' . $package . ').');
    }

    /** A new private temporary folder: hidden inside $base, or in the system's temporary folder. */
    private function tempDir(?string $base = null): string
    {
        $dir = ($base !== null ? rtrim($base, '/') . '/.' : sys_get_temp_dir() . '/') . 'msp-sentinel-backup-' . bin2hex(random_bytes(8));
        if (!@mkdir($dir, 0700)) {
            throw new \RuntimeException('Could not create a temporary folder in ' . dirname($dir) . '.');
        }
        return $dir;
    }

    /**
     * Files below $dir, relative, sorted. Folders matching $skip (relative prefixes such
     * as "backups/") and dot-folders are pruned during the walk, so an unreadable skipped
     * folder can't break a backup.
     *
     * @param list<string> $skip
     * @return list<string>
     */
    private function listFiles(string $dir, array $skip = []): array
    {
        $out = [];
        $filter = new \RecursiveCallbackFilterIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            static function (\SplFileInfo $f) use ($dir, $skip): bool {
                $rel = substr($f->getPathname(), strlen($dir) + 1);
                if (str_starts_with($f->getFilename(), '.') || $f->isLink()) {
                    return false;
                }
                foreach ($skip as $prefix) {
                    if (str_starts_with($rel . ($f->isDir() ? '/' : ''), $prefix)) {
                        return false;
                    }
                }
                return true;
            });
        foreach (new \RecursiveIteratorIterator($filter) as $f) {
            if ($f->isFile()) {
                $out[] = substr($f->getPathname(), strlen($dir) + 1);
            }
        }
        sort($out);
        return $out;
    }

    /**
     * Copy a folder tree into a private temporary folder (regular files only; links and dotfiles are skipped).
     *
     * @param list<string> $skip Relative path prefixes to leave out.
     */
    private function copyTree(string $from, string $to, array $skip = []): void
    {
        foreach ($this->listFiles($from, $skip) as $rel) {
            $dest = $to . '/' . $rel;
            if (!is_dir(dirname($dest)) && !mkdir(dirname($dest), 0700, true)) {
                throw new \RuntimeException('Could not create a temporary folder.');
            }
            if (!copy($from . '/' . $rel, $dest)) {
                throw new \RuntimeException('Could not copy ' . $rel . '.');
            }
        }
    }

    /** Delete a folder tree. */
    private function removeTree(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() && !$f->isLink() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir($dir);
    }
}
