<?php

declare(strict_types=1);

namespace Sentinel\Snmp;

use Sentinel\Directory\Ber;
use Sentinel\Directory\BerException;
use Sentinel\Scanning\Connector;

/**
 * A minimal, read-only SNMP client (1.71) for the on-premises agent: one GetRequest for a fixed list of system OIDs
 * (description, object ID, uptime, name, and the model and firmware OIDs of a few brands), over SNMPv2c or SNMPv3.
 *
 * SNMPv3 (RFC 3412/3414): user-based security with authentication HMAC-SHA-96 (usmHMACSHAAuthProtocol) or
 * HMAC-SHA-256-192 (RFC 7860), and privacy AES-128-CFB (RFC 3826) or none. The engine ID, boots and time come from a
 * discovery request first. Keys: password-to-key (1 MB expansion) localized to the engine ID (RFC 3414 A.2).
 * Responses are authenticated (their HMAC checked) before anything in them is used.
 *
 * Only GetRequest is ever sent: nothing is written to any device, no walk. Each request waits TIMEOUT seconds, tried
 * once more on silence. Connections go through the Connector (in the test suite only to local mocks).
 *
 * Untrusted: every byte a device sends. BER is parsed with length checks (Directory\Ber), values are cut short and
 * cleaned by the caller. The credentials come from the agent's sealed store and are never logged or returned.
 */
final class SnmpClient
{
    /** The OIDs read from every device (one request). Unknown ones come back as noSuchObject, which is fine. */
    public const OIDS = [
        'descr' => '1.3.6.1.2.1.1.1.0',
        'object_id' => '1.3.6.1.2.1.1.2.0',
        'uptime' => '1.3.6.1.2.1.1.3.0',
        'name' => '1.3.6.1.2.1.1.5.0',
        'fortinet_version' => '1.3.6.1.4.1.12356.101.4.1.1.0',   // FORTINET-FORTIGATE-MIB fgSysVersion
        'sonicwall_model' => '1.3.6.1.4.1.8741.2.1.1.1.0',        // SNWL-COMMON-MIB snwlSysModel
        'sonicwall_firmware' => '1.3.6.1.4.1.8741.2.1.1.3.0',     // snwlSysFirmwareVersion
        'unifi_model' => '1.3.6.1.4.1.41112.1.6.3.3.0',           // UBNT-UniFi-MIB unifiApSystemModel
        'unifi_version' => '1.3.6.1.4.1.41112.1.6.3.6.0',         // unifiApSystemVersion
    ];
    private const MAX_READ = 65507;
    private const AUTH = ['SHA' => ['sha1', 12], 'SHA256' => ['sha256', 24]];

    public function __construct(private readonly Connector $connector, private readonly float $timeout = 1.0)
    {
    }

    /**
     * Read the system OIDs of one device.
     *
     * @param array{version:string, community?:string, user?:string, auth?:string, auth_pass?:string, priv?:string, priv_pass?:string} $c
     * @return array{ok:bool, version:string, values:array<string,string>, error:string}
     */
    public function get(string $ip, array $c): array
    {
        $version = ($c['version'] ?? '') === '3' ? '3' : '2c';
        try {
            $values = $version === '3' ? $this->getV3($ip, $c) : $this->getV2c($ip, (string) ($c['community'] ?? ''));
        } catch (SnmpException | BerException $ex) {
            return ['ok' => false, 'version' => $version, 'values' => [], 'error' => $ex->getMessage()];
        } catch (\Throwable) {
            // Anything else a malformed answer could cause: this device fails, the scan goes on.
            return ['ok' => false, 'version' => $version, 'values' => [], 'error' => 'The device sent an answer that could not be read.'];
        }
        return ['ok' => true, 'version' => $version, 'values' => $values, 'error' => ''];
    }

    /** @return array<string,string> */
    private function getV2c(string $ip, string $community): array
    {
        if ($community === '') {
            throw new SnmpException('No community string.');
        }
        $id = random_int(1, 0x7FFFFFFF);
        $msg = Ber::seq(Ber::int(1), Ber::str($community), self::getPdu($id));
        $answer = $this->exchange($ip, $msg);
        $top = Ber::children(Ber::read($answer)['value']);
        if (count($top) < 3 || Ber::toInt($top[0]['value']) !== 1 || $top[1]['value'] !== $community) {
            throw new SnmpException('Not an SNMPv2c answer.');
        }
        return self::response($top[2], $id);
    }

    /** @return array<string,string> */
    private function getV3(string $ip, array $c): array
    {
        $user = (string) ($c['user'] ?? '');
        $auth = strtoupper((string) ($c['auth'] ?? 'SHA'));
        $priv = strtoupper((string) ($c['priv'] ?? 'AES'));
        if ($user === '' || !isset(self::AUTH[$auth]) || !in_array($priv, ['AES', 'NONE'], true) || (string) ($c['auth_pass'] ?? '') === ''
            || ($priv === 'AES' && (string) ($c['priv_pass'] ?? '') === '')) {
            throw new SnmpException('Incomplete SNMPv3 settings.');
        }
        [$hash, $macLen] = self::AUTH[$auth];
        // Discovery: an unauthenticated request; the device reports its engine ID, boots and time.
        $engine = $this->discover($ip);
        $authKey = self::localizeKey($this->masterKey((string) $c['auth_pass'], $hash), $engine['engine_id'], $hash);
        $privKey = $priv === 'AES' ? substr(self::localizeKey($this->masterKey((string) $c['priv_pass'], $hash), $engine['engine_id'], $hash), 0, 16) : '';
        for ($attempt = 0; $attempt < 2; $attempt++) {
            $id = random_int(1, 0x7FFFFFFF);
            $msgId = random_int(1, 0x7FFFFFFF);
            $time = $engine['time'] + (time() - $engine['at']);
            $scoped = Ber::seq(Ber::str($engine['engine_id']), Ber::str(''), self::getPdu($id));
            $salt = $priv === 'AES' ? random_bytes(8) : '';
            $data = $priv === 'AES' ? Ber::str(self::aes($scoped, $privKey, $engine['boots'], $time, $salt, true)) : $scoped;
            [$msg, $macAt] = self::v3Message($msgId, $priv === 'AES' ? 0x07 : 0x05, $engine['engine_id'], $engine['boots'], $time, $user, $macLen, $salt, $data);
            $msg = substr_replace($msg, substr(hash_hmac($hash, $msg, $authKey, true), 0, $macLen), $macAt, $macLen);
            $answer = $this->exchange($ip, $msg);
            $r = self::parseV3($answer, $authKey, $hash, $macLen);
            if ($r['msg_id'] !== $msgId) {
                throw new SnmpException('Unexpected SNMPv3 answer.');
            }
            $pduRaw = $r['data'];
            if (($r['flags'] & 0x02) !== 0) {
                if ($privKey === '') {
                    throw new SnmpException('The device encrypted its answer, but privacy is off in the settings.');
                }
                $pduRaw = self::aes($r['data'], $privKey, $r['boots'], $r['time'], $r['salt'], false);
            }
            $scopedParts = Ber::children(Ber::read($pduRaw)['value']);
            if (count($scopedParts) < 3) {
                throw new SnmpException('Bad SNMPv3 scoped PDU.');
            }
            $pdu = $scopedParts[2];
            if ($pdu['tag'] === 0xA8) {
                // An authenticated report: our clock was outside the time window; use the device's and try once more.
                $oid = self::reportOid($pdu);
                if ($oid === '1.3.6.1.6.3.15.1.1.2.0' && $attempt === 0 && ($r['flags'] & 0x01) !== 0) {
                    $engine['boots'] = $r['boots'];
                    $engine['time'] = $r['time'];
                    $engine['at'] = time();
                    continue;
                }
                throw new SnmpException(self::reportText($oid));
            }
            if (($r['flags'] & 0x01) === 0) {
                throw new SnmpException('The device answered without authentication.');
            }
            if ($priv === 'AES' && ($r['flags'] & 0x02) === 0) {
                throw new SnmpException('The device answered without encryption although privacy was requested.');
            }
            // snmpEngineTime (seconds since the engine last booted, 31 bits) doesn't wrap like the 32-bit sysUpTime.
            return self::response($pdu, $id) + ['engine_time' => (string) $r['time']];
        }
        throw new SnmpException('The device clock could not be matched.');
    }

    /** Password-to-key results of this scan (the 1 MB expansion is done once per password, not per device). @var array<string,string> */
    private array $masterKeys = [];

    private function masterKey(string $password, string $hash): string
    {
        return $this->masterKeys[$hash . "\0" . hash('sha256', $password)] ??= self::passwordToKey($password, $hash);
    }

    /** @return array{engine_id:string, boots:int, time:int, at:int} */
    private function discover(string $ip): array
    {
        $msgId = random_int(1, 0x7FFFFFFF);
        [$msg] = self::v3Message($msgId, 0x04, '', 0, 0, '', 0, '', Ber::seq(Ber::str(''), Ber::str(''), self::getPdu(random_int(1, 0x7FFFFFFF), [])));
        $answer = $this->exchange($ip, $msg);
        $r = self::parseV3($answer, null, 'sha1', 0);
        if ($r['engine_id'] === '' || strlen($r['engine_id']) > 32) {
            throw new SnmpException('The device did not report an SNMPv3 engine ID (is SNMPv3 on?).');
        }
        return ['engine_id' => $r['engine_id'], 'boots' => $r['boots'], 'time' => $r['time'], 'at' => time()];
    }

    /**
     * An SNMPv3 message with a zero placeholder where the HMAC goes.
     *
     * @return array{0:string, 1:int} the message and the offset of the HMAC placeholder
     */
    public static function v3Message(int $msgId, int $flags, string $engineId, int $boots, int $time, string $user, int $macLen, string $salt, string $data): array
    {
        $version = Ber::int(3);
        $global = Ber::seq(Ber::int($msgId), Ber::int(self::MAX_READ), Ber::str(chr($flags)), Ber::int(3));
        $head = Ber::str($engineId) . Ber::int($boots) . Ber::int($time) . Ber::str($user);
        $authTlv = Ber::str(str_repeat("\0", $macLen));
        $secContent = $head . $authTlv . Ber::str($salt);
        $secSeq = Ber::seq($secContent);
        $secOctet = Ber::str($secSeq);
        $content = $version . $global . $secOctet . $data;
        $msg = Ber::tlv(Ber::SEQUENCE, $content);
        $macAt = (strlen($msg) - strlen($content)) + strlen($version) + strlen($global) + (strlen($secOctet) - strlen($secSeq))
            + (strlen($secSeq) - strlen($secContent)) + strlen($head) + (strlen($authTlv) - $macLen);
        return [$msg, $macAt];
    }

    /**
     * Parse an SNMPv3 message: its header, security parameters and data (still encrypted when the privacy flag is set).
     * With a key, the HMAC is checked (a message flagged as authenticated must carry the right one).
     *
     * @return array{msg_id:int, flags:int, engine_id:string, boots:int, time:int, user:string, salt:string, data:string}
     */
    public static function parseV3(string $msg, ?string $authKey, string $hash, int $macLen): array
    {
        $top = Ber::read($msg);
        if ($top['tag'] !== Ber::SEQUENCE) {
            throw new SnmpException('Not an SNMP message.');
        }
        $start = $top['end'] - strlen($top['value']);
        $parts = Ber::children($top['value']);
        if (count($parts) < 4 || Ber::toInt($parts[0]['value']) !== 3) {
            throw new SnmpException('Not an SNMPv3 answer (does the device use SNMPv3?).');
        }
        $global = Ber::children($parts[1]['value']);
        if (count($global) < 4 || strlen($global[2]['value']) !== 1 || Ber::toInt($global[3]['value']) !== 3) {
            throw new SnmpException('Bad SNMPv3 header.');
        }
        $flags = ord($global[2]['value']);
        $secSeq = Ber::read($parts[2]['value']);
        $sec = Ber::children($secSeq['value']);
        if (count($sec) < 6) {
            throw new SnmpException('Bad SNMPv3 security parameters.');
        }
        if (($flags & 0x01) !== 0 && $authKey !== null) {
            // Where the HMAC sits in the whole message: zero it and compare.
            $secOffset = $start + ($parts[2]['end'] - strlen($parts[2]['value']));
            $secValueOffset = $secOffset + ($secSeq['end'] - strlen($secSeq['value']));
            $macOffset = $secValueOffset + ($sec[4]['end'] - strlen($sec[4]['value']));
            $mac = $sec[4]['value'];
            if (strlen($mac) !== $macLen) {
                throw new SnmpException('Wrong authentication code length (check the authentication protocol).');
            }
            $zeroed = substr_replace($msg, str_repeat("\0", $macLen), $macOffset, $macLen);
            if (!hash_equals(substr(hash_hmac($hash, $zeroed, $authKey, true), 0, $macLen), $mac)) {
                throw new SnmpException('The answer did not authenticate (wrong authentication password or protocol).');
            }
        }
        $boots = Ber::toInt($sec[1]['value']);
        $time = Ber::toInt($sec[2]['value']);
        if ($boots < 0 || $boots > 0x7FFFFFFF || $time < 0 || $time > 0x7FFFFFFF) {
            throw new SnmpException('Bad SNMPv3 engine boots or time.'); // RFC 3414: 0..2147483647
        }
        return ['msg_id' => Ber::toInt($global[0]['value']), 'flags' => $flags, 'engine_id' => $sec[0]['value'], 'boots' => $boots,
            'time' => $time, 'user' => $sec[3]['value'], 'salt' => $sec[5]['value'],
            // Encrypted: the ciphertext (the OCTET STRING's content); plain: the whole scoped PDU (SEQUENCE).
            'data' => ($flags & 0x02) !== 0 ? $parts[3]['value'] : substr($top['value'], $parts[2]['end'], $parts[3]['end'] - $parts[2]['end'])];
    }

    /** RFC 3414 A.2.1: a password expanded to 1 MB and hashed. */
    public static function passwordToKey(string $password, string $hash): string
    {
        $ctx = hash_init($hash);
        $chunk = str_repeat($password, (int) ceil(64 / strlen($password)) + 1);
        $len = strlen($password);
        for ($count = 0; $count < 1048576; $count += 64) {
            $offset = $count % $len;
            hash_update($ctx, substr($chunk, $offset, 64));
        }
        return hash_final($ctx, true);
    }

    /** RFC 3414 A.2.2: the key localized to one engine. */
    public static function localizeKey(string $key, string $engineId, string $hash): string
    {
        return hash($hash, $key . $engineId . $key, true);
    }

    /** RFC 3826: AES-128-CFB with IV = engine boots, engine time and the 8-byte salt. */
    public static function aes(string $data, string $key16, int $boots, int $time, string $salt, bool $encrypt): string
    {
        if (strlen($salt) !== 8) {
            throw new SnmpException('Bad privacy parameters.');
        }
        $iv = pack('N', $boots) . pack('N', $time) . $salt;
        $out = $encrypt ? openssl_encrypt($data, 'aes-128-cfb', $key16, OPENSSL_RAW_DATA, $iv) : openssl_decrypt($data, 'aes-128-cfb', $key16, OPENSSL_RAW_DATA, $iv);
        if ($out === false) {
            throw new SnmpException('The answer could not be decrypted (wrong privacy password?).');
        }
        return $out;
    }

    /** A GetRequest PDU for the given OIDs (default: OIDS). */
    public static function getPdu(int $requestId, ?array $oids = null): string
    {
        $binds = '';
        foreach ($oids ?? array_values(self::OIDS) as $oid) {
            $binds .= Ber::seq(self::encodeOid($oid), "\x05\x00");
        }
        return Ber::tlv(0xA0, Ber::int($requestId) . Ber::int(0) . Ber::int(0) . Ber::seq($binds));
    }

    /** Dotted OID to BER. */
    public static function encodeOid(string $oid): string
    {
        $p = array_map('intval', explode('.', $oid));
        $body = chr(40 * $p[0] + $p[1]);
        foreach (array_slice($p, 2) as $n) {
            $b = chr($n & 0x7F);
            $n >>= 7;
            while ($n > 0) {
                $b = chr(0x80 | ($n & 0x7F)) . $b;
                $n >>= 7;
            }
            $body .= $b;
        }
        return Ber::tlv(0x06, $body);
    }

    /** BER OID value to dotted. */
    public static function decodeOid(string $v): string
    {
        if ($v === '') {
            return '';
        }
        $first = ord($v[0]);
        $out = [intdiv($first, 40) > 2 ? 2 : intdiv($first, 40), $first >= 80 ? $first - 80 : $first % 40];
        $n = 0;
        for ($i = 1, $len = strlen($v); $i < $len; $i++) {
            $n = ($n << 7) | (ord($v[$i]) & 0x7F);
            if ((ord($v[$i]) & 0x80) === 0) {
                $out[] = $n;
                $n = 0;
            }
            if ($n > 0xFFFFFFFF) {
                throw new SnmpException('OID too long.');
            }
        }
        return implode('.', $out);
    }

    /**
     * The values of a GetResponse, by OIDS name (missing ones left out).
     *
     * @param array{tag:int, value:string, end:int} $pdu
     * @return array<string,string>
     */
    private static function response(array $pdu, int $id): array
    {
        if ($pdu['tag'] !== 0xA2) {
            throw new SnmpException('Not a GetResponse.');
        }
        $f = Ber::children($pdu['value']);
        if (count($f) < 4 || Ber::toInt($f[0]['value']) !== $id) {
            throw new SnmpException('Unexpected answer.');
        }
        if (Ber::toInt($f[1]['value']) !== 0) {
            throw new SnmpException('The device answered with SNMP error ' . Ber::toInt($f[1]['value']) . '.');
        }
        $byOid = array_flip(self::OIDS);
        $out = [];
        foreach (Ber::children($f[3]['value'], 50) as $vb) {
            $pair = Ber::children($vb['value']);
            if (count($pair) < 2 || $pair[0]['tag'] !== 0x06) {
                continue;
            }
            $name = $byOid[self::decodeOid($pair[0]['value'])] ?? null;
            $val = $pair[1];
            if ($name === null || in_array($val['tag'], [0x05, 0x80, 0x81, 0x82], true)) {
                continue; // not asked for, or noSuchObject / noSuchInstance / endOfMibView
            }
            $out[$name] = match ($val['tag']) {
                0x06 => self::decodeOid($val['value']),
                0x02, 0x41, 0x42, 0x43, 0x47 => (string) self::unsigned($val['value']),
                default => $val['value'],
            };
        }
        return $out;
    }

    private static function unsigned(string $v): int
    {
        $n = 0;
        foreach (str_split(substr($v, -8)) as $c) {
            $n = ($n << 8) | ord($c);
        }
        return max(0, $n);
    }

    /** The OID of the first varbind of a Report PDU. @param array{tag:int, value:string, end:int} $pdu */
    private static function reportOid(array $pdu): string
    {
        $f = Ber::children($pdu['value']);
        $binds = isset($f[3]) ? Ber::children($f[3]['value'], 10) : [];
        $pair = isset($binds[0]) ? Ber::children($binds[0]['value']) : [];
        return isset($pair[0]) && $pair[0]['tag'] === 0x06 ? self::decodeOid($pair[0]['value']) : '';
    }

    private static function reportText(string $oid): string
    {
        return match ($oid) {
            '1.3.6.1.6.3.15.1.1.3.0' => 'The device does not know this SNMPv3 user name.',
            '1.3.6.1.6.3.15.1.1.5.0' => 'Wrong SNMPv3 authentication password or protocol.',
            '1.3.6.1.6.3.15.1.1.6.0' => 'Wrong SNMPv3 privacy password or protocol.',
            '1.3.6.1.6.3.15.1.1.1.0' => 'The device does not accept this security level (check authentication and privacy).',
            '1.3.6.1.6.3.15.1.1.2.0' => 'The device clock could not be matched.',
            default => 'The device refused the request.',
        };
    }

    /** One request and its answer (one retry on silence). */
    private function exchange(string $ip, string $msg): string
    {
        try {
            [$host, $port] = $this->connector->endpoint($ip, 161);
        } catch (\RuntimeException) {
            throw new SnmpException('Not allowed to contact this address.');
        }
        for ($try = 0; $try < 2; $try++) {
            $fp = @stream_socket_client('udp://' . Connector::hostPort($host, $port), $errno, $errstr, $this->timeout);
            if ($fp === false) {
                throw new SnmpException('Could not open a UDP socket.');
            }
            stream_set_timeout($fp, (int) floor($this->timeout), (int) (($this->timeout - floor($this->timeout)) * 1000000));
            @fwrite($fp, $msg);
            $answer = (string) @fread($fp, self::MAX_READ);
            fclose($fp);
            if ($answer !== '') {
                return $answer;
            }
        }
        throw new SnmpException('No answer (SNMP off, blocked, or wrong credentials).');
    }
}
