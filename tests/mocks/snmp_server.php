<?php

declare(strict_types=1);

/**
 * Mock SNMP device for the network-device tests (1.71), on 127.0.0.1 only (UDP). Answers GetRequests like a real
 * agent: SNMPv2c with one community, and SNMPv3 with one user (HMAC-SHA or HMAC-SHA-256 authentication, AES-128 or no
 * privacy), including engine discovery and USM error reports. Values come from a JSON file. Never contacts anything.
 *
 * Usage: snmp_server.php <port> <device.json>
 *   device.json: {"engine_id": hex, "community": "...", "user": {"name","auth","auth_pass","priv","priv_pass"},
 *                 "values": {"<oid>": ["s"|"oid"|"ticks", value]}}
 */

require dirname(__DIR__, 2) . '/src/bootstrap.php';

use Sentinel\Directory\Ber;
use Sentinel\Snmp\SnmpClient;

[$self, $port, $file] = $argv + [null, '0', ''];
$dev = json_decode((string) file_get_contents($file), true);
$engine = hex2bin((string) $dev['engine_id']);
$boots = 3;
// The engine time follows the device's uptime (sysUpTime in hundredths of a second), as a real device's does.
$start = time() - (isset($dev['values']['1.3.6.1.2.1.1.3.0'][1]) ? intdiv((int) $dev['values']['1.3.6.1.2.1.1.3.0'][1], 100) : 1000);
$sock = stream_socket_server("udp://127.0.0.1:{$port}", $errno, $errstr, STREAM_SERVER_BIND);

/** The GetResponse varbinds for the requested OIDs (noSuchObject for unknown ones). */
$respond = static function (string $pdu) use ($dev): string {
    $f = Ber::children(Ber::read($pdu)['value']);
    $id = Ber::toInt($f[0]['value']);
    $binds = '';
    foreach (Ber::children($f[3]['value']) as $vb) {
        $oidTlv = Ber::children($vb['value'])[0];
        $oid = SnmpClient::decodeOid($oidTlv['value']);
        $v = $dev['values'][$oid] ?? null;
        $val = match ($v[0] ?? '') {
            's' => Ber::str((string) $v[1]),
            'oid' => SnmpClient::encodeOid((string) $v[1]),
            'ticks' => Ber::int((int) $v[1], 0x43),
            default => "\x80\x00", // noSuchObject
        };
        $binds .= Ber::seq(Ber::tlv(0x06, $oidTlv['value']), $val);
    }
    return Ber::tlv(0xA2, Ber::int($id) . Ber::int(0) . Ber::int(0) . Ber::seq($binds));
};

$report = static function (string $oid, int $count): string {
    return Ber::tlv(0xA8, Ber::int(0) . Ber::int(0) . Ber::int(0) . Ber::seq(Ber::seq(SnmpClient::encodeOid($oid), Ber::int($count, 0x41))));
};

while (true) {
    $pkt = stream_socket_recvfrom($sock, 65535, 0, $peer);
    if ($pkt === false || $pkt === '') {
        continue;
    }
    try {
        $parts = Ber::children(Ber::read($pkt)['value']);
        $version = Ber::toInt($parts[0]['value']);
        if ($version === 1) {
            if (($dev['community'] ?? '') === '' || $parts[1]['value'] !== $dev['community']) {
                continue; // wrong community: real agents stay silent
            }
            $pduTlv = substr(Ber::read($pkt)['value'], $parts[1]['end'], $parts[2]['end'] - $parts[1]['end']);
            stream_socket_sendto($sock, Ber::seq(Ber::int(1), Ber::str($dev['community']), $respond($pduTlv)), 0, $peer);
            continue;
        }
        if ($version !== 3 || !isset($dev['user'])) {
            continue;
        }
        $u = $dev['user'];
        $hash = $u['auth'] === 'SHA256' ? 'sha256' : 'sha1';
        $macLen = $u['auth'] === 'SHA256' ? 24 : 12;
        $now = time() - $start;
        $in = SnmpClient::parseV3($pkt, null, $hash, $macLen);
        $send = static function (int $flags, string $user, int $msgId, string $scoped, ?string $authKey, ?string $privKey) use ($sock, $peer, $engine, $boots, $now, $hash, $macLen): void {
            $salt = $privKey !== null ? random_bytes(8) : '';
            $data = $privKey !== null ? Ber::str(SnmpClient::aes($scoped, $privKey, $boots, $now, $salt, true)) : $scoped;
            [$msg, $at] = SnmpClient::v3Message($msgId, $flags, $engine, $boots, $now, $user, $authKey !== null ? $macLen : 0, $salt, $data);
            if ($authKey !== null) {
                $msg = substr_replace($msg, substr(hash_hmac($hash, $msg, $authKey, true), 0, $macLen), $at, $macLen);
            }
            stream_socket_sendto($sock, $msg, 0, $peer);
        };
        if ($in['engine_id'] === '' || $in['user'] === '') {
            // Discovery: report usmStatsUnknownEngineIDs with our engine ID, boots and time.
            $send(0x00, '', $in['msg_id'], Ber::seq(Ber::str($engine), Ber::str(''), $report('1.3.6.1.6.3.15.1.1.4.0', 1)), null, null);
            continue;
        }
        if ($in['user'] !== $u['name']) {
            $send(0x00, $in['user'], $in['msg_id'], Ber::seq(Ber::str($engine), Ber::str(''), $report('1.3.6.1.6.3.15.1.1.3.0', 1)), null, null);
            continue;
        }
        $authKey = SnmpClient::localizeKey(SnmpClient::passwordToKey($u['auth_pass'], $hash), $engine, $hash);
        try {
            $in = SnmpClient::parseV3($pkt, $authKey, $hash, $macLen);
        } catch (\Throwable) {
            $send(0x00, $in['user'], $in['msg_id'], Ber::seq(Ber::str($engine), Ber::str(''), $report('1.3.6.1.6.3.15.1.1.5.0', 1)), null, null);
            continue;
        }
        $privKey = $u['priv'] === 'AES' ? substr(SnmpClient::localizeKey(SnmpClient::passwordToKey($u['priv_pass'], $hash), $engine, $hash), 0, 16) : null;
        $scopedRaw = $in['data'];
        if (($in['flags'] & 0x02) !== 0) {
            if ($privKey === null) {
                continue;
            }
            $scopedRaw = SnmpClient::aes($in['data'], $privKey, $in['boots'], $in['time'], $in['salt'], false);
        } elseif ($privKey !== null) {
            $send(0x00, $in['user'], $in['msg_id'], Ber::seq(Ber::str($engine), Ber::str(''), $report('1.3.6.1.6.3.15.1.1.1.0', 1)), null, null);
            continue;
        }
        try {
            $scoped = Ber::children(Ber::read($scopedRaw)['value']);
        } catch (\Throwable) {
            $scoped = [];
        }
        if (count($scoped) < 3 || $scoped[2]['tag'] !== 0xA0) {
            // Garbage after decryption: the privacy password was wrong.
            $send(0x01, $in['user'], $in['msg_id'], Ber::seq(Ber::str($engine), Ber::str(''), $report('1.3.6.1.6.3.15.1.1.6.0', 1)), $authKey, null);
            continue;
        }
        $pduTlv = substr(Ber::read($scopedRaw)['value'], $scoped[1]['end'], $scoped[2]['end'] - $scoped[1]['end']);
        $send($privKey !== null ? 0x03 : 0x01, $in['user'], $in['msg_id'], Ber::seq(Ber::str($engine), Ber::str(''), $respond($pduTlv)), $authKey, $privKey);
    } catch (\Throwable $ex) {
        fwrite(STDERR, 'snmp mock: ' . $ex->getMessage() . "\n");
    }
}
