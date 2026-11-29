<?php

declare(strict_types=1);

namespace Sentinel\Agent;

/**
 * What a network device reported over SNMP (1.71), made readable: the brand, model and firmware, its uptime and the
 * SNMP version it answered. Fortinet, SonicWall, Ubiquiti UniFi and Cisco/Meraki are recognized by their enterprise
 * number (sysObjectID) or description; anything else keeps its description as the model.
 *
 * Untrusted: every value came from the device through the agent. Only fixed patterns are matched, everything is cut
 * short and stripped of control characters, and it is escaped wherever shown.
 */
final class NetworkDevices
{
    /** Enterprise numbers (1.3.6.1.4.1.N) of the brands recognized. */
    private const ENTERPRISES = ['12356' => 'Fortinet', '8741' => 'SonicWall', '41112' => 'Ubiquiti', '9' => 'Cisco', '29671' => 'Meraki'];

    /**
     * @param array<string,string> $v SnmpClient values
     * @return array{vendor:string, model:string, firmware:string, uptime_s:?int, name:string, descr:string, object_id:string}
     */
    public static function identify(array $v, string $version): array
    {
        $descr = self::clean($v['descr'] ?? '', 255);
        $oid = preg_match('/^[0-9.]{1,128}$/', (string) ($v['object_id'] ?? '')) === 1 ? (string) $v['object_id'] : '';
        $vendor = '';
        if (preg_match('/^1\.3\.6\.1\.4\.1\.(\d+)(\.|$)/', $oid, $m) === 1) {
            $vendor = self::ENTERPRISES[$m[1]] ?? '';
        }
        $vendor = $vendor !== '' ? $vendor : match (true) {
            stripos($descr, 'forti') === 0 => 'Fortinet',
            stripos($descr, 'sonicwall') !== false => 'SonicWall',
            preg_match('/^(U[A-Z]{1,3}-|UniFi|USW|UAP|UDM|UXG)/i', $descr) === 1 => 'Ubiquiti',
            stripos($descr, 'meraki') !== false => 'Meraki',
            stripos($descr, 'cisco') !== false => 'Cisco',
            default => '',
        };
        $model = '';
        $firmware = '';
        switch ($vendor) {
            case 'Fortinet':
                $model = preg_match('/^(Forti[A-Za-z]+-?[0-9A-Za-z-]*)/', $descr, $m) === 1 ? $m[1] : $descr;
                if (preg_match('/^v?(\d+\.\d+\.\d+)(?:,build(\d+))?/', (string) ($v['fortinet_version'] ?? ''), $m) === 1) {
                    $firmware = 'FortiOS ' . $m[1] . (isset($m[2]) && $m[2] !== '' ? ' (build ' . $m[2] . ')' : '');
                }
                break;
            case 'SonicWall':
                $model = self::clean($v['sonicwall_model'] ?? '', 64);
                if ($model === '' && preg_match('/SonicWALL\s+([A-Za-z]+\s?[0-9A-Za-z]+)/i', $descr, $m) === 1) {
                    $model = $m[1];
                }
                $fw = self::clean($v['sonicwall_firmware'] ?? '', 64);
                if ($fw === '' && preg_match('/SonicOS\s+(?:Enhanced\s+)?([0-9][0-9.\-a-zA-Z]+)/i', $descr, $m) === 1) {
                    $fw = $m[1];
                }
                $firmware = $fw !== '' ? (stripos($fw, 'sonicos') === 0 ? $fw : 'SonicOS ' . $fw) : '';
                break;
            case 'Ubiquiti':
                $model = self::clean($v['unifi_model'] ?? '', 64);
                $fw = self::clean($v['unifi_version'] ?? '', 64);
                if (preg_match('/^([A-Z0-9][A-Za-z0-9-]{2,40}),\s*([0-9][0-9.]+)/', $descr, $m) === 1) {
                    $model = $model !== '' ? $model : $m[1];
                    $fw = $fw !== '' ? $fw : $m[2];
                }
                $model = $model !== '' ? $model : $descr;
                $firmware = $fw !== '' ? 'UniFi ' . $fw : '';
                break;
            case 'Cisco':
                $xe = stripos($descr, 'IOSXE') !== false || stripos($descr, 'IOS-XE') !== false || stripos($descr, 'IOS XE') !== false;
                if (preg_match('/Version\s+([0-9][0-9A-Za-z.()]+)/', $descr, $m) === 1) {
                    $firmware = ($xe ? 'IOS XE ' : 'IOS ') . $m[1];
                }
                $model = preg_match('/\(([A-Z0-9]+)-[A-Z0-9-]+-M\)|,\s*([A-Za-z0-9 ]+?) Software \(/', $descr, $m) === 1 ? trim(($m[1] ?? '') !== '' ? $m[1] : ($m[2] ?? '')) : '';
                break;
            case 'Meraki':
                $model = preg_match('/Meraki\s+([A-Z]{2}[0-9]{1,3}[A-Z0-9-]*)/i', $descr, $m) === 1 ? $m[1] : $descr;
                break; // cloud managed: the firmware is kept up to date by Meraki and not reported over SNMP
            default:
                $model = $descr;
        }
        $ticks = isset($v['uptime']) && ctype_digit((string) $v['uptime']) ? (int) $v['uptime'] : null;
        // SNMPv3's engine time (seconds since the last boot, 31 bits) is preferred: sysUpTime wraps after about 497 days.
        $uptime = isset($v['engine_time']) && ctype_digit((string) $v['engine_time']) && strlen((string) $v['engine_time']) <= 10 ? (int) $v['engine_time']
            : ($ticks === null ? null : intdiv($ticks, 100));
        return ['vendor' => $vendor, 'model' => self::clean($model, 100), 'firmware' => self::clean($firmware, 100),
            'uptime_s' => $uptime, 'name' => self::clean($v['name'] ?? '', 100), 'descr' => $descr, 'object_id' => $oid,
            'version' => $version === '3' ? '3' : '2c'];
    }

    /**
     * The firmware as a product to check (1.72): its name, version, CPE (for the vulnerability feeds; '' when there is
     * no reliable one) and endoflife.date slug ('' when the feed doesn't cover it). null: no firmware version known.
     * UniFi firmware has no reliable CPE in NVD, and classic Cisco IOS isn't in the end-of-life feed; those parts stay
     * empty rather than being guessed.
     *
     * @param array<string,mixed> $snmp identify() output
     * @return array{name:string, version:string, cpe:string, eol:string}|null
     */
    public static function firmware(array $snmp): ?array
    {
        $fw = (string) ($snmp['firmware'] ?? '');
        return match (true) {
            preg_match('/^FortiOS (\d+\.\d+\.\d+)/', $fw, $m) === 1 => ['name' => 'FortiOS', 'version' => $m[1], 'cpe' => 'cpe:/o:fortinet:fortios:' . $m[1], 'eol' => 'fortios'],
            preg_match('/^SonicOS (\d+\.\d+\.\d+(?:-\d+)?)/', $fw, $m) === 1 => ['name' => 'SonicOS', 'version' => $m[1], 'cpe' => 'cpe:/o:sonicwall:sonicos:' . $m[1], 'eol' => ''],
            preg_match('/^IOS XE (\d+\.\d+(?:\.\d+)?[a-z]?)/', $fw, $m) === 1 => ['name' => 'Cisco IOS XE', 'version' => $m[1], 'cpe' => 'cpe:/o:cisco:ios_xe:' . strtolower($m[1]), 'eol' => 'cisco-ios-xe'],
            preg_match('/^IOS (\d+\.\d+\(\d+\)[A-Za-z]*\d*)/', $fw, $m) === 1 => ['name' => 'Cisco IOS', 'version' => $m[1], 'cpe' => 'cpe:/o:cisco:ios:' . strtolower($m[1]), 'eol' => ''],
            preg_match('/^UniFi (\d+(?:\.\d+){1,3})/', $fw, $m) === 1 => ['name' => 'UniFi firmware', 'version' => $m[1], 'cpe' => '', 'eol' => ''],
            default => null,
        };
    }

    /** Printable text, cut short. */
    private static function clean(mixed $s, int $max): string
    {
        return mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', mb_scrub(is_string($s) ? $s : '', 'UTF-8'))), 0, $max);
    }
}
