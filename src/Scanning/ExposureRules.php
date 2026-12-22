<?php

declare(strict_types=1);

namespace Sentinel\Scanning;

use Sentinel\Vulns\FeedParser;

/**
 * Turns stored TLS and web-page data into issues with a severity, using the
 * agreed grading (design section 4). The findings step (later) reuses these
 * rules, so the UI and the findings always agree.
 *
 * FAIL: expired certificate; firewall or device admin page reachable from the internet.
 * WARN: certificate expiring within 14 days, not yet valid, self-signed or
 *       untrusted, hostname mismatch, TLS 1.0/1.1 accepted, weak key or
 *       signature; VPN portal or remote desktop web access exposed.
 * INFO: other login pages.
 *
 * Security assumptions: pure functions over stored rows. The text produced
 * is plain and escaped by the views.
 */
final class ExposureRules
{
    public const EXPIRY_WARN_DAYS = 14;

    /**
     * Issues for one TLS endpoint row.
     *
     * @param array<string,mixed> $tls Row from tls_endpoints.
     * @return list<array{severity:string,code:string,text:string}>
     */
    public static function tlsIssues(array $tls, ?int $now = null): array
    {
        $now ??= time();
        $issues = [];
        if ($tls['not_after'] !== null) {
            $left = (int) floor((strtotime($tls['not_after'] . ' UTC') - $now) / 86400);
            if ($left < 0) {
                // Titles without a day count (1.50): a title that changes every day splits the group and churns lists.
                $issues[] = ['severity' => 'fail', 'code' => 'cert_expired', 'text' => __('Certificate expired')];
            } elseif ($left <= self::EXPIRY_WARN_DAYS) {
                $issues[] = ['severity' => 'warn', 'code' => 'cert_expiring', 'text' => __('Certificate expires soon')];
            }
        }
        if ($tls['not_before'] !== null && strtotime($tls['not_before'] . ' UTC') > $now) {
            $issues[] = ['severity' => 'warn', 'code' => 'cert_not_yet_valid', 'text' => __('Certificate is not valid yet')];
        }
        if ((int) ($tls['self_signed'] ?? 0) === 1) {
            $issues[] = ['severity' => 'warn', 'code' => 'cert_self_signed', 'text' => __('Self-signed certificate')];
        } elseif (isset($tls['chain_trusted']) && (int) $tls['chain_trusted'] === 0) {
            $issues[] = ['severity' => 'warn', 'code' => 'cert_untrusted', 'text' => __('Certificate could not be verified (untrusted or incomplete chain, or only outdated TLS settings)')];
        }
        if (isset($tls['hostname_match']) && $tls['hostname_match'] !== null && (int) $tls['hostname_match'] === 0) {
            $issues[] = ['severity' => 'warn', 'code' => 'cert_name_mismatch', 'text' => __('Certificate does not match the name {host}', ['host' => $tls['sni']])];
        }
        if ((int) ($tls['accepts_tls10'] ?? 0) === 1 || (int) ($tls['accepts_tls11'] ?? 0) === 1) {
            $old = array_filter(['TLS 1.0' => (int) ($tls['accepts_tls10'] ?? 0) === 1, 'TLS 1.1' => (int) ($tls['accepts_tls11'] ?? 0) === 1]);
            $issues[] = ['severity' => 'warn', 'code' => 'tls_old_protocol', 'text' => __('Still accepts {list}', ['list' => implode(' and ', array_keys($old))])];
        }
        $bits = (int) ($tls['key_bits'] ?? 0);
        if (($tls['key_type'] === 'RSA' && $bits > 0 && $bits < 2048) || ($tls['key_type'] === 'EC' && $bits > 0 && $bits < 224) || $tls['key_type'] === 'DSA') {
            $issues[] = ['severity' => 'warn', 'code' => 'cert_weak_key', 'text' => __('Weak key ({type} {bits} bits)', ['type' => $tls['key_type'], 'bits' => $bits])];
        }
        if (preg_match('/md5|sha1/i', (string) $tls['signature_alg']) && (int) ($tls['self_signed'] ?? 0) === 0) {
            $issues[] = ['severity' => 'warn', 'code' => 'cert_weak_signature', 'text' => __('Weak signature algorithm ({alg})', ['alg' => $tls['signature_alg']])];
        }
        return $issues;
    }

    /**
     * Severity of a vulnerability match (design section 4):
     * FAIL: confirmed KEV, or confirmed CRITICAL. WARN: confirmed HIGH, or a
     * KEV that is only possible (a distribution build that may carry the fix, or
     * limited to platforms that can't be checked). UNVERIFIED (1.85.1: no usable
     * version range, or a version too vague to check) is never a Fail: a Warning
     * when known exploited, High or Critical. Everything else is INFO (shown on
     * request, not counted).
     * Severity bands come from the CVSS score (v3 bands), so a CVSS v2 10.0 counts as critical.
     *
     * @param array<string,mixed> $v Row with confidence, in_kev, cvss_score, cvss_severity.
     */
    public static function vulnSeverity(array $v): string
    {
        $confirmed = $v['confidence'] === 'confirmed';
        $kev = (int) ($v['in_kev'] ?? 0) === 1;
        $band = isset($v['cvss_score']) && $v['cvss_score'] !== null ? FeedParser::severityFor((float) $v['cvss_score']) : (string) ($v['cvss_severity'] ?? '');
        if ($v['confidence'] === 'unverified') {
            // 1.85.1: no usable range, or a version too vague to check: never a Fail (so never its own ticket). Known
            // exploited, High or Critical ones stay visible as a Warning; the rest only on the device and service pages.
            return $kev || in_array($band, ['HIGH', 'CRITICAL'], true) ? 'warn' : 'info';
        }
        return match (true) {
            $confirmed && ($kev || $band === 'CRITICAL') => 'fail',
            ($confirmed && $band === 'HIGH') || (!$confirmed && $kev) => 'warn',
            default => 'info',
        };
    }

    /**
     * Severity and wording for a detected web page category.
     *
     * @return array{severity:string,text:string}|null
     */
    public static function webIssue(?string $category): ?array
    {
        return match ($category) {
            'firewall_admin' => ['severity' => 'fail', 'text' => __('Firewall admin page reachable from the internet')],
            'device_admin' => ['severity' => 'fail', 'text' => __('Device management page reachable from the internet')],
            'hypervisor_admin' => ['severity' => 'fail', 'text' => __('Hypervisor management page (VMware, Proxmox and similar) reachable from the internet')],
            'oob_admin' => ['severity' => 'fail', 'text' => __('Server remote management (iDRAC, iLO, IPMI) reachable from the internet')],
            'nas_admin' => ['severity' => 'fail', 'text' => __('NAS management page reachable from the internet')],
            'vpn_portal' => ['severity' => 'warn', 'text' => __('VPN login portal exposed: make sure it is patched and uses two-factor authentication')],
            'remote_desktop_web' => ['severity' => 'warn', 'text' => __('Remote desktop web access exposed: make sure it uses two-factor authentication')],
            'login_page' => ['severity' => 'info', 'text' => __('Login page')],
            default => null,
        };
    }

    /**
     * Grade and wording for an edge device or admin page the daily scan recognized (1.77), by the kind its curated
     * check declares: infrastructure management pages (firewalls, hypervisors, NAS, backup consoles, remote-access
     * tools) and end-of-life products fail; VPN and file-transfer portals and application admin pages are warnings.
     * $product comes from Sentinel's own template (never from the scanned host); $version is version-shaped only.
     *
     * @return array{severity:string, text:string}|null null for an unknown kind
     */
    public static function edgeIssue(string $kind, string $product, string $version = ''): ?array
    {
        $name = trim($product . ' ' . $version);
        return match ($kind) {
            'admin' => ['severity' => 'fail', 'text' => __('{product} management page reachable from the internet', ['product' => $name])],
            'portal' => ['severity' => 'warn', 'text' => __('{product} login portal exposed: keep it patched and require two-factor authentication', ['product' => $name])],
            'app' => ['severity' => 'warn', 'text' => __('{product} admin page reachable from the internet', ['product' => $name])],
            'eol' => ['severity' => 'fail', 'text' => __('{product} is past end of support: it no longer gets security fixes', ['product' => $name])],
            default => null,
        };
    }

    /**
     * Grade and wording of a website check code (balanced defaults). Info-only
     * codes (advice such as missing Referrer-Policy) return severity 'info'.
     *
     * @return array{severity:string, text:string}
     */
    public static function websiteIssue(string $code): array
    {
        return match ($code) {
            'login_over_http' => ['severity' => 'fail', 'text' => __('Login page served without HTTPS')],
            'exposed_git' => ['severity' => 'fail', 'text' => __('Website source code exposed (.git folder)')],
            'exposed_env' => ['severity' => 'fail', 'text' => __('Configuration file with secrets exposed (.env)')],
            'exposed_backup' => ['severity' => 'fail', 'text' => __('Backup or database dump downloadable from the website')],
            'exposed_phpinfo' => ['severity' => 'fail', 'text' => __('PHP configuration page exposed (phpinfo)')],
            'exposed_status' => ['severity' => 'warn', 'text' => __('Web server status page exposed')],
            'exposed_dsstore' => ['severity' => 'warn', 'text' => __('Folder listing file exposed (.DS_Store)')],
            'exposed_svn' => ['severity' => 'fail', 'text' => __('Website source code exposed (.svn folder)')],
            'exposed_config' => ['severity' => 'fail', 'text' => __('Backup copy of a configuration file with passwords downloadable')],
            'exposed_htpasswd' => ['severity' => 'fail', 'text' => __('Password file exposed (.htpasswd)')],
            'exposed_actuator' => ['severity' => 'fail', 'text' => __('Application settings exposed (Spring Boot actuator)')],
            'directory_listing' => ['severity' => 'warn', 'text' => __('Directory listing turned on')],
            'no_https_redirect' => ['severity' => 'warn', 'text' => __('Website served without HTTPS (no redirect to HTTPS)')],
            'missing_hsts' => ['severity' => 'warn', 'text' => __('HTTPS site without HSTS')],
            'missing_csp' => ['severity' => 'warn', 'text' => __('No Content-Security-Policy header')],
            'insecure_cookies' => ['severity' => 'warn', 'text' => __('Cookies without the Secure or HttpOnly flag')],
            'short_hsts' => ['severity' => 'info', 'text' => __('HSTS lasts less than six months')],
            'missing_frame' => ['severity' => 'info', 'text' => __('No protection against being framed (clickjacking)')],
            'missing_nosniff' => ['severity' => 'info', 'text' => __('No X-Content-Type-Options: nosniff')],
            'missing_referrer' => ['severity' => 'info', 'text' => __('No Referrer-Policy header')],
            'missing_samesite' => ['severity' => 'info', 'text' => __('Cookies without a SameSite setting')],
            default => ['severity' => 'info', 'text' => $code],
        };
    }

    /**
     * Grade and wording of an email record check code (balanced defaults).
     *
     * @return array{severity:string, text:string}
     */
    public static function emailIssue(string $code): array
    {
        return match ($code) {
            'spf_pass_all' => ['severity' => 'fail', 'text' => __('SPF lets anyone send email as this domain (+all)')],
            'spf_missing' => ['severity' => 'warn', 'text' => __('No SPF record')],
            'spf_weak' => ['severity' => 'warn', 'text' => __('SPF does not reject unauthorized senders')],
            'spf_multiple' => ['severity' => 'warn', 'text' => __('More than one SPF record (receivers treat this as an error)')],
            'dmarc_missing' => ['severity' => 'warn', 'text' => __('No DMARC record for this domain')],
            'dmarc_weak' => ['severity' => 'warn', 'text' => __('DMARC policy not enforced (p=none)')],
            'dkim_not_found' => ['severity' => 'info', 'text' => __('No DKIM key found under common selectors')],
            default => ['severity' => 'info', 'text' => $code],
        };
    }
}
