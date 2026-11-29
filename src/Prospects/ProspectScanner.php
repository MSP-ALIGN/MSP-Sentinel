<?php

declare(strict_types=1);

namespace Sentinel\Prospects;

use Sentinel\Discovery\CrtShClient;
use Sentinel\Discovery\DnsClient;
use Sentinel\Discovery\DnsException;
use Sentinel\Discovery\DnsMessage;
use Sentinel\Scanning\HttpProbe;
use Sentinel\Scanning\TlsChecker;
use Sentinel\Scope\ScopeParser;
use Sentinel\Web\EmailChecker;
use Sentinel\Web\WebsiteChecker;

/**
 * A prospect scan (1.69): a quick, safe look at a domain that is not a client yet, for a one-page sales report.
 *
 * What it does, and nothing more:
 * - DNS only: MX and NS records, the email records (SPF, DMARC, DKIM on common selectors) through EmailChecker.
 * - Public certificate logs (crt.sh): the names issued certificates under the domain, counted.
 * - One ordinary visit to the website, as a browser makes: "/" over HTTP (does it redirect to HTTPS?), "/" over HTTPS
 *   (security headers, cookies, visible software) and a TLS handshake on 443 to read the certificate and protocol
 *   (a second, unverified handshake when the first fails, so an untrusted or outdated setup can still be read).
 *   No port scan, no other paths, no file probing, no logins, no TLS protocol probing.
 *
 * Nothing is stored here: the caller stores the result (ProspectRepository). No findings, tickets or alerts.
 *
 * Security assumptions:
 * - The domain is untrusted input: it is validated by ScopeParser (a public, registrable name; no IPs, wildcards,
 *   shared public suffixes or internal names) before anything is looked up.
 * - Only public addresses are contacted: each address the domain resolves to is checked with ScopeParser's reserved
 *   ranges first, so a prospect domain pointing at 10.x, 127.x, 169.254.x or other private and reserved ranges is
 *   never visited. A public address is visited whoever it belongs to (Sentinel can't tell the MSP's own public
 *   addresses from a prospect's); the visit is one ordinary GET of "/", as any browser makes, and the user typing the
 *   domain is a trusted Sentinel user with the prospects.scan permission. Connections are pinned to the checked
 *   address (HttpProbe, TlsChecker), so a changed DNS answer can't redirect them; redirects are never followed.
 * - Every answer (DNS, crt.sh, the website) is untrusted: only fixed patterns are matched and stored values are short.
 *   The result is shown escaped and never contains page bodies.
 * - Connections go through the Connector (in the test suite only to local mocks).
 */
final class ProspectScanner
{
    /** Seconds the certificate-log lookup may take before it is skipped. */
    private const CRTSH_TIMEOUT_MS = 10000;
    /** Names from the certificate logs kept in the result (the count covers all of them). */
    private const NAMES_KEPT = 15;

    public function __construct(private readonly ?DnsClient $dns, private readonly ?CrtShClient $crtsh, private readonly TlsChecker $tls,
        private readonly HttpProbe $http, private readonly ScopeParser $scope)
    {
    }

    /**
     * Validate a domain typed by a user (untrusted). A pasted address becomes its domain and "www." is dropped.
     *
     * @return array{domain:string}|string The canonical domain, or an error message.
     */
    public function validDomain(string $input): array|string
    {
        $help = __('Enter the company\'s public domain name, for example prospect-company.com.');
        $d = mb_strtolower(trim($input));
        $d = (string) preg_replace('#^https?://#', '', $d); // a pasted address becomes its domain
        $d = rtrim((string) strtok($d, '/?#'), '.');
        if ($d === '' || !mb_check_encoding($d, 'UTF-8') || str_contains($d, '*') || str_contains($d, '@') || preg_match('/^[0-9.]+$|:|\s/', $d)) {
            return $help; // no IP addresses, wildcards, user names or ports
        }
        // International names are converted to punycode (bücher.example -> xn--bcher-kva.example).
        if (preg_match('/[^\x00-\x7f]/', $d) && function_exists('idn_to_ascii')) {
            $d = (string) idn_to_ascii($d, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
        }
        if (str_starts_with($d, 'www.') && substr_count($d, '.') >= 2) {
            $d = substr($d, 4); // www.company.com -> company.com (www.io stays as typed)
        }
        $parsed = $this->scope->parse($d);
        if (!is_array($parsed) || $parsed['type'] !== 'domain') {
            // ScopeParser's messages talk about clients and scope; a prospect form needs a plain one.
            return $help;
        }
        return ['domain' => $parsed['value']];
    }

    /**
     * Scan a validated domain. Returns the stored result: the checks, the score and the grade.
     *
     * @return array{domain:string, checks:list<array{key:string, area:string, status:string, points:int, title:string, detail:string}>,
     *               mail:array<string,mixed>, web:array<string,mixed>, names:array{count:int, sample:list<string>, error:string},
     *               score:int, grade:string}
     */
    public function scan(string $domain): array
    {
        $checks = [];
        $mail = $this->mail($domain, $checks);
        $web = $this->web($domain, $checks);
        $names = $this->names($domain, $checks);
        $score = max(0, 100 - array_sum(array_column($checks, 'points')));
        // Too little to judge (1.69 review): neither the email records nor the website could be checked (a typo, a parked
        // or unknown domain, a DNS failure). No grade, rather than an "A" for knowing nothing.
        $mailJudged = ($mail['checked'] ?? false) && ($mail['error'] ?? '') === '' && ($mail['has_mx'] ?? false);
        if (!$mailJudged && !$web['judged']) {
            $checks[] = self::check('no_data', 'footprint', 'info', 0, __('Too little to grade'),
                __('Neither email nor a website could be checked for {d}. Check the spelling of the domain.', ['d' => $domain]));
            return ['domain' => $domain, 'checks' => $checks, 'mail' => $mail, 'web' => $web, 'names' => $names, 'score' => 0, 'grade' => '-'];
        }
        return ['domain' => $domain, 'checks' => $checks, 'mail' => $mail, 'web' => $web, 'names' => $names, 'score' => $score, 'grade' => self::grade($score)];
    }

    /** A to F from a score of 0-100 (100 = nothing found). '-' (no grade) is set by scan() when too little could be checked. */
    public static function grade(int $score): string
    {
        return match (true) {
            $score >= 90 => 'A',
            $score >= 80 => 'B',
            $score >= 70 => 'C',
            $score >= 60 => 'D',
            default => 'F',
        };
    }

    /**
     * Email: who hosts it (from MX), and SPF, DMARC and DKIM.
     *
     * @param list<array<string,mixed>> $checks
     * @return array<string,mixed>
     */
    private function mail(string $domain, array &$checks): array
    {
        if ($this->dns === null) {
            $checks[] = self::check('dns', 'email', 'info', 0, __('Email records not checked'), __('No DNS resolver is configured on this Sentinel.'));
            return ['checked' => false];
        }
        $mx = $this->records($domain, DnsMessage::MX);
        $host = strtolower(implode(' ', $mx));
        $provider = match (true) {
            str_contains($host, 'mail.protection.outlook.com') => 'Microsoft 365',
            str_contains($host, 'google.com') || str_contains($host, 'googlemail.com') => 'Google Workspace',
            $mx === [] => '',
            default => __('Another provider'),
        };
        // A subdomain (shop.company.com) falls back to its organization's DMARC record, as receivers do.
        $r = (new EmailChecker($this->dns))->check($domain, self::orgDomain($domain));
        $out = ['checked' => true, 'has_mx' => $r['has_mx'], 'provider' => $provider, 'spf' => $r['spf'], 'dmarc' => $r['dmarc'], 'dmarc_policy' => $r['dmarc_policy'],
            'dkim' => $r['dkim'], 'error' => $r['error']];
        if ($r['error'] !== '') {
            $checks[] = self::check('dns', 'email', 'info', 0, __('Email records could not be read'), __('The DNS lookup failed. Try again later.'));
            return $out;
        }
        if (!$r['has_mx']) {
            $checks[] = self::check('no_mail', 'email', 'info', 0, __('This domain does not receive email'), __('It has no mail servers, so the email checks do not apply.'));
            return $out;
        }
        $issues = $r['issues'];
        if (in_array('spf_missing', $issues, true)) {
            $checks[] = self::check('spf_missing', 'email', 'fail', 15, __('No SPF record'), __('Nothing tells other mail servers who may send email for {d}, so anyone can send email that claims to come from it.', ['d' => $domain]));
        } elseif (in_array('spf_pass_all', $issues, true)) {
            $checks[] = self::check('spf_pass_all', 'email', 'fail', 20, __('SPF allows every sender'), __('The SPF record ends in "+all", which tells mail servers that anyone may send email as {d}.', ['d' => $domain]));
        } elseif (in_array('spf_multiple', $issues, true)) {
            $checks[] = self::check('spf_multiple', 'email', 'warn', 10, __('Two SPF records'), __('Mail servers treat two SPF records as an error and may ignore both.'));
        } elseif (in_array('spf_weak', $issues, true)) {
            $checks[] = self::check('spf_weak', 'email', 'warn', 5, __('SPF does not block other senders'), __('The SPF record does not end in "-all" or "~all", so it does not tell mail servers to distrust other senders.'));
        } else {
            $checks[] = self::check('spf_ok', 'email', 'ok', 0, __('SPF record in place'), __('Mail servers can check who may send email for {d}.', ['d' => $domain]));
        }
        if (in_array('dmarc_missing', $issues, true)) {
            $checks[] = self::check('dmarc_missing', 'email', 'fail', 20, __('No DMARC policy'), __('Without DMARC, email pretending to be from {d} is usually delivered, the most common start of invoice fraud and phishing.', ['d' => $domain]));
        } elseif (in_array('dmarc_weak', $issues, true)) {
            $checks[] = $r['dmarc_policy'] === 'none'
                ? self::check('dmarc_weak', 'email', 'warn', 10, __('DMARC only monitors'), __('The DMARC policy is "none": reports are collected, but fake email is still delivered.'))
                : self::check('dmarc_weak', 'email', 'warn', 10, __('DMARC policy not valid'), __('The DMARC record has no valid policy, so mail servers treat it as monitoring only.'));
        } else {
            $checks[] = self::check('dmarc_ok', 'email', 'ok', 0, __('DMARC blocks fake email'), __('The DMARC policy is "{p}": email pretending to be from {d} is quarantined or rejected.', ['p' => $r['dmarc_policy'], 'd' => $domain]));
        }
        $checks[] = $r['dkim'] !== []
            ? self::check('dkim_ok', 'email', 'ok', 0, __('DKIM signing found'), __('Outgoing email can be signed, so receivers can tell it was not changed.'))
            : self::check('dkim_unknown', 'email', 'info', 0, __('DKIM not found on common names'), __('DKIM may still be set up under another name; a full assessment checks it properly.'));
        return $out;
    }

    /**
     * The website: one visit to "/" over HTTP and HTTPS, and the certificate. Only public addresses are visited.
     *
     * @param list<array<string,mixed>> $checks
     * @return array<string,mixed>
     */
    private function web(string $domain, array &$checks): array
    {
        $out = ['checked' => false, 'judged' => false, 'host' => '', 'ip' => '', 'https' => false, 'cert' => null, 'software' => [], 'server' => ''];
        if ($this->dns === null) {
            return $out;
        }
        // The domain itself, else www (many sites only answer there).
        [$ip, $host] = [null, $domain];
        foreach ([$domain, 'www.' . $domain] as $host) {
            $ip = $this->publicAddress($host);
            if ($ip !== null) {
                break;
            }
        }
        if ($ip === null) {
            $checks[] = self::check('no_site', 'website', 'info', 0, __('No public website found'), __('Neither {d} nor www.{d} points to a public address, so the website checks do not apply.', ['d' => $domain]));
            return $out;
        }
        $out = array_merge($out, ['checked' => true, 'host' => $host, 'ip' => $ip]);
        $plain = $this->http->request($ip, 80, 'http', $host, '/', 65536);
        $secure = $this->http->request($ip, 443, 'https', $host, '/', 262144);
        // The certificate is read whenever the site answered at all: a server that only offers outdated TLS fails the
        // HTTPS request above but can still be read here (1.69 review).
        $cert = $plain['status'] > 0 || $secure['status'] > 0 ? $this->tls->check($ip, 443, $host) : ['ok' => false];
        $tlsOk = ($cert['ok'] ?? false) === true;
        if ($plain['status'] === 0 && $secure['status'] === 0 && !$tlsOk) {
            $checks[] = self::check('site_down', 'website', 'info', 0, __('The website did not answer'), __('{h} did not answer on the usual web ports during the scan.', ['h' => $host]));
            return $out;
        }
        $out['judged'] = true;
        $out['https'] = $secure['status'] > 0;
        $oldTls = $tlsOk && in_array((string) $cert['protocol'], ['TLSv1', 'TLSv1.0', 'TLSv1.1', 'SSLv3'], true);
        if ($plain['status'] > 0) {
            $a = WebsiteChecker::analyse($plain, 'http');
            $loc = strtolower((string) ($plain['headers']['location'] ?? ''));
            $toHttps = $plain['status'] >= 300 && $plain['status'] < 400 && str_starts_with($loc, 'https://');
            if (in_array('login_over_http', $a['issues'], true)) {
                $checks[] = self::check('login_over_http', 'website', 'fail', 25, __('Sign-in page without encryption'), __('The website asks for a password over plain HTTP, so it can be read on the way.'));
            } elseif (in_array('no_https_redirect', $a['issues'], true)) {
                $checks[] = self::check('no_https_redirect', 'website', 'warn', 15, __('Website not forced to HTTPS'), __('Visitors who type the address land on an unencrypted page instead of being sent to the secure one.'));
            } elseif ($toHttps && $out['https']) {
                $checks[] = self::check('https_redirect', 'website', 'ok', 0, __('Visitors are sent to HTTPS'), __('The unencrypted address forwards to the secure one.'));
            }
            // Anything else (an error page on port 80, or a redirect to an HTTPS site that isn't there) is not judged here.
        }
        if (!$out['https'] && !$oldTls) {
            $checks[] = self::check('no_https', 'website', 'fail', 20, __('No secure (HTTPS) website'), __('{h} has no working HTTPS, so browsers mark it "Not secure".', ['h' => $host]));
        }
        if ($oldTls) {
            // Outdated TLS forces the unverified fallback handshake, so trust can't be judged: only the protocol is reported.
            $checks[] = self::check('old_tls', 'website', 'fail', 15, __('Outdated encryption'), __('The website only offers {p}, which current browsers refuse or warn about.', ['p' => $cert['protocol']]));
        } elseif ($tlsOk) {
            $days = $cert['not_after'] !== null ? (int) floor((strtotime($cert['not_after'] . ' UTC') - time()) / 86400) : null;
            $out['cert'] = ['issuer' => (string) $cert['issuer'], 'not_after' => (string) $cert['not_after'], 'days' => $days, 'protocol' => (string) $cert['protocol'],
                'trusted' => (int) $cert['chain_trusted'] === 1, 'name_ok' => (int) ($cert['hostname_match'] ?? 0) === 1];
            if ($days !== null && $days < 0) {
                $checks[] = self::check('cert_expired', 'website', 'fail', 25, __('Website certificate expired'), __('The certificate ran out {n} day(s) ago, so browsers show a full-page warning.', ['n' => -$days]));
            } elseif ((int) $cert['chain_trusted'] !== 1 || (int) $cert['self_signed'] === 1) {
                $checks[] = self::check('cert_untrusted', 'website', 'fail', 20, __('Website certificate not trusted'), __('Browsers do not trust the certificate and warn visitors.'));
            } elseif ((int) ($cert['hostname_match'] ?? 0) !== 1) {
                $checks[] = self::check('cert_name', 'website', 'fail', 20, __('Certificate for another name'), __('The certificate is not for {h}, so browsers warn visitors.', ['h' => $host]));
            } elseif ($days !== null && $days <= 14) {
                $checks[] = self::check('cert_expiring', 'website', 'warn', 10, __('Website certificate expires soon'), __('The certificate runs out in {n} day(s).', ['n' => $days]));
            } else {
                $checks[] = self::check('cert_ok', 'website', 'ok', 0, __('Valid website certificate'), $days !== null
                    ? __('Trusted, for the right name, valid for {n} more days.', ['n' => $days]) : __('Trusted and for the right name.'));
            }
        } elseif ($out['https']) {
            $checks[] = self::check('cert_unknown', 'website', 'info', 0, __('Certificate could not be read'), __('The secure website answered, but its certificate could not be read during the scan.'));
        }
        if ($secure['status'] > 0) {
            $a = WebsiteChecker::analyse($secure, 'https');
            if (in_array('missing_hsts', $a['issues'], true)) {
                $checks[] = self::check('missing_hsts', 'website', 'warn', 5, __('Browsers are not told to always use HTTPS'), __('The Strict-Transport-Security header is missing, so a first visit can be downgraded.'));
            }
            if (in_array('missing_csp', $a['issues'], true)) {
                $checks[] = self::check('missing_csp', 'website', 'warn', 3, __('No content security policy'), __('The website does not limit which scripts may run, which makes injected scripts more harmful.'));
            }
            if (in_array('insecure_cookies', $a['issues'], true)) {
                $checks[] = self::check('insecure_cookies', 'website', 'warn', 5, __('Cookies without protection'), __('Some cookies lack the Secure or HttpOnly flags.'));
            }
            if (in_array('directory_listing', $a['issues'], true)) {
                $checks[] = self::check('directory_listing', 'website', 'warn', 10, __('Website lists its files'), __('The home page is a file listing, which can expose files nobody meant to publish.'));
            }
            $out['software'] = array_values(array_map(static fn (array $c): string => mb_substr(trim($c['name'] . ' ' . $c['version']), 0, 60),
                array_filter($a['components'], static fn (array $c): bool => $c['version'] !== '')));
            $out['software'] = array_slice($out['software'], 0, 6);
            if ($out['software'] !== []) {
                $checks[] = self::check('software_versions', 'website', 'info', 0, __('Website software versions are visible'), __('Anyone can see: {s}. Attackers look for old versions with known holes.', ['s' => implode(', ', $out['software'])]));
            }
        }
        $server = (string) ($secure['headers']['server'] ?? $plain['headers']['server'] ?? '');
        if (preg_match('/^[A-Za-z][\w.-]{0,40}\/\d[\w.]{0,20}/', $server, $m)) {
            $out['server'] = $m[0];
            $checks[] = self::check('server_version', 'website', 'info', 0, __('Web server version is visible'), __('The server says it runs {s}.', ['s' => $m[0]]));
        }
        return $out;
    }

    /**
     * Names under the domain in public certificate logs (crt.sh): a sign of how much is exposed.
     *
     * @param list<array<string,mixed>> $checks
     * @return array{count:int, sample:list<string>, error:string}
     */
    private function names(string $domain, array &$checks): array
    {
        if ($this->crtsh === null) {
            return ['count' => 0, 'sample' => [], 'error' => 'off'];
        }
        try {
            $names = $this->crtsh->hostnames($domain, self::CRTSH_TIMEOUT_MS);
        } catch (\Throwable) {
            $checks[] = self::check('names_unknown', 'footprint', 'info', 0, __('Public certificate logs not reached'), __('The certificate log service did not answer in time; this part was skipped.'));
            return ['count' => 0, 'sample' => [], 'error' => 'unreachable'];
        }
        $names = array_values(array_filter($names, static fn (string $n): bool => $n !== $domain));
        sort($names);
        if ($names !== []) {
            $checks[] = self::check('names', 'footprint', 'info', 0, __('{n} name(s) under {d} in public certificate logs', ['n' => count($names), 'd' => $domain]),
                __('Each one is a system anyone can find and try. A full assessment checks them all.'));
        }
        return ['count' => count($names), 'sample' => array_slice($names, 0, self::NAMES_KEPT), 'error' => ''];
    }

    /**
     * The organizational domain of a subdomain, for its DMARC fallback: the last two labels, or three under a country
     * second level such as co.uk. Null for a domain that is already its own organizational domain.
     */
    public static function orgDomain(string $domain): ?string
    {
        $labels = explode('.', $domain);
        $two = implode('.', array_slice($labels, -2));
        $org = ScopeParser::isPublicSuffix($two) ? implode('.', array_slice($labels, -3)) : $two;
        return $org !== $domain && count(explode('.', $org)) < count($labels) ? $org : null;
    }

    /** The first public IPv4 address of a name, or null (none, a lookup error, or only private or reserved addresses). */
    private function publicAddress(string $host): ?string
    {
        foreach ($this->records($host, DnsMessage::A) as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && is_array($this->scope->parse($ip))) {
                return $ip; // ScopeParser refuses private, loopback, link-local, multicast and other reserved ranges
            }
        }
        return null;
    }

    /** The records of one type ([] on any DNS error). @return list<string> */
    private function records(string $name, int $type): array
    {
        try {
            $answers = $this->dns?->query($name, $type) ?? [];
        } catch (DnsException) {
            return [];
        }
        return array_values(array_map(static fn (array $a): string => mb_substr((string) $a['data'], 0, 255),
            array_filter($answers, static fn (array $a): bool => $a['type'] === $type)));
    }

    /** @return array{key:string, area:string, status:string, points:int, title:string, detail:string} */
    private static function check(string $key, string $area, string $status, int $points, string $title, string $detail): array
    {
        return ['key' => $key, 'area' => $area, 'status' => $status, 'points' => $points, 'title' => $title, 'detail' => $detail];
    }
}
