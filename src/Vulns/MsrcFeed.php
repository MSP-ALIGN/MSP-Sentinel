<?php

declare(strict_types=1);

namespace Sentinel\Vulns;

use PDO;

/**
 * Microsoft security update data for signed-in Windows servers (1.79), from the Microsoft Security Response Center's
 * public CVRF API, and the local match of each server's build against it.
 *
 * Only fetched once a Windows server has been read. The list of documents is read, then the latest MAX_DOCS monthly
 * documents (as XML, streamed with XMLReader: a month is about 35 MB), each again only when Microsoft revised it and at
 * most once a day (once a week for documents older than 100 days). Nothing about any client is sent: each request is a
 * plain GET of a public document; the servers' builds and programs never leave Sentinel.
 *
 * Kept per CVE and Windows product: the security update that fixes it ("Vendor Fix" remediations of the "Security
 * Update" and "Monthly Rollup" kinds; hotpatch updates are left out: hotpatched servers report another build line), the
 * build it brings (FixedBuild, e.g. 10.0.20348.2700), its severity, CVSS score and whether Microsoft saw it exploited.
 * A server is missing a fix when the fix is for its product and its own build (the third number) and brings a higher
 * update revision (the fourth number) than the server has. Updates are cumulative, so an older fix the server's build
 * already passed is never reported.
 *
 * Untrusted: the downloaded documents (size-capped, DTDs refused, no network access while parsing, per-vulnerability size
 * cap, strict patterns for every stored field). A document that is cut short, not well-formed, has no Windows fixes or
 * far fewer than before is refused, and a failed download keeps the previous data. Documents that left the latest
 * MAX_DOCS are dropped only once every listed one is stored.
 *
 * Never "patched" by mistake: when the data can't decide (nothing stored yet, a listed document missing, no fixes for
 * the server's build, an unknown update revision, a product not named), a server keeps the fixes it was already known
 * to lack that its current build still lacks, so a feed failure never resolves its finding. The servers' fields were
 * validated when stored (WinRmRepository).
 */
final class MsrcFeed
{
    /** Largest document accepted (MB), unless the config sets msrc.max_mb. */
    public const MAX_MB = 150;
    /** Monthly documents kept (a year: updates are cumulative, so a server more than a year behind still shows). */
    public const MAX_DOCS = 12;
    /** Severity ranks (Microsoft's own scale; unknown: none given). */
    public const RANK = ['unknown' => 0, 'low' => 1, 'moderate' => 2, 'important' => 3, 'critical' => 4];
    /** Bytes of one vulnerability's XML at most, and fixes kept per document. */
    private const MAX_VULN_BYTES = 4_000_000;
    private const MAX_FIXES = 300000;
    /** The remediation kinds kept. */
    private const SUBTYPES = ['Security Update', 'Monthly Rollup'];
    private const NS_VULN = 'http://www.icasi.org/CVRF/schema/vuln/1.1';
    /** A revised document with fewer fixes than this share of the stored ones is refused (a broken or partial copy). */
    private const MIN_SHARE = 0.5;

    /**
     * @param PDO $db Sentinel's database
     * @param FeedHttp $http the feeds' HTTP client (size caps, TLS verification)
     * @param string $base the MSRC API address (config msrc.base_url; trusted configuration)
     * @param string $tmpDir where documents are downloaded before parsing (Sentinel's own directory)
     * @param int $maxMb largest document accepted
     */
    public function __construct(private readonly PDO $db, private readonly FeedHttp $http, private readonly string $base, private readonly string $tmpDir,
                                private readonly int $maxMb = self::MAX_MB)
    {
    }

    /** Whether any Windows server has been read (otherwise nothing is fetched). */
    public function needed(): bool
    {
        return (int) $this->db->query('SELECT COUNT(*) FROM winrm_targets WHERE read_at IS NOT NULL')->fetchColumn() > 0;
    }

    /** Whether at least one document has been read successfully. */
    public function hasData(): bool
    {
        return (int) $this->db->query('SELECT COUNT(*) FROM msrc_documents WHERE ok = 1')->fetchColumn() > 0;
    }

    /** Whether a listed document has never been read successfully (its fixes are missing: the data is not current). */
    public function incomplete(): bool
    {
        return (int) $this->db->query('SELECT COUNT(*) FROM msrc_documents WHERE ok = 0')->fetchColumn() > 0;
    }

    /**
     * How a server's build is written (major.minor.build.revision): 6.2 and 6.3 for Windows Server 2012 and 2012 R2,
     * 10.0 for everything newer.
     */
    public static function buildLabel(int $build, int $ubr): string
    {
        $prefix = match ($build) { 9200 => '6.2', 9600 => '6.3', default => '10.0' };
        return $prefix . '.' . $build . '.' . $ubr;
    }

    /**
     * Fetch the documents that are new or revised, drop the ones no longer among the latest. Errors on one document
     * don't stop the others; its previous data stays.
     *
     * @return array{documents:int, updated:int, unchanged:int, errors:list<string>}
     */
    public function refresh(?int $now = null): array
    {
        $now ??= time();
        $result = ['documents' => 0, 'updated' => 0, 'unchanged' => 0, 'errors' => []];
        if (!$this->needed()) {
            return $result;
        }
        foreach (glob($this->tmpDir . '/msrc-*.xml') ?: [] as $old) {
            if (preg_match('~/msrc-[0-9a-f]{12}\.xml$~', $old) === 1 && (int) @filemtime($old) < $now - 6 * 3600) {
                @unlink($old); // left behind by a run that died
            }
        }
        $base = rtrim($this->base, '/');
        $list = $this->http->getJson($base . '/cvrf/v3.0/updates');
        $docs = [];
        foreach (is_array($list['value'] ?? null) ? $list['value'] : [] as $d) {
            $id = is_array($d) && is_string($d['ID'] ?? null) ? $d['ID'] : '';
            $released = is_string($d['InitialReleaseDate'] ?? null) ? strtotime($d['InitialReleaseDate']) : false;
            $revised = is_string($d['CurrentReleaseDate'] ?? null) ? strtotime($d['CurrentReleaseDate']) : false;
            if (preg_match('/^[A-Za-z0-9-]{3,40}$/', $id) !== 1 || $released === false || $revised === false || $released > $now + 86400) {
                continue;
            }
            $docs[$id] = ['id' => $id, 'title' => mb_substr(trim((string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', (string) ($d['DocumentTitle'] ?? ''))), 0, 200),
                          'released' => $released, 'revised' => $revised];
        }
        if ($docs === []) {
            throw new \RuntimeException('Microsoft\'s list of security update documents was empty or unreadable.');
        }
        uasort($docs, static fn (array $a, array $b): int => [$b['released'], $b['id']] <=> [$a['released'], $a['id']]);
        $docs = array_slice($docs, 0, self::MAX_DOCS, true);
        $result['documents'] = count($docs);
        $known = [];
        foreach ($this->db->query('SELECT doc_id, revised_at, ok, fetched_at, fixes FROM msrc_documents')->fetchAll() as $r) {
            $known[(string) $r['doc_id']] = $r;
        }
        foreach ($docs as $id => $d) {
            $k = $known[$id] ?? null;
            $revised = gmdate('Y-m-d H:i:s', $d['revised']);
            $fetched = $k !== null && $k['fetched_at'] !== null ? (int) strtotime((string) $k['fetched_at'] . ' UTC') : 0;
            // Microsoft revises documents often (a changed note is a revision too): at most daily, weekly once a document is old.
            $minAge = $now - $d['released'] > 100 * 86400 ? 7 * 86400 : 20 * 3600;
            if ($k !== null && (int) $k['ok'] === 1 && ((string) $k['revised_at'] === $revised || $now - $fetched < $minAge)) {
                $this->db->prepare('UPDATE msrc_documents SET checked_at = UTC_TIMESTAMP() WHERE doc_id = :d')->execute(['d' => $id]);
                $result['unchanged']++;
                continue;
            }
            $file = $this->tmpDir . '/msrc-' . bin2hex(random_bytes(6)) . '.xml';
            try {
                // The document's address is built here from its validated ID, not taken from the list.
                $this->http->download($base . '/cvrf/v3.0/cvrf/' . rawurlencode($id), $file, '', $this->maxMb * 1048576, 'application/xml');
                $parsed = self::readDocument($file);
                // A revision is never much smaller than what was stored: refuse a partial copy rather than lose fixes.
                if ($k !== null && (int) $k['ok'] === 1 && count($parsed['fixes']) < (int) $k['fixes'] * self::MIN_SHARE) {
                    throw new \RuntimeException('The document has far fewer Windows fixes than before (' . count($parsed['fixes']) . ' instead of ' . (int) $k['fixes'] . '); the previous data is kept.');
                }
                $this->replace($id, $d['title'] !== '' ? $d['title'] : $parsed['title'], gmdate('Y-m-d H:i:s', $d['released']), $revised, $parsed);
                $result['updated']++;
            } catch (\Throwable $ex) {
                $msg = mb_substr($ex->getMessage(), 0, 250);
                $this->db->prepare('INSERT INTO msrc_documents (doc_id, title, released_at, revised_at, ok, message, checked_at)
                                    VALUES (:d, :t, :r, :v, 0, :m, UTC_TIMESTAMP())
                                    ON DUPLICATE KEY UPDATE message = VALUES(message), checked_at = UTC_TIMESTAMP()')
                    ->execute(['d' => $id, 't' => $d['title'], 'r' => gmdate('Y-m-d H:i:s', $d['released']), 'v' => $k === null ? $revised : (string) $k['revised_at'], 'm' => $msg]);
                $result['errors'][] = $id . ': ' . $msg;
            } finally {
                @unlink($file);
            }
        }
        // Documents no longer among the latest, only once every listed one is stored (otherwise a failed download of the
        // new month would leave less data than before).
        $stored = $this->db->query('SELECT doc_id FROM msrc_documents WHERE ok = 1')->fetchAll(PDO::FETCH_COLUMN);
        $allStored = array_diff(array_keys($docs), array_map('strval', $stored)) === [];
        foreach ($allStored ? array_diff(array_keys($known), array_keys($docs)) : [] as $old) {
            $this->db->prepare('DELETE FROM msrc_fixes WHERE doc_id = :d')->execute(['d' => (string) $old]);
            $this->db->prepare('DELETE FROM msrc_documents WHERE doc_id = :d')->execute(['d' => (string) $old]);
        }
        return $result;
    }

    /**
     * Read one CVRF document (XML) from a file: the Windows products and the fixes for them.
     *
     * A document that is cut short or not well-formed, or lists vulnerabilities but no Windows fixes (a broken copy, or a
     * format this code no longer understands), is refused: storing it would make servers look patched.
     *
     * @return array{title:string, products:array<string,string>, fixes:list<array{product_id:string, cve:string, kb:string, fixed_build:string, build:int, ubr:int, severity:string, score:?float, exploited:bool, title:string}>, skipped:int}
     * @throws \RuntimeException when the file isn't a complete, readable CVRF document with Windows fixes
     */
    public static function readDocument(string $file): array
    {
        $r = new \XMLReader();
        $prevErrors = libxml_use_internal_errors(true);
        libxml_clear_errors();
        if (!@$r->open($file, null, LIBXML_NONET | LIBXML_COMPACT)) {
            libxml_use_internal_errors($prevErrors);
            throw new \RuntimeException('Not a readable XML document.');
        }
        $title = '';
        $products = [];
        $fixes = [];
        $seenVuln = false;
        $skipped = 0;
        $broken = false;
        try {
            $ok = @$r->read();
            while ($ok) {
                if ($r->nodeType === \XMLReader::DOC_TYPE) {
                    throw new \RuntimeException('The document declares a DTD (refused).');
                }
                if ($r->nodeType !== \XMLReader::ELEMENT) {
                    $ok = @$r->read();
                    continue;
                }
                if ($r->localName === 'DocumentTitle' && $title === '') {
                    $title = mb_substr(trim((string) preg_replace('/\s+/', ' ', $r->readString())), 0, 200);
                } elseif ($r->localName === 'FullProductName') {
                    $id = (string) $r->getAttribute('ProductID');
                    $name = trim((string) preg_replace('/\s+/', ' ', $r->readString()));
                    // Only Windows itself: its products are named "Windows ..." (Office, SQL Server and the rest are not matched here).
                    if (preg_match('/^[0-9A-Za-z-]{1,20}$/', $id) === 1 && preg_match('/^Windows (?:Server|10|11)\b/i', $name) === 1 && strlen($name) <= 200) {
                        $products[$id] = $name;
                    }
                } elseif ($r->localName === 'Vulnerability') {
                    $seenVuln = true;
                    $xml = (string) @$r->readOuterXml();
                    if (strlen($xml) > self::MAX_VULN_BYTES) {
                        $skipped++; // counted and reported with the document
                    } elseif ($products !== []) {
                        foreach (self::vulnerability($xml, $products) as $f) {
                            $fixes[$f['product_id'] . '|' . $f['cve'] . '|' . $f['kb']] = $f;
                            if (count($fixes) > self::MAX_FIXES) {
                                throw new \RuntimeException('The document has more fixes than expected.');
                            }
                        }
                    }
                    $ok = @$r->next();
                    continue;
                }
                $ok = @$r->read();
            }
            // XMLReader stops on an error as it does at the end: only the error list tells a cut-short file apart.
            foreach (libxml_get_errors() as $err) {
                $broken = $broken || $err->level >= LIBXML_ERR_ERROR;
            }
        } finally {
            $r->close();
            libxml_clear_errors();
            libxml_use_internal_errors($prevErrors);
        }
        if ($broken) {
            throw new \RuntimeException('The document is cut short or not well-formed.');
        }
        if ($title === '' && !$seenVuln) {
            throw new \RuntimeException('Not a security update document.');
        }
        if ($seenVuln && ($products === [] || $fixes === [])) {
            throw new \RuntimeException('The document lists vulnerabilities but no Windows security updates (an incomplete copy or a changed format).');
        }
        return ['title' => $title, 'products' => $products, 'fixes' => array_values($fixes), 'skipped' => $skipped];
    }

    /**
     * The fixes one vulnerability lists for Windows products.
     *
     * @param array<string,string> $products the document's Windows products
     * @return list<array{product_id:string, cve:string, kb:string, fixed_build:string, build:int, ubr:int, severity:string, score:?float, exploited:bool, title:string}>
     */
    private static function vulnerability(string $xml, array $products): array
    {
        if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) {
            return [];
        }
        $x = @simplexml_load_string($xml, \SimpleXMLElement::class, LIBXML_NONET | LIBXML_COMPACT);
        if ($x === false) {
            return [];
        }
        $v = $x->children(self::NS_VULN);
        $cve = trim((string) $v->CVE);
        if (preg_match('/^CVE-\d{4}-\d{4,7}$/', $cve) !== 1) {
            return [];
        }
        $title = mb_substr(trim((string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', (string) $v->Title)), 0, 255);
        $ids = static function (\SimpleXMLElement $node): array {
            $out = [];
            foreach ($node->ProductID as $p) {
                $out[] = trim((string) $p);
            }
            return $out;
        };
        $severity = [];
        $allSeverity = 'unknown';
        $exploited = false;
        foreach ($v->Threats->Threat ?? [] as $t) {
            $type = (string) $t->attributes()['Type'];
            $desc = trim((string) $t->Description);
            if ($type === 'Severity' && isset(self::RANK[strtolower($desc)])) {
                $list = $ids($t);
                if ($list === []) {
                    $allSeverity = strtolower($desc);
                }
                foreach ($list as $p) {
                    $severity[$p] = strtolower($desc);
                }
            } elseif ($type === 'Exploit Status' && preg_match('/(?:^|;)\s*Exploited:\s*Yes\b/i', $desc) === 1) {
                $exploited = true;
            }
        }
        $scores = [];
        foreach ($v->CVSSScoreSets->ScoreSet ?? [] as $s) {
            $base = trim((string) $s->BaseScore);
            if (preg_match('/^(?:10(?:\.0)?|\d(?:\.\d)?)$/', $base) === 1) {
                foreach ($ids($s) as $p) {
                    $scores[$p] = (float) $base;
                }
            }
        }
        $out = [];
        foreach ($v->Remediations->Remediation ?? [] as $rem) {
            if ((string) $rem->attributes()['Type'] !== 'Vendor Fix' || !in_array(trim((string) $rem->SubType), self::SUBTYPES, true)) {
                continue;
            }
            $kb = trim((string) $rem->Description);
            $fixed = trim((string) $rem->FixedBuild);
            if (preg_match('/^\d{6,8}$/', $kb) !== 1 || preg_match('/^\d{1,2}\.\d{1,2}\.(\d{4,6})\.(\d{1,7})$/', $fixed, $m) !== 1) {
                continue;
            }
            foreach ($ids($rem) as $p) {
                if (!isset($products[$p])) {
                    continue;
                }
                $out[] = ['product_id' => $p, 'cve' => $cve, 'kb' => 'KB' . $kb, 'fixed_build' => $fixed, 'build' => (int) $m[1], 'ubr' => (int) $m[2],
                          'severity' => $severity[$p] ?? $allSeverity, 'score' => $scores[$p] ?? null, 'exploited' => $exploited, 'title' => $title];
            }
        }
        return $out;
    }

    /**
     * Replace one document's fixes (and refresh the product names) in one transaction.
     *
     * @param array{title:string, products:array<string,string>, fixes:list<array<string,mixed>>, skipped?:int} $parsed
     */
    private function replace(string $docId, string $title, string $released, string $revised, array $parsed): void
    {
        $this->db->beginTransaction();
        try {
            foreach (array_chunk($parsed['products'], 300, true) as $chunk) {
                $sql = 'INSERT INTO msrc_products (product_id, name) VALUES ' . implode(',', array_fill(0, count($chunk), '(?, ?)')) . ' ON DUPLICATE KEY UPDATE name = VALUES(name)';
                $args = [];
                foreach ($chunk as $id => $name) {
                    $args[] = (string) $id;
                    $args[] = $name;
                }
                $this->db->prepare($sql)->execute($args);
            }
            $this->db->prepare('DELETE FROM msrc_fixes WHERE doc_id = :d')->execute(['d' => $docId]);
            foreach (array_chunk($parsed['fixes'], 500) as $chunk) {
                $sql = 'INSERT INTO msrc_fixes (doc_id, product_id, cve, kb, fixed_build, build, ubr, severity, score, exploited, title) VALUES '
                    . implode(',', array_fill(0, count($chunk), '(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'));
                $args = [];
                foreach ($chunk as $f) {
                    array_push($args, $docId, $f['product_id'], $f['cve'], $f['kb'], $f['fixed_build'], $f['build'], $f['ubr'], $f['severity'], $f['score'], $f['exploited'] ? 1 : 0, $f['title']);
                }
                $this->db->prepare($sql)->execute($args);
            }
            $this->db->prepare('INSERT INTO msrc_documents (doc_id, title, released_at, revised_at, fixes, ok, message, fetched_at, checked_at)
                                VALUES (:d, :t, :r, :v, :n, 1, :m, UTC_TIMESTAMP(), UTC_TIMESTAMP())
                                ON DUPLICATE KEY UPDATE title = VALUES(title), released_at = VALUES(released_at), revised_at = VALUES(revised_at), fixes = VALUES(fixes),
                                ok = 1, message = VALUES(message), fetched_at = UTC_TIMESTAMP(), checked_at = UTC_TIMESTAMP()')
                ->execute(['d' => $docId, 't' => $title, 'r' => $released, 'v' => $revised, 'n' => count($parsed['fixes']),
                           'm' => ($parsed['skipped'] ?? 0) > 0 ? (int) $parsed['skipped'] . ' oversized vulnerability entries skipped' : '']);
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
    }

    /**
     * The name Microsoft's data gives a server's Windows, from what the server reported: servers by build (and "Server
     * Core installation" for Server Core), PCs as "Windows 10/11 Version <release> for <architecture>". null when it
     * can't be named with confidence (then nothing is matched: no guess).
     *
     * @param array<string,mixed> $t winrm_targets row
     */
    public static function productName(array $t): ?string
    {
        $build = (int) ($t['build'] ?? 0);
        $install = (string) ($t['install_type'] ?? '');
        $isServer = stripos($install, 'Server') !== false;
        if ($isServer) {
            $name = match ($build) {
                9200 => 'Windows Server 2012',
                9600 => 'Windows Server 2012 R2',
                14393 => 'Windows Server 2016',
                17763 => 'Windows Server 2019',
                20348 => 'Windows Server 2022',
                26100 => 'Windows Server 2025',
                default => null,
            };
            return $name === null ? null : $name . (strcasecmp($install, 'Server Core') === 0 ? ' (Server Core installation)' : '');
        }
        if (strcasecmp($install, 'Client') !== 0 || $build < 10240) {
            return null;
        }
        $arch = match (strtoupper((string) ($t['arch'] ?? ''))) {
            'AMD64' => 'x64-based Systems',
            'ARM64' => 'ARM64-based Systems',
            'X86' => '32-bit Systems',
            default => null,
        };
        $release = (string) ($t['display_version'] ?? '');
        if ($release === '') {
            $release = match ($build) { 14393 => '1607', 17763 => '1809', default => '' };
        }
        if ($arch === null || preg_match('/^(?:\d{2}H\d|\d{4})$/', $release) !== 1) {
            return null;
        }
        return ($build >= 22000 ? 'Windows 11' : 'Windows 10') . ' Version ' . $release . ' for ' . $arch;
    }

    /** Match every read Windows server. Returns how many were matched. */
    public function matchAll(): int
    {
        $n = 0;
        foreach ($this->db->query('SELECT id FROM winrm_targets WHERE read_at IS NOT NULL')->fetchAll(PDO::FETCH_COLUMN) as $id) {
            $n += $this->matchTarget((int) $id) === 'matched' ? 1 : 0;
        }
        return $n;
    }

    /**
     * Rebuild one server's missing fixes from its last read: the fixes for its product and build with a higher update
     * revision than it has, one row per CVE (the earliest update that fixes it, the worst rating), and the newest build
     * available. Returns the match state:
     * - matched: compared against complete data;
     * - stale: compared, but a listed document isn't stored yet (the newest fixes may be missing);
     * - no_data: nothing stored yet; no_build_data: no fixes for the server's build line in the data;
     * - unknown_build: the server reported no update revision; unknown_product: its Windows can't be named;
     * - '': never read.
     * In every state but matched, the fixes the server was already known to lack and that its current build still lacks
     * (same build line, lower revision) are kept, so missing data never makes a server look patched.
     */
    public function matchTarget(int $targetId): string
    {
        $stmt = $this->db->prepare('SELECT * FROM winrm_targets WHERE id = :id');
        $stmt->execute(['id' => $targetId]);
        $t = $stmt->fetch();
        if ($t === false) {
            return '';
        }
        $build = (int) $t['build'];
        $ubr = (int) $t['ubr'];
        $state = match (true) {
            $t['read_at'] === null || $build === 0 => '',
            $ubr === 0 => 'unknown_build', // a fresh install has a revision too: 0 means the server didn't report one
            !$this->hasData() => 'no_data',
            default => 'matched',
        };
        $name = in_array($state, ['matched', 'unknown_build'], true) ? self::productName($t) : null;
        $productIds = [];
        if ($name !== null && $state === 'matched') {
            $p = $this->db->prepare('SELECT product_id FROM msrc_products WHERE name = :n');
            $p->execute(['n' => $name]);
            $productIds = array_map('strval', $p->fetchAll(PDO::FETCH_COLUMN));
            if ($productIds === []) {
                $state = 'unknown_product';
            }
        } elseif ($state === 'matched') {
            $state = 'unknown_product';
        }
        $missing = [];
        $latest = null;
        if ($state === 'matched') {
            $in = implode(',', array_fill(0, count($productIds), '?'));
            $q = $this->db->prepare("SELECT f.cve, f.kb, f.fixed_build, f.ubr, f.severity, f.score, f.exploited, f.title, d.released_at
                                     FROM msrc_fixes f JOIN msrc_documents d ON d.doc_id = f.doc_id
                                     WHERE f.product_id IN ({$in}) AND f.build = ? ORDER BY f.ubr DESC");
            $q->execute(array_merge($productIds, [$build]));
            foreach ($q->fetchAll() as $f) {
                $latest ??= $f; // the highest revision available for this build
                if ((int) $f['ubr'] <= $ubr) {
                    continue; // the server's build already has this fix (updates are cumulative)
                }
                $prev = $missing[(string) $f['cve']] ?? null;
                if ($prev !== null) {
                    // The earliest update that fixes it (rows come newest first), the worst rating, exploited if any says so.
                    $f['severity'] = (self::RANK[$prev['severity']] ?? 0) > (self::RANK[$f['severity']] ?? 0) ? $prev['severity'] : $f['severity'];
                    $f['score'] = max((float) ($prev['score'] ?? 0), (float) ($f['score'] ?? 0)) ?: null;
                    $f['exploited'] = (int) $prev['exploited'] === 1 || (int) $f['exploited'] === 1 ? 1 : 0;
                }
                $missing[(string) $f['cve']] = $f;
            }
            if ($latest === null) {
                $state = 'no_build_data';
            } elseif ($this->incomplete()) {
                $state = 'stale';
            }
        }
        if ($state !== 'matched' && $state !== '') {
            // Keep what was known to be missing and still is: same build line, a revision above the server's.
            $old = $this->db->prepare('SELECT cve, kb, fixed_build, severity, score, exploited, title, released_at FROM winrm_missing WHERE target_id = :id');
            $old->execute(['id' => $targetId]);
            foreach ($old->fetchAll() as $f) {
                if (preg_match('/^\d{1,2}\.\d{1,2}\.(\d{4,6})\.(\d{1,7})$/', (string) $f['fixed_build'], $m) === 1 && (int) $m[1] === $build && (int) $m[2] > $ubr
                    && !isset($missing[(string) $f['cve']])) {
                    $missing[(string) $f['cve']] = $f;
                }
            }
        }
        $months = [];
        foreach ($missing as $f) {
            $months[substr((string) $f['released_at'], 0, 7)] = true;
        }
        $this->db->beginTransaction();
        try {
            $this->db->prepare('DELETE FROM winrm_missing WHERE target_id = :id')->execute(['id' => $targetId]);
            foreach (array_chunk(array_values($missing), 500) as $chunk) {
                $sql = 'INSERT INTO winrm_missing (target_id, cve, kb, fixed_build, severity, score, exploited, released_at, title) VALUES '
                    . implode(',', array_fill(0, count($chunk), '(?, ?, ?, ?, ?, ?, ?, ?, ?)'));
                $args = [];
                foreach ($chunk as $f) {
                    array_push($args, $targetId, $f['cve'], $f['kb'], $f['fixed_build'], $f['severity'], $f['score'], (int) $f['exploited'], $f['released_at'], $f['title']);
                }
                $this->db->prepare($sql)->execute($args);
            }
            if ($latest !== null) {
                $this->db->prepare('UPDATE winrm_targets SET match_product = :p, match_state = :s, latest_build = :lb, latest_kb = :lk, latest_released_at = :lr, months_behind = :m WHERE id = :id')
                    ->execute(['p' => $name ?? '', 's' => $state, 'lb' => $latest['fixed_build'], 'lk' => $latest['kb'], 'lr' => $latest['released_at'],
                               'm' => min(255, count($months)), 'id' => $targetId]);
            } else {
                // Nothing newer known: the newest build stays as last seen (shown with the state), never "up to date".
                $this->db->prepare('UPDATE winrm_targets SET match_product = :p, match_state = :s, months_behind = :m WHERE id = :id')
                    ->execute(['p' => $name ?? (string) $t['match_product'], 's' => $state, 'm' => min(255, count($months)), 'id' => $targetId]);
            }
            $this->db->commit();
        } catch (\Throwable $ex) {
            $this->db->rollBack();
            throw $ex;
        }
        return $state;
    }
}
