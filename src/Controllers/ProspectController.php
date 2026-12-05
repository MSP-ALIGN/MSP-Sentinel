<?php

declare(strict_types=1);

namespace Sentinel\Controllers;

use Sentinel\Core\App;
use Sentinel\Core\HttpException;
use Sentinel\Core\Request;
use Sentinel\Core\Response;
use Sentinel\Core\Session;
use Sentinel\Reports\ReportTheme;

/**
 * Prospect scans (1.69): quick public checks of a domain that is not a client yet, and a one-page branded report.
 *
 * Every route needs the prospects.scan permission (checked by the router before these run). POSTs are CSRF-checked
 * by the router. Prospect scans are kept apart from clients: no client, findings, tickets or alerts.
 *
 * Untrusted: the company name and domain typed by the user (validated here and by ProspectScanner::validDomain), and
 * everything the scan read (escaped in the views; the report is served with the strict report CSP and sandboxed).
 * Security assumptions: a scan only uses DNS, public certificate logs and one ordinary visit to the website's home
 * page (ProspectScanner). Each user may run ProspectRepository::PER_HOUR scans an hour, one at a time, and at most
 * ProspectRepository::SLOTS run at once; the session is released while a scan runs, so nothing else in the app waits
 * for it. Every scan, report view and deletion is audited.
 */
final class ProspectController extends Controller
{
    /** The report's CSP: as for client reports (styles inline, images as data: only, no scripts, sandboxed). */
    private const REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox";

    /** GET /prospects: the form and the recent scans. */
    public function index(Request $request): Response
    {
        return $this->page('prospects/index', __('Prospect scans'), ['scans' => App::prospects()->recent(), 'errors' => [], 'values' => ['company' => '', 'domain' => '']]);
    }

    /** POST /prospects: run a scan now and show it. */
    public function scan(Request $request): Response
    {
        $company = trim($request->input('company'));
        $domainIn = $request->input('domain');
        $errors = [];
        // Invalid UTF-8 is refused here (1.69 review): preg_match fails on it, and the database would refuse it after the scan.
        if ($company === '' || !mb_check_encoding($company, 'UTF-8') || mb_strlen($company) > 150 || preg_match('/\p{C}/u', $company) !== 0) {
            $errors['company'] = __('Enter the company name (up to 150 characters).');
        }
        $scanner = App::prospectScanner();
        $valid = $scanner->validDomain($domainIn);
        if (is_string($valid)) {
            $errors['domain'] = $valid;
        }
        // The global kill switch stops prospect scans too (1.79.1): they send requests to the prospect's servers.
        if ($errors === [] && App::scope()->globallyPaused()) {
            $errors['domain'] = __('All scanning is paused (Administration → Scanning), so prospect scans can\'t run.');
        }
        $me = (int) $this->user()['id'];
        if ($errors === [] && App::prospects()->lastHour($me) >= \Sentinel\Prospects\ProspectRepository::PER_HOUR) {
            $errors['domain'] = __('You have run {n} prospect scans in the last hour. Try again later.', ['n' => \Sentinel\Prospects\ProspectRepository::PER_HOUR]);
        }
        if ($errors !== []) {
            return $this->page('prospects/index', __('Prospect scans'), ['scans' => App::prospects()->recent(), 'errors' => $errors,
                'values' => ['company' => $company, 'domain' => $domainIn]], 422);
        }
        $locks = App::prospects()->acquire($me);
        if (is_string($locks)) {
            $errors['domain'] = $locks === 'busy_user' ? __('Your previous prospect scan is still running. Wait for it to finish.')
                : __('Several prospect scans are running right now. Try again in a minute.');
            return $this->page('prospects/index', __('Prospect scans'), ['scans' => App::prospects()->recent(), 'errors' => $errors,
                'values' => ['company' => $company, 'domain' => $domainIn]], 429);
        }
        try {
            // Audited before it runs, so the hourly limit counts every scan started, even one that fails.
            $this->audit($request, 'prospect.started', 'prospect', null, ['domain' => $valid['domain']]);
            @set_time_limit(90); // DNS, the certificate logs (10 s at most) and one website visit
            // The session is released while the scan runs (up to a minute), so the user's other tabs keep working.
            Session::pause();
            try {
                $result = $scanner->scan($valid['domain']);
                $id = App::prospects()->create($company, $result, $me);
            } finally {
                Session::resume();
            }
        } finally {
            App::prospects()->release($locks);
        }
        $this->audit($request, 'prospect.scanned', 'prospect', $id, ['company' => mb_substr($company, 0, 150), 'domain' => $valid['domain'], 'grade' => $result['grade']]);
        Session::flash('success', $result['grade'] === '-' ? __('Scan finished: too little could be read about {d} to grade it.', ['d' => $valid['domain']])
            : __('Scan finished: {d} gets a {g}.', ['d' => $valid['domain'], 'g' => $result['grade']]));
        return Response::redirect('/prospects/' . $id);
    }

    /** GET /prospects/{id}: the result. */
    public function show(Request $request, array $params): Response
    {
        $p = App::prospects()->find((int) ($params['id'] ?? 0)) ?? throw new HttpException(404);
        return $this->page('prospects/show', __('Prospect scans') . ' · ' . $p['company'], ['p' => $p]);
    }

    /** GET /prospects/{id}/report: the one-page branded report, to print or save as PDF. */
    public function report(Request $request, array $params): Response
    {
        $p = App::prospects()->find((int) ($params['id'] ?? 0)) ?? throw new HttpException(404);
        $this->audit($request, 'prospect.report_viewed', 'prospect', (int) $p['id'], ['domain' => $p['domain']]);
        $b = ReportTheme::brand(App::reportBuilder()->brand());
        ob_start();
        try {
            (static function (array $p, array $b): void {
                require SENTINEL_ROOT . '/views/prospects/report.php';
            })($p, $b);
            $html = (string) ob_get_clean();
        } catch (\Throwable $ex) {
            ob_end_clean();
            throw $ex;
        }
        return Response::html($html)->header('Content-Security-Policy', self::REPORT_CSP);
    }

    /** POST /prospects/{id}/delete */
    public function delete(Request $request, array $params): Response
    {
        $p = App::prospects()->find((int) ($params['id'] ?? 0)) ?? throw new HttpException(404);
        App::prospects()->delete((int) $p['id']);
        $this->audit($request, 'prospect.deleted', 'prospect', (int) $p['id'], ['domain' => $p['domain']]);
        Session::flash('success', __('Prospect scan of {d} deleted.', ['d' => $p['domain']]));
        return Response::redirect('/prospects');
    }
}
