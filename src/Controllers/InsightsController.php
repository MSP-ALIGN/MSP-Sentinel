<?php

declare(strict_types=1);

namespace Sentinel\Controllers;

use Sentinel\Core\App;
use Sentinel\Core\Request;
use Sentinel\Core\Response;
use Sentinel\Findings\FixMetrics;

/**
 * Coverage gaps and time-to-fix metrics (1.85): read-only pages for every signed-in user, limited to their clients
 * (Dashboard\Coverage and Findings\FixMetrics apply ClientAccess). Per-technician numbers need the metrics.team
 * permission, checked here.
 *
 * Untrusted input: the period (?days=, whitelisted: FixMetrics::PERIODS; anything else is 90). No state changes.
 */
final class InsightsController extends Controller
{
    /** GET /coverage: where Sentinel isn't watching a client as it should. */
    public function coverage(Request $request): Response
    {
        return $this->page('insights/coverage', __('Coverage'), ['gaps' => App::coverage()->gaps(App::auth()->clientIds())]);
    }

    /** GET /metrics: how fast problems get fixed. */
    public function metrics(Request $request): Response
    {
        $days = (int) $request->query('days');
        $days = in_array($days, FixMetrics::PERIODS, true) ? $days : 90;
        $mine = App::auth()->clientIds();
        $m = App::fixMetrics();
        return $this->page('insights/metrics', __('Metrics'), [
            'days' => $days,
            'totals' => $m->totals($mine, $days),
            'clients' => $m->perClient($mine, $days),
            'trend' => $m->overdueTrend($mine, $days),
            // Per technician only with "View team metrics" (admins have it).
            'team' => App::auth()->can('metrics.team') ? $m->perTechnician($mine, $days) : null,
        ]);
    }
}
