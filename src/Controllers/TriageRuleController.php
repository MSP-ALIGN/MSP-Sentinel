<?php

declare(strict_types=1);

namespace Sentinel\Controllers;

use Sentinel\Auth\ClientAccess;
use Sentinel\Core\App;
use Sentinel\Core\HttpException;
use Sentinel\Core\Request;
use Sentinel\Core\Response;
use Sentinel\Core\Session;
use Sentinel\Findings\TriageRules;

/**
 * Triage rules (1.83): decide one issue once for many clients (Findings\TriageRules).
 *
 * Every route needs the 'findings.rules' permission (Router); POSTs are CSRF-checked by the router. Making a rule from a
 * finding also goes through the router's client check for that finding ('client' => 'finding'). Then:
 * - the chosen clients must each be clients this user sees; "every client" needs a user who sees every client;
 * - renewing and deleting need TriageRules::canManage() (a limited user manages only rules covering their own clients),
 *   and a rule the user may not manage answers 404, so its existence isn't revealed.
 *
 * Untrusted input: decision (whitelisted), note (1-500 characters, no control characters except line breaks), scope
 * ('this', 'chosen' or 'all') and client IDs (digits, each checked). Rule IDs in the path are digits (Router).
 */
final class TriageRuleController extends Controller
{
    /** GET /findings/rules: the rules this user may manage, with what each decided and when it expires. */
    public function index(Request $request): Response
    {
        return $this->page('findings/rules', __('Triage rules'), [
            'rules' => App::triageRules()->forClients(App::auth()->clientIds()),
        ]);
    }

    /** POST /findings/{id}/rule: make a rule from this finding's issue and decide its matching open findings now. */
    public function create(Request $request, array $params): Response
    {
        $finding = App::findings()->find((int) ($params['id'] ?? 0)) ?? throw new HttpException(404);
        $id = (int) $finding['id'];
        $back = Response::redirect('/findings/' . $id);
        $decision = $request->input('decision');
        $note = trim($request->input('note'));
        $scope = $request->input('scope');
        $mine = App::auth()->clientIds();
        if (!in_array($decision, TriageRules::DECISIONS, true)) {
            Session::flash('danger', __('Choose the decision for the rule.'));
            return $back;
        }
        if ($note === '' || mb_strlen($note) > 500 || preg_match('/[^\P{C}\n\r\t]/u', $note) === 1) {
            Session::flash('danger', __('A note is required (up to 500 characters): say why this applies everywhere it is used.'));
            return $back;
        }
        if ((int) $finding['client_archived'] === 1 || $finding['status'] === 'resolved') {
            Session::flash('danger', __('Make rules from a current finding of a client that is not archived.'));
            return $back;
        }
        if (TriageRules::isBundle($finding)) {
            Session::flash('danger', __('This finding bundles several vulnerabilities that change as updates come out, so it is never decided by a rule: decide it on its own.'));
            return $back;
        }
        if ($this->knownExploited((string) ($finding['cve_id'] ?? ''))) {
            Session::flash('danger', __('Known-exploited vulnerabilities are never decided by a rule: decide each one on its own.'));
            return $back;
        }
        $clientIds = match ($scope) {
            'this' => [(int) $finding['client_id']],
            'chosen' => array_values(array_unique(array_map('intval', array_filter($request->postList('client_ids'), static fn ($v): bool => is_string($v) && ctype_digit($v) && strlen($v) < 10)))),
            'all' => null,
            default => false,
        };
        if ($clientIds === false || $clientIds === []) {
            Session::flash('danger', __('Choose which clients the rule covers.'));
            return $back;
        }
        if ($clientIds === null && $mine !== null) {
            Session::flash('danger', __('Only users who see every client can make a rule for every client.'));
            return $back;
        }
        foreach ($clientIds ?? [] as $cid) {
            $client = App::clients()->find($cid);
            if ($client === null || !ClientAccess::allows($mine, $cid) || (int) $client['is_archived'] === 1) {
                Session::flash('danger', __('Choose only clients you can see, and not archived ones.'));
                return $back;
            }
        }
        $result = App::triageRules()->create($finding, $decision, $note, $clientIds, (int) $this->user()['id']);
        $this->audit($request, 'triage_rule.created', 'triage_rule', $result['id'], ['finding_id' => $id, 'decision' => $decision,
            'clients' => $clientIds ?? 'all', 'decided' => $result['decided'], 'note' => mb_substr($note, 0, 300)]);
        Session::flash('success', __('Triage rule #{id} made: {n} finding(s) decided now; matching new findings are decided until it expires in {m} months.',
            ['id' => $result['id'], 'n' => $result['decided'], 'm' => TriageRules::EXPIRY_MONTHS]));
        return $back;
    }

    /** POST /findings/rules/{id}/renew: another EXPIRY_MONTHS from today (an expired rule also decides its open findings again). */
    public function renew(Request $request, array $params): Response
    {
        $rule = $this->manageable($params);
        $decided = App::triageRules()->renew((int) $rule['id'], (int) $this->user()['id']);
        $this->audit($request, 'triage_rule.renewed', 'triage_rule', (int) $rule['id'], ['decided' => $decided]);
        Session::flash('success', $decided > 0
            ? __('Triage rule #{id} renewed for {m} months; {n} finding(s) decided again.', ['id' => (int) $rule['id'], 'm' => TriageRules::EXPIRY_MONTHS, 'n' => $decided])
            : __('Triage rule #{id} renewed for {m} months.', ['id' => (int) $rule['id'], 'm' => TriageRules::EXPIRY_MONTHS]));
        return Response::redirect('/findings/rules');
    }

    /** POST /findings/rules/{id}/delete: stop deciding new findings (what it decided stays decided). */
    public function delete(Request $request, array $params): Response
    {
        $rule = $this->manageable($params);
        App::triageRules()->delete((int) $rule['id']);
        $this->audit($request, 'triage_rule.deleted', 'triage_rule', (int) $rule['id'], ['decision' => $rule['decision'], 'note' => mb_substr((string) $rule['note'], 0, 300)]);
        Session::flash('success', __('Triage rule #{id} deleted. Findings it decided keep their decision.', ['id' => (int) $rule['id']]));
        return Response::redirect('/findings/rules');
    }

    /**
     * The rule in the path if this user may manage it; 404 otherwise (also for rules covering clients they can't see).
     *
     * @return array<string,mixed>
     */
    private function manageable(array $params): array
    {
        $rule = App::triageRules()->get((int) ($params['id'] ?? 0));
        if ($rule === null || !App::triageRules()->canManage($rule, App::auth()->clientIds())) {
            throw new HttpException(404);
        }
        return $rule;
    }

    /** Whether a CVE is in CISA's known-exploited list (bound value). */
    private function knownExploited(string $cve): bool
    {
        if ($cve === '') {
            return false;
        }
        $stmt = App::db()->prepare('SELECT 1 FROM kev_catalog WHERE cve_id = :c');
        $stmt->execute(['c' => $cve]);
        return $stmt->fetchColumn() !== false;
    }
}
