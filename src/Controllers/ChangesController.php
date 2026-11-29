<?php

declare(strict_types=1);

namespace Sentinel\Controllers;

use Sentinel\Core\App;
use Sentinel\Core\HttpException;
use Sentinel\Core\Request;
use Sentinel\Core\Response;
use Sentinel\Core\Session;

/**
 * Configuration changes (1.70): the list across clients, and marking a change expected. A client's own list is its
 * Changes section (ClientController).
 *
 * Every route needs a signed-in user (the router); marking needs findings.triage and is on the client's path, so the
 * router checks the user sees that client. POSTs are CSRF-checked by the router.
 * Untrusted: the filter (only 'risky' changes anything), the change ID (must belong to the client in the path) and the
 * note (1-300 characters of valid UTF-8 without control characters). Every mark is audited.
 */
final class ChangesController extends Controller
{
    /** GET /changes: changes of every client the user sees. */
    public function index(Request $request): Response
    {
        $filter = $request->query('show') === 'risky' ? 'risky' : 'all';
        return $this->page('changes/index', __('Changes'), ['changes' => App::changeLog()->recent(null, App::auth()->clientIds(), $filter),
            'siteNames' => self::siteNames(), 'changeFilter' => $filter]);
    }

    /** POST /clients/{id}/changes/expected: mark one change expected, with a note. */
    public function expected(Request $request, array $params): Response
    {
        $client = App::clients()->find((int) ($params['id'] ?? 0)) ?? throw new HttpException(404);
        $cid = (int) $client['id'];
        $back = Response::redirect('/clients/' . $cid . '/changes');
        $change = ctype_digit($request->input('change_id')) ? App::changeLog()->find($cid, (int) $request->input('change_id')) : null;
        if ($change === null) {
            throw new HttpException(404);
        }
        $note = trim($request->input('note'));
        if ($note === '' || !mb_check_encoding($note, 'UTF-8') || mb_strlen($note) > 300 || preg_match('/\p{C}/u', $note) !== 0) {
            Session::flash('danger', __('Say why the change was expected (up to 300 characters).'));
            return $back;
        }
        if (App::changeLog()->markExpected($cid, (int) $change['id'], (int) $this->user()['id'], $note)) {
            $this->audit($request, 'change.expected', 'change', (int) $change['id'], ['client_id' => $cid, 'kind' => $change['kind'], 'item' => mb_substr((string) $change['item'], 0, 100), 'note' => $note]);
            Session::flash('success', __('Marked expected.'));
        } else {
            Session::flash('info', __('That change was already marked expected.'));
        }
        return $back;
    }

    /** Site ID => name, to name the site of a Domain Admins change. @return array<int,string> */
    public static function siteNames(): array
    {
        $out = [];
        foreach (App::db()->query('SELECT id, name FROM sites')->fetchAll() as $s) {
            $out[(int) $s['id']] = (string) $s['name'];
        }
        return $out;
    }
}
