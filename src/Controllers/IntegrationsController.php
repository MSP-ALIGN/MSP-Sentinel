<?php

declare(strict_types=1);

namespace Sentinel\Controllers;

use Sentinel\Core\App;
use Sentinel\Core\HttpException;
use Sentinel\Core\Request;
use Sentinel\Core\Response;
use Sentinel\Core\Session;
use Sentinel\Compliance\AlignClient;
use Sentinel\Compliance\AlignException;
use Sentinel\Inventory\InventoryException;
use Sentinel\Inventory\SourceType;
use Sentinel\Inventory\Sources;

/**
 * Administration → Integrations: outside systems Sentinel works with: ITFlow (clients and tickets), the inventory
 * sources (RMMs such as NinjaOne, read-only; one generic form, save and test for every registered source since 1.52),
 * MSP Align (read-only compliance), breach monitoring and Sign in with Microsoft.
 *
 * Every route is admin-only (src/routes.php) and every POST is CSRF-checked (App::dispatch).
 *
 * Untrusted input: the form fields. Each inventory source's SourceType checks its own fields (e.g. NinjaOne's instance
 * must be a *.ninjarmm.com host name, so the secret can only be sent to NinjaOne). Secrets are stored encrypted with the
 * app key, never shown again, never logged or audited (only "changed" or "cleared").
 */
final class IntegrationsController extends Controller
{
    /** GET /admin/integrations (1.67): one card per integration with its status; each opens its own settings page. */
    public function index(Request $request): Response
    {
        return $this->page('admin/integrations', __('Integrations'), self::data() + ['show' => null]);
    }

    /**
     * GET /admin/integrations/{itflow|mspalign|breach|sso|<RMM>} (1.67): one integration's settings. The route list
     * names every valid key; anything else never reaches here. Same permission as the overview.
     */
    public function show(Request $request): Response
    {
        $key = substr($request->path, (int) strrpos($request->path, '/') + 1);
        $labels = ['itflow' => __('ITFlow'), 'mspalign' => __('MSP Align'), 'breach' => __('Breach monitoring'), 'sso' => __('Sign in with Microsoft')];
        foreach (Sources::types() as $name => $type) {
            $labels[$name] = $type->label();
        }
        if (!isset($labels[$key])) {
            throw new HttpException(404);
        }
        return $this->page('admin/integrations', __('Integrations') . ' · ' . $labels[$key], self::data() + ['show' => $key]);
    }

    /**
     * Everything the overview cards and the settings pages show.
     *
     * @return array<string,mixed>
     */
    private static function data(): array
    {
        $s = App::settings();
        return [
            'inventoryTypes' => self::inventoryCards(),
            'itflow' => [
                'enabled' => $s->get('itflow_enabled') === '1',
                'url' => $s->get('itflow_url'),
                'has_key' => $s->getSecret('itflow_api_key') !== '',
                'tested_at' => $s->get('itflow_tested_at'),
                'test_result' => $s->get('itflow_test_result'),
                'last_sync' => $s->get('itflow_last_sync'),
                'last_result' => $s->get('itflow_last_result'),
                'last_ok' => $s->get('itflow_last_ok') !== '0',
                'linked' => (int) App::db()->query('SELECT COUNT(*) FROM clients WHERE itflow_client_id IS NOT NULL AND is_demo = 0')->fetchColumn(),
                'tickets' => $s->get('tickets_enabled') === '1',
                'weekly' => $s->get('tickets_weekly_enabled') !== '0',
                'tag_filter' => $s->get('itflow_tag_filter') === '1',
                'tag_name' => $s->get('itflow_tag_name'),
                'sync_off' => (int) App::db()->query('SELECT COUNT(*) FROM clients WHERE itflow_sync_off = 1 AND is_demo = 0')->fetchColumn(),
                // Service boards (1.44, ITFlow builds with boards); null: this ITFlow has none, or isn't reachable now.
                'board' => $s->get('itflow_board'),
                'priority' => $s->get('tickets_priority'), 'template' => $s->get('itflow_ticket_template'),
                // Decisions from ITFlow (1.68).
                'status_fp' => $s->get('itflow_status_fp'), 'status_accept' => $s->get('itflow_status_accept'), 'reply_tags' => $s->get('itflow_reply_tags') === '1',
                // The list kept by the last sync, test or ticket run: the page never waits on ITFlow (1.44.1).
                'boards' => (static function () use ($s): ?array {
                    $c = json_decode($s->get('itflow_boards_cache'), true);
                    return is_array($c) ? array_values(array_filter($c, static fn ($b): bool => is_array($b) && is_int($b['id'] ?? null) && is_string($b['name'] ?? null))) : null;
                })(),
                'boards_checked' => $s->get('itflow_boards_cache') !== '',
                'tickets_last_run' => $s->get('tickets_last_run'),
                'tickets_last_result' => $s->get('tickets_last_result'),
                'tickets_last_ok' => $s->get('tickets_last_ok') !== '0',
                'tickets_total' => (int) App::db()->query('SELECT COUNT(*) FROM itflow_tickets')->fetchColumn(),
            ],
            'sso' => [
                'enabled' => $s->get('sso_entra_enabled') === '1',
                'trust_mfa' => $s->get('sso_trust_mfa') === '1',
                'tenant' => $s->get('sso_entra_tenant'),
                'client' => $s->get('sso_entra_client'),
                'has_secret' => $s->getSecret('sso_entra_secret') !== '',
                'redirect' => App::ssoRedirectUri(),
                'linked' => (int) App::db()->query('SELECT COUNT(*) FROM users WHERE sso_subject IS NOT NULL')->fetchColumn(),
                // Connect to Microsoft 365 (1.63): a sign-in in progress (its code and link), for the admin who started it.
                'connect' => \Sentinel\Auth\EntraAppSetup::pending(),
                'secret_expires' => $s->get('sso_entra_secret_expires'),
                'secret_days' => \Sentinel\Auth\SsoSetup::secretDaysLeft(),
                'public_url' => rtrim((string) App::config()->get('app.public_url', ''), '/'),
                // 1.75: admin-side Microsoft sign-in.
                'required' => $s->get('sso_required') === '1',
                'break_glass' => App::db()->query("SELECT id, username, display_name FROM users WHERE break_glass = 1 ORDER BY username")->fetchAll(),
                'working_break_glass' => \Sentinel\Auth\SsoPolicy::workingBreakGlass(App::db()),
                'unlinked' => \Sentinel\Auth\SsoPolicy::unlinkedUsers(App::db()),
                'blocked' => App::db()->query("SELECT id, username, sso_blocked_reason FROM users WHERE sso_blocked_at IS NOT NULL ORDER BY username")->fetchAll(),
                'dir_status' => (static function () use ($s): ?array {
                    $d = json_decode($s->get('sso_dir_status'), true);
                    return is_array($d) ? $d : null;
                })(),
            ],
            'breach' => [
                'enabled' => $s->get('breach_enabled') === '1',
                'has_key' => $s->getSecret('xon_api_key') !== '',
                'last_run' => $s->get('breach_last_run'),
                'last_result' => $s->get('breach_last_result'),
                'last_ok' => $s->get('breach_last_ok') !== '0',
                'unmatched' => array_values(array_filter(explode(',', $s->get('breach_unmatched')))),
                'addresses' => (int) App::db()->query('SELECT COUNT(*) FROM breach_exposures')->fetchColumn(),
            ],
            'align' => [
                'enabled' => $s->get('mspalign_enabled') === '1',
                'url' => $s->get('mspalign_url'),
                'has_key' => $s->getSecret('mspalign_api_key') !== '',
                'tested_at' => $s->get('mspalign_tested_at'),
                'test_result' => $s->get('mspalign_test_result'),
                'linked' => (int) App::db()->query('SELECT COUNT(*) FROM clients WHERE align_client_id IS NOT NULL')->fetchColumn(),
            ],
        ];
    }

    /**
     * Each registered inventory source for its card: label, fields with their saved values (secrets only as "saved"),
     * on/off, last test and how many clients are linked.
     *
     * @return list<array<string,mixed>>
     */
    private static function inventoryCards(): array
    {
        $s = App::settings();
        $count = App::db()->prepare('SELECT COUNT(*) FROM source_links WHERE source = :s');
        $cards = [];
        foreach (Sources::types() as $name => $type) {
            $fields = [];
            foreach ($type->fields() as $f) {
                $key = $name . '_' . $f['key'];
                $fields[] = $f + ['value' => $f['secret'] ? '' : $s->get($key), 'saved' => $f['secret'] ? $s->getSecret($key) !== '' : $s->get($key) !== ''];
            }
            $count->execute(['s' => $name]);
            $cards[] = ['name' => $name, 'label' => $type->label(), 'intro' => $type->intro(), 'steps' => $type->setupSteps(), 'fields' => $fields,
                'enabled' => $s->get($name . '_enabled') === '1', 'ready' => App::inventorySource($name) !== null,
                'tested_at' => $s->get($name . '_tested_at'), 'test_result' => $s->get($name . '_test_result'), 'linked' => (int) $count->fetchColumn()];
        }
        return $cards;
    }

    /**
     * The registered source a /admin/integrations/{name}[/test] route is for (routes are added per registered name, so
     * the name comes from the router's own path), or 404.
     */
    private static function typeFromPath(Request $request): SourceType
    {
        $parts = explode('/', trim($request->path, '/'));
        return Sources::type($parts[2] ?? '') ?? throw new HttpException(404);
    }

    /**
     * POST /admin/integrations/{name}: save an inventory source's settings (1.52: one action for every registered
     * source; for NinjaOne the same URL, settings, messages and audit entry as before). Every non-empty value must pass
     * the source's own check before anything is saved; an empty secret keeps the saved one unless "remove" is ticked.
     */
    public function saveInventory(Request $request): Response
    {
        $type = self::typeFromPath($request);
        $name = $type->name();
        $back = Response::redirect('/admin/integrations/' . $name);
        $s = App::settings();
        $plain = ['enabled' => $request->input('enabled') === '1' ? '1' : '0'];
        $secrets = [];
        foreach ($type->fields() as $f) {
            $raw = $f['secret'] ? $request->raw($f['key']) : $request->input($f['key']);
            $value = $type->normalise($f['key'], $raw);
            if ($value !== '' && ($error = $type->validate($f['key'], $value)) !== null) {
                Session::flash('danger', $error);
                return $back;
            }
            if ($f['secret']) {
                // "clear_secret" is the field's name from before 1.52, honored only for a source with one secret (1.52.1).
                $oneSecret = count(array_filter($type->fields(), static fn (array $x): bool => $x['secret'])) === 1;
                if ($request->input('clear_' . $f['key']) === '1' || ($oneSecret && $request->input('clear_secret') === '1')) {
                    $secrets[$f['key']] = '';
                } elseif ($value !== '') {
                    $secrets[$f['key']] = $value;
                }
            } else {
                $plain[$f['key']] = $value;
            }
        }
        // A changed account field (e.g. the instance) while clients are linked: their organization IDs may belong to the old account.
        $accountChanged = [];
        foreach ($type->fields() as $f) {
            $old = $s->get($name . '_' . $f['key']);
            if (($f['account'] ?? false) && !$f['secret'] && $old !== '' && $old !== $plain[$f['key']]) {
                $accountChanged[] = mb_strtolower($f['label']);
            }
        }
        $changed = [];
        foreach ($plain as $key => $value) {
            if ($s->get($name . '_' . $key) !== $value) {
                $s->set($name . '_' . $key, $value);
                $changed[$name . '_' . $key] = $key === 'enabled' ? $value === '1' : $value;
            }
        }
        foreach ($secrets as $key => $value) {
            $s->setSecret($name . '_' . $key, $value);
            $changed[$name . '_' . $key] = $value === '' ? 'cleared' : 'changed'; // never the secret itself
        }
        if ($changed !== []) {
            $s->set($name . '_test_result', ''); // an old test result no longer says anything
            $this->audit($request, 'settings.' . $name . '_updated', null, null, ['changed' => $changed]);
        }
        $count = App::db()->prepare('SELECT COUNT(*) FROM source_links WHERE source = :s');
        $count->execute(['s' => $name]);
        $linked = (int) $count->fetchColumn();
        if ($accountChanged !== [] && $linked > 0) {
            Session::flash('warning', __('The {source} {field} changed while {n} client(s) are linked. If this is a different {source} account, unlink and link those clients again: their organization IDs belong to the old one.',
                ['source' => $type->label(), 'field' => implode(', ', $accountChanged), 'n' => $linked]));
        }
        $enabled = $plain['enabled'] === '1';
        $ready = App::inventorySource($name) !== null;
        Session::flash($enabled && !$ready ? 'warning' : 'success', $enabled && !$ready
            ? __('Saved, but {source} needs {fields} before it can sync.', ['source' => $type->label(), 'fields' => self::fieldList($type)])
            : __('{source} settings saved.', ['source' => $type->label()]));
        return $back;
    }

    /** A source's field labels as one phrase: "Instance, Client ID and Client secret". */
    private static function fieldList(SourceType $type): string
    {
        $labels = array_map(static fn (array $f): string => $f['label'], $type->fields());
        $last = array_pop($labels);
        return $labels === [] ? (string) $last : __('{list} and {last}', ['list' => implode(', ', $labels), 'last' => (string) $last]);
    }

    /** POST /admin/integrations/{name}/test: sign in to an inventory source and count organizations (nothing is stored but the result). */
    public function testInventory(Request $request): Response
    {
        $type = self::typeFromPath($request);
        $name = $type->name();
        $back = Response::redirect('/admin/integrations/' . $name);
        $source = App::inventorySource($name);
        if ($source === null) {
            Session::flash('warning', __('Fill in {fields} first.', ['fields' => self::fieldList($type)]));
            return $back;
        }
        @set_time_limit(60);
        $s = App::settings();
        $ok = false;
        try {
            $count = $source->testConnection();
            $ok = true;
            $result = __('Connected: the API app can see {n} organization(s).', ['n' => $count]);
            Session::flash('success', $result);
        } catch (InventoryException $ex) {
            $result = __('Failed: {e}', ['e' => $ex->getMessage()]);
            Session::flash('danger', $result);
        }
        $s->set($name . '_tested_at', gmdate('Y-m-d H:i:s'));
        $s->set($name . '_test_result', mb_substr($result, 0, 500));
        $this->audit($request, 'settings.' . $name . '_tested', null, null, ['ok' => $ok]);
        return $back;
    }

    /**
     * POST /admin/integrations/sso: Sign in with Microsoft (1.43): the Entra tenant ID, application (client) ID and
     * client secret, and on/off. Untrusted: every field (IDs must be GUIDs; the secret is stored encrypted, never
     * shown again). Turning it on needs Sentinel's public address (app.public_url) for Microsoft's redirect.
     */
    public function saveSso(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/sso');
        // Whoever controls sign-in could sign in as anyone linked to it: only someone who holds every permission and
        // sees every client sets it, with their own password (1.43.1).
        if (!\Sentinel\Auth\Permissions::isComplete((array) ($this->user()['permissions'] ?? [])) || ($this->user()['client_ids'] ?? null) !== null) {
            throw new HttpException(403, __('Only someone who holds every permission (an Admin) and sees every client can change Sign in with Microsoft.'));
        }
        if (($why = $this->confirmWithOwnPassword($request)) !== null) {
            Session::flash('danger', $why);
            return $back;
        }
        $s = App::settings();
        $tenant = strtolower(trim($request->input('tenant_id')));
        $client = strtolower(trim($request->input('client_id')));
        $secret = trim($request->raw('client_secret'));
        $enabled = $request->input('enabled') === '1';
        if (($tenant !== '' && !\Sentinel\Auth\EntraSso::validGuid($tenant)) || ($client !== '' && !\Sentinel\Auth\EntraSso::validGuid($client))) {
            Session::flash('danger', __('The tenant ID and application (client) ID are GUIDs, e.g. 00000000-0000-0000-0000-000000000000 (from the app registration\'s Overview page).'));
            return $back;
        }
        if ($secret !== '' && (strlen($secret) > 200 || preg_match('/[\x00-\x1F\x7F]/', $secret) === 1)) {
            Session::flash('danger', __('That client secret is not valid. Copy its Value (not its ID) from Certificates & secrets.'));
            return $back;
        }
        $changed = [];
        // Another tenant means other accounts: every link to the old one is cleared (users link again from My profile).
        if ($s->get('sso_entra_tenant') !== $tenant && $s->get('sso_entra_tenant') !== '') {
            // Password sign-in comes back on for everyone who had it off, so nobody is locked out (1.46.1).
            $changed['links_cleared'] = \Sentinel\Auth\SsoSetup::clearAllLinks();
            App::auth()->refreshSessionVersion(); // this admin stays signed in
            if ($s->get('sso_required') === '1') { // 1.75: with every link gone, nobody could sign in with Microsoft
                $s->set('sso_required', '0');
                $changed['sso_required'] = false;
            }
        }
        foreach (['sso_entra_tenant' => $tenant, 'sso_entra_client' => $client] as $name => $value) {
            if ($s->get($name) !== $value) {
                $s->set($name, $value);
                $changed[$name] = $value;
            }
        }
        if ($request->input('clear_secret') === '1') {
            $s->setSecret('sso_entra_secret', '');
            $s->set('sso_entra_secret_expires', '');
            $changed['sso_entra_secret'] = 'cleared';
        } elseif ($secret !== '') {
            $s->setSecret('sso_entra_secret', $secret);
            $s->set('sso_entra_secret_expires', ''); // typed in by hand: its expiry date is unknown (1.46)
            $changed['sso_entra_secret'] = 'changed';
        }
        if ($enabled && (App::ssoRedirectUri() === '' || $s->get('sso_entra_tenant') === '' || $s->get('sso_entra_client') === '' || $s->getSecret('sso_entra_secret') === '')) {
            $enabled = false;
            Session::flash('warning', __('Not turned on yet: it needs the tenant ID, application (client) ID, client secret, and Sentinel\'s public address (app.public_url in the config file).'));
        }
        // 1.75: while Microsoft sign-in is required, it can't be turned off (nobody but emergency accounts could sign in).
        if (!$enabled && $s->get('sso_required') === '1') {
            $enabled = $s->get('sso_entra_enabled') === '1';
            Session::flash('warning', __('Turn off "Require Microsoft sign-in" first: while it is on, Sign in with Microsoft stays on.'));
        }
        if ($s->get('sso_entra_enabled') !== ($enabled ? '1' : '0')) {
            $s->set('sso_entra_enabled', $enabled ? '1' : '0');
            $changed['sso_entra_enabled'] = $enabled;
        }
        // 1.64: trust Microsoft's sign-in for the second step (the admin confirms Entra enforces MFA). Same form, so the
        // same rule applies: an Admin who sees every client, with their own password; audited like every change here.
        $trust = $request->input('trust_mfa') === '1';
        if ($s->get('sso_trust_mfa') !== ($trust ? '1' : '0')) {
            $s->set('sso_trust_mfa', $trust ? '1' : '0');
            $changed['sso_trust_mfa'] = $trust;
        }
        if ($changed !== []) {
            $this->audit($request, 'settings.sso_updated', null, null, ['changed' => $changed]);
        }
        Session::flash('success', __('Sign in with Microsoft settings saved.'));
        return $back;
    }

    /**
     * POST /admin/integrations/sso/required (1.75): require Microsoft sign-in for everyone but emergency accounts, or stop
     * requiring it. Same rule as saveSso: an Admin who sees every client, with their own password. Turning it on needs
     * Sign in with Microsoft on, at least one working emergency account, and the admin themselves able to sign in after
     * (linked, or an emergency account); everyone else's sessions end, so password sessions don't outlive the change.
     * Untrusted: the on/off field and the password. CSRF is checked for every POST.
     */
    public function saveSsoRequired(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/sso');
        $this->requireSsoAdmin();
        if (($why = $this->confirmWithOwnPassword($request)) !== null) {
            Session::flash('danger', $why);
            return $back;
        }
        $s = App::settings();
        $on = $request->input('required') === '1';
        if ($on === ($s->get('sso_required') === '1')) {
            Session::flash('info', __('Nothing changed.'));
            return $back;
        }
        $db = App::db();
        $me = $this->user();
        if ($on) {
            $problem = match (true) {
                App::entraSso() === null => __('Turn on Sign in with Microsoft first.'),
                \Sentinel\Auth\SsoPolicy::workingBreakGlass($db) < 1 => __('Mark at least one emergency account first: an active Admin who sees every client, with password sign-in on (Users → edit the user). It keeps password sign-in in case Microsoft is unavailable.'),
                ($me['sso_subject'] ?? null) === null && (int) ($me['break_glass'] ?? 0) !== 1 => __('Link your own Microsoft account first (My profile), or use an emergency account: otherwise you could not sign in afterwards.'),
                default => null,
            };
            if ($problem !== null) {
                Session::flash('danger', $problem);
                return $back;
            }
        }
        $s->set('sso_required', $on ? '1' : '0');
        $ended = 0;
        if ($on) {
            // Everyone who signed in with a password must come back through Microsoft (emergency accounts and this admin excepted).
            $stmt = $db->prepare('UPDATE users SET session_version = session_version + 1 WHERE break_glass = 0 AND id <> :me AND is_active = 1');
            $stmt->execute(['me' => (int) $me['id']]);
            $ended = $stmt->rowCount();
        }
        $unlinked = \Sentinel\Auth\SsoPolicy::unlinkedUsers($db);
        $this->audit($request, 'settings.sso_required', null, null, ['required' => $on, 'sessions_ended' => $ended, 'unlinked_users' => count($unlinked)]);
        Session::flash('success', $on
            ? __('Microsoft sign-in is now required. Sentinel passwords work only on emergency accounts.') . ($unlinked !== [] ? ' ' . __('{n} active user(s) are not linked yet and can\'t sign in until you link them (Users → edit → Microsoft account).', ['n' => count($unlinked)]) : '')
            : __('Microsoft sign-in is no longer required. Users whose own password sign-in is on can use their password again.'));
        return $back;
    }

    /** Only an Admin who holds every permission and sees every client may change Sign in with Microsoft (as saveSso). */
    private function requireSsoAdmin(): void
    {
        if (!\Sentinel\Auth\Permissions::isComplete((array) ($this->user()['permissions'] ?? [])) || ($this->user()['client_ids'] ?? null) !== null) {
            throw new HttpException(403, __('Only someone who holds every permission (an Admin) and sees every client can change Sign in with Microsoft.'));
        }
    }

    /**
     * POST /admin/integrations/sso/connect (1.63): start "Connect to Microsoft 365". With the admin's own password, Sentinel
     * asks Microsoft for a sign-in code; the page then shows it with the link, and checks until the admin has signed in.
     * Untrusted: the password and the "switch tenant" box. CSRF is checked for every POST.
     */
    public function ssoConnect(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/sso');
        $this->requireSsoAdmin();
        if (App::ssoRedirectUri() === '') {
            Session::flash('warning', __('Set Sentinel\'s public address first (app.public_url in the config file): the Entra app is registered for it.'));
            return $back;
        }
        if (($why = $this->confirmWithOwnPassword($request)) !== null) {
            Session::flash('danger', $why);
            return $back;
        }
        $newTenant = $request->input('new_tenant') === '1';
        try {
            App::entraAppSetup()->start((int) $this->user()['id'], $newTenant);
        } catch (\Sentinel\Auth\SsoException $ex) {
            Session::flash('danger', $ex->getMessage());
            return $back;
        }
        $this->audit($request, 'settings.sso_connect_started', null, null, ['new_tenant' => $newTenant]);
        return $back;
    }

    /**
     * POST /admin/integrations/sso/connect/check (1.63): has the admin signed in at Microsoft yet? When they have, Sentinel
     * creates the app and saves its details (EntraAppSetup::check). The page's script calls this every few seconds and gets
     * JSON ({status, message}); without the script, the "Check now" button gets the page back with the result.
     */
    public function ssoConnectCheck(Request $request): Response
    {
        $this->requireSsoAdmin();
        // The setup makes several Graph calls: finish it even if the browser stops waiting (the result is kept for its
        // next poll), and allow it the time it needs.
        ignore_user_abort(true);
        set_time_limit(180);
        $r = App::entraAppSetup()->check((int) $this->user()['id']);
        $quiet = !empty($r['quiet']); // nothing new (another tab, or a result already reported): no audit or flash
        if ($quiet) {
            // nothing to record
        } elseif ($r['status'] === 'done') {
            $this->audit($request, 'settings.sso_connect_done', null, null, ['changed' => $r['changed'] ?? []]);
            App::db()->prepare("INSERT INTO notifications (user_id, kind, severity, title, body, link, created_at) VALUES (:u, 'security', 'info', :t, :b, '/admin/integrations/sso', UTC_TIMESTAMP())")
                ->execute(['u' => (int) $this->user()['id'], 't' => mb_substr(__('Sign in with Microsoft: the Entra app is set up'), 0, 300),
                           'b' => mb_substr(__('Sentinel created the app registration and saved its client secret. If you didn\'t do this, check the audit log.'), 0, 2000)]);
        } elseif ($r['status'] === 'failed') {
            $this->audit($request, 'settings.sso_connect_failed', null, null, ['message' => mb_substr($r['message'], 0, 300)]);
        }
        $json = str_contains($request->header('accept'), 'application/json');
        if ((!$json || $r['status'] !== 'pending') && !($quiet && $r['status'] === 'failed')) {
            // Shown on the next page: the redirect, or the reload the page's script does when it is done or failed.
            Session::flash(['done' => 'success', 'failed' => 'danger'][$r['status']] ?? 'info', $r['message']);
        }
        if ($json) {
            return \Sentinel\Api\ApiKernel::json(['status' => $r['status'], 'message' => $r['message']]);
        }
        return Response::redirect('/admin/integrations/sso');
    }

    /** POST /admin/integrations/sso/connect/cancel (1.63): forget a sign-in in progress. */
    public function ssoConnectCancel(Request $request): Response
    {
        $this->requireSsoAdmin();
        if (!\Sentinel\Auth\EntraAppSetup::cancel()) {
            Session::flash('warning', __('The connection is being finished right now. Wait a moment and reload the page.'));
            return Response::redirect('/admin/integrations/sso');
        }
        $this->audit($request, 'settings.sso_connect_canceled', null, null, []);
        Session::flash('info', __('The Microsoft 365 connection was canceled. Nothing was changed.'));
        return Response::redirect('/admin/integrations/sso');
    }

    /** POST /admin/integrations/breach: save the XposedOrNot API key and on/off (breach monitoring, 1.33). */
    public function saveBreach(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/breach');
        $s = App::settings();
        $enabled = $request->input('enabled') === '1';
        $changed = [];
        if ($s->get('breach_enabled') !== ($enabled ? '1' : '0')) {
            $s->set('breach_enabled', $enabled ? '1' : '0');
            $changed['breach_enabled'] = $enabled;
        }
        $apiKey = trim($request->raw('api_key'));
        if ($request->input('clear_key') === '1') {
            $s->setSecret('xon_api_key', '');
            $changed['xon_api_key'] = 'cleared';
        } elseif ($apiKey !== '') {
            if (!\Sentinel\Breach\XonClient::validKey($apiKey)) {
                Session::flash('danger', __('That doesn\'t look like an XposedOrNot API key. Copy it from your XposedOrNot dashboard (API Key Management).'));
                return $back;
            }
            $s->setSecret('xon_api_key', $apiKey);
            $changed['xon_api_key'] = 'changed';
            $s->set('breach_last_run', ''); // a new key may be checked at once (and the weekly check starts again)
            $s->set('breach_last_ok_run', '');
        }
        if ($changed !== []) {
            $this->audit($request, 'settings.breach_updated', null, null, ['changed' => $changed]);
        }
        Session::flash('success', __('Breach monitoring settings saved.'));
        return $back;
    }

    /** POST /admin/integrations/breach/check: check now (at most once an hour: the provider allows few calls a day). */
    public function checkBreach(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/breach');
        $s = App::settings();
        if ($s->getSecret('xon_api_key') === '') {
            Session::flash('warning', __('Save an XposedOrNot API key first.'));
            return $back;
        }
        $last = $s->fresh('breach_last_run');
        if ($last !== '' && strtotime($last . ' UTC') > time() - 3600) {
            Session::flash('warning', __('Checked less than an hour ago. Try again later (the provider allows only a few checks a day).'));
            return $back;
        }
        $summary = App::breachMonitor()->run();
        $this->audit($request, 'breach.check_requested', null, null, []);
        Session::flash(str_starts_with($summary, 'Stopped') ? 'warning' : 'success', $summary);
        return $back;
    }

    /** POST /admin/integrations/mspalign: save the MSP Align address, API key and on/off. */
    public function saveAlign(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/mspalign');
        $s = App::settings();
        $url = rtrim(trim($request->input('url')), '/');
        $url = (string) preg_replace('#/api/v1$#', '', $url); // a pasted API address becomes the app address
        $enabled = $request->input('enabled') === '1';
        if ($url !== '' && !AlignClient::validUrl($url, App::webhookTestMode())) {
            Session::flash('danger', __('The MSP Align address must be an https:// address, for example https://align.msp.example.'));
            return $back;
        }
        // Everything is checked before anything is saved (1.34 audit: a bad key must not leave a new address saved
        // with the old key).
        $apiKey = trim($request->raw('api_key'));
        if ($apiKey !== '' && $request->input('clear_key') !== '1' && !AlignClient::validKey($apiKey)) {
            Session::flash('danger', __('That is not an MSP Align API key (they look like msa_xxxxxxxx_...). Create one in MSP Align under Settings, API.'));
            return $back;
        }
        $changed = [];
        // A saved key never follows a new address (see saveItflow).
        $alignDropped = $s->get('mspalign_url') !== $url && $s->getSecret('mspalign_api_key') !== '' && trim($request->raw('api_key')) === '';
        if ($alignDropped) {
            $s->setSecret('mspalign_api_key', '');
            $changed['mspalign_api_key'] = 'cleared (address changed)';
            Session::flash('warning', __('The MSP Align address changed, so the saved API key was removed. Enter the key again for the new address.'));
        }
        foreach (['mspalign_url' => $url, 'mspalign_enabled' => $enabled ? '1' : '0'] as $key => $value) {
            if ($s->get($key) !== $value) {
                $s->set($key, $value);
                $changed[$key] = $key === 'mspalign_enabled' ? $enabled : $value;
            }
        }
        if ($request->input('clear_key') === '1') {
            $s->setSecret('mspalign_api_key', '');
            $changed['mspalign_api_key'] = 'cleared';
        } elseif ($apiKey !== '') {
            $s->setSecret('mspalign_api_key', $apiKey);
            $changed['mspalign_api_key'] = 'changed';
        }
        if ($changed !== []) {
            $s->set('mspalign_test_result', '');
            App::db()->exec('DELETE FROM align_cache'); // another address or key: read everything again
            $s->set('mspalign_clients_cache', '');
            $this->audit($request, 'settings.mspalign_updated', null, null, ['changed' => $changed]);
        }
        Session::flash('success', __('MSP Align settings saved.'));
        return $back;
    }

    /** POST /admin/integrations/mspalign/test: read the key's description and check its permissions. */
    public function testAlign(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/mspalign');
        $align = App::align(true);
        if ($align === null) {
            Session::flash('warning', __('Fill in the MSP Align address and API key first.'));
            return $back;
        }
        $ok = false;
        try {
            $me = $align->whoami();
            $missing = array_values(array_diff(['clients:read', 'compliance:read'], self::expand($me['scopes'])));
            $writes = array_values(array_filter($me['scopes'], static fn (string $sc): bool => str_ends_with($sc, ':write')));
            if ($missing !== []) {
                $result = __('Connected, but the key is missing {list}. Give it clients:read and compliance:read in MSP Align.', ['list' => implode(', ', $missing)]);
            } else {
                $ok = true;
                $result = __('Connected to MSP Align {v} as "{name}"; the key can see {n} client(s).', ['v' => $me['app_version'], 'name' => $me['name'], 'n' => count($align->clients())])
                    . ($writes !== [] ? ' ' . __('Tip: Sentinel only reads, so a key without write permissions ({list}) is safer.', ['list' => implode(', ', $writes)]) : '');
            }
        } catch (AlignException $ex) {
            $result = __('Failed: {e}', ['e' => $ex->getMessage()]);
        }
        Session::flash($ok ? 'success' : 'danger', $result);
        App::settings()->set('mspalign_tested_at', gmdate('Y-m-d H:i:s'));
        App::settings()->set('mspalign_test_result', mb_substr($result, 0, 500));
        $this->audit($request, 'settings.mspalign_tested', null, null, ['ok' => $ok]);
        return $back;
    }

    /** POST /admin/integrations/itflow: save the ITFlow address, API key and on/off. */
    public function saveItflow(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/itflow');
        $s = App::settings();
        $url = rtrim(trim($request->input('url')), '/');
        $url = (string) preg_replace('#/api(/v1)?$#', '', $url); // a pasted API address becomes ITFlow's address
        $enabled = $request->input('enabled') === '1';
        if ($url !== '' && !\Sentinel\Itflow\ItflowClient::validUrl($url, App::webhookTestMode())) {
            Session::flash('danger', __('The ITFlow address must be an https:// address, for example https://itflow.msp.example.'));
            return $back;
        }
        // Everything is checked before anything is saved (1.34 audit, see saveAlign).
        $apiKey = trim($request->raw('api_key'));
        if ($apiKey !== '' && $request->input('clear_key') !== '1' && !\Sentinel\Itflow\ItflowClient::validKey($apiKey)) {
            Session::flash('danger', __('That does not look like an ITFlow API key. Copy it again from ITFlow (Admin, API Keys).'));
            return $back;
        }
        // Only clients with this ITFlow tag (1.45). Untrusted: a short name without control characters.
        $tagFilter = $request->input('tag_filter') === '1';
        $tagName = trim($request->input('tag_name'));
        if ($tagName === '') {
            $tagName = 'Sentinel';
        }
        if (!mb_check_encoding($tagName, 'UTF-8') || mb_strlen($tagName) > 100 || preg_match('/\p{C}/u', $tagName) !== 0) {
            Session::flash('danger', __('The ITFlow tag name can be at most 100 characters, without line breaks.'));
            return $back;
        }
        // 1.56: one priority for every ticket ('' = automatic) and an ITFlow ticket template (number, '' = none). Untrusted.
        $priority = $request->input('ticket_priority');
        $template = trim($request->input('ticket_template'));
        if (!in_array($priority, ['', 'Low', 'Medium', 'High', 'Urgent'], true)) {
            Session::flash('danger', __('Choose a priority from the list.'));
            return $back;
        }
        if (preg_match('/^(|[1-9][0-9]{0,9})$/', $template) !== 1) {
            Session::flash('danger', __('The ticket template is the template\'s number in ITFlow (Admin → Ticket Templates), or empty for none.'));
            return $back;
        }
        // 1.68: decisions from ITFlow. Two custom status names ('' = off) and the reply tags switch. Untrusted text; an
        // older form without these fields keeps the saved values.
        $decisions = $request->input('decisions_form') === '1';
        $statusFp = $decisions ? trim($request->input('status_fp')) : $s->get('itflow_status_fp');
        $statusAccept = $decisions ? trim($request->input('status_accept')) : $s->get('itflow_status_accept');
        $replyTags = $decisions ? $request->input('reply_tags') === '1' : $s->get('itflow_reply_tags') === '1';
        foreach ([$statusFp, $statusAccept] as $name) {
            if (!mb_check_encoding($name, 'UTF-8') || mb_strlen($name) > 100 || preg_match('/\p{C}/u', $name) !== 0) {
                Session::flash('danger', __('A ticket status name can be at most 100 characters, without line breaks.'));
                return $back;
            }
            if (in_array(\Sentinel\Itflow\ItflowTickets::statusKey($name), ['new', 'open', 'on hold', 'resolved', 'closed'], true)) {
                Session::flash('danger', __('Choose one of your own ITFlow statuses, not New, Open, On Hold, Resolved or Closed.'));
                return $back;
            }
        }
        if ($statusFp !== '' && \Sentinel\Itflow\ItflowTickets::statusKey($statusFp) === \Sentinel\Itflow\ItflowTickets::statusKey($statusAccept)) {
            Session::flash('danger', __('Use a different ITFlow status for false positive and for accept the risk.'));
            return $back;
        }
        $changed = [];
        // A saved key never follows a new address: a changed address needs the key entered again (so a typo, a hijacked
        // session or a rogue admin can't send the stored key to another server).
        $keyDropped = $s->get('itflow_url') !== $url && $s->getSecret('itflow_api_key') !== '' && trim($request->raw('api_key')) === '';
        if ($keyDropped) {
            $s->setSecret('itflow_api_key', '');
            $changed['itflow_api_key'] = 'cleared (address changed)';
        }
        // A changed template (1.56.1): tickets that failed are retried on the next run, not up to a day later.
        if ($template !== $s->get('itflow_ticket_template')) {
            App::db()->exec("UPDATE itflow_tickets SET retry_at = UTC_TIMESTAMP() WHERE state = 'failed'");
        }
        $tickets = $request->input('tickets') === '1';
        // 1.81: the weekly Warnings ticket switch. An older form without the field (no weekly_form marker) keeps the saved
        // value, so a stale page can't turn it off by accident.
        $weekly = $request->input('weekly_form') === '1' ? $request->input('weekly') === '1' : $s->get('tickets_weekly_enabled') !== '0';
        if ($tickets && $s->get('tickets_enabled') !== '1') {
            $s->set('tickets_since', gmdate('Y-m-d H:i:s')); // only findings from now on (no flood when turning it on)
            $s->set('tickets_weekly_since', gmdate('Y-m-d H:i:s'));
        }
        if ($weekly && $s->get('tickets_weekly_enabled') === '0') {
            // The weekly switch turned back on: only Warnings found from now on count as new (ItflowTickets::weeklyTickets
            // takes the latest of this, the client's last weekly ticket and tickets_weekly_since), so old Warnings don't
            // come back as a burst. Its own setting, so turning tickets off and on keeps the pre-1.81 behavior.
            $s->set('tickets_weekly_resumed', gmdate('Y-m-d H:i:s'));
        }
        // The board for new tickets (1.44): '' = the one named Alerts, '0' = ITFlow's default, else a board ID. Untrusted.
        $board = $request->input('board');
        if (!preg_match('/^(|0|[1-9][0-9]{0,9})$/', $board)) {
            $board = $s->get('itflow_board');
        }
        if ($board !== $s->get('itflow_board')) {
            $s->set('itflow_board', $board);
            $changed['itflow_board'] = $board;
        }
        foreach (['itflow_url' => $url, 'itflow_enabled' => $enabled ? '1' : '0', 'tickets_enabled' => $tickets ? '1' : '0', 'tickets_weekly_enabled' => $weekly ? '1' : '0',
                  'itflow_tag_filter' => $tagFilter ? '1' : '0', 'itflow_tag_name' => $tagName, 'tickets_priority' => $priority, 'itflow_ticket_template' => $template,
                  'itflow_status_fp' => $statusFp, 'itflow_status_accept' => $statusAccept, 'itflow_reply_tags' => $replyTags ? '1' : '0'] as $key => $value) {
            if ($s->get($key) !== $value) {
                $s->set($key, $value);
                $changed[$key] = in_array($key, ['itflow_enabled', 'tickets_enabled', 'tickets_weekly_enabled', 'itflow_tag_filter', 'itflow_reply_tags'], true) ? $value === '1' : $value;
            }
        }
        if ($request->input('clear_key') === '1') {
            $s->setSecret('itflow_api_key', '');
            $changed['itflow_api_key'] = 'cleared';
        } elseif ($apiKey !== '') {
            $s->setSecret('itflow_api_key', $apiKey);
            $changed['itflow_api_key'] = 'changed';
        }
        if ($changed !== []) {
            $s->set('itflow_test_result', '');
            $this->audit($request, 'settings.itflow_updated', null, null, ['changed' => $changed]);
        }
        if ($keyDropped) {
            Session::flash('warning', __('The ITFlow address changed, so the saved API key was removed. Enter the key again for the new address.'));
        }
        Session::flash('success', $enabled ? __('ITFlow settings saved. Clients sync within 15 minutes, or use Sync now.') : __('ITFlow settings saved.'));
        return $back;
    }

    /** POST /admin/integrations/itflow/test: read ITFlow's clients and one ticket (nothing is changed). */
    public function testItflow(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/itflow');
        $itflow = App::itflow();
        if ($itflow === null) {
            Session::flash('warning', __('Fill in the ITFlow address and API key first.'));
            return $back;
        }
        @set_time_limit(60);
        $ok = false;
        try {
            $clients = $itflow->clients();
            $active = count(array_filter($clients, static fn (array $c): bool => !$c['archived']));
            $result = __('Connected: the key can see {n} client(s) in ITFlow ({a} active).', ['n' => count($clients), 'a' => $active]);
            $ok = true;
            // Tickets too (1.79.2): one ticket is read, nothing written. ITFlow 26.12 checks the key's user's role on every
            // call, so a key that reads clients may still be refused tickets (no Support access, ticketing switched off).
            try {
                $itflow->checkTickets();
                $result .= ' ' . __('It can read tickets; to open and update them its user needs Support at Modify.');
            } catch (\Sentinel\Itflow\ItflowException $ex) {
                $result .= ' ' . __('Tickets: {e}', ['e' => $ex->getMessage()]);
                $ok = App::settings()->get('tickets_enabled') !== '1'; // a problem only when Sentinel opens tickets
            }
            try {
                $boards = $itflow->refreshBoards(App::settings()); // also refresh the board list for the drop-down (1.44.1)
                if ($boards !== null) {
                    $result .= ' ' . __('{n} service board(s).', ['n' => count($boards)]);
                }
            } catch (\Sentinel\Itflow\ItflowException $ex) {
                $result .= ' ' . __('Boards could not be read: {e}', ['e' => $ex->getMessage()]);
            }
        } catch (\Sentinel\Itflow\ItflowException $ex) {
            $result = __('Failed: {e}', ['e' => $ex->getMessage()]);
        }
        Session::flash($ok ? 'success' : 'danger', $result);
        App::settings()->set('itflow_tested_at', gmdate('Y-m-d H:i:s'));
        App::settings()->set('itflow_test_result', mb_substr($result, 0, 500));
        $this->audit($request, 'settings.itflow_tested', null, null, ['ok' => $ok]);
        return $back;
    }

    /** POST /admin/integrations/itflow/sync: sync clients now. */
    public function syncItflow(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/itflow');
        if (App::itflow() === null || App::settings()->get('itflow_enabled') !== '1') {
            Session::flash('warning', __('Turn on the ITFlow client sync and save first.'));
            return $back;
        }
        @set_time_limit(120);
        $summary = App::itflowSync()->sync();
        $this->audit($request, 'itflow.sync_requested', null, null, ['result' => mb_substr($summary, 0, 300)]);
        Session::flash(str_starts_with($summary, 'Failed') ? 'danger' : 'success', __('ITFlow sync: {s}', ['s' => $summary]));
        return $back;
    }

    /**
     * POST /admin/integrations/itflow/tickets: open due tickets now; with existing=1 first include the open Fail findings
     * that were there before tickets were turned on (the rest follow every 5 minutes, MAX_PER_RUN at a time). Weekly
     * Warnings tickets keep their own start (tickets_weekly_since), so this never sends every client one.
     */
    public function ticketsItflow(Request $request): Response
    {
        $back = Response::redirect('/admin/integrations/itflow');
        if (App::itflow() === null || App::settings()->get('tickets_enabled') !== '1') {
            Session::flash('warning', __('Turn on ITFlow tickets and save first.'));
            return $back;
        }
        if ($request->input('existing') === '1') {
            App::settings()->set('tickets_since', '2000-01-01 00:00:00');
            App::db()->exec('UPDATE findings SET first_run = 0, updated_at = updated_at WHERE first_run = 1'); // 1.85.4: those too, on request
            $this->audit($request, 'itflow.tickets_for_existing');
        }
        @set_time_limit(120);
        $summary = App::itflowTickets()->run();
        Session::flash(str_contains($summary, 'Stopped:') ? 'danger' : 'success', __('ITFlow tickets: {s}', ['s' => $summary]));
        return $back;
    }

    /**
     * MSP Align scopes with write implying read (as MSP Align itself treats them).
     *
     * @param list<string> $scopes
     * @return list<string>
     */
    private static function expand(array $scopes): array
    {
        $out = $scopes;
        foreach ($scopes as $sc) {
            if (str_ends_with($sc, ':write')) {
                $out[] = substr($sc, 0, -6) . ':read';
            }
        }
        return array_values(array_unique($out));
    }
}
