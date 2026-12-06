<?php

declare(strict_types=1);

namespace Sentinel\Controllers;

use Sentinel\Agent\DirectoryRepository;
use Sentinel\Agent\InternalRanges;
use Sentinel\Core\App;
use Sentinel\Core\HttpException;
use Sentinel\Core\Request;
use Sentinel\Core\Response;
use Sentinel\Core\Session;
use Sentinel\Scope\ScopeService;

/**
 * Active Directory checks of a site (on the client's Agents page): the domain, its domain controller, the read-only
 * account, the password (sealed in the browser to the site's agent: this controller only ever sees the sealed box),
 * trusting the domain controller's certificate, and turning the checks off.
 *
 * Access (enforced by the routes): admins only; every POST is CSRF-checked by the router.
 *
 * Untrusted: {id} and {site} (the site must belong to the client); every form value. The domain controller must be
 * an address inside the site's signed internal authorisation (the agent checks that again). A plain password field is
 * never read: the form has none with a name; only "sealed" (shape and size checked, unreadable here) is used.
 *
 * Security assumptions: the sealed box is bound to the agent, a fresh nonce and the user name (AgentKey::directoryAad),
 * so it can't be replayed to another agent or for another account. Every change is audited (never the box itself).
 */
final class DirectoryController extends Controller
{
    /** POST /clients/{id}/sites/{site}/directory: save the settings, and the sealed password when one was entered. */
    public function save(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $back = Response::redirect('/clients/' . (int) $client['id'] . '/agents#directory-' . (int) $site['id']);
        $domain = strtolower(trim($request->input('domain'), " .\t"));
        $dcIp = trim($request->input('dc_ip'));
        $username = trim($request->input('username'));
        $sealed = $request->raw('sealed');
        $nonce = $request->input('nonce');
        $auth = App::agents()->activeAuthorisation((int) $site['id'], ScopeService::today((string) $client['timezone']));
        $error = match (true) {
            (int) ($client['is_demo'] ?? 0) === 1 => __('This is a demo client with made-up data: it is never scanned.'),
            preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/', $domain) !== 1 => __('Enter the Active Directory domain name, for example corp.example.'),
            filter_var($dcIp, FILTER_VALIDATE_IP) === false => __('Enter the domain controller\'s IP address.'),
            $auth === null => __('This site has no valid internal authorization.'),
            !InternalRanges::allWithin([$dcIp], $auth['ranges_list']) => __('The domain controller must be inside the site\'s internal authorization ({ranges}).', ['ranges' => implode(', ', $auth['ranges_list'])]),
            $username === '' || strlen($username) > 256 || preg_match('/[\x00-\x1F\x7F]/', $username) === 1 || preg_match('/^[^@\\\\\s]+(@[^@\s]+|)$|^[^\\\\\s]+\\\\[^\\\\\s]+$/', $username) !== 1
                => __('Enter the account as user@domain or DOMAIN\\user.'),
            default => null,
        };
        if ($error === null && $sealed !== '') {
            $agent = $this->siteAgent((int) $site['id']);
            $error = match (true) {
                $agent === null => __('This site has no active agent to send the password to.'),
                (string) $agent['box_public_key'] === '' => __('The site\'s agent is too old to receive passwords: update it first.'),
                (string) $agent['box_key_pending'] !== '' => __('The site\'s agent reported a new key: approve it on the Agents page first.'),
                (int) $request->input('agent_id') !== (int) $agent['id'] => __('The site\'s agent changed while you were typing. Enter the password again.'),
                preg_match('/^[0-9a-f]{32}$/', $nonce) !== 1 || !self::sealedShape($sealed) => __('The password could not be sent sealed. Nothing was saved.'),
                default => null,
            };
        }
        if ($error === null && $sealed === '' && $request->input('seal_js') !== '1') {
            // The page's script didn't run (blocked or not loaded): a typed password was NOT sent. Say so rather than "saved".
            $error = __('Nothing was saved: the page\'s script did not run, so a password could not be sealed. Reload the page (over HTTPS) and try again.');
        }
        if ($error !== null) {
            Session::flash('danger', $error);
            return $back;
        }
        $repo = App::directory();
        $changed = $repo->saveSettings((int) $site['id'], (int) $client['id'], $domain, $dcIp, $username);
        if ($sealed !== '') {
            $repo->createDrop((int) $this->siteAgent((int) $site['id'])['id'], (int) $site['id'], $nonce, $username, $sealed, (int) $this->user()['id']);
            $changed[] = 'password';
        }
        $this->audit($request, 'site.directory_updated', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'changed' => $changed]);
        Session::flash('success', $sealed !== ''
            ? __('Saved. The password was sealed in your browser for the agent; it collects it at its next check-in (within a minute). Sentinel cannot read it.')
            : __('Active Directory settings saved.'));
        return $back;
    }

    /** POST /clients/{id}/sites/{site}/directory/trust: trust the domain controller certificate the agent reported. */
    public function trust(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $fingerprint = strtolower($request->input('fingerprint'));
        if (preg_match('/^[0-9a-f]{64}$/', $fingerprint) !== 1 || !App::directory()->trustCertificate((int) $site['id'], $fingerprint, (int) $this->user()['id'])) {
            Session::flash('warning', __('That certificate is no longer the one the agent saw. Check the page again.'));
        } else {
            $this->audit($request, 'site.directory_certificate_trusted', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'sha256' => $fingerprint]);
            Session::flash('success', __('Certificate trusted. The agent signs in to the domain controller from its next full scan.'));
        }
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents#directory-' . (int) $site['id']);
    }

    /** POST /clients/{id}/sites/{site}/directory/remove: turn the checks off (the agent is told to delete the password). */
    public function remove(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        App::directory()->remove((int) $site['id']);
        App::findingsEngine()->refreshClient((int) $client['id']); // its findings close now, not at the next refresh
        $this->audit($request, 'site.directory_removed', 'site', (int) $site['id'], ['client_id' => (int) $client['id']]);
        Session::flash('success', __('Active Directory checks turned off. The agent deletes the password at its next check-in.'));
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents');
    }

    /**
     * POST /clients/{id}/sites/{site}/snmp (1.71): the site's SNMP settings, and the sealed credentials when entered.
     * Untrusted: version, user name and protocols (fixed lists), the sealed box (shape only; unreadable here). The
     * secrets were sealed in the browser to the site's agent, bound to its ID, a nonce and SnmpRepository::bindName().
     * A changed version or user name needs new credentials (the agent's box is bound to the old ones).
     */
    public function saveSnmp(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $back = Response::redirect('/clients/' . (int) $client['id'] . '/agents#snmp-' . (int) $site['id']);
        $version = $request->input('version') === '2c' ? '2c' : '3';
        $username = $version === '3' ? trim($request->input('username')) : '';
        $auth = $version === '3' ? $request->input('auth') : '';
        $priv = $version === '3' ? $request->input('priv') : '';
        $sealed = $request->raw('sealed');
        $nonce = $request->input('nonce');
        $repo = App::snmpSettings();
        $old = $repo->find((int) $site['id']);
        // The agent takes the version, user and protocols from the sealed box: any change to them needs a new box.
        $rebound = $old === null || (string) $old['version'] !== $version || (string) $old['username'] !== $username
            || (string) $old['auth'] !== $auth || (string) $old['priv'] !== $priv;
        // The devices to read (1.71 review): the credentials only ever go to these addresses, inside the site's authorization.
        $auth0 = App::agents()->activeAuthorisation((int) $site['id'], ScopeService::today((string) $client['timezone']));
        $parsedTargets = \Sentinel\Agent\InternalRanges::parseLines($request->input('targets'));
        $targetList = array_values(array_unique($parsedTargets['ranges']));
        $error = match (true) {
            (int) ($client['is_demo'] ?? 0) === 1 => __('This is a demo client with made-up data: it is never scanned.'),
            $auth0 === null => __('This site has no valid internal authorization.'),
            $parsedTargets['errors'] !== [] => __('Device addresses: {e}', ['e' => implode(' ', array_slice($parsedTargets['errors'], 0, 3))]),
            $targetList === [] => __('List the addresses of the network devices to read (one address or range per line).'),
            count($targetList) > \Sentinel\Agent\SnmpRepository::MAX_TARGETS => __('At most {n} addresses or ranges.', ['n' => \Sentinel\Agent\SnmpRepository::MAX_TARGETS]),
            !\Sentinel\Agent\InternalRanges::allWithin($targetList, $auth0['ranges_list']) => __('The device addresses must be inside the site\'s internal authorization ({ranges}).', ['ranges' => implode(', ', $auth0['ranges_list'])]),
            $version === '3' && ($username === '' || strlen($username) > 32 || preg_match('/^[!-~]+$/', $username) !== 1) => __('Enter the SNMPv3 user name (up to 32 characters, no spaces).'),
            $version === '3' && (!isset(\Sentinel\Agent\SnmpRepository::AUTH[$auth]) || !isset(\Sentinel\Agent\SnmpRepository::PRIV[$priv])) => __('Choose the authentication and privacy protocols from the lists.'),
            $sealed === '' && $rebound => __('Enter the SNMP credentials: they are new, or the version or user name changed.'),
            default => null,
        };
        if ($error === null && $sealed !== '') {
            $agent = $this->siteAgent((int) $site['id']);
            $error = match (true) {
                $agent === null => __('This site has no active agent to send the credentials to.'),
                (string) $agent['box_public_key'] === '' || \Sentinel\System\ReleaseManifest::newer(\Sentinel\Agent\SnmpRepository::AGENT_SINCE, (string) $agent['version'])
                    => __('The site\'s agent is too old to read network devices: update it to {v} or newer first.', ['v' => \Sentinel\Agent\SnmpRepository::AGENT_SINCE]),
                (string) $agent['box_key_pending'] !== '' => __('The site\'s agent reported a new key: approve it on the Agents page first.'),
                (int) $request->input('agent_id') !== (int) $agent['id'] => __('The site\'s agent changed while you were typing. Enter the credentials again.'),
                preg_match('/^[0-9a-f]{32}$/', $nonce) !== 1 || !self::sealedShape($sealed) || $request->input('bind_name') !== \Sentinel\Agent\SnmpRepository::bindName($version, $username)
                    => __('The credentials could not be sent sealed. Nothing was saved.'),
                default => null,
            };
        }
        if ($error === null && $sealed === '' && $request->input('seal_js') !== '1') {
            $error = __('Nothing was saved: the page\'s script did not run, so the credentials could not be sealed. Reload the page (over HTTPS) and try again.');
        }
        if ($error !== null) {
            Session::flash('danger', $error);
            return $back;
        }
        $changed = $repo->saveSettings((int) $site['id'], (int) $client['id'], $version, $username, $auth, $priv, implode("\n", $targetList), (int) $this->user()['id']);
        if ($sealed !== '') {
            App::directory()->createDrop((int) $this->siteAgent((int) $site['id'])['id'], (int) $site['id'], $nonce, \Sentinel\Agent\SnmpRepository::bindName($version, $username),
                $sealed, (int) $this->user()['id'], 'snmp');
            $changed[] = 'credentials';
        }
        $this->audit($request, 'site.snmp_updated', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'version' => $version, 'changed' => $changed]);
        Session::flash('success', $sealed !== ''
            ? __('Saved. The credentials were sealed in your browser for the agent; it collects them at its next check-in. Sentinel cannot read them. Devices are read at the next full scan.')
            : __('SNMP settings saved.'));
        return $back;
    }

    /** POST /clients/{id}/sites/{site}/snmp/remove (1.71): stop reading devices (the agent is told to delete the credentials). */
    public function removeSnmp(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        App::snmpSettings()->remove((int) $site['id']);
        $this->audit($request, 'site.snmp_removed', 'site', (int) $site['id'], ['client_id' => (int) $client['id']]);
        Session::flash('success', __('SNMP reads turned off. The agent deletes the credentials at its next check-in.'));
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents');
    }

    /**
     * POST /clients/{id}/sites/{site}/ssh/targets (1.78): list a Linux server the site's agent signs in to over SSH.
     * Untrusted: address, port, user name, sign-in method. The address must be one private address inside the site's
     * internal authorization (the agent checks it again against the signed job); the user name is POSIX-style only (it
     * can never be read as an ssh option). Nothing is contacted here: the agent reads the host key at its next full scan.
     */
    public function addSshTarget(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $back = Response::redirect('/clients/' . (int) $client['id'] . '/agents#ssh-' . (int) $site['id']);
        $ip = trim($request->input('ip'));
        $port = (int) ($request->input('port') ?: 22);
        $username = trim($request->input('username'));
        $auth = $request->input('auth') === 'password' ? 'password' : 'key';
        $auth0 = App::agents()->activeAuthorisation((int) $site['id'], ScopeService::today((string) $client['timezone']));
        $parsed = InternalRanges::parse($ip);
        $error = match (true) {
            (int) ($client['is_demo'] ?? 0) === 1 => __('This is a demo client with made-up data: it is never scanned.'),
            $auth0 === null => __('This site has no valid internal authorization.'),
            filter_var($ip, FILTER_VALIDATE_IP) === false || !isset($parsed['cidr']) => __('Enter one private IP address (no ranges or names): Linux servers are listed one by one.'),
            !InternalRanges::allWithin([$parsed['cidr']], $auth0['ranges_list']) => __('The address must be inside the site\'s internal authorization ({ranges}).', ['ranges' => implode(', ', $auth0['ranges_list'])]),
            $port < 1 || $port > 65535 => __('Enter a port from 1 to 65535.'),
            !\Sentinel\AgentClient\SshInventory::validUser($username) => __('Enter a Linux user name (lower-case letters, digits, dot, dash or underscore; up to 32 characters).'),
            default => null,
        };
        if ($error === null && !App::sshInventory()->addTarget((int) $site['id'], (int) $client['id'], $ip, $port, $username, $auth, (int) $this->user()['id'])) {
            $error = __('That server is already listed, or the site has {n} servers (the most).', ['n' => \Sentinel\Agent\SshRepository::MAX_TARGETS]);
        }
        if ($error !== null) {
            Session::flash('danger', $error);
            return $back;
        }
        $this->audit($request, 'site.ssh_target_added', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'ip' => $ip, 'port' => $port, 'user' => $username, 'auth' => $auth]);
        Session::flash('success', __('Server listed. The agent reads it at the next full scan and pins the host key it presents then.'));
        return $back;
    }

    /** POST /clients/{id}/sites/{site}/ssh/targets/{target}/remove (1.78): stop signing in to a server (its packages go too). */
    public function removeSshTarget(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        if (App::sshInventory()->removeTarget((int) $site['id'], (int) ($params['target'] ?? 0))) {
            App::findingsEngine()->refreshClient((int) $client['id']); // its findings close now
            $this->audit($request, 'site.ssh_target_removed', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'target' => (int) ($params['target'] ?? 0)]);
            Session::flash('success', __('Server removed. The agent no longer signs in to it.'));
        }
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents#ssh-' . (int) $site['id']);
    }

    /**
     * POST /clients/{id}/sites/{site}/ssh/targets/{target}/accept-key (1.78): pin the new host key a server presented.
     * Untrusted: the fingerprint posted, which must be exactly the pending keys' (so a key that changed again after the
     * page was loaded is not accepted unseen).
     */
    public function acceptSshKey(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $target = (int) ($params['target'] ?? 0);
        $fingerprint = $request->input('fingerprint');
        if (!App::sshInventory()->acceptKey((int) $site['id'], $target, $fingerprint)) {
            Session::flash('warning', __('That key is no longer the one the server presented. Check the page again.'));
        } else {
            $this->audit($request, 'site.ssh_key_accepted', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'target' => $target, 'fingerprint' => mb_substr($fingerprint, 0, 300)]);
            App::findingsEngine()->refreshClient((int) $client['id']); // the changed-key Warning closes now
            Session::flash('success', __('New host key pinned. The agent signs in to the server again from the next full scan.'));
        }
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents#ssh-' . (int) $site['id']);
    }

    /** POST /clients/{id}/sites/{site}/ssh/targets/{target}/reset-key (1.78): forget the pin; the next contact pins again. */
    public function resetSshKey(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $target = (int) ($params['target'] ?? 0);
        if (App::sshInventory()->resetKey((int) $site['id'], $target)) {
            $this->audit($request, 'site.ssh_key_reset', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'target' => $target]);
            App::findingsEngine()->refreshClient((int) $client['id']); // the changed-key Warning closes now
            Session::flash('success', __('Pinned key forgotten. The agent pins the key the server presents at the next full scan.'));
        }
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents#ssh-' . (int) $site['id']);
    }

    /**
     * POST /clients/{id}/sites/{site}/ssh/password (1.78): the optional SSH password, for servers listed with password
     * sign-in. Untrusted: the user name (POSIX-style) and the sealed box (shape only; it was sealed in the browser to the
     * site's agent, bound to its ID, a nonce and the user name, AgentKey::sshAad). Sentinel never sees the password.
     */
    public function saveSshPassword(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $back = Response::redirect('/clients/' . (int) $client['id'] . '/agents#ssh-' . (int) $site['id']);
        $username = trim($request->input('username'));
        $sealed = $request->raw('sealed');
        $nonce = $request->input('nonce');
        $repo = App::sshInventory();
        $old = $repo->settings((int) $site['id']);
        $rebound = $old === null || (string) $old['username'] !== $username || $old['cred_state'] === 'none';
        $error = match (true) {
            (int) ($client['is_demo'] ?? 0) === 1 => __('This is a demo client with made-up data: it is never scanned.'),
            !\Sentinel\AgentClient\SshInventory::validUser($username) => __('Enter a Linux user name (lower-case letters, digits, dot, dash or underscore; up to 32 characters).'),
            $sealed === '' && $rebound => __('Enter the password: it is new, or the user name changed.'),
            default => null,
        };
        if ($error === null && $sealed !== '') {
            $agent = $this->siteAgent((int) $site['id']);
            $error = match (true) {
                $agent === null => __('This site has no active agent to send the password to.'),
                (string) $agent['box_public_key'] === '' || \Sentinel\System\ReleaseManifest::newer(\Sentinel\Agent\SshRepository::AGENT_SINCE, (string) $agent['version'])
                    => __('The site\'s agent is too old to sign in over SSH: update it to {v} or newer first.', ['v' => \Sentinel\Agent\SshRepository::AGENT_SINCE]),
                (string) $agent['box_key_pending'] !== '' => __('The site\'s agent reported a new key: approve it on the Agents page first.'),
                (int) $request->input('agent_id') !== (int) $agent['id'] => __('The site\'s agent changed while you were typing. Enter the password again.'),
                preg_match('/^[0-9a-f]{32}$/', $nonce) !== 1 || !self::sealedShape($sealed) => __('The password could not be sent sealed. Nothing was saved.'),
                default => null,
            };
        }
        if ($error === null && $sealed === '' && $request->input('seal_js') !== '1') {
            $error = __('Nothing was saved: the page\'s script did not run, so a password could not be sealed. Reload the page (over HTTPS) and try again.');
        }
        if ($error !== null) {
            Session::flash('danger', $error);
            return $back;
        }
        $repo->savePasswordUser((int) $site['id'], (int) $client['id'], $username, (int) $this->user()['id']);
        if ($sealed !== '') {
            App::directory()->createDrop((int) $this->siteAgent((int) $site['id'])['id'], (int) $site['id'], $nonce, $username, $sealed, (int) $this->user()['id'], 'ssh');
        }
        $this->audit($request, 'site.ssh_password_updated', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'user' => $username, 'password' => $sealed !== '']);
        Session::flash('success', $sealed !== ''
            ? __('Saved. The password was sealed in your browser for the agent; it collects it at its next check-in. Sentinel cannot read it.')
            : __('SSH settings saved.'));
        return $back;
    }

    /** POST /clients/{id}/sites/{site}/ssh/password/remove (1.78): the agent deletes the password; password sign-ins stop. */
    public function removeSshPassword(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        App::sshInventory()->removePassword((int) $site['id']);
        $this->audit($request, 'site.ssh_password_removed', 'site', (int) $site['id'], ['client_id' => (int) $client['id']]);
        Session::flash('success', __('SSH password removed. The agent deletes it at its next check-in.'));
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents#ssh-' . (int) $site['id']);
    }

    /**
     * POST /clients/{id}/sites/{site}/winrm/targets (1.79): list a Windows server the site's agent signs in to over
     * WinRM (HTTPS). Untrusted: address and port. The address must be one private address inside the site's internal
     * authorization (the agent checks it again against the signed job). Nothing is contacted here: the agent reads the
     * certificate at its next full scan.
     */
    public function addWinRmTarget(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $back = Response::redirect('/clients/' . (int) $client['id'] . '/agents#winrm-' . (int) $site['id']);
        $ip = trim($request->input('ip'));
        $port = (int) ($request->input('port') ?: \Sentinel\AgentClient\WinRmInventory::PORT);
        $auth0 = App::agents()->activeAuthorisation((int) $site['id'], ScopeService::today((string) $client['timezone']));
        $parsed = InternalRanges::parse($ip);
        $error = match (true) {
            (int) ($client['is_demo'] ?? 0) === 1 => __('This is a demo client with made-up data: it is never scanned.'),
            $auth0 === null => __('This site has no valid internal authorization.'),
            filter_var($ip, FILTER_VALIDATE_IP) === false || !isset($parsed['cidr']) => __('Enter one private IP address (no ranges or names): Windows servers are listed one by one.'),
            !InternalRanges::allWithin([$parsed['cidr']], $auth0['ranges_list']) => __('The address must be inside the site\'s internal authorization ({ranges}).', ['ranges' => implode(', ', $auth0['ranges_list'])]),
            $port < 1 || $port > 65535 => __('Enter a port from 1 to 65535.'),
            default => null,
        };
        if ($error === null && !App::winrmInventory()->addTarget((int) $site['id'], (int) $client['id'], $ip, $port, (int) $this->user()['id'])) {
            $error = __('That server is already listed, or the site has {n} servers (the most).', ['n' => \Sentinel\Agent\WinRmRepository::MAX_TARGETS]);
        }
        if ($error !== null) {
            Session::flash('danger', $error);
            return $back;
        }
        $this->audit($request, 'site.winrm_target_added', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'ip' => $ip, 'port' => $port]);
        Session::flash('success', __('Server listed. The agent reads it at the next full scan and pins the certificate key it presents then.'));
        return $back;
    }

    /** POST /clients/{id}/sites/{site}/winrm/targets/{target}/remove (1.79): stop signing in to a server (its programs go too). */
    public function removeWinRmTarget(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        if (App::winrmInventory()->removeTarget((int) $site['id'], (int) ($params['target'] ?? 0))) {
            App::findingsEngine()->refreshClient((int) $client['id']); // its findings close now
            $this->audit($request, 'site.winrm_target_removed', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'target' => (int) ($params['target'] ?? 0)]);
            Session::flash('success', __('Server removed. The agent no longer signs in to it.'));
        }
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents#winrm-' . (int) $site['id']);
    }

    /**
     * POST /clients/{id}/sites/{site}/winrm/targets/{target}/accept-pin (1.79): pin the new certificate key a server
     * presented. Untrusted: the pin posted, which must be exactly the pending one (a key that changed again after the
     * page was loaded is not accepted unseen).
     */
    public function acceptWinRmPin(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $target = (int) ($params['target'] ?? 0);
        $pin = $request->input('pin');
        if (!App::winrmInventory()->acceptPin((int) $site['id'], $target, $pin)) {
            Session::flash('warning', __('That key is no longer the one the server presented. Check the page again.'));
        } else {
            $this->audit($request, 'site.winrm_pin_accepted', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'target' => $target, 'pin' => mb_substr($pin, 0, 60)]);
            App::findingsEngine()->refreshClient((int) $client['id']); // the changed-certificate Warning closes now
            Session::flash('success', __('New certificate key pinned. The agent signs in to the server again from the next full scan.'));
        }
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents#winrm-' . (int) $site['id']);
    }

    /** POST /clients/{id}/sites/{site}/winrm/targets/{target}/reset-pin (1.79): forget the pin; the next contact pins again. */
    public function resetWinRmPin(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $target = (int) ($params['target'] ?? 0);
        if (App::winrmInventory()->resetPin((int) $site['id'], $target)) {
            $this->audit($request, 'site.winrm_pin_reset', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'target' => $target]);
            App::findingsEngine()->refreshClient((int) $client['id']); // the changed-certificate Warning closes now
            Session::flash('success', __('Pinned key forgotten. The agent pins the key the server presents at the next full scan.'));
        }
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents#winrm-' . (int) $site['id']);
    }

    /**
     * POST /clients/{id}/sites/{site}/winrm/account (1.79): the site's Windows sign-in account. Untrusted: the account
     * name (DOMAIN\user, user@domain or user; no characters curl could misread) and the sealed box (shape only; it was
     * sealed in the browser to the site's agent, bound to its ID, a nonce and the account name, AgentKey::winrmAad).
     * Sentinel never sees the password.
     */
    public function saveWinRmAccount(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        $back = Response::redirect('/clients/' . (int) $client['id'] . '/agents#winrm-' . (int) $site['id']);
        $username = trim($request->input('username'));
        $sealed = $request->raw('sealed');
        $nonce = $request->input('nonce');
        $repo = App::winrmInventory();
        $old = $repo->settings((int) $site['id']);
        $rebound = $old === null || (string) $old['username'] !== $username || $old['cred_state'] === 'none';
        $error = match (true) {
            (int) ($client['is_demo'] ?? 0) === 1 => __('This is a demo client with made-up data: it is never scanned.'),
            !\Sentinel\AgentClient\WinRmInventory::validUser($username) => __('Enter the account as DOMAIN\\user, user@domain or a local user name (letters, digits, dot, dash, underscore).'),
            $sealed === '' && $rebound => __('Enter the password: it is new, or the account changed.'),
            default => null,
        };
        if ($error === null && $sealed !== '') {
            $agent = $this->siteAgent((int) $site['id']);
            $error = match (true) {
                $agent === null => __('This site has no active agent to send the password to.'),
                (string) $agent['box_public_key'] === '' || \Sentinel\System\ReleaseManifest::newer(\Sentinel\Agent\WinRmRepository::AGENT_SINCE, (string) $agent['version'])
                    => __('The site\'s agent is too old to read Windows servers: update it to {v} or newer first.', ['v' => \Sentinel\Agent\WinRmRepository::AGENT_SINCE]),
                (string) $agent['box_key_pending'] !== '' => __('The site\'s agent reported a new key: approve it on the Agents page first.'),
                (int) $request->input('agent_id') !== (int) $agent['id'] => __('The site\'s agent changed while you were typing. Enter the password again.'),
                preg_match('/^[0-9a-f]{32}$/', $nonce) !== 1 || !self::sealedShape($sealed) => __('The password could not be sent sealed. Nothing was saved.'),
                default => null,
            };
        }
        if ($error === null && $sealed === '' && $request->input('seal_js') !== '1') {
            $error = __('Nothing was saved: the page\'s script did not run, so a password could not be sealed. Reload the page (over HTTPS) and try again.');
        }
        if ($error !== null) {
            Session::flash('danger', $error);
            return $back;
        }
        $repo->saveAccount((int) $site['id'], (int) $client['id'], $username, (int) $this->user()['id']);
        if ($sealed !== '') {
            App::directory()->createDrop((int) $this->siteAgent((int) $site['id'])['id'], (int) $site['id'], $nonce, $username, $sealed, (int) $this->user()['id'], 'winrm');
        }
        $this->audit($request, 'site.winrm_account_updated', 'site', (int) $site['id'], ['client_id' => (int) $client['id'], 'user' => $username, 'password' => $sealed !== '']);
        Session::flash('success', $sealed !== ''
            ? __('Saved. The password was sealed in your browser for the agent; it collects it at its next check-in. Sentinel cannot read it.')
            : __('Windows account saved.'));
        return $back;
    }

    /** POST /clients/{id}/sites/{site}/winrm/account/remove (1.79): the agent deletes the account; Windows reads stop. */
    public function removeWinRmAccount(Request $request, array $params): Response
    {
        [$client, $site] = $this->clientSite($params);
        App::winrmInventory()->removeAccount((int) $site['id']);
        $this->audit($request, 'site.winrm_account_removed', 'site', (int) $site['id'], ['client_id' => (int) $client['id']]);
        Session::flash('success', __('Windows account removed. The agent deletes it at its next check-in.'));
        return Response::redirect('/clients/' . (int) $client['id'] . '/agents#winrm-' . (int) $site['id']);
    }

    /** Whether a string looks like a sealed box from agent-seal.js (it can't be opened here). */
    private static function sealedShape(string $sealed): bool
    {
        if (strlen($sealed) > DirectoryRepository::MAX_SEALED) {
            return false;
        }
        $box = json_decode($sealed, true);
        if (!is_array($box) || ($box['v'] ?? null) !== 1 || count($box) !== 4) {
            return false;
        }
        foreach (['epk' => [60, 200], 'iv' => [12, 12], 'ct' => [17, 3000]] as $k => [$min, $max]) {
            $raw = is_string($box[$k] ?? null) ? base64_decode($box[$k], true) : false;
            if ($raw === false || strlen($raw) < $min || strlen($raw) > $max) {
                return false;
            }
        }
        return true;
    }

    /** The site's active agent (newest), or null. @return array<string,mixed>|null */
    private function siteAgent(int $siteId): ?array
    {
        $stmt = App::db()->prepare("SELECT * FROM agents WHERE site_id = :s AND status = 'active' ORDER BY id DESC LIMIT 1");
        $stmt->execute(['s' => $siteId]);
        $a = $stmt->fetch();
        return $a === false ? null : $a;
    }

    /**
     * The client and one of its sites ({site} must belong to {id}).
     *
     * @return array{0:array<string,mixed>, 1:array<string,mixed>}
     */
    private function clientSite(array $params): array
    {
        $client = App::clients()->find((int) ($params['id'] ?? 0)) ?? throw new HttpException(404);
        $stmt = App::db()->prepare('SELECT * FROM sites WHERE id = :s AND client_id = :c');
        $stmt->execute(['s' => (int) ($params['site'] ?? 0), 'c' => (int) $client['id']]);
        $site = $stmt->fetch();
        if ($site === false) {
            throw new HttpException(404);
        }
        return [$client, $site];
    }
}
