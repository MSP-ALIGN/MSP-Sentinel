<?php

declare(strict_types=1);

namespace Sentinel\AgentClient;

/**
 * One WS-Management conversation with a Windows server (1.79): a WinRS shell, one command, its output, and the shell
 * deleted again. All requests go through one curl handle, so NTLM signs in once per connection; curl does NTLM itself.
 *
 * Every request carries CURLOPT_PINNEDPUBLICKEY: curl checks the server's key before NTLM starts, so the account and
 * password only ever go to the pinned key. HTTPS only (CURLOPT_PROTOCOLS), HTTP/1.1 (NTLM needs it), no redirects, no
 * proxies, an overall deadline, and every answer capped in size.
 *
 * Untrusted: every answer (XML read with DOM, network access and DTDs refused, values validated). Security assumptions:
 * the URL comes from a verified job (the test suite may point it at a local mock through the Connector).
 */
final class WinRmSession
{
    private const NS = ['s' => 'http://www.w3.org/2003/05/soap-envelope', 'a' => 'http://schemas.xmlsoap.org/ws/2004/08/addressing',
                        'w' => 'http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd', 'rsp' => 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell'];
    private const RESOURCE = 'http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd';
    /** Largest single answer accepted. */
    private const MAX_ANSWER = 2_097_152;

    private ?\CurlHandle $curl = null;
    private string $shellId = '';
    private string $password;

    /**
     * @param string $url   where to connect (the server, or a local mock in the test suite)
     * @param string $to    the address named in the messages (the server's own)
     * @param string $pin   the pinned public key ("sha256//...")
     * @param int $deadline Unix time by which everything must be done
     */
    public function __construct(private readonly string $url, private readonly string $to, private readonly string $pin, private readonly string $user, string $password,
        private readonly int $deadline, private readonly \Closure $stop)
    {
        $this->password = $password;
    }

    /**
     * Run one command in a new shell and return what it wrote to stdout (stderr is read and dropped).
     *
     * @throws WinRmError
     */
    public function run(string $command, string $arguments, int $maxOutput): string
    {
        $create = $this->request('http://schemas.xmlsoap.org/ws/2004/09/transfer/Create', [],
            ['WINRS_NOPROFILE' => 'TRUE', 'WINRS_CODEPAGE' => '65001'],
            '<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>');
        $shellId = self::value($create, '//rsp:ShellId') ?: self::value($create, "//w:Selector[@Name='ShellId']");
        if (preg_match('/^[A-Za-z0-9-]{8,64}$/', $shellId) !== 1) {
            throw new WinRmError('protocol', 'no shell was created');
        }
        $this->shellId = $shellId;
        $cmd = $this->request('http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command', ['ShellId' => $shellId],
            ['WINRS_CONSOLEMODE_STDIN' => 'TRUE', 'WINRS_SKIP_CMD_SHELL' => 'TRUE'],
            '<rsp:CommandLine><rsp:Command>' . htmlspecialchars($command, ENT_XML1) . '</rsp:Command><rsp:Arguments>' . htmlspecialchars($arguments, ENT_XML1) . '</rsp:Arguments></rsp:CommandLine>');
        $commandId = self::value($cmd, '//rsp:CommandId');
        if (preg_match('/^[A-Za-z0-9-]{8,64}$/', $commandId) !== 1) {
            throw new WinRmError('protocol', 'the command was not started');
        }
        $stdout = '';
        while (true) {
            if (($this->stop)()) {
                throw new WinRmError('stopped', 'stopped');
            }
            try {
                $r = $this->request('http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive', ['ShellId' => $shellId], ['WSMAN_CMDSHELL_OPTION_KEEPALIVE' => 'TRUE'],
                    '<rsp:Receive><rsp:DesiredStream CommandId="' . $commandId . '">stdout stderr</rsp:DesiredStream></rsp:Receive>');
            } catch (WinRmError $e) {
                if ($e->kind === 'fault-timeout') {
                    continue; // the server's own "no output yet" answer: ask again
                }
                throw $e;
            }
            $xp = self::xpath($r);
            foreach ($xp->query("//rsp:Stream[@Name='stdout']") ?: [] as $node) {
                $chunk = base64_decode(trim((string) $node->textContent), true);
                if ($chunk === false) {
                    throw new WinRmError('protocol', 'unreadable output');
                }
                $stdout .= $chunk;
                if (strlen($stdout) > $maxOutput) {
                    throw new WinRmError('protocol', 'too much output');
                }
            }
            $state = (string) ($xp->evaluate("string(//rsp:CommandState/@State)"));
            if (str_ends_with($state, '/CommandState/Done')) {
                break;
            }
        }
        // The command is finished; tell the shell so it can clean up (a failure here doesn't matter).
        try {
            $this->request('http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal', ['ShellId' => $shellId], [],
                '<rsp:Signal CommandId="' . $commandId . '"><rsp:Code>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate</rsp:Code></rsp:Signal>');
        } catch (WinRmError) {
        }
        return $stdout;
    }

    /** Delete the shell (best effort) and drop the connection and the password. Safe to call more than once. */
    public function close(): void
    {
        if ($this->shellId !== '' && $this->curl !== null) {
            try {
                $this->request('http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete', ['ShellId' => $this->shellId], [], '');
            } catch (WinRmError) {
            }
        }
        $this->shellId = '';
        $this->curl = null;
        $this->password = '';
    }

    /**
     * Send one WS-Management message and return the answer's XML.
     *
     * @param array<string,string> $selectors
     * @param array<string,string> $options
     * @throws WinRmError
     */
    private function request(string $action, array $selectors, array $options, string $body): string
    {
        $remaining = $this->deadline - time();
        if ($remaining <= 0) {
            throw new WinRmError('timeout', 'timed out');
        }
        $xml = $this->envelope($action, $selectors, $options, $body, min(60, max(5, $remaining - 5)));
        if ($this->curl === null) {
            $c = curl_init();
            curl_setopt_array($c, [
                CURLOPT_URL => $this->url, CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => false,
                CURLOPT_HTTPAUTH => CURLAUTH_NTLM, CURLOPT_USERNAME => $this->user, CURLOPT_PASSWORD => $this->password,
                // The pin is the trust: WinRM certificates are usually self-signed, so the chain and name aren't checked.
                CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0, CURLOPT_PINNEDPUBLICKEY => $this->pin,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_FOLLOWLOCATION => false, CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
                CURLOPT_PROXY => '', CURLOPT_NOPROXY => '*', CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_HTTPHEADER => ['Content-Type: application/soap+xml;charset=UTF-8'],
            ]);
            $this->curl = $c;
        }
        $answer = '';
        curl_setopt_array($this->curl, [
            CURLOPT_POSTFIELDS => $xml, CURLOPT_TIMEOUT => $remaining,
            CURLOPT_WRITEFUNCTION => static function ($h, string $data) use (&$answer): int {
                if (strlen($answer) + strlen($data) > self::MAX_ANSWER) {
                    return 0; // stops the transfer
                }
                $answer .= $data;
                return strlen($data);
            },
        ]);
        $ok = curl_exec($this->curl);
        $errno = curl_errno($this->curl);
        $status = (int) curl_getinfo($this->curl, CURLINFO_RESPONSE_CODE);
        if ($ok === false || $errno !== 0) {
            throw match ($errno) {
                CURLE_SSL_PINNEDPUBKEYNOTMATCH => new WinRmError('pin', 'certificate key changed'),
                CURLE_COULDNT_CONNECT, CURLE_SSL_CONNECT_ERROR, CURLE_COULDNT_RESOLVE_HOST, CURLE_RECV_ERROR, CURLE_SEND_ERROR => new WinRmError('connect', 'no connection (' . curl_error($this->curl) . ')'),
                CURLE_OPERATION_TIMEDOUT => new WinRmError('timeout', 'timed out'),
                default => new WinRmError('protocol', 'transfer failed (' . curl_error($this->curl) . ')'),
            };
        }
        if ($status === 401) {
            throw new WinRmError('auth', 'sign-in refused (check the account, its password and its membership of Remote Management Users)');
        }
        if ($status === 500 && $answer !== '') {
            $xp = self::xpath($answer);
            $code = (string) $xp->evaluate('string(//w:WSManFault/@Code)');
            $subcode = (string) $xp->evaluate('string(//s:Fault/s:Code/s:Subcode/s:Value)');
            if ($code === '2150858793' || str_ends_with($subcode, ':TimedOut')) {
                throw new WinRmError('fault-timeout', 'no output yet');
            }
            if ($code === '5' || str_contains($subcode, 'AccessDenied')) {
                throw new WinRmError('auth', 'access denied (the account needs to be in Remote Management Users)');
            }
            throw new WinRmError('protocol', 'the server refused the request (' . WinRmInventory::clean((string) $xp->evaluate('string(//s:Reason/s:Text)'), 150) . ')');
        }
        if ($status !== 200) {
            throw new WinRmError('protocol', 'HTTP ' . $status);
        }
        return $answer;
    }

    /**
     * A WS-Management envelope (WinRS shell resource).
     *
     * @param array<string,string> $selectors
     * @param array<string,string> $options
     */
    private function envelope(string $action, array $selectors, array $options, string $body, int $timeout): string
    {
        $sel = '';
        foreach ($selectors as $k => $v) {
            $sel .= '<w:Selector Name="' . htmlspecialchars($k, ENT_XML1) . '">' . htmlspecialchars($v, ENT_XML1) . '</w:Selector>';
        }
        $opt = '';
        foreach ($options as $k => $v) {
            $opt .= '<w:Option Name="' . htmlspecialchars($k, ENT_XML1) . '">' . htmlspecialchars($v, ENT_XML1) . '</w:Option>';
        }
        $id = bin2hex(random_bytes(16));
        $uuid = substr($id, 0, 8) . '-' . substr($id, 8, 4) . '-' . substr($id, 12, 4) . '-' . substr($id, 16, 4) . '-' . substr($id, 20);
        return '<?xml version="1.0" encoding="utf-8"?>'
            . '<s:Envelope xmlns:s="' . self::NS['s'] . '" xmlns:a="' . self::NS['a'] . '" xmlns:w="' . self::NS['w'] . '" xmlns:rsp="' . self::NS['rsp'] . '"><s:Header>'
            . '<a:To>' . htmlspecialchars($this->to, ENT_XML1) . '</a:To>'
            . '<w:ResourceURI s:mustUnderstand="true">' . self::RESOURCE . '</w:ResourceURI>'
            . '<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>'
            . '<a:Action s:mustUnderstand="true">' . $action . '</a:Action>'
            . '<w:MaxEnvelopeSize s:mustUnderstand="true">512000</w:MaxEnvelopeSize>'
            . '<a:MessageID>uuid:' . $uuid . '</a:MessageID>'
            . '<w:Locale xml:lang="en-US" s:mustUnderstand="false"/>'
            . '<w:OperationTimeout>PT' . $timeout . 'S</w:OperationTimeout>'
            . ($sel !== '' ? '<w:SelectorSet>' . $sel . '</w:SelectorSet>' : '')
            . ($opt !== '' ? '<w:OptionSet>' . $opt . '</w:OptionSet>' : '')
            . '</s:Header><s:Body>' . $body . '</s:Body></s:Envelope>';
    }

    /** An XPath over an answer, with the WS-Management namespaces. Documents with a DTD are refused. */
    private static function xpath(string $xml): \DOMXPath
    {
        if ($xml === '' || stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) {
            throw new WinRmError('protocol', 'not a WS-Management answer');
        }
        $doc = new \DOMDocument();
        if (!@$doc->loadXML($xml, LIBXML_NONET | LIBXML_NOCDATA)) {
            throw new WinRmError('protocol', 'not a WS-Management answer');
        }
        $xp = new \DOMXPath($doc);
        foreach (self::NS as $prefix => $uri) {
            $xp->registerNamespace($prefix, $uri);
        }
        return $xp;
    }

    /** The text of the first node an XPath finds ('' for none). */
    private static function value(string $xml, string $path): string
    {
        $n = self::xpath($xml)->query($path);
        return $n !== false && $n->length > 0 ? trim((string) $n->item(0)?->textContent) : '';
    }
}
