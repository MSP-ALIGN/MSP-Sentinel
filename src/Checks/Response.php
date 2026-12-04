<?php

declare(strict_types=1);

namespace Sentinel\Checks;

/**
 * One HTTP answer as check templates see it (1.76): status, headers, body, and the variables their matchers and
 * expressions use (body, header, all, status_code, content_length, content_type, and every header by name, lower case
 * with "-" as "_", as the template format expects).
 *
 * Untrusted: everything here came from the tested host. The body is cut to MAX_BODY, headers to 100 lines.
 */
final class Response
{
    public const MAX_BODY = 1_048_576;

    /** @param list<string> $headerLines "Name: value" lines, without the status line */
    public function __construct(public readonly int $status, public readonly array $headerLines, public readonly string $body, public readonly string $statusLine = '')
    {
    }

    /** @return array<string,mixed> */
    public function vars(): array
    {
        $header = ($this->statusLine !== '' ? $this->statusLine . "\r\n" : '') . implode("\r\n", array_slice($this->headerLines, 0, 100)) . "\r\n";
        $vars = ['body' => $this->body, 'header' => $header, 'all_headers' => $header, 'all' => $header . "\r\n" . $this->body,
            'response' => $header . "\r\n" . $this->body, 'raw' => $header . "\r\n" . $this->body, 'status_code' => $this->status];
        $length = null;
        foreach (array_slice($this->headerLines, 0, 100) as $line) {
            if (preg_match('/^([A-Za-z0-9-]{1,60}):\s*(.*)$/', $line, $m) === 1) {
                $name = strtolower(str_replace('-', '_', $m[1]));
                if (in_array($name, ['body', 'header', 'all', 'all_headers', 'response', 'raw', 'status_code'], true)) {
                    continue; // a header named "Body" or "Status-Code" must not replace the answer's own variables
                }
                $vars[$name] = isset($vars[$name]) && is_string($vars[$name]) ? $vars[$name] . ', ' . $m[2] : $m[2];
                if ($name === 'content_length' && ctype_digit(trim($m[2]))) {
                    $length = (int) trim($m[2]);
                }
            }
        }
        $vars['content_length'] = $length ?? strlen($this->body);
        $vars['content_type'] = (string) ($vars['content_type'] ?? '');
        return $vars;
    }
}
