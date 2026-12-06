<?php

declare(strict_types=1);

namespace Sentinel\AgentClient;

/**
 * Why a WinRM sign-in failed (1.79), as one of a few kinds: 'pin' (the certificate key is not the pinned one: nothing
 * was sent), 'auth' (the account was refused), 'connect' (no connection or TLS), 'timeout', 'stopped' or 'protocol'
 * (an answer that isn't WS-Management). The message is short, never holds the password, and may quote the server.
 */
final class WinRmError extends \RuntimeException
{
    /**
     * @param string $kind what went wrong: auth, pin, connect, timeout, protocol or stopped (mapped to the status the agent reports)
     * @param string $message short and secret-free; may quote the server (untrusted: Sentinel cleans and escapes it)
     */
    public function __construct(public readonly string $kind, string $message)
    {
        parent::__construct($message);
    }
}
