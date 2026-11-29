<?php

declare(strict_types=1);

namespace Sentinel\Snmp;

/** An SNMP request that failed: no answer, a refusal, bad credentials or a malformed answer (1.71). Never holds a secret. */
final class SnmpException extends \RuntimeException
{
}
