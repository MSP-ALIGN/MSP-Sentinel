<?php

declare(strict_types=1);

namespace Sentinel\Checks;

/**
 * A check template uses something Sentinel's engine doesn't support, or breaks a safety rule (1.76). The pack builder
 * leaves such templates out; at run time it means the template is skipped. The message names the reason (no data from
 * a tested host).
 */
final class UnsupportedTemplate extends \RuntimeException
{
}
