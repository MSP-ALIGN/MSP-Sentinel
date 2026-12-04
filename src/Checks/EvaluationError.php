<?php

declare(strict_types=1);

namespace Sentinel\Checks;

/**
 * A check template couldn't be evaluated against a response (1.76): a regex hit PCRE's backtracking or recursion limit,
 * an expression used a variable the response doesn't have, or a string function would grow too large. The request
 * then counts as not matching, whatever its matchers say (also negative ones), so a hostile answer can never turn an
 * error into a finding.
 *
 * Untrusted: nothing; the message is for logs only.
 */
final class EvaluationError extends \RuntimeException
{
}
