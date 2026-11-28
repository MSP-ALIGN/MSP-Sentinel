<?php

declare(strict_types=1);

namespace Sentinel\Psa;

/**
 * A ticketing system whose technicians can decide findings from a ticket (1.68): by moving the ticket to a status
 * chosen for "false positive" or "accept the risk", or by resolving it with a reply that starts with a tag.
 *
 * Optional: TicketingProvider is all the ticket workflow needs; ItflowTickets checks for this interface before using
 * decisions. Everything returned is untrusted text from the PSA: callers compare it and escape it wherever it is shown.
 */
interface TicketDecisions
{
    /** The name of the ticket's custom status, or '' for the PSA's own statuses (new, open, resolved, closed ...). */
    public function ticketStatusName(int|string $ticketId): string;

    /**
     * The newest reply a technician wrote on a resolved or closed ticket since it was resolved, as plain text ('' when
     * none). Never a client's reply, and never one written before the ticket was resolved.
     */
    public function latestStaffReply(int|string $ticketId): string;
}
