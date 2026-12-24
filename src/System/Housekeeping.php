<?php

declare(strict_types=1);

namespace Sentinel\System;

use Sentinel\Core\Settings;

/**
 * Small jobs the worker runs on every tick: records a heartbeat (for the
 * health check), and once a day checks for updates and applies data retention.
 * Each part is isolated, so one failing never stops the others or the scans.
 *
 * Security assumptions: no input; see UpdateChecker and Retention.
 */
final class Housekeeping
{
    /**
     * Wires the parts.
     *
     * @param (callable(): ?string)|null $itflowSync The ITFlow client sync (it runs only when due: every 15 minutes).
     * @param (callable(): ?string)|null $itflowTickets ITFlow tickets from findings (when due: every 5 minutes).
     */
    public function __construct(private readonly Settings $settings, private readonly UpdateChecker $updates, private readonly Retention $retention,
        private $itflowSync = null, private $itflowTickets = null, private $breach = null, private $backupWatch = null)
    {
    }

    /**
     * A worker run got to its end (1.85.3): the heartbeat alone only shows that cron starts it, not that it works.
     */
    public function finished(): void
    {
        $this->settings->set('worker_last_done', gmdate('Y-m-d H:i:s'));
    }

    /** Run what is due. */
    public function tick(): void
    {
        $this->settings->set('worker_last_tick', gmdate('Y-m-d H:i:s'));
        if ($this->settings->fresh('worker_last_done') === '') {
            $this->finished(); // nothing finished yet since installing or upgrading: measure from now
        }
        foreach ([fn () => $this->updates->check(), fn () => $this->retention->run(), fn () => $this->itflowSync === null ? null : ($this->itflowSync)(),
                  fn () => $this->itflowTickets === null ? null : ($this->itflowTickets)(), fn () => $this->breach === null ? null : ($this->breach)(),
                  fn () => $this->backupWatch === null ? null : ($this->backupWatch)()] as $job) {
            try {
                $job();
            } catch (\Throwable $ex) {
                error_log('[msp-sentinel] housekeeping: ' . $ex->getMessage());
            }
        }
    }
}
