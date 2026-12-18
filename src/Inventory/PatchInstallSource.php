<?php

declare(strict_types=1);

namespace Sentinel\Inventory;

/**
 * An inventory source that can say, cheaply, which devices installed patches recently (1.83 patch quick check).
 * InventorySync asks it every PATCH_CHECK_MINUTES and re-syncs a client at once when a device with open findings
 * installed something, instead of waiting for the next full sync.
 *
 * Security assumptions: read-only towards the source; only the organization an admin linked is asked about. What the
 * source returns is untrusted and only used to match device IDs Sentinel already stores.
 */
interface PatchInstallSource
{
    /**
     * The source IDs of devices in this organization that installed an OS or software patch at or after $since.
     *
     * @param int $since a Unix time
     * @return list<string>
     * @throws InventoryException when the source can't be read
     */
    public function installedSince(string $orgId, int $since): array;
}
