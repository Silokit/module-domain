<?php

declare(strict_types=1);

namespace SiloKit\Domain\Adapter;

use SiloKit\Contracts\Identifier\Id;

/** What module-domain needs from hosting: where a deployment is served, and whether a hostname now serves it. */
interface HostingAdapter
{
    /** @return array{type: string, value: string} the DNS record that points a hostname at the deployment (A, AAAA or CNAME) */
    public function route(Id $deploymentId): array;

    /** Whether requests to $hostname reach $deploymentId (rule domain.connection: hostname_serves_deployment). */
    public function serves(string $hostname, Id $deploymentId): bool;
}
