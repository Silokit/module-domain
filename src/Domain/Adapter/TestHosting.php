<?php

declare(strict_types=1);

namespace SiloKit\Domain\Adapter;

use SiloKit\Contracts\Identifier\Id;

/** Test hosting: a hostname serves the deployment its CNAME (in TestDns) points at, unless broken. */
final class TestHosting implements HostingAdapter
{
    /** @var array<string, true> deployments that don't serve, whatever DNS says */
    public array $broken = [];

    public function __construct(private readonly TestDns $dns)
    {
    }

    public function route(Id $deploymentId): array
    {
        return ['type' => 'CNAME', 'value' => strtolower($deploymentId->value) . '.hosting.test'];
    }

    public function serves(string $hostname, Id $deploymentId): bool
    {
        if (isset($this->broken[$deploymentId->value])) {
            return false;
        }
        $cnames = array_filter($this->dns->applied[$hostname] ?? [], static fn (array $r): bool => $r['type'] === 'CNAME' && $r['name'] === $hostname);
        $last = end($cnames);

        return $last !== false && $last['value'] === $this->route($deploymentId)['value'];
    }
}
