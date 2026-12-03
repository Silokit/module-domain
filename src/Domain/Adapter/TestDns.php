<?php

declare(strict_types=1);

namespace SiloKit\Domain\Adapter;

/** In-memory DNS for tests and development. No network. */
final class TestDns implements DnsAdapter
{
    /** @var array<string, list<string>> name => TXT values */
    public array $txt = [];
    /** @var array<string, list<array{type: string, name: string, value: string, ttl: int}>> hostname => records applied */
    public array $applied = [];
    public bool $down = false;

    public function txtRecords(string $name): array
    {
        if ($this->down) {
            throw new \RuntimeException('DNS lookup timed out.');
        }

        return $this->txt[$name] ?? [];
    }

    public function apply(string $hostname, array $records): void
    {
        if ($this->down) {
            throw new \RuntimeException('DNS provider unavailable.');
        }
        $this->applied[$hostname] = [...($this->applied[$hostname] ?? []), ...$records];
    }
}
