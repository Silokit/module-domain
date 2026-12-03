<?php

declare(strict_types=1);

namespace SiloKit\Domain\Adapter;

/**
 * A DNS provider (Cloudflare, a registrar's DNS, …) behind a port: provider SDKs never reach domain
 * code. Lookups that can't complete throw; callers treat that as "unknown", never as a pass.
 */
interface DnsAdapter
{
    /** @return list<string> the TXT values published at $name */
    public function txtRecords(string $name): array;

    /** @param list<array{type: string, name: string, value: string, ttl: int}> $records contracts domain/dns-change-request records */
    public function apply(string $hostname, array $records): void;
}
