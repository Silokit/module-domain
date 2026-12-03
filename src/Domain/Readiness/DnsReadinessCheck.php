<?php

declare(strict_types=1);

namespace SiloKit\Domain\Readiness;

use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Deployment\Environment;
use SiloKit\Contracts\Readiness\CheckDefinition;
use SiloKit\Contracts\Readiness\CheckOutcome;
use SiloKit\Contracts\Readiness\CheckResult;
use SiloKit\Contracts\Readiness\ReadinessCheck;
use SiloKit\Contracts\Readiness\ReadinessTarget;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Domain\Adapter\DnsAdapter;
use SiloKit\Domain\Postgres\PgDomainStore;

/**
 * v12 readiness item "Domain OK?" (D35; contracts readiness/*): the Silo has an active domain whose
 * ownership record still resolves. No active domain fails; a DNS lookup that can't complete is
 * unknown, which blocks like a failure.
 */
final class DnsReadinessCheck implements ReadinessCheck
{
    public function __construct(private readonly PgDomainStore $store, private readonly DnsAdapter $dns, private readonly Clock $clock)
    {
    }

    public function definition(): CheckDefinition
    {
        return new CheckDefinition('domain.dns_ok', 'module-domain', 'The Silo has an active domain whose DNS still checks out', true,
            [Environment::Staging, Environment::Production], 'Domain OK?');
    }

    public function run(SiloContext $context, ReadinessTarget $target): CheckResult
    {
        $active = array_values(array_filter($this->store->domainsOf($target->siloId->value), static fn (array $d): bool => $d['status'] === 'active'));
        $now = $this->clock->now();
        if ($active === []) {
            return new CheckResult('domain.dns_ok', 'module-domain', true, CheckOutcome::Failed, null, 'No active domain. Add and verify one under Domain.', $now);
        }
        foreach ($active as $d) {
            try {
                $ok = \in_array($d['verification_value'], $this->dns->txtRecords($d['verification_name']), true);
            } catch (\Throwable) {
                return CheckResult::unknown($this->definition(), "DNS for {$d['hostname']} could not be checked.", $now);
            }
            if ($ok) {
                return new CheckResult('domain.dns_ok', 'module-domain', true, CheckOutcome::Passed, "domain:{$d['domain_id']}:txt", null, $now);
            }
        }

        return new CheckResult('domain.dns_ok', 'module-domain', true, CheckOutcome::Failed, null, 'No active domain still has its ownership record in DNS.', $now);
    }
}
