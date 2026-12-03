<?php

declare(strict_types=1);

namespace SiloKit\Domain\Tests\Conformance;

/**
 * The database triggers enforce exactly the contracts lifecycles: every (from, to) the migration
 * allows is a contract transition and every contract transition is allowed.
 */
final class LifecycleConformanceTest extends ContractsTestCase
{
    /** @return list<string> "from->to" pairs listed in a trigger's NOT IN (...) */
    private static function sqlPairs(string $function): array
    {
        $sql = (string) file_get_contents(\dirname(__DIR__, 2) . '/database/migrations/hub/0001_domains.sql');
        preg_match('/FUNCTION ' . $function . '\(\).*?NOT IN \((.*?)\) THEN/s', $sql, $m);
        preg_match_all("/\('([a-z_]+)', '([a-z_]+)'\)/", $m[1] ?? '', $pairs, PREG_SET_ORDER);

        return array_map(static fn (array $p): string => "{$p[1]}->{$p[2]}", $pairs);
    }

    /** @return list<string> */
    private static function contractPairs(string $machine): array
    {
        return array_values(array_unique(array_map(static fn (array $t): string => "{$t['from']}->{$t['to']}", self::yaml("state-machines/{$machine}.v1.yaml")['transitions'])));
    }

    public function testDomainTriggerMatchesTheContract(): void
    {
        self::assertEqualsCanonicalizing(self::contractPairs('domain'), self::sqlPairs('silokit_domains_guard'));
    }

    public function testConnectionTriggerMatchesTheContract(): void
    {
        self::assertEqualsCanonicalizing(self::contractPairs('domain-connection'), self::sqlPairs('silokit_domain_connections_guard'));
    }

    public function testStatusEnumsMatchTheSchemas(): void
    {
        $sql = (string) file_get_contents(\dirname(__DIR__, 2) . '/database/migrations/hub/0001_domains.sql');
        foreach (['domain' => 'pending_verification', 'connection' => 'requested'] as $schema => $first) {
            preg_match("/status\s+text\s+NOT NULL DEFAULT '{$first}'\s+CHECK \(status IN \(([^)]*)\)\)/", $sql, $m);
            $inSql = array_map(static fn (string $s): string => trim($s, " '\n"), explode(',', $m[1] ?? ''));
            self::assertEqualsCanonicalizing(self::json("schemas/domain/{$schema}.schema.json")['properties']['status']['enum'], $inSql, $schema);
        }
    }
}
