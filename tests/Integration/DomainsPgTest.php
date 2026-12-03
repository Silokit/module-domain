<?php

declare(strict_types=1);

namespace SiloKit\Domain\Tests\Integration;

use Opis\JsonSchema\Validator;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Deployment\Environment;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Readiness\ReadinessTarget;
use SiloKit\Core\Database\Migrator;
use SiloKit\Domain\Adapter\TestCertificates;
use SiloKit\Domain\Adapter\TestDns;
use SiloKit\Domain\Adapter\TestHosting;
use SiloKit\Domain\DomainConnector;
use SiloKit\Domain\Domains;
use SiloKit\Domain\Postgres\PgDomainStore;
use SiloKit\Domain\Readiness\DnsReadinessCheck;
use SiloKit\Domain\Tests\Doubles\Fixture as F;

/**
 * Domains and the D29 domain-connection touchpoint in a real PostgreSQL Hub database, as a
 * non-superuser application role, under real Core Policy. Covers the shape of Gate 4's acceptance
 * ("a test application is deployed, connected to a domain and rolled back") from the domain side.
 */
#[Group('pgsql')]
final class DomainsPgTest extends TestCase
{
    private static ?\PDO $admin = null;
    private static ?\PDO $app = null;
    private static string $db;
    private static string $role;

    private F $f;
    private TestDns $dns;
    private TestCertificates $certificates;
    private TestHosting $hosting;
    private Domains $domains;
    private DomainConnector $connector;
    private SiloContext $owner;
    private SiloContext $deployer;

    public static function setUpBeforeClass(): void
    {
        $dsn = getenv('SILOKIT_TEST_PG_DSN');
        if ($dsn === false || $dsn === '') {
            if (getenv('SILOKIT_REQUIRE_PG') === '1') {
                self::fail('SILOKIT_REQUIRE_PG is set but SILOKIT_TEST_PG_DSN is not.');
            }
            self::markTestSkipped('PostgreSQL integration tests need SILOKIT_TEST_PG_DSN.');
        }
        $suffix = bin2hex(random_bytes(4));
        self::$db = "silokit_dom_{$suffix}";
        self::$role = "silokit_domapp_{$suffix}";
        $root = self::connect($dsn, (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'));
        $root->exec('CREATE DATABASE ' . self::$db);
        $root->exec('CREATE ROLE ' . self::$role . " LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'p'");
        self::$admin = self::connect(self::dsnFor(self::$db), (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'));
        (new Migrator())->migrate(self::$admin, \dirname(__DIR__, 2) . '/database/migrations/hub', 'module:domain');
        self::$admin->exec('GRANT USAGE ON SCHEMA public TO ' . self::$role . '; GRANT SELECT, INSERT, UPDATE ON silokit_domains, silokit_domain_connections TO ' . self::$role);
        self::$app = self::connect(self::dsnFor(self::$db), self::$role, 'p');
    }

    public static function tearDownAfterClass(): void
    {
        if (!isset(self::$db)) {
            return;
        }
        self::$admin = self::$app = null;
        $root = self::connect((string) getenv('SILOKIT_TEST_PG_DSN'), (string) getenv('SILOKIT_TEST_PG_USER'), (string) getenv('SILOKIT_TEST_PG_PASSWORD'));
        $root->exec('DROP DATABASE IF EXISTS ' . self::$db . ' WITH (FORCE)');
        $root->exec('DROP ROLE IF EXISTS ' . self::$role);
    }

    private static function connect(string $dsn, string $user, string $pass): \PDO
    {
        return new \PDO($dsn, $user, $pass, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]);
    }

    private static function dsnFor(string $db): string
    {
        return (string) preg_replace('/dbname=[^;]+/', "dbname={$db}", (string) getenv('SILOKIT_TEST_PG_DSN'));
    }

    protected function setUp(): void
    {
        $this->f = new F();
        $this->dns = new TestDns();
        $this->certificates = new TestCertificates();
        $this->hosting = new TestHosting($this->dns);
        $store = new PgDomainStore(self::$app);
        $this->domains = new Domains($store, $this->dns, $this->f, $this->f->authorizer(), $this->f->recorder());
        $this->connector = new DomainConnector($store, $this->f, $this->f, $this->dns, $this->certificates, $this->hosting, $this->f->authorizer(), $this->f->recorder());
        $this->owner = F::person(F::SHOP, ['owner']);
        $this->deployer = F::person(F::SHOP, ['deployer']);
    }

    private static function host(): string
    {
        return 'shop-' . bin2hex(random_bytes(4)) . '.example.com';
    }

    private static function valid(mixed $doc, string $schema): void
    {
        $v = new Validator();
        $v->resolver()->registerPrefix('https://silokit.local/contracts/', \dirname(__DIR__, 2) . '/.contracts/');
        self::assertTrue($v->validate(json_decode((string) json_encode($doc)), "https://silokit.local/contracts/{$schema}")->isValid(), $schema . ': ' . json_encode($doc));
    }

    private static function code(callable $fn): ?string
    {
        try {
            $fn();
        } catch (SiloKitException $e) {
            return $e->errorCode->value;
        }

        return null;
    }

    /** An active domain in the shop's Silo. @return array<string, mixed> */
    private function activeDomain(?string $host = null): array
    {
        $d = $this->domains->add($this->owner, ['hostname' => $host ?? self::host()]);
        $this->dns->txt[$d['verification']['record_name']] = [$d['verification']['record_value']];
        $this->domains->verify($this->owner, Id::of(IdType::Domain, $d['domain_id']));
        $records = [['type' => 'MX', 'name' => $d['hostname'], 'value' => 'mail.example.net', 'ttl' => 3600]];
        $change = $this->f->approve(F::SHOP, 'dns', Domains::dnsDigest($d['domain_id'], $records));

        return $this->domains->activate($this->owner, ['domain_id' => $d['domain_id'], 'records' => $records, 'change_id' => $change->value]);
    }

    private function attach(array $domain, Id $deployment): array
    {
        $domainId = Id::of(IdType::Domain, $domain['domain_id']);

        return $this->connector->connect($this->deployer, $domainId, $deployment, $this->f->approve(F::SHOP, 'dns', DomainConnector::connectDigest($domainId, $deployment)));
    }

    public function testASiloProvesItOwnsAHostnameAndActivatesItUnderAnApprovedDnsChange(): void
    {
        $host = self::host();
        $d = $this->domains->add($this->owner, ['hostname' => strtoupper($host) . '.']);
        self::valid($d, 'schemas/domain/domain.schema.json');
        self::assertSame([$host, 'pending_verification', 'dns_txt', "_silokit-challenge.{$host}"], [$d['hostname'], $d['status'], $d['verification']['method'], $d['verification']['record_name']]);
        $id = Id::of(IdType::Domain, $d['domain_id']);

        $this->dns->down = true;
        self::assertSame('PROVIDER_OUTCOME_UNKNOWN', self::code(fn () => $this->domains->verify($this->owner, $id)));
        self::assertSame('pending_verification', $this->domains->domain($this->owner, $id)['status'], 'a lookup that could not run changes nothing');
        $this->dns->down = false;
        self::assertSame('failed', $this->domains->verify($this->owner, $id)['status'], 'no record yet');
        self::assertSame('pending_verification', $this->domains->retry($this->owner, $id)['status']);
        $this->dns->txt[$d['verification']['record_name']] = ['unrelated', $d['verification']['record_value']];
        self::assertSame('verified', $this->domains->verify($this->owner, $id)['status']);

        $records = [['type' => 'MX', 'name' => $host, 'value' => 'mail.example.net', 'ttl' => 3600]];
        $wrong = $this->f->approve(F::SHOP, 'dns', Domains::dnsDigest($d['domain_id'], [['type' => 'MX', 'name' => $host, 'value' => 'evil.example.net', 'ttl' => 3600]]));
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->domains->activate($this->owner, ['domain_id' => $d['domain_id'], 'records' => $records, 'change_id' => $wrong->value])),
            'an approval is for exactly the records it was approved on');
        $otherSilo = $this->f->approve(F::OTHER, 'dns', Domains::dnsDigest($d['domain_id'], $records));
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->domains->activate($this->owner, ['domain_id' => $d['domain_id'], 'records' => $records, 'change_id' => $otherSilo->value])));
        self::assertSame('VALIDATION_FAILED', self::code(fn () => $this->domains->activate($this->owner, ['domain_id' => $d['domain_id'],
            'records' => [['type' => 'A', 'name' => 'victim.example.org', 'value' => '203.0.113.9', 'ttl' => 300]], 'change_id' => $wrong->value])), 'records stay inside the domain');
        self::assertSame([], $this->dns->applied, 'nothing was applied');
        $change = $this->f->approve(F::SHOP, 'dns', Domains::dnsDigest($d['domain_id'], $records));
        $active = $this->domains->activate($this->owner, ['domain_id' => $d['domain_id'], 'records' => $records, 'change_id' => $change->value]);
        self::valid($active, 'schemas/domain/domain.schema.json');
        self::assertSame('active', $active['status']);
        self::assertSame($records, $this->dns->applied[$host]);
    }

    public function testAHostnameBelongsToOneSiloAndSilosCannotSeeEachOthersDomains(): void
    {
        $d = $this->activeDomain();
        $other = F::person(F::OTHER, ['owner']);
        self::assertSame('VALIDATION_FAILED', self::code(fn () => $this->domains->add($other, ['hostname' => $d['hostname']])), 'already in use');
        self::assertSame('RESOURCE_NOT_FOUND', self::code(fn () => $this->domains->domain($other, Id::of(IdType::Domain, $d['domain_id']))));
        self::assertSame('RESOURCE_NOT_FOUND', self::code(fn () => $this->domains->release($other, Id::of(IdType::Domain, $d['domain_id']), 'mine now')));
        self::assertSame([], $this->domains->list($other));
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->domains->add(F::person(F::SHOP, ['customer']), ['hostname' => self::host()])));
        self::assertContains('CREATE:denied', $this->f->auditOf(F::SHOP), 'the denial is audited');
        foreach (['10.0.0.1', 'localhost', '-bad-.example.com', 'a..example.com', str_repeat('a', 64) . '.example.com'] as $bad) {
            self::assertSame('VALIDATION_FAILED', self::code(fn () => $this->domains->add($this->owner, ['hostname' => $bad])), $bad);
        }
        $this->domains->release($this->owner, Id::of(IdType::Domain, $d['domain_id']), 'moving to the other shop');
        self::assertSame('pending_verification', $this->domains->add($other, ['hostname' => $d['hostname']])['status'], 'a released hostname can be claimed again');
    }

    /** Gate 4 acceptance, the domain side: deployed, connected, rolled back. */
    public function testConnectRepointAndRollBackNeverLeaveTheHostnameDisconnected(): void
    {
        $d = $this->activeDomain();
        $v1 = $this->f->deploy(F::SHOP, 'production');
        $c = $this->attach($d, $v1);
        self::valid($c, 'schemas/domain/connection.schema.json');
        self::assertSame(['connected', 'issued', 'production', $v1->value, null], [$c['status'], $c['tls_status'], $c['environment'], $c['deployment_id'], $c['previous_deployment_id']]);
        self::assertTrue($this->hosting->serves($d['hostname'], $v1));
        self::assertSame('INVALID_TRANSITION', self::code(fn () => $this->attach($d, $this->f->deploy(F::SHOP, 'production'))), 'one live connection per hostname and environment');

        $v2 = $this->f->deploy(F::SHOP, 'production');
        $up = $this->connector->repoint($this->deployer, $v1, $v2, $this->f->approve(F::SHOP, 'dns', DomainConnector::repointDigest($v1, $v2)));
        self::assertSame([['connected', $v2->value, $v1->value]], array_map(static fn (array $x): array => [$x['status'], $x['deployment_id'], $x['previous_deployment_id']], $up));
        self::assertTrue($this->hosting->serves($d['hostname'], $v2));

        // Rollback: v2 is bad, back to v1. The hostname moves, it is never disconnected.
        $back = $this->connector->repoint($this->deployer, $v2, $v1, $this->f->approve(F::SHOP, 'dns', DomainConnector::repointDigest($v2, $v1)));
        self::assertSame([['connected', $v1->value, $v2->value]], array_map(static fn (array $x): array => [$x['status'], $x['deployment_id'], $x['previous_deployment_id']], $back));
        self::valid($back[0], 'schemas/domain/connection.schema.json');
        self::assertTrue($this->hosting->serves($d['hostname'], $v1));
        self::assertCount(1, $this->connector->servingDeployment($this->deployer, $v1));
        self::assertSame([], $this->connector->servingDeployment($this->deployer, $v2));

        self::assertSame('POLICY_DENIED', self::code(fn () => $this->connector->repoint($this->deployer, $v1, $v2, $this->f->approve(F::SHOP, 'dns', DomainConnector::repointDigest($v2, $v1)))),
            'an approval for the reverse repoint is not this one');
        self::assertSame('INVALID_TRANSITION', self::code(fn () => $this->domains->release($this->owner, Id::of(IdType::Domain, $d['domain_id']), 'done')),
            'a domain with a live connection is not released');
        $done = $this->connector->disconnect($this->deployer, $c['connection_id'], $this->f->approve(F::SHOP, 'dns', DomainConnector::disconnectDigest($c['connection_id'])));
        self::assertSame('disconnected', $done['status']);
        self::assertSame('released', $this->domains->release($this->owner, Id::of(IdType::Domain, $d['domain_id']), 'done')['status']);
    }

    public function testConnectionsNeedAnActiveDomainASucceededDeploymentInTheSameSiloAndAnApproval(): void
    {
        $d = $this->activeDomain();
        $domainId = Id::of(IdType::Domain, $d['domain_id']);
        $running = $this->f->deploy(F::SHOP, 'production', 'running');
        self::assertSame('INVALID_TRANSITION', self::code(fn () => $this->attach($d, $running)));
        $elsewhere = $this->f->deploy(F::OTHER, 'production');
        self::assertSame('RESOURCE_NOT_FOUND', self::code(fn () => $this->attach($d, $elsewhere)), "another Silo's deployment");
        $v1 = $this->f->deploy(F::SHOP, 'production');
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->connector->connect($this->deployer, $domainId, $v1, $this->f->approve(F::SHOP, 'dns', DomainConnector::connectDigest($domainId, $running)))));
        self::assertSame('POLICY_DENIED', self::code(fn () => $this->connector->connect($this->owner, $domainId, $v1, $this->f->approve(F::SHOP, 'dns', DomainConnector::connectDigest($domainId, $v1)))),
            'only who Policy lets connect domains');
        $pending = $this->domains->add($this->owner, ['hostname' => self::host()]);
        self::assertSame('INVALID_TRANSITION', self::code(fn () => $this->attach($pending, $v1)), 'only an active domain');
        self::assertSame(0, (int) self::$admin->query("SELECT count(*) FROM silokit_domain_connections WHERE domain_id IN ('{$d['domain_id']}', '{$pending['domain_id']}')")->fetchColumn());
    }

    public function testAStepThatFailsLeavesTheConnectionFailedAndItCanBeRetried(): void
    {
        $d = $this->activeDomain();
        $v1 = $this->f->deploy(F::SHOP, 'staging');
        $this->certificates->answer[$d['hostname']] = 'failed';
        $c = $this->attach($d, $v1);
        self::valid($c, 'schemas/domain/connection.schema.json');
        self::assertSame(['failed', 'failed'], [$c['status'], $c['tls_status']], 'never connected without a certificate');
        self::assertContains('POINT:failed', $this->f->auditOf(F::SHOP));

        unset($this->certificates->answer[$d['hostname']]);
        $this->hosting->broken[$v1->value] = true;
        self::assertSame('failed', $this->attach($d, $v1)['status'], 'retried, but the hostname does not serve the deployment');
        unset($this->hosting->broken[$v1->value]);
        $retried = $this->attach($d, $v1);
        self::assertSame(['connected', $c['connection_id']], [$retried['status'], $retried['connection_id']], 'the same connection, retried');
    }

    public function testTheDatabaseHoldsTheLifecycleWhateverTheCode(): void
    {
        $d = $this->activeDomain();
        $c = $this->attach($d, $this->f->deploy(F::SHOP, 'production'));
        $refused = static function (string $sql, bool $asOwner = false): string {
            try {
                ($asOwner ? self::$admin : self::$app)->exec($sql);
            } catch (\PDOException $e) {
                return $e->getMessage();
            }
            self::fail("the database accepted: {$sql}");
        };
        self::assertStringContainsString('never deleted', $refused("DELETE FROM silokit_domain_connections WHERE connection_id = '{$c['connection_id']}'", true), 'not even the owner deletes');
        self::assertStringContainsString('repoint', $refused("UPDATE silokit_domain_connections SET deployment_id = 'dpl_01J00000000000000000000009' WHERE connection_id = '{$c['connection_id']}'"));
        self::assertStringContainsString('connected_needs_tls', $refused("UPDATE silokit_domain_connections SET tls_status = 'pending' WHERE connection_id = '{$c['connection_id']}'"));
        self::assertStringContainsString('keeps its domain', $refused("UPDATE silokit_domain_connections SET hostname = 'other.example.com' WHERE connection_id = '{$c['connection_id']}'"));
        self::assertStringContainsString('keeps its identity', $refused("UPDATE silokit_domains SET silo_id = 'SILO-OTHER-ZA' WHERE domain_id = '{$d['domain_id']}'"));
        $fresh = $this->domains->add($this->owner, ['hostname' => self::host()]);
        self::assertStringContainsString('not a contract transition', $refused("UPDATE silokit_domains SET status = 'active', dns_change_id = 'chg_01J00000000000000000000009' WHERE domain_id = '{$fresh['domain_id']}'"));
        self::assertStringContainsString('silokit_domain_connections_live', $refused("INSERT INTO silokit_domain_connections (connection_id, domain_id, silo_id, hostname, environment, deployment_id, change_id)
            VALUES ('dcn_01J00000000000000000000009', '{$d['domain_id']}', 'SILO-SHOP-ZA', '{$d['hostname']}', 'production', 'dpl_01J00000000000000000000008', 'chg_01J00000000000000000000008')"));
    }

    public function testTheDomainReadinessCheck(): void
    {
        $f = new F();
        $silo = 'SILO-R' . strtoupper(bin2hex(random_bytes(3)));
        $f->allow($silo);
        $owner = F::person($silo, ['owner']);
        $dns = new TestDns();
        $store = new PgDomainStore(self::$app);
        $domains = new Domains($store, $dns, $f, $f->authorizer(), $f->recorder());
        $check = new DnsReadinessCheck($store, $dns, $f);
        $target = new ReadinessTarget(SiloId::of($silo), Environment::Production, 'sha256:' . str_repeat('b', 64));
        self::assertTrue($check->definition()->appliesTo(Environment::Production));
        self::assertSame('failed', $check->run($owner, $target)->outcome->value, 'no active domain');

        $d = $domains->add($owner, ['hostname' => self::host()]);
        $dns->txt[$d['verification']['record_name']] = [$d['verification']['record_value']];
        $domains->verify($owner, Id::of(IdType::Domain, $d['domain_id']));
        $records = [['type' => 'TXT', 'name' => $d['hostname'], 'value' => 'v=spf1 -all', 'ttl' => 300]];
        $domains->activate($owner, ['domain_id' => $d['domain_id'], 'records' => $records, 'change_id' => $f->approve($silo, 'dns', Domains::dnsDigest($d['domain_id'], $records))->value]);
        $passed = $check->run($owner, $target);
        self::assertSame('passed', $passed->outcome->value);
        self::valid($passed->toContract(), 'schemas/readiness/check-result.schema.json');
        $dns->down = true;
        $unknown = $check->run($owner, $target);
        self::assertSame('unknown', $unknown->outcome->value, 'could not run: unknown, never passed or guessed');
        self::assertTrue($unknown->blocksDeploy(), 'a check that could not run blocks like a failure');
        $dns->down = false;
        $dns->txt[$d['verification']['record_name']] = [];
        self::assertSame('failed', $check->run($owner, $target)->outcome->value, 'the ownership record was removed');
    }
}
