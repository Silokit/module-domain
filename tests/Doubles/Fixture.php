<?php

declare(strict_types=1);

namespace SiloKit\Domain\Tests\Doubles;

use SiloKit\Contracts\Change\ApprovedChanges;
use SiloKit\Contracts\Context\AuthenticationAssurance;
use SiloKit\Contracts\Context\Principal;
use SiloKit\Contracts\Context\RiskLevel;
use SiloKit\Contracts\Context\SecurityContext;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Deployment\Deployments;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Identifier\SiloId;
use SiloKit\Contracts\Idempotency\Scope;
use SiloKit\Contracts\Time\Clock;
use SiloKit\Contracts\Time\Timestamp;
use SiloKit\Core\Audit\AuditLog;
use SiloKit\Core\Audit\AuditRecorder;
use SiloKit\Core\Policy\Authorizer;
use SiloKit\Core\Policy\PolicyDocument;
use SiloKit\Core\Policy\PolicyStore;
use SiloKit\Core\Policy\StoredPolicy;

/**
 * Real Core Authorizer, Policy and AuditRecorder over in-memory storage, plus stand-ins for what Core
 * and module-deploy will provide: approved changes and deployment lookup. Both fail closed like the
 * real ones must: anything not recorded here is not approved, not found.
 */
final class Fixture implements PolicyStore, AuditLog, Clock, ApprovedChanges, Deployments
{
    public const SHOP = 'SILO-SHOP-ZA';
    public const OTHER = 'SILO-OTHER-ZA';

    /** @var array<string, PolicyDocument> */
    public array $policies = [];
    /** @var array<string, list<array<string, mixed>>> */
    public array $audit = [];
    /** @var array<string, array{silo: string, type: string, digest: string}> change id => what it was approved for */
    public array $approvals = [];
    /** @var array<string, array<string, mixed>> deployment id => contracts deployment */
    public array $deployments = [];
    public \DateTimeImmutable $now;

    public function __construct()
    {
        $this->now = new \DateTimeImmutable('2026-12-03T10:00:00Z');
        foreach ([self::SHOP, self::OTHER] as $silo) {
            $this->allow($silo);
        }
    }

    /** The test Policy for a Silo: owners manage domains, deployers connect them. */
    public function allow(string $silo): void
    {
        $this->policies[$silo] = PolicyDocument::fromContract(['policy_id' => (string) Id::generate(IdType::Policy), 'version' => '1.0.0', 'silo_id' => $silo, 'rules' => [
            ['rule_id' => 'owner', 'effect' => 'ALLOW', 'roles' => ['owner'], 'actions' => ['CREATE', 'VERIFY', 'ACTIVATE', 'RELEASE'], 'resource_types' => ['domain']],
            ['rule_id' => 'deploy', 'effect' => 'ALLOW', 'roles' => ['deployer'], 'actions' => ['CONNECT', 'REPOINT', 'DISCONNECT'], 'resource_types' => ['domain_connection']],
        ]]);
    }

    public function authorizer(): Authorizer
    {
        return new Authorizer(new StoredPolicy($this), $this->recorder());
    }

    public function recorder(): AuditRecorder
    {
        return new AuditRecorder($this, $this);
    }

    public static function person(string $silo, array $roles): SiloContext
    {
        return new SiloContext(SiloId::of($silo), Principal::persona(Id::generate(IdType::Person), Id::generate(IdType::Persona)), Id::generate(IdType::Request),
            Id::generate(IdType::Correlation), new SecurityContext(null, null, AuthenticationAssurance::MultiFactor, RiskLevel::Low), $roles, 'conn', new \DateTimeImmutable());
    }

    /** Records an approval and returns the change id. */
    public function approve(string $silo, string $type, string $digest): Id
    {
        $id = Id::generate(IdType::Change);
        $this->approvals[$id->value] = ['silo' => $silo, 'type' => $type, 'digest' => $digest];

        return $id;
    }

    public function deploy(string $silo, string $environment, string $status = 'succeeded'): Id
    {
        $id = Id::generate(IdType::Deployment);
        $this->deployments[$id->value] = ['deployment_id' => $id->value, 'silo_id' => $silo, 'change_id' => Id::generate(IdType::Change)->value,
            'environment' => $environment, 'artifact_digest' => 'sha256:' . str_repeat('a', 64), 'hosting_adapter' => 'test', 'status' => $status,
            'previous_deployment_id' => null, 'readiness_report_id' => null];

        return $id;
    }

    /** @return list<string> "ACTION:result" in a Silo's audit stream */
    public function auditOf(string $silo): array
    {
        return array_map(static fn (array $r): string => "{$r['action']}:{$r['result']}", $this->audit["silo:{$silo}"] ?? []);
    }

    // --- ApprovedChanges, Deployments ---
    public function approved(SiloContext $context, Id $changeId, string $type, string $proposalDigest): bool
    {
        $a = $this->approvals[$changeId->value] ?? null;

        return $a !== null && $a['silo'] === $context->siloId->value && $a['type'] === $type && hash_equals($a['digest'], $proposalDigest);
    }

    public function deployment(SiloContext $context, Id $deploymentId): ?array
    {
        $d = $this->deployments[$deploymentId->value] ?? null;

        return $d !== null && $d['silo_id'] === $context->siloId->value ? $d : null;
    }

    // --- PolicyStore, AuditLog, Clock ---
    public function activeFor(SiloContext $context): ?PolicyDocument
    {
        return $this->policies[$context->siloId->value] ?? null;
    }

    public function head(Scope $stream): ?array
    {
        $records = $this->audit[self::key($stream)] ?? [];
        if ($records === []) {
            return null;
        }
        $last = $records[array_key_last($records)];

        return ['sequence' => $last['sequence'], 'hash' => $last['hash']];
    }

    public function append(Scope $stream, array $record): void
    {
        $this->audit[self::key($stream)][] = json_decode(json_encode($record), true);
    }

    public function now(): Timestamp
    {
        return Timestamp::fromDateTime($this->now);
    }

    private static function key(Scope $s): string
    {
        return $s->isHub() ? 'hub' : 'silo:' . $s->siloId;
    }
}
