<?php

declare(strict_types=1);

namespace SiloKit\Domain;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Change\ApprovedChanges;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Deployment\Deployments;
use SiloKit\Contracts\Domain\DomainConnections;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Domain\Adapter\CertificateAdapter;
use SiloKit\Domain\Adapter\DnsAdapter;
use SiloKit\Domain\Adapter\HostingAdapter;
use SiloKit\Domain\Postgres\PgDomainStore;

/**
 * The D29 touchpoint: points domains at deployments (contracts domain/connection, domain-connection
 * state machine; rules domain.connection, domain.rollback). module-deploy calls it; it never reads
 * module-deploy's tables, only `Deployments`.
 *
 * connect: the domain is active, the deployment succeeded in the same Silo, the DNS change is approved
 * for exactly this (domain, deployment); then point, issue TLS, and check the hostname serves the
 * deployment. A step that doesn't complete leaves the connection `failed` (connect again to retry).
 * repoint (a new release, or a rollback): moves every live connection on one deployment to another
 * under an approved change, keeping `previous_deployment_id`; it never disconnects.
 */
final class DomainConnector implements DomainConnections
{
    public function __construct(
        private readonly PgDomainStore $store,
        private readonly Deployments $deployments,
        private readonly ApprovedChanges $changes,
        private readonly DnsAdapter $dns,
        private readonly CertificateAdapter $certificates,
        private readonly HostingAdapter $hosting,
        private readonly Authorization $authorization,
        private readonly AuditWriter $audit,
    ) {
    }

    public static function connectDigest(Id $domainId, Id $deploymentId): string
    {
        return CanonicalJson::digest(['operation' => 'connect', 'domain_id' => $domainId->value, 'deployment_id' => $deploymentId->value]);
    }

    public static function repointDigest(Id $from, Id $to): string
    {
        return CanonicalJson::digest(['operation' => 'repoint', 'from_deployment_id' => $from->value, 'to_deployment_id' => $to->value]);
    }

    public function connect(SiloContext $context, Id $domainId, Id $deploymentId, Id $changeId): array
    {
        $this->ids($domainId, IdType::Domain, $deploymentId, $changeId);
        $domain = $this->store->domain($domainId->value);
        if ($domain === null || $domain['silo_id'] !== $context->siloId->value) {
            throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown domain.');
        }
        $this->authorization->authorize(new PolicyRequest($context, 'CONNECT', 'domain_connection', null,
            ['domain_id' => $domainId->value, 'deployment_id' => $deploymentId->value]), sensitive: true);
        if ($domain['status'] !== 'active') {
            throw new SiloKitException(ErrorCode::InvalidTransition, 'Only an active domain is connected.');
        }
        $deployment = $this->succeeded($context, $deploymentId);
        if (!$this->changes->approved($context, $changeId, 'dns', self::connectDigest($domainId, $deploymentId))) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'The DNS change is not approved for this domain and deployment.');
        }
        $existing = $this->store->live($domain['hostname'], $deployment['environment']);
        if ($existing !== null) {
            if ($existing['status'] !== 'failed' || $existing['deployment_id'] !== $deploymentId->value) {
                throw new SiloKitException(ErrorCode::InvalidTransition, "{$domain['hostname']} is already {$existing['status']} in {$deployment['environment']}; repoint or disconnect it.");
            }
            // A failed attempt for the same deployment: retry it (failed -> requested -> pointing).
            $this->store->updateConnection($existing['connection_id'], 'failed', ['status' => 'requested', 'change_id' => $changeId->value, 'failure_reason' => null]);
            $this->audit->record($context, 'RETRY', 'domain_connection', $existing['connection_id'], AuditResult::Success, null, null, ['change_id' => $changeId->value]);
            $this->point($context, $existing['connection_id'], 'requested', $deploymentId, []);

            return $this->connection($existing['connection_id']);
        }
        $id = Id::generate(IdType::DomainConnection)->value;
        $this->store->insertConnection(['connection_id' => $id, 'domain_id' => $domainId->value, 'silo_id' => $context->siloId->value,
            'hostname' => $domain['hostname'], 'environment' => $deployment['environment'], 'deployment_id' => $deploymentId->value, 'change_id' => $changeId->value]);
        $this->audit->record($context, 'CONNECT', 'domain_connection', $id, AuditResult::Success, null, null,
            ['hostname' => $domain['hostname'], 'environment' => $deployment['environment'], 'deployment_id' => $deploymentId->value, 'change_id' => $changeId->value]);
        $this->point($context, $id, 'requested', $deploymentId, []);

        return $this->connection($id);
    }

    public function repoint(SiloContext $context, Id $fromDeploymentId, Id $toDeploymentId, Id $changeId): array
    {
        $this->ids($fromDeploymentId, IdType::Deployment, $toDeploymentId, $changeId);
        $this->authorization->authorize(new PolicyRequest($context, 'REPOINT', 'domain_connection', null,
            ['from_deployment_id' => $fromDeploymentId->value, 'to_deployment_id' => $toDeploymentId->value]), sensitive: true);
        $to = $this->succeeded($context, $toDeploymentId);
        if (!$this->changes->approved($context, $changeId, 'dns', self::repointDigest($fromDeploymentId, $toDeploymentId))) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'The DNS change is not approved for this repoint.');
        }
        $result = [];
        foreach ($this->store->serving($context->siloId->value, $fromDeploymentId->value) as $c) {
            if ($c['status'] !== 'connected') {
                throw new SiloKitException(ErrorCode::InvalidTransition, "{$c['hostname']} is {$c['status']}; only connected hostnames are repointed.");
            }
            if ($c['environment'] !== $to['environment']) {
                throw new SiloKitException(ErrorCode::InvalidTransition, 'A repoint stays in the same environment.');
            }
            $this->point($context, $c['connection_id'], 'connected', $toDeploymentId,
                ['deployment_id' => $toDeploymentId->value, 'previous_deployment_id' => $fromDeploymentId->value, 'change_id' => $changeId->value]);
            $result[] = $this->connection($c['connection_id']);
        }

        return $result;
    }

    public static function disconnectDigest(string $connectionId): string
    {
        return CanonicalJson::digest(['operation' => 'disconnect', 'connection_id' => $connectionId]);
    }

    /** Takes a hostname off a deployment (connected or failed -> disconnected) under an approved DNS change. */
    public function disconnect(SiloContext $context, string $connectionId, Id $changeId): array
    {
        $c = $this->store->connection($connectionId);
        if ($c === null || $c['silo_id'] !== $context->siloId->value) {
            throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown connection.');
        }
        $this->authorization->authorize(new PolicyRequest($context, 'DISCONNECT', 'domain_connection', $connectionId), sensitive: true);
        if (!\in_array($c['status'], ['connected', 'failed'], true)) {
            throw new SiloKitException(ErrorCode::InvalidTransition, "A {$c['status']} connection is not disconnected.");
        }
        if ($changeId->type !== IdType::Change || !$this->changes->approved($context, $changeId, 'dns', self::disconnectDigest($connectionId))) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'The DNS change is not approved for this disconnection.');
        }
        $this->store->updateConnection($connectionId, $c['status'], ['status' => 'disconnected', 'change_id' => $changeId->value]);
        $this->audit->record($context, 'DISCONNECT', 'domain_connection', $connectionId, AuditResult::Success, null, ['status' => $c['status']], ['status' => 'disconnected']);

        return $this->connection($connectionId);
    }

    public function servingDeployment(SiloContext $context, Id $deploymentId): array
    {
        return array_map(fn (array $c): array => $this->connection($c['connection_id']), $this->store->serving($context->siloId->value, $deploymentId->value));
    }

    /** @return array<string, mixed> contracts domain/connection */
    public function connection(string $connectionId): array
    {
        $c = $this->store->connection($connectionId) ?? throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown connection.');

        return ['connection_id' => $c['connection_id'], 'domain_id' => $c['domain_id'], 'silo_id' => $c['silo_id'], 'hostname' => $c['hostname'],
            'environment' => $c['environment'], 'deployment_id' => $c['deployment_id'], 'previous_deployment_id' => $c['previous_deployment_id'],
            'change_id' => $c['change_id'], 'status' => $c['status'], 'tls_status' => $c['tls_status'],
            'updated_at' => (new \DateTimeImmutable($c['updated_at']))->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z')];
    }

    /**
     * pointing -> DNS record -> TLS -> the hostname serves the deployment -> connected. Any step that
     * fails leaves the connection failed, with the reason, and nothing half-claimed.
     *
     * @param array<string, string> $set fields changed as the connection moves to pointing
     */
    private function point(SiloContext $context, string $connectionId, string $from, Id $deploymentId, array $set): void
    {
        $this->store->updateConnection($connectionId, $from, ['status' => 'pointing', 'tls_status' => 'pending'] + $set);
        $c = $this->store->connection($connectionId);
        try {
            $route = $this->hosting->route($deploymentId);
            $this->dns->apply($c['hostname'], [['type' => $route['type'], 'name' => $c['hostname'], 'value' => $route['value'], 'ttl' => 300]]);
            $tls = $this->certificates->issue($c['hostname']);
            if ($tls !== 'issued') {
                throw new \RuntimeException("TLS certificate {$tls}.");
            }
            if (!$this->hosting->serves($c['hostname'], $deploymentId)) {
                throw new \RuntimeException('The hostname does not serve the deployment yet.');
            }
        } catch (\Throwable $e) {
            $this->store->updateConnection($connectionId, 'pointing', ['status' => 'failed', 'tls_status' => isset($tls) && $tls === 'failed' ? 'failed' : 'pending',
                'failure_reason' => $e->getMessage()]);
            $this->audit->record($context, 'POINT', 'domain_connection', $connectionId, AuditResult::Failed, $e->getMessage());

            return;
        }
        $this->store->updateConnection($connectionId, 'pointing', ['status' => 'connected', 'tls_status' => 'issued', 'failure_reason' => null]);
        $this->audit->record($context, 'POINT', 'domain_connection', $connectionId, AuditResult::Success, null, null,
            ['deployment_id' => $deploymentId->value, 'status' => 'connected']);
    }

    /** @return array<string, mixed> the deployment, which must have succeeded in this Silo (guard deployment_succeeded) */
    private function succeeded(SiloContext $context, Id $deploymentId): array
    {
        $deployment = $this->deployments->deployment($context, $deploymentId);
        if ($deployment === null || $deployment['silo_id'] !== $context->siloId->value) {
            throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown deployment.');
        }
        if ($deployment['status'] !== 'succeeded') {
            throw new SiloKitException(ErrorCode::InvalidTransition, "The deployment is {$deployment['status']}; only a succeeded deployment serves a domain.");
        }

        return $deployment;
    }

    private function ids(Id $first, IdType $firstType, Id $deploymentId, Id $changeId): void
    {
        if ($first->type !== $firstType || $deploymentId->type !== IdType::Deployment || $changeId->type !== IdType::Change) {
            throw new SiloKitException(ErrorCode::ValidationFailed, 'Wrong identifier types.');
        }
    }
}
