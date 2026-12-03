<?php

declare(strict_types=1);

namespace SiloKit\Domain\Postgres;

use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;

/** Domains and connections in the Hub database (module-domain hub migration 0001). Rows, not contract documents. */
final class PgDomainStore
{
    public function __construct(public readonly \PDO $hub)
    {
    }

    /** @param array<string, mixed> $row */
    public function insertDomain(array $row): void
    {
        try {
            $this->hub->prepare('INSERT INTO silokit_domains (domain_id, silo_id, hostname, registrar_adapter, verification_method, verification_name, verification_value)
                VALUES (:domain_id, :silo_id, :hostname, :registrar_adapter, :verification_method, :verification_name, :verification_value)')->execute($row);
        } catch (\PDOException $e) {
            if ($e->getCode() === '23505') {
                throw new SiloKitException(ErrorCode::ValidationFailed, 'That hostname is already in use.');
            }
            throw $e;
        }
    }

    /** @return array<string, mixed>|null */
    public function domain(string $domainId, bool $lock = false): ?array
    {
        $q = $this->hub->prepare('SELECT * FROM silokit_domains WHERE domain_id = :id' . ($lock ? ' FOR UPDATE' : ''));
        $q->execute(['id' => $domainId]);
        $row = $q->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $row;
    }

    /** @param array<string, mixed> $set */
    public function updateDomain(string $domainId, string $expectedStatus, array $set): void
    {
        $this->update('silokit_domains', 'domain_id', $domainId, $expectedStatus, $set);
    }

    /** @return list<array<string, mixed>> */
    public function domainsOf(string $siloId): array
    {
        $q = $this->hub->prepare('SELECT * FROM silokit_domains WHERE silo_id = :s ORDER BY created_at, domain_id');
        $q->execute(['s' => $siloId]);

        return $q->fetchAll(\PDO::FETCH_ASSOC);
    }

    /** @param array<string, mixed> $row */
    public function insertConnection(array $row): void
    {
        try {
            $this->hub->prepare('INSERT INTO silokit_domain_connections (connection_id, domain_id, silo_id, hostname, environment, deployment_id, change_id)
                VALUES (:connection_id, :domain_id, :silo_id, :hostname, :environment, :deployment_id, :change_id)')->execute($row);
        } catch (\PDOException $e) {
            if ($e->getCode() === '23505') {
                throw new SiloKitException(ErrorCode::InvalidTransition, 'That hostname already has a connection in this environment; repoint it instead.');
            }
            throw $e;
        }
    }

    /** @return array<string, mixed>|null */
    public function connection(string $connectionId, bool $lock = false): ?array
    {
        $q = $this->hub->prepare('SELECT * FROM silokit_domain_connections WHERE connection_id = :id' . ($lock ? ' FOR UPDATE' : ''));
        $q->execute(['id' => $connectionId]);
        $row = $q->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $row;
    }

    /** @return array<string, mixed>|null the live (not disconnected) connection for a hostname and environment */
    public function live(string $hostname, string $environment): ?array
    {
        $q = $this->hub->prepare("SELECT * FROM silokit_domain_connections WHERE hostname = :h AND environment = :e AND status <> 'disconnected'");
        $q->execute(['h' => $hostname, 'e' => $environment]);
        $row = $q->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $row;
    }

    /** @return list<array<string, mixed>> live connections serving a deployment, locked */
    public function serving(string $siloId, string $deploymentId, bool $lock = false): array
    {
        $q = $this->hub->prepare("SELECT * FROM silokit_domain_connections WHERE silo_id = :s AND deployment_id = :d AND status <> 'disconnected'
            ORDER BY hostname, environment" . ($lock ? ' FOR UPDATE' : ''));
        $q->execute(['s' => $siloId, 'd' => $deploymentId]);

        return $q->fetchAll(\PDO::FETCH_ASSOC);
    }

    /** @param array<string, mixed> $set */
    public function updateConnection(string $connectionId, string $expectedStatus, array $set): void
    {
        $this->update('silokit_domain_connections', 'connection_id', $connectionId, $expectedStatus, $set);
    }

    /** @param array<string, mixed> $set */
    private function update(string $table, string $key, string $id, string $expectedStatus, array $set): void
    {
        $assign = implode(', ', array_map(static fn (string $c): string => "{$c} = :set_{$c}", array_keys($set)));
        $params = ['id' => $id, 'expected' => $expectedStatus];
        foreach ($set as $c => $v) {
            $params["set_{$c}"] = $v;
        }
        $u = $this->hub->prepare("UPDATE {$table} SET {$assign} WHERE {$key} = :id AND status = :expected");
        $u->execute($params);
        if ($u->rowCount() !== 1) {
            throw new SiloKitException(ErrorCode::ConcurrencyConflict, 'The record changed concurrently; reload and retry.');
        }
    }
}
