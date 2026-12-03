<?php

declare(strict_types=1);

namespace SiloKit\Domain;

use SiloKit\Contracts\Audit\AuditResult;
use SiloKit\Contracts\Audit\AuditWriter;
use SiloKit\Contracts\Change\ApprovedChanges;
use SiloKit\Contracts\Context\SiloContext;
use SiloKit\Contracts\Error\ContractViolation;
use SiloKit\Contracts\Error\ErrorCode;
use SiloKit\Contracts\Error\SiloKitException;
use SiloKit\Contracts\Identifier\Id;
use SiloKit\Contracts\Identifier\IdType;
use SiloKit\Contracts\Json\CanonicalJson;
use SiloKit\Contracts\Policy\Authorization;
use SiloKit\Contracts\Policy\PolicyRequest;
use SiloKit\Domain\Adapter\DnsAdapter;
use SiloKit\Domain\Postgres\PgDomainStore;

/**
 * Bring-your-own domains (contracts domain/*, domain state machine). A Silo adds a hostname, proves it
 * controls it with a public DNS TXT record, and activates it under an approved DNS change (a sensitive
 * change: v12.1.1 §11.3). A hostname belongs to one Silo at a time. Every step is authorized under
 * Policy (resource `domain`) and audited; a Silo never sees or acts on another Silo's domains.
 *
 * Buying domains through a registrar is not built: it spends money, and real money is blocked.
 */
final class Domains
{
    public const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'TXT', 'MX'];

    public function __construct(
        private readonly PgDomainStore $store,
        private readonly DnsAdapter $dns,
        private readonly ApprovedChanges $changes,
        private readonly Authorization $authorization,
        private readonly AuditWriter $audit,
    ) {
    }

    /** @param array{hostname: string} $request contracts domain/create-domain-request @return array<string, mixed> contracts domain/domain */
    public function add(SiloContext $context, array $request): array
    {
        if (array_keys($request) !== ['hostname'] || !\is_string($request['hostname'])) {
            throw ContractViolation::validation('A domain request is {hostname}.');
        }
        $hostname = Hostname::normalize($request['hostname']);
        $this->authorization->authorize(new PolicyRequest($context, 'CREATE', 'domain', null, ['hostname' => $hostname]), sensitive: true);
        $id = Id::generate(IdType::Domain)->value;
        $this->store->insertDomain(['domain_id' => $id, 'silo_id' => $context->siloId->value, 'hostname' => $hostname, 'registrar_adapter' => null,
            'verification_method' => 'dns_txt', 'verification_name' => "_silokit-challenge.{$hostname}", 'verification_value' => 'silokit-verify=' . bin2hex(random_bytes(16))]);
        $domain = $this->domain($context, Id::of(IdType::Domain, $id));
        $this->audit->record($context, 'CREATE', 'domain', $id, AuditResult::Success, null, null, ['hostname' => $hostname]);

        return $domain;
    }

    /** Checks the TXT record. Found: verified. Not found: failed (retry() starts again). A lookup that can't complete changes nothing. */
    public function verify(SiloContext $context, Id $domainId): array
    {
        $d = $this->own($context, $domainId);
        $this->authorization->authorize(new PolicyRequest($context, 'VERIFY', 'domain', $d['domain_id']));
        if ($d['status'] !== 'pending_verification') {
            throw new SiloKitException(ErrorCode::InvalidTransition, "The domain is {$d['status']}.");
        }
        try {
            $found = \in_array($d['verification_value'], $this->dns->txtRecords($d['verification_name']), true);
        } catch (\Throwable $e) {
            throw new SiloKitException(ErrorCode::ProviderOutcomeUnknown, 'DNS could not be checked; nothing changed. Try again.');
        }
        $to = $found ? 'verified' : 'failed';
        $this->store->updateDomain($d['domain_id'], 'pending_verification', ['status' => $to,
            'failure_reason' => $found ? null : "No TXT record {$d['verification_value']} at {$d['verification_name']}."]);
        $this->audit->record($context, 'VERIFY', 'domain', $d['domain_id'], $found ? AuditResult::Success : AuditResult::Failed, $found ? null : 'verification record not found');

        return $this->domain($context, $domainId);
    }

    public function retry(SiloContext $context, Id $domainId): array
    {
        $d = $this->own($context, $domainId);
        $this->authorization->authorize(new PolicyRequest($context, 'VERIFY', 'domain', $d['domain_id']));
        $this->store->updateDomain($d['domain_id'], 'failed', ['status' => 'pending_verification', 'failure_reason' => null]);
        $this->audit->record($context, 'RETRY', 'domain', $d['domain_id'], AuditResult::Success);

        return $this->domain($context, $domainId);
    }

    /** The proposal a DNS change for these records must have been approved on (rule change.digest). @param list<array<string, mixed>> $records */
    public static function dnsDigest(string $domainId, array $records): string
    {
        return CanonicalJson::digest(['operation' => 'activate', 'domain_id' => $domainId, 'records' => $records]);
    }

    /**
     * Activates a verified domain by applying its DNS records under an approved change (contracts
     * domain/dns-change-request; guard approved_dns_change).
     *
     * @param array{domain_id: string, records: list<array{type: string, name: string, value: string, ttl: int}>, change_id: string} $request
     */
    public function activate(SiloContext $context, array $request): array
    {
        $keys = array_keys($request);
        sort($keys);
        if ($keys !== ['change_id', 'domain_id', 'records'] || !\is_array($request['records']) || $request['records'] === [] || !array_is_list($request['records'])) {
            throw ContractViolation::validation('A DNS change is {domain_id, records, change_id} with at least one record.');
        }
        $d = $this->own($context, Id::of(IdType::Domain, (string) $request['domain_id']));
        $changeId = Id::of(IdType::Change, (string) $request['change_id']);
        foreach ($request['records'] as $r) {
            $rk = \is_array($r) ? array_keys($r) : [];
            sort($rk);
            if ($rk !== ['name', 'ttl', 'type', 'value'] || !\in_array($r['type'], self::RECORD_TYPES, true) || !\is_int($r['ttl']) || $r['ttl'] < 60
                || !\is_string($r['value']) || $r['value'] === '' || !\is_string($r['name'])
                || ($r['name'] !== $d['hostname'] && !str_ends_with($r['name'], '.' . $d['hostname']))) {
                throw ContractViolation::validation("Each record is {type, name, value, ttl ≥ 60}, named within {$d['hostname']}.");
            }
        }
        $this->authorization->authorize(new PolicyRequest($context, 'ACTIVATE', 'domain', $d['domain_id'], ['change_id' => $changeId->value]), sensitive: true);
        if ($d['status'] !== 'verified') {
            throw new SiloKitException(ErrorCode::InvalidTransition, "Only a verified domain is activated; this one is {$d['status']}.");
        }
        if (!$this->changes->approved($context, $changeId, 'dns', self::dnsDigest($d['domain_id'], $request['records']))) {
            throw new SiloKitException(ErrorCode::PolicyDenied, 'The DNS change is not approved for exactly these records.');
        }
        $this->dns->apply($d['hostname'], $request['records']);
        $this->store->updateDomain($d['domain_id'], 'verified', ['status' => 'active', 'dns_change_id' => $changeId->value]);
        $this->audit->record($context, 'ACTIVATE', 'domain', $d['domain_id'], AuditResult::Success, null, ['status' => 'verified'],
            ['status' => 'active', 'change_id' => $changeId->value, 'records' => $request['records']]);

        return $this->domain($context, Id::of(IdType::Domain, $d['domain_id']));
    }

    /** Gives the hostname up. Refused while any connection is live (the database refuses too). */
    public function release(SiloContext $context, Id $domainId, string $reason): array
    {
        if (trim($reason) === '') {
            throw ContractViolation::validation('Releasing a domain records a reason.');
        }
        $d = $this->own($context, $domainId);
        $this->authorization->authorize(new PolicyRequest($context, 'RELEASE', 'domain', $d['domain_id']), sensitive: true);
        if (!\in_array($d['status'], ['verified', 'active', 'failed'], true)) {
            throw new SiloKitException(ErrorCode::InvalidTransition, "A {$d['status']} domain is not released.");
        }
        try {
            $this->store->updateDomain($d['domain_id'], $d['status'], ['status' => 'released']);
        } catch (\PDOException $e) {
            throw $e->getCode() === '23514' ? new SiloKitException(ErrorCode::InvalidTransition, 'Disconnect the domain first.') : $e;
        }
        $this->audit->record($context, 'RELEASE', 'domain', $d['domain_id'], AuditResult::Success, $reason);

        return $this->domain($context, $domainId);
    }

    /** @return array<string, mixed> contracts domain/domain */
    public function domain(SiloContext $context, Id $domainId): array
    {
        return self::toContract($this->own($context, $domainId));
    }

    /** @return list<array<string, mixed>> this Silo's domains */
    public function list(SiloContext $context): array
    {
        return array_map(self::toContract(...), $this->store->domainsOf($context->siloId->value));
    }

    /** @param array<string, mixed> $d @return array<string, mixed> */
    public static function toContract(array $d): array
    {
        return ['domain_id' => $d['domain_id'], 'silo_id' => $d['silo_id'], 'hostname' => $d['hostname'], 'registrar_adapter' => $d['registrar_adapter'],
            'status' => $d['status'], 'verification' => ['method' => $d['verification_method'], 'record_name' => $d['verification_name'], 'record_value' => $d['verification_value']],
            'tls_status' => $d['tls_status']];
    }

    /** @return array<string, mixed> the row, only if it belongs to the context's Silo (another Silo's domain is "not found") */
    private function own(SiloContext $context, Id $domainId): array
    {
        if ($domainId->type !== IdType::Domain) {
            throw ContractViolation::validation('A domain id is required.');
        }
        $d = $this->store->domain($domainId->value);
        if ($d === null || $d['silo_id'] !== $context->siloId->value) {
            throw new SiloKitException(ErrorCode::ResourceNotFound, 'Unknown domain.');
        }

        return $d;
    }
}
