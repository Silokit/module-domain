# Changelog

## Unreleased (0.1.0-dev)

- Domains: add, verify by DNS TXT, retry, activate under an approved DNS change, release. Hub
  migration 0001 with lifecycle triggers matching the contracts.
- `DomainConnector` implements `Domain\DomainConnections` (connect, repoint for releases and
  rollbacks, disconnect; failed steps retried).
- `DnsReadinessCheck` (`domain.dns_ok`).
- DNS, certificate and hosting adapter ports with test adapters.
- Contracts pinned at `0400f7e`.
