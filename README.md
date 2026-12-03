# silokit/module-domain

SiloKit's domain module (build step 5, Gate 3; spec v12.1.1 §18). Bring-your-own domains, DNS changes
under approval, TLS, and connecting domains to deployments. Depends at build time only on
[`silokit/module-core-contracts`](https://github.com/Silokit/module-core-contracts).

**Status:** 0.1.0-dev. Conforms to contracts **0.2.0** (`contracts.lock.json`). Not released. No real money:
buying domains through a registrar is not built.

## Built so far

**Domains** (`Domains`; contracts `domain/*`, `domain` state machine):
- A Silo adds a hostname and proves it controls it with a public DNS TXT record
  (`_silokit-challenge.<hostname>`).
- Verifying finds the record (`verified`) or doesn't (`failed`, then `retry`). A lookup that can't
  complete changes nothing.
- **Activation applies DNS records only under an approved DNS change** (`Change\ApprovedChanges`).
  The approval is bound to exactly those records (rule `change.digest`), and records must stay
  inside the domain.
- A hostname belongs to one Silo at a time, across all Silos. A Silo never sees or acts on another
  Silo's domains. A released hostname can be claimed again.

**Domain connections** (`DomainConnector`; implements `Domain\DomainConnections`, the D29 touchpoint
with `module-deploy`):
- **connect** needs an active domain, a succeeded deployment in the same Silo (`Deployment\Deployments`)
  and an approved DNS change. It then points DNS at the deployment, issues TLS, and checks the
  hostname serves the deployment.
- Any step that fails leaves the connection `failed` with its reason. Connecting again retries it.
- **repoint** moves every connected hostname from one deployment to another, for a new release or a
  rollback, keeping `previous_deployment_id`. It never disconnects.
- **disconnect** needs its own approval.

**Readiness** (`DnsReadinessCheck`, `domain.dns_ok`, the v12 item "Domain OK?"): blocking in staging
and production. The Silo needs an active domain whose ownership record still resolves. If DNS can't
be checked the result is `unknown`, which blocks.

**In the database** (Hub migration 0001; triggers checked against the contracts lifecycles in
`LifecycleConformanceTest`):
- only contract transitions, and records are never deleted;
- a domain keeps its Silo and hostname;
- one live connection per hostname and environment;
- `connected` needs an issued certificate;
- a connection's deployment changes only by a repoint that records the previous one.

**Adapters** (`Adapter\`): DNS, certificates and hosting behind ports, so provider SDKs never reach
domain code. `TestDns`, `TestCertificates` and `TestHosting` are for tests and development.

Policy: `CREATE`, `VERIFY`, `ACTIVATE`, `RELEASE` on `domain`; `CONNECT`, `REPOINT`, `DISCONNECT` on
`domain_connection`. Everything is audited.

## Not built yet

- **Real adapters:** Cloudflare DNS, ACME certificates, hosting probes.
- **Registrar purchase and transfer:** spends money, so it's blocked.
- **`Deployments` comes from `module-deploy`,** which doesn't exist yet. Until it does, connecting
  domains runs only with a test stand-in. `ApprovedChanges` is Core's `Change\SensitiveChanges` (a
  booted module gets it as `Services::approvedChanges()`).
- **A module provider** so applications get domains through the facade. It waits on `Deployments`.
- **Events:** `DomainConnected` has no outbox in the Hub yet.
- **HTTP endpoints:** in the contracts OpenAPI, not wired yet.

## Develop

```bash
COMPOSER=composer.local.json composer install
git clone https://github.com/Silokit/contracts .contracts && git -C .contracts checkout "$(jq -r .commit contracts.lock.json)"
vendor/bin/phpunit --testsuite unit && vendor/bin/phpunit --testsuite conformance
scripts/test-postgres.sh   # everything, against PostgreSQL 16 in Docker
```
