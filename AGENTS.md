# Instructions for agents

- Contracts first: `Silokit/contracts` at `contracts.lock.json`, then `silokit/module-core-contracts`.
  This module depends on Core only as a dev dependency (tests).
- DNS changes are sensitive (v12.1.1 §11.3): every DNS write goes through an approved change bound to
  exactly what is written. Never add a path that writes DNS without `ApprovedChanges`.
- Never read another module's tables: deployments come from `Deployments`, approvals from
  `ApprovedChanges`. Both fail closed.
- Keep the Hub triggers equal to the contracts lifecycles (`LifecycleConformanceTest`).
- Every PostgreSQL change needs an integration test; `scripts/test-postgres.sh` must pass.
- No registrar purchases: real money is blocked.
