# CI Architecture, Branch Protection, and Triage Order

This document defines the required merge-gate checks for the default branch (`master`), separates slow/environment-dependent workflows from merge gates, and specifies the triage order for diagnosing CI failures.

## 1. Merge-Gating vs. Non-Gating Workflows

Only fast, deterministic checks in `.github/workflows/ci.yml` gate pull request merges. Slow, coverage-heavy, or environment-dependent workflows run separately and must **not** be added as required status checks until they are reliably green.

### Required Merge-Gate Checks (`.github/workflows/ci.yml`)

| Check Name | Job ID | Stage | What It Verifies |
| --- | --- | --- | --- |
| `Lockfile Consistency` | `lockfile-consistency` | Stage 1 | Zero-byte file hygiene, `npm ci --ignore-scripts`, `cargo metadata --locked` |
| `TypeScript Lint` | `ts-lint` | Stage 2 | ESLint across `sdk/src/**/*.ts` |
| `TypeScript Typecheck` | `ts-typecheck` | Stage 3 | `tsc --noEmit` across the TypeScript SDK |
| `Rust Build (WASM)` | `rust-build` | Stage 3 | `cargo build --target wasm32-unknown-unknown --release` |
| `TypeScript Unit Tests` | `ts-unit-tests` | Stage 4 | `npm test -- --ci --coverage` (Jest unit tests + coverage threshold gate from `jest.config.js`) |
| `Rust Unit Tests` | `rust-test` | Stage 4 | `cargo test` |
| `Required CI Gate` | `merge-gate` | Aggregate | Fails if any of the required checks above did not succeed |

### Non-Gating Workflows (Informational / Scheduled / Manual)

| Workflow File | Triggers | Category | Why Non-Gating |
| --- | --- | --- | --- |
| `.github/workflows/testnet-e2e.yml` | `schedule` (daily 02:00 UTC), `workflow_dispatch` | Slow / Env-dependent | Depends on live Stellar Testnet RPC and `TESTNET_SECRET_KEY` |
| `.github/workflows/deploy-testnet.yml` | `workflow_dispatch` | Env-dependent Deploy | Requires `TESTNET_SECRET_KEY` and external RPC |
| `.github/workflows/deploy-futurenet.yml` | `workflow_dispatch` | Env-dependent Deploy | Requires `FUTURENET_SECRET_KEY` and external RPC |
| `.github/workflows/deploy-mainnet.yml` | `workflow_dispatch` | Env-dependent Deploy | Manual production deployment with `DEPLOY` confirmation |
| `.github/workflows/quality.yml` | `push`, `pull_request`, `workflow_dispatch` | Coverage / Quality | Slow coverage & complexity reports; informational |
| `.github/workflows/rust-contracts-ci.yml` | `push`, `pull_request` | Extended Rust CI | Full matrix + tarpaulin coverage |
| `.github/workflows/typescript-ci.yml` | `push`, `pull_request` | Extended TS CI | Full SDK + UI build, coverage thresholds, a11y, dry-run publish |
| `.github/workflows/security.yml` | `push`, `pull_request`, `schedule`, `workflow_dispatch` | Security | External advisory DBs (`cargo-audit`, `npm audit`, CodeQL) |
| `.github/workflows/benchmark.yml` | `push`, `pull_request`, `workflow_dispatch` | Benchmarks | Performance/gas tracking |
| `.github/workflows/gas-benchmarks.yml` | `push`, `pull_request` | Benchmarks | Gas benchmark archiving |
| `.github/workflows/api-docs.yml` | `push`, `pull_request`, `workflow_dispatch` | Docs / Pages | TypeDoc build and GitHub Pages deploy |
| `.github/workflows/storybook-pages.yml` | `push`, `pull_request`, `workflow_dispatch` | UI / Pages | Storybook build and GitHub Pages deploy |
| `.github/workflows/deploy-playground.yml` | `push`, `workflow_dispatch` | UI / Pages | API playground deployment |
| `.github/workflows/npm-publish.yml` | Release / tag | Release | Package publication |

## 2. Branch Protection Configuration

Branch protection for `master` is codified in [`.github/branch-protection.json`](../.github/branch-protection.json):

- **Required status checks**: `strict: true` (branch must be up to date with `master`) with all 7 required checks listed above.
- **Required pull request reviews**: at least **1 approving review**, stale reviews dismissed on new pushes.
- **Merge enforcement**: `enforce_admins: true`, merges blocked while any required check is failing, force pushes and branch deletion disabled, conversation resolution required.

### Applying Branch Protection

A repository administrator can apply or re-sync branch protection at any time using:

```bash
./scripts/apply-branch-protection.sh Kevin737866/stellar-identity-credentials-sdk master
```

### Verifying Branch Protection

1. Open a test PR that introduces a deliberate TypeScript type error (e.g., assigning a number to a string in `sdk/src/`) and confirm `TypeScript Typecheck` and `Required CI Gate` fail and GitHub blocks the merge button.
2. Revert the deliberate error (or open a clean PR) and confirm all required checks pass and the merge button unlocks once at least one review approves the PR.

## 3. CI Triage Order

When a CI run fails, diagnose and fix failures strictly in dependency order from Stage 1 to Stage 6. Never debug a downstream stage (e.g., coverage or E2E) while an upstream stage is red.

### Stage 1: Toolchain & Dependency / Lockfile Consistency
- **Checks**: `Lockfile Consistency`
- **Common causes**: `package.json` updated without regenerating `package-lock.json`; `Cargo.toml` updated without updating `Cargo.lock`; zero-byte tracked files under `docs/` or `src/`; Node/Rust version drift.
- **Local reproduction**:
  ```bash
  node scripts/check-empty-files.js
  npm ci --ignore-scripts
  cargo metadata --locked --format-version 1 > /dev/null
  ```

### Stage 2: Formatting & Static Analysis / Lint
- **Checks**: `TypeScript Lint`, `Rust Format Check`, `Rust Clippy`
- **Common causes**: ESLint rule violations, unformatted Rust code, Clippy warnings under `-D warnings`.
- **Local reproduction**:
  ```bash
  npm run lint
  cargo fmt --check
  cargo clippy --target wasm32-unknown-unknown -- -D warnings
  ```

### Stage 3: Compilation & Type Checking
- **Checks**: `Rust Build (WASM)`, `TypeScript Typecheck`
- **Common causes**: Soroban crate compile errors, missing TypeScript module declarations, incompatible type signatures.
- **Local reproduction**:
  ```bash
  cargo build --target wasm32-unknown-unknown --release
  npm run type-check
  ```

### Stage 4: Unit Tests
- **Checks**: `Rust Unit Tests`, `TypeScript Unit Tests`
- **Common causes**: Logic regressions, broken mocks, assertion mismatches.
- **Local reproduction**:
  ```bash
  cargo test
  npm test -- --ci
  ```

### Stage 5: Coverage & Quality Gates (Non-Gating)
- **Workflows**: `Code Quality Gates`, `Rust Contracts CI` (coverage), `TypeScript CI` (coverage)
- **Common causes**: Coverage drop below threshold, coverage reporter configuration mismatch, complexity/length limits.
- **Triage rule**: Only investigate after Stages 1–4 are green.

### Stage 6: Slow & Environment-Dependent Workflows (Non-Gating)
- **Workflows**: `Testnet E2E Integration Tests`, `Deploy to Stellar Testnet/Futurenet/Mainnet`, `Security Scanning`, `Benchmarks`
- **Common causes**: Stellar Testnet/Futurenet RPC downtime, unfunded/missing secrets (`TESTNET_SECRET_KEY`, `FUTURENET_SECRET_KEY`), external advisory database updates.
- **Triage rule**: Confirm Stages 1–4 are green first, then check secret configuration and Stellar network status before modifying application code.
