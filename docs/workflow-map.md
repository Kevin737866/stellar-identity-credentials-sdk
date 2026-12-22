# CI/CD Workflow Map

This document is the single source of truth for the GitHub Actions pipelines in this repository.

## Coverage & Quality Thresholds

These values are defined in `jest.config.js` (TypeScript) and `rust-contracts-ci.yml` (Rust).
No other workflow should redefine them.

| Target | Metric | Threshold |
|---|---|---|
| TypeScript SDK | Line / branch / function / statement coverage | **90 %** (jest.config.js) |
| UI | Line / branch / function / statement coverage | **80 %** (typescript-ci.yml) |
| Rust contracts | Line coverage (tarpaulin) | **80 %** (rust-contracts-ci.yml) |

> `quality.yml` previously declared an SDK threshold of 80 %. It has been aligned to 90 % to match `jest.config.js`.

## Workflow Inventory

| File | Trigger | Purpose | Gates merge? |
|---|---|---|---|
| `rust-contracts-ci.yml` | push/PR to main/master/feature/* | Build, test, lint, coverage for Rust contracts | **Yes** |
| `typescript-ci.yml` | push/PR to main/master | Build, test, lint, type-check, coverage for SDK + UI | **Yes** |
| `release.yml` | push of `v*.*.*` tag | Validate tag, build, smoke-test, publish to npm, create GitHub Release | **Yes (release gate)** |
| `security.yml` | push/PR + weekly schedule | cargo-audit, npm-audit, CodeQL, Clippy security lints | **Yes (critical vulns)** |
| `benchmark.yml` | push/PR + manual | Gas benchmarks with regression detection (>20 % blocks) | **Yes (regressions)** |
| `testnet-e2e.yml` | push to main/master + daily schedule | E2E tests against Stellar testnet | No (network-dependent) |
| `gas-benchmarks.yml` | push/PR | Secondary gas benchmark (pre-dates benchmark.yml) | No (informational) |
| `deploy-testnet.yml` | push to main/master (src/** changes) + manual | Deploy WASM contracts to Stellar testnet | No |
| `deploy-futurenet.yml` | push to main/master (src/** changes) + manual | Deploy WASM contracts to Stellar futurenet | No |
| `deploy-mainnet.yml` | manual only (requires typed confirmation) | Deploy WASM contracts to Stellar mainnet | No (manual gate) |
| `storybook-pages.yml` | push/PR (ui/** changes) + manual | Build and deploy Storybook to GitHub Pages | No |
| `deploy-playground.yml` | push to main/master (ui/sdk changes) + manual | Build and deploy API playground to GitHub Pages | No |
| `lint-actions.yml` | push/PR when workflows change | Assert all action references are SHA-pinned | **Yes** |
| `quality.yml` | push/PR + manual | SDK/UI coverage gates + complexity checks (uses thresholds above) | Yes (coverage) |
| `ci.yml` | push/PR | Rust fmt, clippy, build, test, coverage (overlaps rust-contracts-ci.yml) | Yes |
| `npm-publish.yml` | manual only (deprecated) | Legacy publish workflow — use release.yml instead | No |

## Failure Policy

- A workflow that **gates merge** must pass on every PR before merging. Configure these as required status checks in the repository branch protection rules.
- Security scans gate on **critical** vulnerabilities only. High and medium vulnerabilities produce warnings; they should be triaged within one sprint.
- Testnet E2E failures do not block merge because they depend on external network availability, but persistent failures must be investigated within 24 hours.
- Gas benchmark regressions greater than 20 % block merge. Regressions between 10 % and 20 % produce warnings and require a code-review comment acknowledging them.

## Overlapping Checks (known, tracked)

`ci.yml` and `rust-contracts-ci.yml` both build and test the Rust contracts. `ci.yml` predates `rust-contracts-ci.yml`. Consolidation into a single Rust pipeline is tracked in issue #460; the duplicate is kept until required-checks are reconfigured.

`gas-benchmarks.yml` and `benchmark.yml` both run gas benchmarks. `benchmark.yml` has regression detection; `gas-benchmarks.yml` is a simpler predecessor. Tracked for removal in issue #460.
