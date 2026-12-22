# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Versioning Policy

**SDK versions** follow SemVer:
- **MAJOR** bump: breaking change to any public TypeScript API, removal of an exported symbol, or incompatible change to the CLI command interface.
- **MINOR** bump: new backward-compatible feature, new exported symbol, or new CLI command.
- **PATCH** bump: backward-compatible bug fix, documentation correction, or dependency update with no API change.

**Contract ABI versions** are independent of SDK versions. A contract upgrade that changes function signatures or storage layout increments the contract's own version and **requires a MAJOR SDK bump** if it breaks an existing SDK method.

### SDK ↔ Contract Compatibility Matrix

| SDK version | Contract ABI version | Notes |
|---|---|---|
| 0.1.x | 0.1 | Initial release — DID registry, credential issuer, reputation, ZK attestation, compliance filter |

## [Unreleased]

### Added
- CLI binary now reads its version from `package.json` (single source of truth).
- `engines.node` field set to `>=18.0.0` in `package.json`.
- `LICENSE` file (Apache-2.0) added to repository and npm package.
- CLI build step (`build:cli`) compiles `cli/index.ts` to `dist/cli/index.js`.
- `bin` entry updated to `./dist/cli/index.js` (compiled output).
- Consolidated CI workflow with a single coverage threshold source of truth.
- Action pins enforcement workflow (`lint-actions.yml`).
- Release workflow (`release.yml`) that validates git tag matches `package.json` version.
- `CHANGELOG.md` and versioning policy documentation.

### Fixed
- Version mismatch: CLI banner advertised `v1.0.0` while `package.json` declared `0.1.0`.
- `npm pack` would include a `LICENSE` reference but the file was absent.
- `bin` pointed at `./cli/index.js` which no build step produced.

## [0.1.0] - 2024-01-01

### Added
- Initial SDK release with DID registry, credential issuer, reputation scoring, ZK attestation, and compliance filter contracts.
- TypeScript SDK (`@stellar-identity/sdk`) with CJS and ESM builds.
- Interactive CLI (`stellar-identity`) for contract deployment and management.
- Rust/Soroban smart contracts for Stellar network.
- Zero-knowledge proof circuits using circom.
- W3C DID and Verifiable Credentials support.
- Testnet deployment support with Soroban CLI integration.
- Comprehensive CI pipeline with Rust and TypeScript coverage gates.

[Unreleased]: https://github.com/Kevin737866/stellar-identity-credentials-sdk/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Kevin737866/stellar-identity-credentials-sdk/releases/tag/v0.1.0
