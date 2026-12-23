# Stellar Identity and Verifiable Credentials SDK

[![TypeScript CI](https://github.com/Kevin737866/stellar-identity-credentials-sdk/actions/workflows/typescript-ci.yml/badge.svg)](https://github.com/Kevin737866/stellar-identity-credentials-sdk/actions/workflows/typescript-ci.yml)
[![CI](https://github.com/Kevin737866/stellar-identity-credentials-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/Kevin737866/stellar-identity-credentials-sdk/actions/workflows/ci.yml)
[![Rust Contracts CI](https://github.com/Kevin737866/stellar-identity-credentials-sdk/actions/workflows/rust-contracts-ci.yml/badge.svg)](https://github.com/Kevin737866/stellar-identity-credentials-sdk/actions/workflows/rust-contracts-ci.yml)

A comprehensive SDK for building decentralized identity and verifiable credentials solutions on the Stellar network using Soroban smart contracts.

## 🌟 Features

### Core Identity Management
- **DID Registry**: W3C-compliant decentralized identifier management using `did:stellar` method
- **Verifiable Credentials**: On-chain issuance, verification and revocation, with conversion to and validation against the W3C VC Data Model 2.0 / 1.1 (see [conformance](docs/vc-data-model-conformance.md) for exactly what is covered)
- **Reputation System**: On-chain reputation scoring based on transaction history and credential validity
- **Zero-Knowledge Proofs**: Privacy-preserving attestations and selective disclosure
- **Compliance Integration**: Built-in sanctions screening and risk assessment

### Developer Tools
- **Interactive CLI**: Full-featured terminal tool for deploying and managing all contracts without writing code
- **TypeScript SDK**: Full-featured client library for web and Node.js environments
- **React Components**: Pre-built UI components for identity management
- **Smart Contracts**: Production-ready Soroban contracts
- **Examples**: Comprehensive use cases and implementation guides

## 🖥️ CLI Tool

The interactive CLI lets you deploy, manage, and interact with all contracts without writing any code.

### Install

```bash
npm install
```

### Launch

```bash
# Interactive guided menu (recommended)
npm run cli

# Automated feature walkthrough
npm run cli:demo

# Show all commands and options
npm run cli:help
```

> All three commands are thin wrappers around the CLI entry point
> (`ts-node` is already a dev dependency, so no extra install step is needed).

### Opening screen

```
  ╔══════════════════════════════════════════════════════════╗
  ║   ⭐  Stellar Identity Credentials SDK                  ║
  ║       Interactive CLI — v1.0.0                          ║
  ╠══════════════════════════════════════════════════════════╣
  ║  Deploy contracts  ·  Manage DIDs  ·  Issue credentials ║
  ║  Reputation scoring  ·  ZK proofs  ·  Compliance        ║
  ╚══════════════════════════════════════════════════════════╝
```

### Command categories

| Category | What it does |
|---|---|
| **Contract Deployment Wizard** | Guided deploy of all 5 contracts to testnet / futurenet / mainnet |
| **DID Management** | Create, resolve, update, deactivate `did:stellar` identifiers |
| **Credential Management** | Issue KYC / education / employment credentials; verify; revoke |
| **Reputation Management** | View scores, update tx/credential reputation, query trust graphs |
| **Zero-Knowledge Proofs** | Generate age, income, range, and selective-disclosure proofs |
| **Compliance & Screening** | Screen addresses, generate reports, FATF Travel Rule payloads |
| **Configuration** | Switch networks, set RPC URL, update contract addresses |
| **Keypair Manager** | Generate, import, and persist signing keypairs |

### Quick start flow

```
Opening menu → Quick Start
  [1] Generate keypair   → saved to ~/.stellar-identity-cli.json
  [2] Create DID         → did:stellar:<G…address>
  [3] Initialize reputation → base score 100 (Seedling tier)
```

### Contract deployment (guided wizard)

```
Contract Deployment Wizard → Deploy all contracts
  [1] Select network  (testnet / futurenet / mainnet)
  [2] Set RPC URL     (defaults auto-filled)
  [3] Choose keypair  (deployer)
  [4] Review plan     (5 contracts listed with fee estimates)
  [5] Confirm         → deploys + initializes all contracts
  [6] Export manifest → deployment-testnet-<ts>.json
```

See [`docs/cli-guide.md`](docs/cli-guide.md) for the full command reference.

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Frontend Layer                        │
├─────────────────────────────────────────────────────────────┤
│  React Components  │  TypeScript SDK  │  Examples      │
├─────────────────────────────────────────────────────────────┤
│                   Stellar Network                         │
├─────────────────────────────────────────────────────────────┤
│  DID Registry  │  Credentials  │  Reputation  │  ZK     │
│  Contract      │  Contract     │  Contract    │  Proof   │
│               │               │              │  Contract│
└─────────────────────────────────────────────────────────────┘
```

## 📋 Table of Contents

- [Installation](#installation)
- [Quick Start](#quick-start)
- [CLI Tool](#-cli-tool)
- [Architecture](#architecture)
- [Smart Contracts](#smart-contracts)
- [TypeScript SDK](#typescript-sdk)
- [React Components](#react-components)
- [Examples](#examples)
- [DID Method Specification](#did-method-specification)
- [API Reference](#api-reference)
- [Contributing](#contributing)
- [License](#license)

## 🚀 Installation

### Prerequisites

- Node.js 18+
- Rust **1.91.0** (for contract development) — pinned in `rust-toolchain.toml`
  and used by every CI workflow. `rustup` installs the pinned toolchain
  automatically when you run `cargo` from the repository root.
- Stellar CLI (soroban-cli)

The Rust dependency graph is locked by the committed `Cargo.lock`. In
particular `ethnum` is locked at `1.5.2`, which compiles cleanly on the pinned
1.91.0 toolchain; do not run `cargo update` without re-verifying
`cargo test --locked` on that toolchain.

### Install the SDK

```bash
# Using npm
npm install @stellar-identity/sdk

# Using yarn
yarn add @stellar-identity/sdk

# Using pnpm
pnpm add @stellar-identity/sdk
```

The SDK ships with **dual ESM + CommonJS** support and full TypeScript type declarations:

```typescript
// ESM (recommended)
import { StellarIdentitySDK, DEFAULT_CONFIGS } from '@stellar-identity/sdk';

// CommonJS
const { StellarIdentitySDK, DEFAULT_CONFIGS } = require('@stellar-identity/sdk');
```

### Install React Components

```bash
# Additional dependencies for React components
npm install @stellar-identity/ui react react-dom
```

### Clone the Repository

```bash
git clone https://github.com/Kevin737866/stellar-identity-credentials-sdk.git
cd stellar-identity-credentials-sdk
```

## ⚡ Quick Start

### Basic Identity Setup

```typescript
import { StellarIdentitySDK, DEFAULT_CONFIGS } from '@stellar-identity/sdk';
import { Keypair } from 'stellar-sdk';

// Initialize SDK
const sdk = new StellarIdentitySDK(DEFAULT_CONFIGS.testnet);

// Generate user keypair
const userKeypair = Keypair.random();

// Create DID
const did = await sdk.did.createDID(userKeypair, {
  verificationMethods: [{
    id: '#key-1',
    type: 'Ed25519VerificationKey2018',
    controller: userKeypair.publicKey(),
    publicKey: userKeypair.publicKey()
  }],
  services: [{
    id: '#hub',
    type: 'IdentityHub',
    endpoint: 'https://identity-hub.example.com'
  }]
});

console.log('DID created:', did);
```

### Issue a Credential

```typescript
// Issue KYC credential
const kycCredentialId = await sdk.credentials.issueKYCCredential(
  issuerKeypair,
  userKeypair.publicKey(),
  {
    firstName: 'John',
    lastName: 'Doe',
    dateOfBirth: '1990-01-15',
    nationality: 'US',
    documentType: 'Passport',
    documentNumber: '123456789'
  }
);

console.log('KYC Credential issued:', kycCredentialId);
```

### Verify a Credential

```typescript
// Verify credential
const verification = await sdk.credentials.verifyCredential(kycCredentialId);
console.log('Credential valid:', verification.valid);
```

### Zero-Knowledge Age Proof

```typescript
// Create age proof without revealing actual age
const ageProofId = await sdk.zkProofs.createAgeProof(
  'age_verification',
  ageCommitment,
  18, // Prove age >= 18
  proofBytes
);

// Verify age proof
const isAdult = await sdk.zkProofs.verifyAgeProof(ageProofId, 18);
console.log('User is adult:', isAdult);
```

## 🏗️ Smart Contracts

### Contract Structure

The SDK includes five core Soroban contracts:

1. **DID Registry** (`src/did_registry.rs`)
   - DID creation, resolution, and management
   - Verification method management
   - Service endpoint management

2. **Credential Issuer** (`src/credential_issuer.rs`)
   - Verifiable credential issuance
   - Credential verification and revocation
   - Status tracking

3. **Reputation Score** (`src/reputation_score.rs`)
   - Reputation calculation and storage
   - Transaction and credential-based scoring
   - Historical tracking

4. **ZK Attestation** (`src/zk_attestation.rs`)
   - Zero-knowledge proof verification
   - Circuit management
   - Selective disclosure

5. **Compliance Filter** (`src/compliance_filter.rs`)
   - Sanctions screening
   - Risk assessment
   - Compliance monitoring

### Building Contracts

```bash
# Build all contracts
cargo build --target wasm32-unknown-unknown --release

# Build specific contract
soroban contract build

# Deploy contract
soroban contract deploy \
  --wasm target/wasm32-unknown-unknown/release/did_registry.wasm \
  --source alice \
  --network testnet
```

### Contract Interactions

```rust
use soroban_sdk::{contractimpl, Address, Env};

#[contractimpl]
impl DIDRegistry {
    pub fn create_did(
        env: Env,
        controller: Address,
        verification_methods: Vec<VerificationMethod>,
        services: Vec<Service>,
    ) -> Result<(), DIDRegistryError> {
        // Implementation
    }
}
```

## 💻 TypeScript SDK

### Core Clients

The SDK provides specialized clients for each identity component:

```typescript
// DID Management
const didClient = new DIDClient(config);
await didClient.createDID(keypair, options);
await didClient.resolveDID(did);

// Credential Management
const credentialClient = new CredentialClient(config);
await credentialClient.issueCredential(issuer, options);
await credentialClient.verifyCredential(credentialId);

// Reputation Management
const reputationClient = new ReputationClient(config);
await reputationClient.getReputationScore(address);
await reputationClient.updateTransactionReputation(address, success, amount);

// Zero-Knowledge Proofs
const zkClient = new ZKProofsClient(config);
await zkClient.createAgeProof(circuitId, commitment, minAge, proof);
await zkClient.verifyProof(proofId);
```

### Configuration

> **Prerequisite:** the SDK talks to deployed Soroban contracts. You must deploy
> the contracts to your target network first (see
> [Building Contracts](#building-contracts) and the CLI deployment wizard) and
> pass the resulting contract ids. `DEFAULT_CONFIGS.mainnet` and
> `DEFAULT_CONFIGS.futurenet` are intentionally unconfigured and throw an
> actionable error if used without deployment; `DEFAULT_CONFIGS.testnet` is only
> usable once you have deployed the contracts to testnet.

```typescript
const config: StellarIdentityConfig = {
  network: 'testnet',
  contracts: {
    didRegistry: 'CONTRACT_ADDRESS_HERE',
    credentialIssuer: 'CONTRACT_ADDRESS_HERE',
    reputationScore: 'CONTRACT_ADDRESS_HERE',
    zkAttestation: 'CONTRACT_ADDRESS_HERE',
    complianceFilter: 'CONTRACT_ADDRESS_HERE'
  },
  rpcUrl: 'https://horizon-testnet.stellar.org',
  horizonUrl: 'https://horizon-testnet.stellar.org'
};
```

Contract ids must be valid Soroban contract identifiers (StrKey `C...`
format); arbitrary hex strings are rejected by configuration validation.

## 🎨 React Components

### Usage

```tsx
import { DIDManager, CredentialWallet, ReputationBadge } from '@stellar-identity/ui';
import { useStellarIdentity } from '@stellar-identity/ui/hooks';

function IdentityApp() {
  const { sdk, address, keypair, connect } = useStellarIdentity({
    config: DEFAULT_CONFIGS.testnet,
    autoConnect: true
  });

  if (!sdk) return <div>Loading...</div>;

  return (
    <div className="identity-dashboard">
      <DIDManager sdk={sdk} address={address} keypair={keypair} />
      <CredentialWallet sdk={sdk} address={address} keypair={keypair} />
      <ReputationBadge sdk={sdk} address={address} keypair={keypair} />
    </div>
  );
}
```

### Available Components

- **DIDManager**: Create and manage decentralized identifiers
- **CredentialWallet**: Store and display verifiable credentials
- **ProofRequest**: Request and generate zero-knowledge proofs
- **ReputationBadge**: Display trust scores and verification status
- **ComplianceCheck**: Real-time sanctions and risk screening

## 📚 Examples

### Running Examples

```bash
# Install dependencies
npm install

# Run KYC flow example
npm run example:kyc

# Run reputation builder example
npm run example:reputation

# Run privacy-preserving age check
npm run example:age-check

# Run business verification
npm run example:business
```

### Available Examples

1. **KYC Flow** (`examples/kyc-flow.ts`)
   - Complete KYC credential issuance and verification
   - DID creation and management
   - Reputation building
   - Zero-knowledge age verification

2. **Reputation Builder** (`examples/reputation-builder.ts`)
   - Build reputation through transaction history
   - Credential-based reputation enhancement
   - Reputation analysis and optimization

3. **Privacy-Preserving Age Check** (`examples/privacy-preserving-age-check.ts`)
   - Zero-knowledge age proofs
   - Selective disclosure
   - Privacy compliance

4. **Business Verification** (`examples/business-verification.ts`)
   - Corporate credential issuance
   - Multi-jurisdictional verification
   - Compliance monitoring

## 🆔 DID Method Specification

### DID Method: `did:stellar`

The `did:stellar` method uses Stellar account addresses as DID identifiers.

#### DID Format

```
did:stellar:<stellar_account_address>
```

Example:
```
did:stellar:GD5DJQDKEJXGYQTELBQJXG2QFQHZXJN5T2YGF4Y4A3K5Z2Q2B4F5
```

#### DID Document Structure

```json
{
  "@context": ["https://www.w3.org/ns/did/v1"],
  "id": "did:stellar:GD5DJQDKEJXGYQTELBQJXG2QFQHZXJN5T2YGF4Y4A3K5Z2Q2B4F5",
  "controller": "GD5DJQDKEJXGYQTELBQJXG2QFQHZXJN5T2YGF4Y4A3K5Z2Q2B4F5",
  "verificationMethod": [{
    "id": "#key-1",
    "type": "Ed25519VerificationKey2018",
    "controller": "did:stellar:GD5DJQDKEJXGYQTELBQJXG2QFQHZXJN5T2YGF4Y4A3K5Z2Q2B4F5",
    "publicKey": "GD5DJQDKEJXGYQTELBQJXG2QFQHZXJN5T2YGF4Y4A3K5Z2Q2B4F5"
  }],
  "authentication": ["#key-1"],
  "service": [{
    "id": "#hub",
    "type": "IdentityHub",
    "endpoint": "https://identity-hub.example.com"
  }],
  "created": 1640995200000,
  "updated": 1640995200000
}
```

#### Resolution

DIDs use the canonical format `did:stellar:<G-address>` with no network segment or extra path. The SDK resolves the DID against the configured Soroban `DIDRegistry` contract; the configured SDK network selects the registry. TOML and HTTP resolution are explicit optional enrichment/fallback modes and do not replace contract resolution by default.

The NestJS Universal Resolver driver is not part of the published SDK and is not supported. DIDComm messaging is also not implemented; applications must choose and operate their own messaging transport.

DID resolution defaults to the configured on-chain contract. TOML and HTTP
resolution can be selected explicitly or enabled as a documented fallback.

## 📖 API Reference

### DID Client

```typescript
class DIDClient {
  async createDID(keypair: Keypair, options: CreateDIDOptions): Promise<string>
  async resolveDID(did: string): Promise<DIDResolutionResult>
  async updateDID(keypair: Keypair, options: UpdateDIDOptions): Promise<void>
  async deactivateDID(keypair: Keypair): Promise<void>
  async addAuthentication(keypair: Keypair, method: string): Promise<void>
  async removeAuthentication(keypair: Keypair, method: string): Promise<void>
}
```

### Credential Client

```typescript
class CredentialClient {
  async issueCredential(issuer: Keypair, options: IssueCredentialOptions): Promise<string>
  async verifyCredential(credentialId: string): Promise<CredentialVerificationResult>
  async revokeCredential(issuer: Keypair, credentialId: string, reason?: string): Promise<void>
  async getCredential(credentialId: string): Promise<VerifiableCredential>
  async createPresentation(
    credentials: VerifiableCredential[],
    holderKeypair: Keypair,
    domain?: string,
    challenge?: string,
    policy?: MinimalDisclosurePolicy
  ): Promise<Record<string, unknown>>
  async verifyPresentation(presentation: Record<string, unknown>): Promise<boolean>
}
```

### Reputation Client

```typescript
class ReputationClient {
  async getReputationScore(address: string): Promise<number>
  async getReputationAnalysis(address: string): Promise<ReputationScoreResult>
  async updateTransactionReputation(address: string, success: boolean, amount: number): Promise<number>
  async updateCredentialReputation(address: string, valid: boolean, type: string): Promise<number>
  async getReputationTier(score: number): ReputationTier
}
```

### ZK Proofs Client

```typescript
class ZKProofsClient {
  async createAgeProof(circuitId: string, commitment: string, minAge: number, proof: string): Promise<string>
  async verifyAgeProof(proofId: string, minAge: number): Promise<boolean>
  async createIncomeProof(circuitId: string, commitment: string, minIncome: number, proof: string): Promise<string>
  async verifyProof(proofId: string): Promise<ZKVerificationResult>
  async generateCommitment(data: string, salt?: string): string
}
```

## 🔧 Development

### Setup Development Environment

```bash
# Clone repository
git clone https://github.com/Kevin737866/stellar-identity-credentials-sdk.git
cd stellar-identity-credentials-sdk

# Install Node.js dependencies
npm install

# Build the SDK (ESM + CJS + type declarations)
npm run build

# Build the Soroban contracts (requires Rust + soroban-cli)
npm run build:contracts
```

The UI package is built from its own workspace directory; see
[`ui/README.md`](ui/README.md) for its build instructions.

### Testing

```bash
# Run contract tests
cargo test

# Run SDK tests
npm test

# Run integration tests (requires a deployed testnet configuration)
npm run test:integration

# Run example tests
npm run test:examples

# Run tests with coverage
npm run test:coverage
```

### Code Quality

```bash
# Format Rust code
cargo fmt

# Lint Rust code
cargo clippy

# Format TypeScript code
npm run format

# Lint TypeScript code
npm run lint

# Type checking
npm run type-check
```

Every `npm run <script>` command in this README is checked against
`package.json` by `npm run docs:check` in CI.

## 🌐 Network Configuration

### Supported Networks

- **Mainnet**: Production Stellar network
- **Testnet**: Public test network
- **Futurenet**: Experimental test network

### Contract Addresses

Contract addresses vary by network and must come from an actual deployment.
`DEFAULT_CONFIGS.mainnet` and `DEFAULT_CONFIGS.futurenet` ship without
contract ids and throw an actionable error if used before deployment; deploy
the contracts first (CLI deployment wizard or `soroban contract deploy`) and
then supply the resulting ids:

```typescript
const MAINNET_CONFIG = {
  network: 'mainnet',
  contracts: {
    didRegistry: 'MAINNET_DID_REGISTRY_ADDRESS',
    credentialIssuer: 'MAINNET_CREDENTIAL_ISSUER_ADDRESS',
    reputationScore: 'MAINNET_REPUTATION_SCORE_ADDRESS',
    zkAttestation: 'MAINNET_ZK_ATTESTATION_ADDRESS',
    complianceFilter: 'MAINNET_COMPLIANCE_FILTER_ADDRESS'
  }
};
```

Deployment manifests exported by the deploy workflows are the source of truth
for these addresses.

## 🔒 Security Considerations

### Key Management
- Store private keys securely
- Use hardware wallets for production
- Implement proper key rotation

### Contract Security
- All contracts include access controls
- Input validation on all functions
- Reentrancy protection where applicable
- Emergency pause enforced on every state-changing entry point (see below)

### Emergency Pause Semantics

The admin multisig contract (`src/admin_multisig.rs`) exposes a multisig-gated
`pause` / `unpause` switch. While the contract is paused, every state-changing
entry point across the identity contracts calls `require_not_paused` and fails
with a typed `ContractPaused` error before any state is written.

**Blocked while paused (state-changing):**

| Contract | Entry points |
|---|---|
| DID Registry | `create_did`, `update_did`, `deactivate_did`, verification-method and service mutations |
| Credential Issuer | `issue_credential`, `revoke_credential`, `submit_proof`, status-list mutations |
| Reputation Score | `update_transaction_reputation`, `update_credential_reputation` |
| ZK Attestation | proof submission and circuit registration |
| Compliance Filter | screening record writes |
| Upgrade governance | contract upgrade proposals and execution |

**Still available while paused (read-only):**

- `verify_credential` and credential/status-list reads — already-issued
  credentials remain verifiable so relying parties are not broken by an
  emergency stop.
- `resolve_did` and DID document reads.
- Reputation score reads and trust-graph queries.
- Proof verification of previously submitted proofs.
- Pause state queries (below).

**Querying pause state:**

```rust
// Returns (paused: bool, reason: String, pauser: Address)
let (paused, reason, pauser) = multisig.get_pause_state(&env);
```

Pause and unpause transitions emit a `Paused` / `Unpaused` event carrying the
reason and the pausing account, so clients can subscribe and react without
polling. Pause proposals are subject to the multisig threshold and expire if
not executed within the proposal expiry window.

### Storage Lifecycle and TTL Policy

Records are split into **protected** (never collected by `storage_gc`) and
**collectable** (eligible once idle past their threshold). The identity
contracts extend TTLs on write and on read of live records so that active
identities do not silently expire.

| Record | Class | Idle threshold before collection |
|---|---|---|
| Active DID document | Protected | never collected while active |
| Credential referenced by a live status list | Protected | never collected while referenced |
| Reputation state | Protected | never collected |
| Revoked / expired credential | Collectable | 30 days after revocation/expiry |
| Deactivated DID document | Collectable | 30 days after deactivation |
| Orphaned cache / index entry | Collectable | 7 days idle |

`storage_gc` refuses to remove protected records and reports what it removed
per bounded batch. See `src/storage_gc.rs` for the domain definitions and the
`extend_ttl` call sites.

### Privacy
- Zero-knowledge proofs for sensitive data
- Selective disclosure mechanisms
- GDPR compliance features

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

### Development Workflow

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

### Code of Conduct

Please follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## 📄 License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

## 🆘 Support

- **Security**: [GitHub Private Vulnerability Reporting](https://github.com/Kevin737866/stellar-identity-credentials-sdk/security/advisories/new) (see [`SECURITY.md`](SECURITY.md))
- **Documentation**: guides in the [`docs/`](docs/) directory of this repository
- **Issues**: [GitHub Issues](https://github.com/Kevin737866/stellar-identity-credentials-sdk/issues)

> **Note:** external channels (a hosted docs site, Discord server, or
> `support@` mailbox) are not currently maintained by the active
> maintainers; the repository links above are the channels we can commit
> to monitoring.

## 🗺️ Roadmap

### v0.2.0 (Q2 2024)
- [ ] Enhanced ZK circuit library
- [ ] Mobile SDK support
- [ ] Advanced compliance features
- [ ] Multi-sig DID support

### v0.3.0 (Q3 2024)
- [ ] Cross-chain identity bridging
- [ ] Decentralized reputation oracle
- [ ] Enterprise compliance tools
- [ ] Advanced analytics dashboard

### v1.0.0 (Q4 2024)
- [ ] Production audit completion
- [ ] Mainnet deployment
- [ ] Full API documentation
- [ ] Developer certification program

## 📊 Metrics

- **Contracts Deployed**: 5 core contracts
- **SDK Functions**: 50+ API methods
- **React Components**: 6 major components
- **Examples**: 4 comprehensive use cases
- **SDK Coverage**: measured by Jest in the required CI job
  (`ts-unit-tests`, `npm test -- --ci --coverage`). Thresholds are pinned to the
  measured baseline: **58 % statements, 44 % branches, 47 % functions, 59 %
  lines** globally, with explicit per-module minimums for `zkProofs.ts`,
  `credentialClient.ts`, `didClient.ts`, `compliance.ts`, `errors.ts`,
  `retry.ts`, and `cacheBackend.ts` (see `jest.config.js` and
  `scripts/check-sdk-coverage.py`). A regression in any protected module fails
  CI; `quality.yml` and `typescript-ci.yml` align with `jest.config.js`.
- **Rust Coverage**: measured by `cargo tarpaulin` in CI (`coverage-rust` job)
  and published as a build artefact. The gate is scoped to the compiled contract
  modules declared in `src/lib.rs`; test modules and undeclared files are
  excluded from the denominator. Per-module minimums apply to the
  security-critical modules (admin multisig, credential issuer, DID registry,
  storage GC) and a regression in any protected module fails CI. The threshold
  is set from the measured baseline rather than an aspirational figure.

## 🙏 Acknowledgments

- Stellar Development Foundation for the Soroban platform
- W3C DID and VC working groups
- Zero-knowledge proof research community
- Our amazing contributors and users

---

**Built with ❤️ for the Stellar ecosystem**
