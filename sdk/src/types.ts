/**
 * Enumeration of supported zero-knowledge proof circuit types.
 * @category Types
 */
export enum CircuitType {
  RangeProof = 'RangeProof',
  SetMembership = 'SetMembership',
  CredentialOwnership = 'CredentialOwnership',
  CompositeProof = 'CompositeProof',
  EqualityProof = 'EqualityProof',
  SelectiveDisclosure = 'SelectiveDisclosure',
}

export enum PredicateType {
  GreaterThan = 'GreaterThan',
  LessThan = 'LessThan',
  GreaterThanOrEqual = 'GreaterThanOrEqual',
  LessThanOrEqual = 'LessThanOrEqual',
  Equality = 'Equality',
  Range = 'Range',
  InSet = 'InSet',
  NotInSet = 'NotInSet',
}

/**
 * W3C-compliant Decentralized Identifier (DID) document.
 * Contains the DID's verification methods, services, and metadata.
 * @category Types
 */
export interface DIDDocument {

  id: string;
  controller: string;
  verificationMethod: VerificationMethod[];
  authentication: string[];
  service: Service[];
  created: number;
  updated: number;
}

export interface VerificationMethod {
  id: string;
  type: string;
  controller: string;
  publicKey: string;
}

export interface Service {
  id: string;
  type: string;
  endpoint: string;
}

/**
 * On-chain credential record as stored by the credential issuer contract.
 *
 * This is NOT a W3C VC data-model document: claims are opaque and there is no
 * `@context`. Use `toW3CCredential()` from `vcDataModel` for the data-model
 * form; see docs/vc-data-model-conformance.md for the mapping.
 * @category Types
 */
export interface VerifiableCredential {
  id: string;
  issuer: string;
  subject: string;
  type: string[];
  credentialData: any;
  issuanceDate: number;
  expirationDate?: number;
  revocation?: string;
  proof?: string;
}

export interface ReputationFactors {
  transactionVolume: number;
  transactionConsistency: number;
  credentialCount: number;
  credentialDiversity: number;
  accountAge: number;
  disputeHistory: number;
}

export interface ReputationData {
  did: string;
  score: number;
  transactionCount: number;
  successfulTransactions: number;
  credentialCount: number;
  validCredentials: number;
  lastUpdated: number;
  createdAt: number;
  reputationFactors: ReputationFactors;
  transactionVolumeSum: number;
  counterpartyDiversity: number;
  feeConsistency: number;
  contractInteractions: number;
  verifiedKyc: number;
  employmentCredentials: number;
  academicCredentials: number;
  selfClaimedCredentials: number;
  sanctionsMatches: number;
  credentialRevocations: number;
  disputes: number;
}

export interface ReputationHistoryPoint {
  timestamp: number;
  score: number;
  eventType: string;
}

export interface TrustEdge {
  truster: string;
  subject: string;
  weight: number;
  reason: string;
  timestamp: number;
}

/**
 * A single trust attestation event as recorded by the on-chain contract.
 * Structurally identical to {@link TrustEdge} but represents the point-in-time
 * emission rather than the current aggregate state. Kept distinct so callers
 * that iterate over an attestation history do not silently consume the
 * flattened graph view.
 */
export interface TrustAttestation {
  truster: string;
  subject: string;
  weight: number;
  reason: string;
  timestamp: number;
  /** Optional human-readable note attached at emit time. */
  note?: string;
}

/**
 * A trust-graph snapshot rooted at a subject, bounded by a hop count. Mirrors
 * the return value of reputation.getTrustGraph(subject, depth).
 */
export interface TrustGraph {
  subject: string;
  depth: number;
  edges: TrustEdge[];
  /** Convenience: distinct truster addresses reached within `depth` hops. */
  nodes: string[];
}

/**
 * One trust path between two DIDs. Multiple paths can be returned for a
 * single (from, to) pair; each carries its own cumulative trust weight so
 * callers can pick the strongest one without re-reading the graph.
 */
export interface TrustPath {
  from: string;
  to: string;
  /** Ordered list of addresses along the path, including both endpoints. */
  path: string[];
  /** Sum of edge weights along the path. */
  cumulativeWeight: number;
  /** Number of edges in `path` (always path.length - 1). */
  hops: number;
}

export interface ReputationBreakdown {
  did: string;
  score: number;
  rawScore: number;
  percentile: number;
  tier: string;
  factors: ReputationFactors;
  penalties: {
    sanctionsMatches: number;
    credentialRevocations: number;
    disputes: number;
  };
  lastUpdated: number;
}

export interface ReputationComparison {
  didA: ReputationBreakdown;
  didB: ReputationBreakdown;
  delta: {
    score: number;
    percentile: number;
    factors: ReputationFactors;
  };
  winner: 'didA' | 'didB' | 'tie';
}

export enum ReputationTier {
  Bronze = 'Bronze',
  Silver = 'Silver',
  Gold = 'Gold',
  Platinum = 'Platinum',
  Diamond = 'Diamond',
}

export interface TierThresholds {
  bronzeMin: number;
  silverMin: number;
  goldMin: number;
  platinumMin: number;
  diamondMin: number;
}

export interface TierRequirements {
  tier: ReputationTier;
  minScore: number;
  maxScore: number;
}

export interface ReputationTierProof {
  did: string;
  tier: string;
  scoreRange: [number, number];
  commitment: string;
  generatedAt: number;
}

/**
 * Zero-knowledge proof record stored on-chain.
 * Contains proof data, circuit info, and verification metadata.
 * @category Types
 */
export interface ZKProof {
  proofId: string;
  circuitId: string;
  publicInputs: string[];
  proofBytes: string;
  verifyingKeyHash: string;
  nullifier: string;
  verifierAddress: string;
  createdAt: number;
  expiresAt?: number;
  metadata: Record<string, string>;
  revealedAttributes: string[];
}

export interface ZKCircuit {
  circuitId: string;
  name: string;
  description: string;
  verifierKey: string;
  verifyingKeyHash: string;
  publicInputCount: number;
  privateInputCount: number;
  createdBy: string;
  createdAt: number;
  active: boolean;
  circuitType: CircuitType;
  supportedAttributes: string[];
}

export interface ZKAttestation {
  credentialId: string;
  proofHash: string;
  nullifier: string;
  revealedAttributes: string[];
  circuitId: string;
  createdAt: number;
  expiresAt?: number;
}

export interface NullifierRecord {
  nullifier: string;
  usedAt: number;
  context: string;
  proofId: string;
}

/**
 * Compliance check record for a Stellar address.
 * Tracks sanctions screening results and risk assessment.
 * @category Types
 */
export interface ComplianceRecord {
  address: string;
  riskScore: number;
  sanctionsList: string[];
  lastChecked: number;
  checkCount: number;
  status: 'cleared' | 'flagged' | 'blocked';
  metadata: Record<string, string>;
}

export interface SanctionsList {
  listId: string;
  name: string;
  source: string;
  lastUpdated: number;
  active: boolean;
  entries: string[];
}

import { Keypair } from 'stellar-sdk';
import type { StellarNetworkName } from './networks';

export interface StellarIdentityConfig {
  /**
   * Network identifier.
   *
   * Widened from the bare `'mainnet' | 'testnet' | 'futurenet'` union so a
   * custom or private deployment is expressible. A canonical name is still
   * preferred; anything else must be accompanied by `networkPassphrase`,
   * because the passphrase cannot be derived from an arbitrary name.
   *
   * @see StellarNetworkConfig
   */
  network: StellarNetworkName | (string & {});
  contracts: {
    didRegistry: string;
    credentialIssuer: string;
    reputationScore: string;
    zkAttestation: string;
    complianceFilter: string;
    schemaRegistry: string;
  };
  rpcUrl?: string;
  horizonUrl?: string;
  keypair?: Keypair;
  /**
   * Network passphrase.
   *
   * Required whenever `network` is not one of the three canonical names.
   * Omitted for canonical networks, where it is looked up from the preset —
   * setting it explicitly is still honoured, which is what a local testnet
   * with a non-standard passphrase needs.
   */
  networkPassphrase?: string;
  /**
   * Protocol version the target network speaks.
   *
   * Checked before submission so a mismatch is a clear error rather than an
   * opaque simulation failure.
   */
  protocolVersion?: number;
}

export interface CredentialSchema {
  id: string;
  issuer: string;
  version: number;
  definition: string;
  created: number;
  updated: number;
}

/** A schema plus source metadata that can be moved between registry instances. */
export interface PortableSchema {
  format: 'stellar-identity-schema';
  formatVersion: 1;
  schema: CredentialSchema;
  checksum: string;
}

export type SchemaImportConflictStrategy = 'error' | 'skip' | 'replace';

export interface SchemaImportResult {
  schemaId: string;
  imported: boolean;
  skipped?: boolean;
  reason?: string;
}

export interface ReputationCategoryScores {
  transaction_reliability: number;
  credential_trustworthiness: number;
  community_trust: number;
  activity_volume: number;
}

export type ReputationCategoryWeights = ReputationCategoryScores;

export interface ReputationCategoryBreakdown {
  subscores: ReputationCategoryScores;
  weights: ReputationCategoryWeights;
  aggregateScore: number;
}

export interface ReputationEvent {
  score: number;
  timestamp: number;
  eventType: string;
}

export interface DecayOptions {
  /** Exponential decay rate per day. Zero preserves historical, non-decayed scores. */
  decayRatePerDay: number;
  /** Score used when there are no events, preserving callers' prior score. */
  fallbackScore?: number;
  now?: number;
}

export interface DecayedReputationResult {
  score: number;
  history: Array<ReputationEvent & { decayFactor: number; weightedScore: number }>;
}

export interface SchemaValidationResult {
  valid: boolean;
  errors: string[];
}

export interface SchemaVersion {
  version: number;
  schemaId: string;
  definition: string;
  updated: number;
}

export interface CreateDIDOptions {
  verificationMethods: VerificationMethod[];
  services: Service[];
}

export interface UpdateDIDOptions {
  verificationMethods?: VerificationMethod[];
  services?: Service[];
}

export interface IssueCredentialOptions {
  subject: string;
  credentialType: string[];
  credentialData: any;
  expirationDate?: number;
  proof: string;
}

export interface ZKProofOptions {
  circuitId: string;
  publicInputs: string[];
  proofBytes: string;
  nullifier: string;
  revealedAttributes: string[];
  expiresAt?: number;
  metadata?: Record<string, string>;
  context?: string;
  txOptions?: TransactionOptions;
}

/**
 * Options for typed proof submission (Issue #288).
 * Configurable expiration, metadata, and revealed attributes.
 */
export interface ProofOptions {
  /** Unix timestamp (seconds) when the proof expires. 0 = no expiration. */
  expiration?: number;
  /** Additional metadata to attach to the proof. */
  metadata?: Record<string, string>;
  /** Attributes to reveal publicly with the proof. */
  revealedAttributes?: string[];
  /** Transaction options (fee, timeout, etc.). */
  txOptions?: TransactionOptions;
}

/**
 * Public inputs for nationality proof (Issue #288).
 */
export interface NationalityProofInputs {
  nationalityCommitment: string;
  allowedCountries: string[];
}

/**
 * Public inputs for credential ownership proof (Issue #288).
 */
export interface CredentialOwnershipProofInputs {
  credentialId: string;
}

export interface ProofGenerationInputs {
  [key: string]: any;
}

export interface AgeProofInputs {
  birthYear: number;
  currentYear: number;
  minAge: number;
  randomness: string;
}

export interface IncomeProofInputs {
  income: number;
  minIncome: number;
  randomness: string;
}

export interface KYCCredentialInputs {
  credentialId: string;
  subjectPrivateKey: string;
  issuanceTimestamp: number;
  personalInfoHash: string;
  verificationScore: number;
  issuerPublicKey: { x: string; y: string };
  subjectAddress: string;
  expirationTimestamp: number;
  birthYear?: number;
  currentYear?: number;
  minAge?: number;
  ageRandomness?: string;
  countryCode?: string;
  countryMerkleProof?: string[][];
  countryIndex?: number;
  countryMerkleRoot?: string;
}

export interface LoanApplicationInputs {
  income: number;
  creditScore: number;
  employmentMonths: number;
  debtAmount: number;
  residenceProof: string;
  incomeRandomness: string;
  creditRandomness: string;
  employmentRandomness: string;
  residenceRandomness: string;
  residenceMerkleProof: string[][];
  residenceIndex: number;
}

export interface CircuitPerformance {
  circuitName: string;
  proofGenerationTime: number;
  verificationTime: number;
  proofSize: number;
  memoryUsage: number;
  lastUpdated: number;
}

export interface BatchProofResult {
  proofId: string;
  circuitId: string;
  success: boolean;
  generationTime: number;
  error?: string;
}

export interface ComplianceCheckOptions {
  address: string;
  updateRiskScore?: boolean;
}

export interface TransactionOptions {
  fee?: number;
  timeout?: number;
  memo?: string;
}

export type DIDMethod = 'stellar';

export interface DIDResolutionResult {
  didDocument: DIDDocument;
  resolverMetadata?: Record<string, any>;
  documentMetadata?: Record<string, any>;
}

export interface CredentialVerificationResult {
  valid: boolean;
  revoked: boolean;
  expired: boolean;
  issuer: string;
  subject: string;
  issuanceDate: number;
  expirationDate?: number;
}

export interface ReputationScoreResult {
  score: number;
  percentile: number;
  factors: Record<string, number>;
  history: number[];
  lastUpdated: number;
}

export interface ZKVerificationResult {
  valid: boolean;
  circuitId: string;
  proofId: string;
  verifiedAt: number;
  expiresAt?: number;
}

/**
 * Typed reason for a proof verification outcome.
 *
 * - `valid`              — cryptographic check passed and the proof is within
 *                          its validity window.
 * - `expired`            — the proof's `expiresAt` timestamp is in the past
 *                          (transient: the underlying credential may still be
 *                          re-issued).
 * - `not_found`          — no proof with this id exists on-chain.
 * - `circuit_inactive`   — the circuit referenced by the proof has been
 *                          deactivated by its owner.
 * - `verification_failed`— the cryptographic check itself failed (bad pairing,
 *                          wrong public inputs, etc.).
 * - `nullifier_reuse`    — the proof's nullifier is already recorded as
 *                          consumed by a different proof (replay attempt).
 */
export type ProofOutcomeKind =
  | 'valid'
  | 'expired'
  | 'not_found'
  | 'circuit_inactive'
  | 'verification_failed'
  | 'nullifier_reuse';

/**
 * Per-proof result with a typed outcome.
 *
 * The `valid` boolean is a convenience projection of `outcome === 'valid'` so
 * existing code that only checks truthiness keeps working without changes.
 */
export interface RichVerificationResult {
  proofId: string;
  outcome: ProofOutcomeKind;
  /** Convenience flag: true only when outcome is 'valid'. */
  valid: boolean;
  verifiedAt: number;
}

/**
 * Result of a rich batch verification call.
 *
 * `allValid` is true only when every entry in `results` has `valid === true`,
 * mirroring the boolean projection for callers that need only a single verdict.
 */
export interface BatchProofVerificationResult {
  proofCount: number;
  /** True only when every proof's outcome is 'valid'. */
  allValid: boolean;
  results: RichVerificationResult[];
  /** Convenience boolean projection kept for backward-compat consumers. */
  asBoolean(): boolean[];
}

// ---- Selective Disclosure Types (#111) ----

export interface PredicateInfo {
  attributeName: string;
  predicateType: PredicateType;
  threshold?: string;
  rangeMin?: string;
  rangeMax?: string;
  allowedValues?: string[];
}

export interface SelectiveDisclosureOptions {
  circuitId: string;
  credentialId: string;
  publicInputs: string[];
  proofBytes: string;
  nullifier: string;
  revealedAttributes: string[];
  hiddenAttributes: string[];
  predicates: PredicateInfo[];
  expiresAt?: number;
  metadata?: Record<string, string>;
  context?: string;
  txOptions?: TransactionOptions;
}

/**
 * Options for typed proof submission (Issue #288).
 * Configurable expiration, metadata, and revealed attributes.
 */
export interface ProofOptions {
  /** Unix timestamp (seconds) when the proof expires. 0 = no expiration. */
  expiration?: number;
  /** Additional metadata to attach to the proof. */
  metadata?: Record<string, string>;
  /** Attributes to reveal publicly with the proof. */
  revealedAttributes?: string[];
  /** Transaction options (fee, timeout, etc.). */
  txOptions?: TransactionOptions;
}

/**
 * Public inputs for nationality proof (Issue #288).
 */
export interface NationalityProofInputs {
  nationalityCommitment: string;
  allowedCountries: string[];
}

/**
 * Public inputs for credential ownership proof (Issue #288).
 */
export interface CredentialOwnershipProofInputs {
  credentialId: string;
}

export interface SelectiveDisclosureProof {
  proofId: string;
  credentialId: string;
  circuitId: string;
  publicInputs: string[];
  proofBytes: string;
  nullifier: string;
  verifierAddress: string;
  createdAt: number;
  expiresAt?: number;
  revealedAttributes: string[];
  hiddenAttributes: string[];
  predicates: PredicateInfo[];
  metadata: Record<string, string>;
}

export interface CombinedDisclosureProof {
  proofId: string;
  childProofIds: string[];
  combinedPredicates: PredicateInfo[];
  createdAt: number;
  expiresAt?: number;
  metadata: Record<string, string>;
}

export interface SelectiveDisclosureVerificationResult {
  valid: boolean;
  proofId: string;
  circuitId: string;
  predicates: PredicateInfo[];
  verifiedAt: number;
  expiresAt?: number;
}

// ---- Expiration / Event Types ----

export interface ExpirationEvent {
  credentialId: string;
  subject: string;
  issuer: string;
  expirationDate: number;
  daysUntilExpiry: number;
  expired: boolean;
  timestamp: number;
}

export type ExpirationHandler = (event: ExpirationEvent) => void;

export interface EventListener {
  on(event: string, handler: (...args: any[]) => void): void;
  off(event: string, handler: (...args: any[]) => void): void;
}

export interface ComplianceResult {
  address: string;
  status: 'cleared' | 'flagged' | 'blocked';
  riskScore: number;
  sanctionsLists: string[];
  lastChecked: number;
  recommendations: string[];
}

/**
 * On-chain compliance rule for a jurisdiction.
 *
 * Rules form a hierarchy addressed by dotted paths, e.g.
 *   "GLOBAL", "US", "US-CA", "US-CA-SF"
 * A child jurisdiction inherits from its nearest defined ancestor unless it
 * overrides a field of the parent rule.
 */
export interface ComplianceRule {
  /** Hierarchical jurisdiction path, segments separated by '-'. */
  jurisdiction: string;
  /** Free-form requirement key (e.g. "KYC_REQUIRED", "HIGH_RISK_THRESHOLD:70"). */
  requirement: string;
  enforcement: ComplianceRuleEnforcement;
  /** Whether the rule is currently enforced on-chain. */
  active: boolean;
  /** Ledger timestamp (unix seconds) when the rule was last updated. */
  updatedAt?: number;
}

export type ComplianceRuleEnforcement = 'mandatory' | 'advisory';

/** Outcome of running compliance rule evaluation against an address. */
export interface RuleEvaluationResult {
  /** The jurisdiction that was evaluated (defaults to "GLOBAL" when none given). */
  jurisdiction: string;
  /** Address whose compliance was evaluated. */
  address: string;
  /** True when none of the active mandatory rules are violated. */
  compliant: boolean;
  /** Active mandatory rules that the address does not currently satisfy. */
  violations: ComplianceRule[];
  /** Optional screening result used as the source of truth. */
  screening?: ComplianceResult;
}
