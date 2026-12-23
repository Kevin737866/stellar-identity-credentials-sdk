// Ambient declaration so require() compiles without @types/node installed.
/* eslint-disable no-var */
declare var require: (id: string) => any;
/* eslint-enable no-var */

import { Keypair } from 'stellar-sdk';
import { GDPREngine } from './gdpr';
import { PersistentCacheManager, WebStorageBackend } from './cacheBackend';

export const UTILS = {
  generateKeypair: () => Keypair.random(),
};

export { DIDClient } from './didClient';
export { CredentialClient } from './credentialClient';
export { ReputationClient } from './reputation';
export { ZKProofsClient } from './zkProofs';
export { SchemaRegistryClient } from './schemaClient';
export {
  checkContractCompatibility,
  SUPPORTED_CONTRACT_VERSION,
} from './compatibility';
export type {
  CompatibilityOutcome,
  CompatibilityResult,
  SemanticVersion,
} from './compatibility';
export { createPortableSchema, verifyPortableSchema } from './schemaPortability';
export {
  VC_V2_CONTEXT,
  VC_V1_CONTEXT,
  PINNED_CONTEXTS,
  STELLAR_CREDENTIAL_ID_PREFIX,
  STELLAR_STATUS_TYPE,
  VcDataModelError,
  validateW3CCredential,
  validateW3CPresentation,
  toW3CCredential,
  fromW3CCredential,
  toW3CPresentation,
  canonicalize,
  toStellarDid,
  fromStellarDid,
  stellarDidDocument,
  createCredentialJwt,
  createPresentationJwt,
} from './vcDataModel';
export type {
  VcDataModelVersion,
  PinnedContext,
  JsonLdContext,
  W3CCredentialSubject,
  W3CTypedObject,
  // Aliased: dataPortability exports its own (legacy) W3CVerifiableCredential.
  W3CVerifiableCredential as VcDataModelCredential,
  W3CVerifiablePresentation as VcDataModelPresentation,
  VcValidationResult,
  ToW3COptions,
  FromW3COptions,
  Ed25519KeySource,
} from './vcDataModel';
export {
  aggregateReputationCategories,
  getReputationCategoryBreakdown,
  recalculateDecayedScore,
  getReputationTier,
  ReputationTierChangeEmitter,
  DEFAULT_REPUTATION_TIERS,
} from './reputationScoring';
export type { ReputationTierDefinition } from './reputationScoring';
export { CacheManager, DataType } from './cacheManager';
export {
  MemoryBackend,
  WebStorageBackend,
  PersistentCacheManager,
} from './cacheBackend';
export type {
  StorageBackend,
  WebStorageLike,
  PersistentCacheEntry,
  PersistentCacheStats,
  PersistentCacheConfig,
} from './cacheBackend';
export { compressPayload, decompressPayload, compressionRatio } from './compression';
export { EventSubscriber } from './eventSubscriber';
export type {
  EventType,
  EventFilter,
  Subscription,
  ContractEvent,
  ContractEventHandler,
  PollingOptions,
  SDKEvent,
} from './eventSubscriber';
export { Logger, LogLevel } from './logger';
export { GDPREngine } from './gdpr';
export type { ConsentRecord, ProcessingRecord, GDPRComplianceOptions } from './gdpr';
export { DataMinimizationEngine } from './dataMinimization';
export type {
  MinimalDisclosurePolicy,
  BlindedAttribute,
  SaltedHashCommitment,
  AttributeExpiration,
  // Issue #189: new Data Minimization types
  ProofRequest,
  AuditEntry,
  ConsentReceipt,
} from './dataMinimization';

export { ComplianceClient } from './compliance';

// Batch operations (Issue #208)
export { BatchClient, paginate, MAX_CONTRACT_BATCH_SIZE, DEFAULT_PAGE_SIZE } from './batch';
export type {
  BatchItem,
  BatchResult,
  BatchProgress,
  BatchProgressCallback,
  BatchOptions,
  OptimisticHooks,
  BatchDIDRequest,
  BatchIssueRequest,
} from './batch';

// Middleware / plugin architecture (Issue #210)
export {
  MiddlewareChain,
  createMiddlewareChain,
  createLoggingMiddleware,
  createMetricsMiddleware,
  createRateLimitMiddleware,
  createCacheMiddleware,
} from './middleware';
export type {
  SDKOperation,
  Middleware,
  MiddlewareContext,
  MiddlewareOperation,
  ChainRunResult,
  LoggerMiddlewareOptions,
  MetricsMiddlewareOptions,
  RateLimitMiddlewareOptions,
  CacheMiddlewareOptions,
  OperationMetric,
  OperationStats,
} from './middleware';

// Real-time event subscription over WebSocket (Issue #209)
export {
  EventStream,
  IDENTITY_EVENT_TYPES,
  toWebSocketUrl,
  computeBackoffDelay,
  matchesFilters,
  parseEvent,
  didToAddress,
  WS_CONNECTING,
  WS_OPEN,
  WS_CLOSING,
  WS_CLOSED,
} from './eventStream';
export type {
  IdentityEventType,
  IdentityEvent,
  EventFilters,
  EventHandler,
  EventSubscription,
  BackoffOptions,
  EventStreamOptions,
  StreamStatus,
  StreamMetrics,
  WebSocketLike,
} from './eventStream';

export {
  DEFAULT_CONFIGS,
  validateContractAddress,
  validateConfig,
  isConfigValid,
  mergeConfig,
  getRpcUrl,
  getHorizonUrl,
  getNetworkPassphrase as resolveNetworkPassphrase,
  createCustomConfig,
  healthCheck,
  comprehensiveHealthCheck,
  ConfigBuilder,
  assertNetworkConfigured,
  isNetworkConfigured,
  getUnconfiguredNetworks,
  DEPLOYMENT_MANIFESTS,
} from './config';
export type { HealthCheckResult, DeploymentManifest } from './config';
export type {
  ScreeningStatus,
  ScreeningResult,
  TransactionRisk,
  ComplianceReport,
  TravelRulePayload,
  AlertSubscription,
} from './compliance';
export { configureComplianceRules } from './compliance';

export { RegulatoryReportingClient } from './regulatoryReporting';
export type {
  TemplateSection,
  ReportTemplate,
  ReportField,
  ReportSection,
  RegulatoryReport,
  SARReport,
  ReportSchedule,
  TransactionReport,
  ExportSnapshot,
  PaginatedReports,
  PaginatedSARs,
  ReportStatistics,
  ExportFormat,
} from './regulatoryReporting';
export { DEFAULT_TEMPLATES } from './regulatoryReporting';

export { NetworkMonitor } from './networkMonitor';
export type {
  MonitorConfig,
  AlertChannel,
  AlertThreshold,
  AlertEvent,
  AlertSeverity,
  AlertChannelType,
  TransactionMetrics,
  ContractStateChange,
  AnomalyResult,
  MonitorHealth,
} from './networkMonitor';

export {
  // Error codes
  ErrorCode,
  // Error classes
  StellarIdentityError,
  DIDError,
  CredentialError,
  ReputationError,
  ZKProofError,
  ComplianceError,
  ConfigurationError,
  NetworkError,
  ValidationError,
  RateLimitError,
  // Mapping utilities
  mapContractError,
  mapErrorCode,
  // Type guards
  isDIDError,
  isCredentialError,
  isReputationError,
  isZKProofError,
  isComplianceError,
  isConfigurationError,
  isNetworkError,
  isValidationError,
  isRateLimitError,
  isRetryableError,
  // Serialization round-trip (#206)
  fromJSON,
  isSerializedError,
  // Convenience builders
  missingField,
  fieldTooLong,
  invalidAddress,
  invalidDID,
  // Recovery hints map
  RECOVERY_HINTS,
  // Error classes added for contract / cache / retry failures (#206)
  ContractError,
  CacheError,
  RetryError,
  // Type guards for the classes above
  isContractError,
  isCacheError,
  isRetryError,
} from './errors';
export type { ErrorClass, SerializedStellarError } from './errors';

export {
  withRetry,
  getRetryMetrics,
  resetRetryMetrics,
  createRetryMetrics,
  calculateDelay,
  CircuitBreaker,
  withRetryAndCircuitBreaker,
} from './retry';
export type {
  RetryOptions,
  RetryContext,
  OnRetryCallback,
  CircuitState,
  CircuitBreakerOptions,
} from './retry';

export {
  ErrorMonitor,
  ConsoleErrorReporter,
  NoOpErrorReporter,
} from './errorMonitor';
export type {
  ErrorEvent,
  ErrorStats,
  ErrorHook,
  ErrorReporter,
  ErrorMonitorOptions,
} from './errorMonitor';

export {
  WalletConnector,
  FreighterConnector,
  XBullConnector,
  AlbedoConnector,
  connectWallet,
  detectInstalledWallets,
} from './walletConnector';
export type { WalletType, WalletInfo } from './walletConnector';

export { DIDResolver } from './didResolver';
export { ExpirationManager } from './expirationManager';
export type {
  W3CResolutionResult,
  DIDResolutionMetadata,
  DIDDocumentMetadata,
  DereferencingResult,
  DIDResolveOptions,
} from './didResolver';

export {
  findTrustPathsBFS,
  aggregateTrustWeight,
  recommendTrustEntities,
} from './trustGraph';

export type {
  DIDDocument,
  VerificationMethod,
  Service,
  VerifiableCredential,
  ReputationData,
  ReputationFactors,
  ReputationHistoryPoint,
  ReputationBreakdown,
  ReputationComparison,
  ReputationTierProof,
  PortableSchema,
  CredentialSchema,
  SchemaImportConflictStrategy,
  SchemaImportResult,
  ReputationCategoryScores,
  ReputationCategoryWeights,
  ReputationCategoryBreakdown,
  ReputationEvent,
  DecayOptions,
  DecayedReputationResult,
  TrustEdge,
  TrustAttestation,
  TrustGraph,
  TrustPath,
  ZKProof,
  ZKCircuit,
  ComplianceRecord,
  SanctionsList,
  StellarIdentityConfig,
  CreateDIDOptions,
  UpdateDIDOptions,
  IssueCredentialOptions,
  ZKProofOptions,
  ComplianceCheckOptions,
  TransactionOptions,
  DIDMethod,
  DIDResolutionResult,
  CredentialVerificationResult,
  ReputationScoreResult,
  ZKVerificationResult,
  ComplianceResult,
  ComplianceRule,
  ComplianceRuleEnforcement,
  RuleEvaluationResult,
} from './types';

import { DIDClient } from './didClient';
import { CredentialClient } from './credentialClient';
import { ReputationClient } from './reputation';
import { ZKProofsClient } from './zkProofs';
import { SchemaRegistryClient } from './schemaClient';
import { CacheManager } from './cacheManager';
import { EventSubscriber } from './eventSubscriber';
import { BatchClient } from './batch';
import { RegulatoryReportingClient } from './regulatoryReporting';
import { ExpirationManager } from './expirationManager';
import { StellarIdentityConfig } from './types';
import {
  validateConfig,
  mergeConfig,
  healthCheck,
  comprehensiveHealthCheck,
  DEFAULT_CONFIGS,
  assertNetworkConfigured,
} from './config';
import type { HealthCheckResult } from './config';

/**
 * Stellar Identity SDK - Main entry point.
 *
 * Composes all client modules (DID, Credentials, Reputation, ZK Proofs,
 * Compliance) into a single unified SDK with caching and event subscription.
 *
 * @example
 * ```typescript
 * import { StellarIdentitySDK, DEFAULT_CONFIGS, createCustomConfig } from '@stellar-identity/sdk';
 *
 * // Deploying the contracts is a prerequisite: DEFAULT_CONFIGS.testnet is
 * // populated from the published deployment manifest. Networks without a
 * // manifest (mainnet, futurenet) throw an actionable ConfigurationError.
 * const sdk = new StellarIdentitySDK(DEFAULT_CONFIGS.testnet);
 * const did = await sdk.did.createDID(keypair, options);
 *
 * // Or point the SDK at your own deployment:
 * const custom = createCustomConfig('testnet', { contracts: { ... } });
 * ```
 * @category Client
 */
export class StellarIdentitySDK {
  public did: DIDClient;
  public credentials: CredentialClient;
  public reputation: ReputationClient;
  public zkProofs: ZKProofsClient;
  public schemaRegistry: SchemaRegistryClient;
  public cache: CacheManager;
  /** Persistent, tag-invalidation-aware cache layered over `cache`. */
  public persistentCache: PersistentCacheManager;
  public events: EventSubscriber;
  public gdpr: GDPREngine;
  public batch: BatchClient;
  private config: StellarIdentityConfig;

  constructor(config: StellarIdentityConfig, options?: { validate?: boolean }) {
    this.config = config;
    if (options?.validate !== false) {
      // Fail fast with an actionable message when the caller passed one of the
      // exported default configs for a network that has no published
      // deployment manifest, instead of a cryptic validation error.
      assertNetworkConfigured(config);
      validateConfig(config);
    }
    this.did = new DIDClient(config);
    this.credentials = new CredentialClient(config);
    this.reputation = new ReputationClient(config);
    this.zkProofs = new ZKProofsClient(config);
    this.schemaRegistry = new SchemaRegistryClient(config);
    this.cache = new CacheManager();
    this.persistentCache = new PersistentCacheManager({
      backend: WebStorageBackend.fromGlobal() ?? undefined,
    });
    this.events = new EventSubscriber(config);
    this.gdpr = new GDPREngine(this.did, this.credentials);
    this.batch = new BatchClient(config, {
      didClient: this.did,
      credentialClient: this.credentials,
    });
  }

  /**
   * Get the current SDK configuration.
   */
  getConfig(): StellarIdentityConfig {
    return { ...this.config };
  }

  /**
   * Switch to a different network at runtime.
   * Re-initializes all client modules with the new network configuration.
   * @param network - The target network (mainnet, testnet, futurenet)
   * @param overrides - Optional configuration overrides
   */
  switchNetwork(
    network: 'mainnet' | 'testnet' | 'futurenet',
    overrides?: Partial<StellarIdentityConfig>,
  ): void {
    const base = DEFAULT_CONFIGS[network];
    if (!base) {
      throw new Error(`Unknown network: ${network}`);
    }

    this.config = mergeConfig(base, overrides || {});
    assertNetworkConfigured(this.config);
    validateConfig(this.config);

    // Re-initialize all clients with new config.
    //
    // `schemaRegistry` and `gdpr` were previously omitted here, which left
    // them holding the *previous* network's config after a switch — so a
    // schema lookup after switching to mainnet silently queried testnet.
    this.did = new DIDClient(this.config);
    this.credentials = new CredentialClient(this.config);
    this.reputation = new ReputationClient(this.config);
    this.zkProofs = new ZKProofsClient(this.config);
    this.schemaRegistry = new SchemaRegistryClient(this.config);
    this.events = new EventSubscriber(this.config);
    this.gdpr = new GDPREngine(this.did, this.credentials);

    // Cached documents and reputation scores are network-scoped, so a switch
    // must not carry them over: a testnet credential status is meaningless on
    // mainnet. See #207.
    this.cache.clearAll();
    this.batch = new BatchClient(this.config, {
      didClient: this.did,
      credentialClient: this.credentials,
    });
  }

  /**
   * Perform a health check against the configured RPC endpoint.
   * @returns Health check result
   */
  async checkHealth(): Promise<HealthCheckResult> {
    return healthCheck(this.config);
  }

  /**
   * Perform a comprehensive health check including config validation.
   * @returns Health check result with config validation status
   */
  async checkHealthComprehensive(): Promise<HealthCheckResult & { configValid: boolean }> {
    return comprehensiveHealthCheck(this.config);
  }

  /**
   * Initialize a complete user identity: create DID and initialize reputation.
   * @param keypair - The user's Stellar keypair
   * @param verificationMethods - Array of verification methods for the DID
   * @param services - Array of service endpoints for the DID
   * @returns Object containing the DID and Stellar address
   */
  async initializeUserIdentity(
    keypair: Keypair,
    verificationMethods: any[],
    services: any[]
  ) {
    const stellarAddress = keypair.publicKey();
    const did = await this.did.createDID(keypair, {
      verificationMethods,
      services
    });

    await this.reputation.initializeReputation(keypair);

    return {
      did,
      address: stellarAddress
    };
  }

  /**
   * Get a complete identity profile for an address.
   * Fetches DID document, reputation data, and credentials in parallel.
   * @param address - The Stellar address to query
   * @returns Identity profile with DID, reputation, and credentials
   */
  async getIdentityProfile(address: string) {
    const [didDocument, reputationData, credentials] = await Promise.all([
      this.did.resolveDID(this.did.generateDID(address)).catch(() => null),
      this.reputation.getReputationData(address).catch(() => null),
      this.credentials.getSubjectCredentials(address).catch(() => [])
    ]);

    return {
      address,
      didDocument,
      reputationData,
      credentialCount: credentials.length,
      credentials
    };
  }

  async performComplianceCheck(address: string) {
    const [reputationSnapshot, credentials] = await Promise.all([
      this.reputation.getReputationScore(address).catch(() => ({ score: 80 })),
      this.credentials.getSubjectCredentials(address).catch(() => [])
    ]);

    const credentialVerifications = await this.credentials.batchVerifyCredentials(credentials);
    const validCredentials = credentialVerifications.filter(v => v.valid).length;
    const revokedCredentials = credentialVerifications.filter(v => v.revoked).length;
    const expiredCredentials = credentialVerifications.filter(v => v.expired).length;

    return {
      address,
      reputationScore: reputationSnapshot.score,
      totalCredentials: credentials.length,
      validCredentials,
      revokedCredentials,
      expiredCredentials,
      complianceScore: this.calculateComplianceScore(reputationSnapshot.score, validCredentials, credentials.length),
      recommendations: this.generateComplianceRecommendations(reputationSnapshot.score, validCredentials, credentials.length)
    };
  }

  private calculateComplianceScore(reputationScore: number, validCredentials: number, totalCredentials: number): number {
    const credentialScore = totalCredentials > 0 ? (validCredentials / totalCredentials) * 50 : 0;
    return Math.min(100, reputationScore * 0.1 + credentialScore);
  }

  private generateComplianceRecommendations(reputationScore: number, validCredentials: number, totalCredentials: number): string[] {
    const recommendations: string[] = [];

    if (reputationScore < 550) {
      recommendations.push('Increase verified on-chain activity to move beyond the emerging trust tier.');
    }

    if (validCredentials < totalCredentials * 0.8) {
      recommendations.push('Refresh revoked or expired credentials to recover credential-weighted reputation.');
    }

    if (totalCredentials < 3) {
      recommendations.push('Add more verifiable credentials to improve diversity and lender confidence.');
    }

    if (recommendations.length === 0) {
      recommendations.push('Identity profile is in good standing.');
    }

    return recommendations;
  }
}

// Multi-network support (#212)
export {
  STELLAR_NETWORKS,
  NETWORK_PRESETS,
  getNetworkPreset,
  isCanonicalNetwork,
  createCustomNetwork,
  resolveNetwork,
  validateNetworkConfig,
  assertNetworkValid,
  assertNetworkCompatible,
  detectNetwork,
  describeNetwork,
} from './networks';
export type {
  StellarNetworkName,
  StellarNetworkConfig,
  NetworkDetectionResult,
} from './networks';

// W3C Bitstring Status List (#267)
export { StatusListClient } from './statusListClient';
export type { StatusListMetadata } from './statusListClient';

// Cross-platform / React Native support (#204)
export {
  detectPlatform,
  resetPlatformCache,
  isReactNative,
  isBrowser,
  isNode,
  getCapabilities,
  bytesToHex,
  hexToBytes,
  bytesToBase64,
  base64ToBytes,
  stringToBytes,
  bytesToString,
  randomBytes,
  sha256,
  assertNetworkReachable,
} from './platform';
export type {
  RuntimePlatform,
  PlatformCapabilities,
  RandomSource,
  NetworkCheckOptions,
} from './platform';

export {
  AsyncStorageBackend,
  AsyncDIDCache,
  BiometricKeyManager,
  encodeSecretForStorage,
} from './reactNative';
export type {
  AsyncStorageLike,
  AsyncCacheEntry,
  BiometricResult,
  LocalAuthenticationLike,
  KeyLoader,
} from './reactNative';
// Privacy Enhancements — Issues #188, #189, #190, #191
export { DataPortabilityManager } from './dataPortability';
export type {
  W3CVerifiableCredential,
  CredentialExportPackage,
} from './dataPortability';

export { ConsentManager } from './consentManager';
export type {
  ConsentScope,
  ConsentRecord as ConsentManagerRecord,
  ConsentHistoryEntry,
} from './consentManager';

export { AnonymousCredentialManager } from './anonymousCredentials';
export type {
  AnonymousCredential,
  AttributeProof,
  AnonymousPresentation,
} from './anonymousCredentials';
// Issue #445 — rich batch proof verification result types
export type {
  ProofOutcomeKind,
  RichVerificationResult,
  BatchProofVerificationResult,
} from './types';
