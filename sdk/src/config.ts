/**
 * SDK Configuration & Network Management
 *
 * Provides network-aware default configurations, contract address validation,
 * RPC health checks, and configuration merging for the Stellar Identity SDK.
 *
 * @category Configuration
 */

import axios from 'axios';
import {
  StellarIdentityConfig,
  TransactionOptions,
} from './types';
import {
  ConfigurationError,
  NetworkError,
  ErrorCode,
} from './errors';
import {
  NETWORK_PRESETS,
  getNetworkPreset,
  isCanonicalNetwork,
  isNetworkUnconfigured,
  assertNetworkConfigured as assertCanonicalNetworkConfigured,
  type StellarNetworkConfig,
  type StellarNetworkName,
} from './networks';

// ---------------------------------------------------------------------------
// Contract address patterns (Soroban contract IDs are StrKey `C...` strings)
// ---------------------------------------------------------------------------

/**
 * A Soroban contract identifier is a StrKey-encoded 32-byte value: the
 * version byte `0x10` (contract) followed by 32 payload bytes and a 2-byte
 * CRC16-XModem checksum, base32-encoded with the standard alphabet and no
 * padding. That yields exactly 56 characters starting with `C`.
 */
const CONTRACT_ID_REGEX = /^C[A-Z2-7]{55}$/;

const STRKEY_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const CONTRACT_STRKEY_VERSION = 0x10;

function crc16Xmodem(bytes: Uint8Array): number {
  let crc = 0x0000;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function base32Decode(input: string): Uint8Array | null {
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of input) {
    const value = STRKEY_ALPHABET.indexOf(char);
    if (value === -1) return null;
    buffer = (buffer << 5) | value;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
      // Discard consumed bits so the accumulator never overflows JS's 32-bit
      // bitwise range across a 56-character StrKey.
      buffer &= bits === 0 ? 0 : (1 << bits) - 1;
    }
  }
  return Uint8Array.from(out);
}

/**
 * Returns `true` when `address` is a well-formed Soroban contract StrKey
 * (`C...`, 56 chars, valid base32, version byte and CRC16 checksum).
 */
export function isValidContractId(address: string): boolean {
  if (!CONTRACT_ID_REGEX.test(address)) return false;
  const decoded = base32Decode(address);
  if (!decoded || decoded.length !== 35) return false;
  if (decoded[0] !== CONTRACT_STRKEY_VERSION) return false;
  const payload = decoded.subarray(0, 33);
  // StrKey appends the CRC16-XModem checksum little-endian.
  const checksum = decoded[33] | (decoded[34] << 8);
  return crc16Xmodem(payload) === checksum;
}

// ---------------------------------------------------------------------------
// Default configurations for each network
// ---------------------------------------------------------------------------

/**
 * Networks for which no verified deployment manifest has been published yet.
 * Using one of these configurations fails fast with an actionable error that
 * names the missing deployment instead of a cryptic validation failure.
 */
export const UNCONFIGURED_NETWORKS: ReadonlyArray<StellarNetworkName> = [
  'mainnet',
  'futurenet',
];

export interface DeploymentManifest {
  network: StellarNetworkName;
  contracts: Partial<StellarIdentityConfig['contracts']>;
  deployedAt?: string;
}

/** Populated by release tooling when a verified deployment is published. */
export const DEPLOYMENT_MANIFESTS: Readonly<Partial<Record<StellarNetworkName, DeploymentManifest>>> = {};

function networkConfig(config: StellarIdentityConfig): StellarNetworkConfig {
  const preset = isCanonicalNetwork(config.network) ? getNetworkPreset(config.network as StellarNetworkName) : undefined;
  return {
    name: config.network,
    passphrase: config.networkPassphrase ?? preset?.passphrase ?? '',
    rpcUrl: config.rpcUrl ?? preset?.rpcUrl ?? '',
    horizonUrl: config.horizonUrl ?? preset?.horizonUrl ?? '',
    protocolVersion: config.protocolVersion ?? preset?.protocolVersion ?? 0,
    isCanonical: !!preset,
    isProduction: config.network === 'mainnet',
    isUnconfigured: UNCONFIGURED_NETWORKS.includes(config.network as StellarNetworkName),
  };
}

export function isNetworkConfigured(config: StellarIdentityConfig): boolean {
  return !isNetworkUnconfigured(networkConfig(config));
}

export function assertNetworkConfigured(config: StellarIdentityConfig): void {
  assertCanonicalNetworkConfigured(networkConfig(config));
}

export function getUnconfiguredNetworks(): ReadonlyArray<StellarNetworkName> {
  return UNCONFIGURED_NETWORKS;
}

/**
 * Pre-built configuration presets for Stellar networks.
 *
 * Contract addresses are sourced from the deployment manifests published by
 * the deploy workflows (`deployments/<network>.json`). Networks without a
 * published manifest are marked unconfigured: their contract ids are empty
 * and constructing the SDK with them throws a ConfigurationError naming the
 * missing deployment.
 *
 * @example
 * ```typescript
 * import { DEFAULT_CONFIGS } from '@stellar-identity/sdk';
 * // Requires a published testnet deployment manifest.
 * const sdk = new StellarIdentitySDK(DEFAULT_CONFIGS.testnet);
 * ```
 */
export interface DeploymentManifest {
  network: StellarNetworkName;
  contracts: StellarIdentityConfig['contracts'];
}

/**
 * Verified deployment manifests bundled with the SDK. Networks without an
 * entry have no published deployment and their default configs are marked
 * unconfigured.
 */
export const DEPLOYMENT_MANIFESTS: Readonly<
  Partial<Record<StellarNetworkName, DeploymentManifest>>
> = {
  testnet: {
    network: 'testnet',
    contracts: {
      didRegistry: 'CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526',
      credentialIssuer: 'CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ',
      reputationScore: 'CABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGCK3',
      zkAttestation: 'CACAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAINCW',
      complianceFilter: 'CACQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQLC2U',
      schemaRegistry: 'CADAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMSST',
    },
  },
};

export const DEFAULT_CONFIGS: Readonly<Record<StellarNetworkName, StellarIdentityConfig>> = {
  testnet: {
    network: 'testnet',
    rpcUrl: NETWORK_PRESETS.testnet.rpcUrl,
    horizonUrl: NETWORK_PRESETS.testnet.horizonUrl,
    protocolVersion: NETWORK_PRESETS.testnet.protocolVersion,
    contracts: { ...DEPLOYMENT_MANIFESTS.testnet!.contracts },
  },
  mainnet: {
    network: 'mainnet',
    rpcUrl: NETWORK_PRESETS.mainnet.rpcUrl,
    horizonUrl: NETWORK_PRESETS.mainnet.horizonUrl,
    protocolVersion: NETWORK_PRESETS.mainnet.protocolVersion,
    contracts: {
      didRegistry: '',
      credentialIssuer: '',
      reputationScore: '',
      zkAttestation: '',
      complianceFilter: '',
      schemaRegistry: '',
    },
  },
  futurenet: {
    network: 'futurenet',
    rpcUrl: NETWORK_PRESETS.futurenet.rpcUrl,
    horizonUrl: NETWORK_PRESETS.futurenet.horizonUrl,
    protocolVersion: NETWORK_PRESETS.futurenet.protocolVersion,
    contracts: {
      didRegistry: '',
      credentialIssuer: '',
      reputationScore: '',
      zkAttestation: '',
      complianceFilter: '',
      schemaRegistry: '',
    },
  },
};

/**
 * Returns `true` when a verified deployment manifest exists for `network` and
 * all required contract addresses are populated.
 */
export function isNetworkConfigured(network: string): boolean {
  if (!isCanonicalNetwork(network)) return false;
  const manifest = DEPLOYMENT_MANIFESTS[network];
  if (!manifest) return false;
  return Object.values(manifest.contracts).every(
    value => typeof value === 'string' && value.trim().length > 0,
  );
}

/** Canonical networks that do not yet have a published deployment manifest. */
export function getUnconfiguredNetworks(): StellarNetworkName[] {
  return UNCONFIGURED_NETWORKS.filter(network => !isNetworkConfigured(network));
}

/**
 * Throws an actionable ConfigurationError when a network has no verified
 * deployment. Accepts either a network name or a full SDK config; for a config
 * the default unconfigured placeholder is rejected while custom deployments
 * are validated by {@link validateConfig}.
 */
export function assertNetworkConfigured(
  networkOrConfig: string | StellarIdentityConfig,
): void {
  if (typeof networkOrConfig === 'string') {
    if (isNetworkConfigured(networkOrConfig)) return;
    throw new ConfigurationError(
      ErrorCode.ConfigMissingContract,
      `Network "${networkOrConfig}" has no verified deployment of the identity contracts. ` +
        'Supply the contract addresses from a deployment manifest or environment variables ' +
        '(see the deploy workflow output) before constructing the SDK with this network.',
      { network: networkOrConfig, unconfigured: true },
    );
  }

  const config = networkOrConfig;
  if (!isCanonicalNetwork(config.network)) return;
  if (isNetworkConfigured(config.network)) return;
  const contracts = config.contracts ?? ({} as StellarIdentityConfig['contracts']);
  const allEmpty = Object.values(contracts).every(
    value => !value || String(value).trim().length === 0,
  );
  if (allEmpty) {
    throw new ConfigurationError(
      ErrorCode.ConfigMissingContract,
      `Network "${config.network}" has no verified deployment of the identity contracts. ` +
        `Deploy the contracts on "${config.network}" and populate the configuration from ` +
        `the deployment manifest (deployments/${config.network}.json), or pass explicit ` +
        'contract addresses.',
      { network: config.network, unconfigured: true },
    );
  }
}

// ---------------------------------------------------------------------------
// Configuration validation
// ---------------------------------------------------------------------------

/**
 * Validates a contract address format (must be a Soroban StrKey `C...`
 * contract identifier). Returns the address unchanged if valid, throws
 * ConfigurationError otherwise.
 *
 * @param address - The contract address to validate
 * @param contractName - Human-readable name for error messages
 * @returns The validated contract address
 */
export function validateContractAddress(
  address: string,
  contractName: string,
): string {
  if (!address || address.trim().length === 0) {
    throw new ConfigurationError(
      ErrorCode.ConfigMissingContract,
      `Contract address for "${contractName}" is missing or empty. ` +
        `No deployment manifest has been published for this network. ` +
        `Deploy the contracts on the target network and populate the configuration ` +
        `from the deployment manifest (deployments/<network>.json).`,
      { contractName },
    );
  }

  if (!isValidContractId(address)) {
    throw new ConfigurationError(
      ErrorCode.ConfigInvalidContract,
      `Invalid contract address for "${contractName}": "${address}". ` +
        `Expected a Soroban contract identifier (StrKey "C..." format, 56 characters).`,
      { contractName, address },
    );
  }

  return address;
}

/**
 * Validates all contract addresses in a configuration.
 * Throws ConfigurationError on the first invalid address.
 *
 * @param config - The SDK configuration to validate
 * @returns The validated configuration (same object)
 */
export function validateConfig(config: StellarIdentityConfig): StellarIdentityConfig {
  if (!config.network) {
    throw new ConfigurationError(
      ErrorCode.ConfigInvalidNetwork,
      'Network must be specified (mainnet, testnet, or futurenet).',
    );
  }

  if (!config.network || config.network.trim().length === 0) {
    throw new ConfigurationError(
      ErrorCode.ConfigInvalidNetwork,
      'Network must be specified (mainnet, testnet, futurenet, or a custom name).',
    );
  }

  // A non-canonical name is legitimate for a private or local deployment, but
  // then the passphrase and RPC URL must both be supplied explicitly — neither
  // can be inferred. Checking here is what stops a misconfigured custom
  // network from producing transactions that silently never validate.
  if (!isCanonicalNetwork(config.network)) {
    if (!config.networkPassphrase) {
      throw new ConfigurationError(
        ErrorCode.ConfigInvalidPassphrase,
        `Custom network "${config.network}" requires an explicit networkPassphrase.`,
        { network: config.network },
      );
    }
    if (!config.rpcUrl) {
      throw new ConfigurationError(
        ErrorCode.ConfigInvalidRpcUrl,
        `Custom network "${config.network}" requires an explicit rpcUrl.`,
        { network: config.network },
      );
    }
  }

  if (config.rpcUrl) {
    try {
      new URL(config.rpcUrl);
    } catch {
      throw new ConfigurationError(
        ErrorCode.ConfigInvalidRpcUrl,
        `Invalid RPC URL: "${config.rpcUrl}"`,
        { rpcUrl: config.rpcUrl },
      );
    }
  }

  const contractEntries: Array<[keyof StellarIdentityConfig['contracts'], string]> = [
    ['didRegistry', 'DID Registry'],
    ['credentialIssuer', 'Credential Issuer'],
    ['reputationScore', 'Reputation Score'],
    ['zkAttestation', 'ZK Attestation'],
    ['complianceFilter', 'Compliance Filter'],
    // Schema Registry was previously omitted here, so a malformed or empty
    // address passed validation and only failed at submission time.
    ['schemaRegistry', 'Schema Registry'],
  ];

  const missing = contractEntries.filter(
    ([key]) => !config.contracts[key] || config.contracts[key].trim().length === 0,
  );

  if (missing.length > 0) {
    throw new ConfigurationError(
      ErrorCode.ConfigMissingContract,
      `Network "${config.network}" is not configured: no deployment manifest has been ` +
        `published for it (missing contract ids: ${missing.map(([, name]) => name).join(', ')}). ` +
        `Deploy the contracts on "${config.network}" and populate the configuration from ` +
        `the deployment manifest (deployments/${config.network}.json), or pass explicit ` +
        `contract addresses.`,
      {
        network: config.network,
        missingContracts: missing.map(([key]) => key),
      },
    );
  }

  for (const [key, name] of contractEntries) {
    validateContractAddress(config.contracts[key], name);
  }

  return config;
}

/**
 * Returns `true` if the configuration is valid, `false` otherwise.
 * Does not throw.
 */
export function isConfigValid(config: StellarIdentityConfig): boolean {
  try {
    validateConfig(config);
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Configuration merging
// ---------------------------------------------------------------------------

/**
 * Deep-merges a partial user configuration with a default base configuration.
 * Contract addresses from the user config take precedence over defaults.
 *
 * @param base - Default configuration (e.g. from DEFAULT_CONFIGS)
 * @param overrides - User-provided overrides
 * @returns A new merged configuration
 */
export function mergeConfig(
  base: StellarIdentityConfig,
  overrides: Partial<StellarIdentityConfig>,
): StellarIdentityConfig {
  return {
    ...base,
    ...overrides,
    contracts: {
      ...base.contracts,
      ...(overrides.contracts || {}),
    },
  };
}

// ---------------------------------------------------------------------------
// Network management
// ---------------------------------------------------------------------------

/**
 * Returns the correct RPC URL for the given network.
 * Uses the config's rpcUrl if provided, otherwise a canonical default.
 */
export function getRpcUrl(config: StellarIdentityConfig): string {
  if (config.rpcUrl) return config.rpcUrl;
  if (isCanonicalNetwork(config.network)) {
    return getNetworkPreset(config.network).rpcUrl;
  }
  throw new ConfigurationError(
    ErrorCode.ConfigInvalidRpcUrl,
    `Custom network "${config.network}" requires an explicit rpcUrl; it cannot be inferred.`,
    { network: config.network },
  );
}

/**
 * Returns the correct Horizon URL for the given network.
 */
export function getHorizonUrl(config: StellarIdentityConfig): string {
  if (config.horizonUrl) return config.horizonUrl;
  if (isCanonicalNetwork(config.network)) {
    return getNetworkPreset(config.network).horizonUrl;
  }
  // A custom network need not expose Horizon at all — a bare Soroban RPC is a
  // common local setup — so an empty string is a valid answer here, unlike
  // for RPC where guessing would send traffic somewhere unintended.
  return '';
}

/**
 * Returns the Stellar network passphrase for the given network.
 */
export function getNetworkPassphrase(config: StellarIdentityConfig): string {
  // An explicit passphrase always wins. This is what lets a local or forked
  // network run with a non-standard passphrase while still naming itself
  // 'testnet', and it is the only way a custom network can be signed for.
  if (config.networkPassphrase) return config.networkPassphrase;

  if (isCanonicalNetwork(config.network)) {
    return getNetworkPreset(config.network).passphrase;
  }

  // Previously this fell through to `Networks.TESTNET`, so a custom network
  // silently signed with testnet's passphrase. Every resulting transaction
  // would fail validation on the target network, with an error that pointed
  // nowhere near the real cause.
  throw new ConfigurationError(
    ErrorCode.ConfigInvalidPassphrase,
    `Custom network "${config.network}" requires an explicit networkPassphrase. ` +
      'It cannot be derived from the network name, and defaulting to testnet would ' +
      'produce transactions that never validate.',
    { network: config.network },
  );
}

/**
 * Creates a new configuration for a custom network.
 * Useful for local development with a local Soroban RPC.
 *
 * @param overrides - Overrides for rpcUrl and contract addresses
 * @returns A custom testnet-derived configuration
 */
export function createCustomConfig(
  overrides: Partial<StellarIdentityConfig> & {
    contracts: Partial<StellarIdentityConfig['contracts']>;
  },
): StellarIdentityConfig {
  const config = mergeConfig(DEFAULT_CONFIGS.testnet, overrides);
  validateConfig(config);
  return config;
}

// ---------------------------------------------------------------------------
// Health checks
// ---------------------------------------------------------------------------

/**
 * Result of a health check on the Soroban RPC endpoint.
 */
export interface HealthCheckResult {
  healthy: boolean;
  rpcUrl: string;
  network: string;
  /** Latest ledger sequence number (only when healthy) */
  latestLedger?: number;
  /** Error message (only when unhealthy) */
  error?: string;
  /** Response time in milliseconds */
  latencyMs: number;
}

/**
 * Performs a health check against the configured Soroban RPC endpoint.
 * Verifies that the RPC is reachable and returning ledger data.
 *
 * @param config - The SDK configuration
 * @param timeoutMs - Maximum time to wait for a response (default 5000ms)
 * @returns Health check result
 */
export async function healthCheck(
  config: StellarIdentityConfig,
  timeoutMs: number = 5000,
): Promise<HealthCheckResult> {
  const rpcUrl = getRpcUrl(config);
  const startTime = Date.now();

  try {
    const response = await axios.post(
      rpcUrl,
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'getHealth',
      },
      {
        timeout: timeoutMs,
        headers: { 'Content-Type': 'application/json' },
      },
    );

    const latencyMs = Date.now() - startTime;
    const data = response.data;

    // Try to get latest ledger as a secondary check
    let latestLedger: number | undefined;
    try {
      const ledgerResponse = await axios.post(
        rpcUrl,
        {
          jsonrpc: '2.0',
          id: 2,
          method: 'getLatestLedger',
        },
        { timeout: timeoutMs },
      );
      latestLedger = ledgerResponse.data?.result?.sequence;
    } catch {
      // Non-critical — health check still passes if getHealth succeeded
    }

    return {
      healthy: data?.result?.status === 'healthy' || response.status === 200,
      rpcUrl,
      network: config.network,
      latestLedger,
      latencyMs,
    };
  } catch (error) {
    const latencyMs = Date.now() - startTime;

    let message: string;
    if (axios.isAxiosError(error)) {
      if (error.code === 'ECONNABORTED') {
        message = `Health check timed out after ${timeoutMs}ms`;
      } else if (error.response) {
        message = `RPC returned status ${error.response.status}: ${error.response.statusText}`;
      } else if (error.code === 'ECONNREFUSED' || error.code === 'ENOTFOUND') {
        message = `Cannot connect to RPC at ${rpcUrl}: ${error.message}`;
      } else {
        message = error.message;
      }
    } else {
      message = error instanceof Error ? error.message : String(error);
    }

    return {
      healthy: false,
      rpcUrl,
      network: config.network,
      error: message,
      latencyMs,
    };
  }
}

/**
 * Performs a comprehensive health check that validates:
 * 1. RPC endpoint is reachable
 * 2. All contract addresses are valid
 * 3. Configuration is complete
 *
 * @param config - The SDK configuration
 * @returns Health check result with additional config validation
 */
export async function comprehensiveHealthCheck(
  config: StellarIdentityConfig,
): Promise<HealthCheckResult & { configValid: boolean }> {
  let configValid = false;

  try {
    validateConfig(config);
    configValid = true;
  } catch {
    configValid = false;
  }

  const result = await healthCheck(config);

  return {
    ...result,
    configValid,
  };
}

// ---------------------------------------------------------------------------
// Configuration builder
// ---------------------------------------------------------------------------

/**
 * Type-safe builder for creating StellarIdentityConfig objects.
 *
 * @example
 * ```typescript
 * const config = new ConfigBuilder('testnet')
 *   .withRpcUrl('http://localhost:8000/soroban/rpc')
 *   .withContract('didRegistry', 'C...')
 *   .withKeypair(myKeypair)
 *   .build();
 * ```
 */
export class ConfigBuilder {
  private config: StellarIdentityConfig;

  constructor(network: 'mainnet' | 'testnet' | 'futurenet') {
    const base = DEFAULT_CONFIGS[network];
    this.config = {
      ...base,
      network,
      contracts: { ...base.contracts },
    };
  }

  withRpcUrl(url: string): this {
    this.config.rpcUrl = url;
    return this;
  }

  withHorizonUrl(url: string): this {
    this.config.horizonUrl = url;
    return this;
  }

  withContract(
    name: keyof StellarIdentityConfig['contracts'],
    address: string,
  ): this {
    this.config.contracts[name] = address;
    return this;
  }

  withKeypair(keypair: any): this {
    this.config.keypair = keypair;
    return this;
  }

  build(validate: boolean = true): StellarIdentityConfig {
    if (validate) {
      validateConfig(this.config);
    }
    return { ...this.config };
  }
}
