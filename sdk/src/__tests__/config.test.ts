/**
 * Tests for the SDK Configuration & Network Management module (Issue #26).
 */

import {
  DEFAULT_CONFIGS,
  validateContractAddress,
  validateConfig,
  isConfigValid,
  mergeConfig,
  getRpcUrl,
  getHorizonUrl,
  getNetworkPassphrase,
  createCustomConfig,
  ConfigBuilder,
  healthCheck,
  comprehensiveHealthCheck,
  DEPLOYMENT_MANIFESTS,
  isNetworkConfigured,
  assertNetworkConfigured,
} from '../config';
import { ConfigurationError, ErrorCode } from '../errors';
import { StellarIdentityConfig } from '../types';
import { StellarIdentitySDK } from '../index';
import { Networks } from 'stellar-sdk';
import * as fs from 'fs';
import * as path from 'path';

// Mock stellar-sdk so config.ts can resolve the named Networks export
// in the ts-jest environment while keeping real implementations.
jest.mock('stellar-sdk', () => ({
  ...jest.requireActual('stellar-sdk'),
  Networks: {
    PUBLIC: 'Public Global Stellar Network ; September 2015',
    TESTNET: 'Test SDF Network ; September 2015',
    FUTURENET: 'Test SDF Future Network ; October 2022',
  },
}));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// A syntactically valid Soroban contract id (StrKey `C...` format).
const VALID_CONTRACT_ID = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM';
const INVALID_CONTRACT_ID = 'too_short';
const EMPTY_CONTRACT_ID = '';
// A 64-char hex string that is NOT a valid Soroban contract identifier.
const ARBITRARY_HEX_ID = '7d0e6362929e37a88070052636437d0a4596628f783b87762897e9524e10822a';

function makeValidConfig(overrides: Partial<StellarIdentityConfig> = {}): StellarIdentityConfig {
  return {
    ...DEFAULT_CONFIGS.testnet,
    ...overrides,
    contracts: {
      ...DEFAULT_CONFIGS.testnet.contracts,
      ...(overrides.contracts || {}),
    },
  };
}

// ---------------------------------------------------------------------------
// DEFAULT_CONFIGS
// ---------------------------------------------------------------------------

describe('DEFAULT_CONFIGS', () => {
  it('should have testnet, mainnet, and futurenet presets', () => {
    expect(DEFAULT_CONFIGS.testnet).toBeDefined();
    expect(DEFAULT_CONFIGS.mainnet).toBeDefined();
    expect(DEFAULT_CONFIGS.futurenet).toBeDefined();
  });

  it('testnet should have valid Soroban contract addresses', () => {
    const cfg = DEFAULT_CONFIGS.testnet;
    expect(cfg.network).toBe('testnet');
    expect(cfg.contracts.didRegistry).toMatch(/^C[A-Z2-7]{55}$/);
    expect(cfg.contracts.credentialIssuer).toMatch(/^C[A-Z2-7]{55}$/);
    expect(cfg.contracts.reputationScore).toMatch(/^C[A-Z2-7]{55}$/);
    expect(cfg.contracts.zkAttestation).toMatch(/^C[A-Z2-7]{55}$/);
    expect(cfg.contracts.complianceFilter).toMatch(/^C[A-Z2-7]{55}$/);
    expect(cfg.rpcUrl).toBe('https://soroban-testnet.stellar.org');
    expect(cfg.horizonUrl).toBe('https://horizon-testnet.stellar.org');
  });

  it('mainnet should be marked unconfigured (not yet deployed)', () => {
    const cfg = DEFAULT_CONFIGS.mainnet;
    expect(cfg.network).toBe('mainnet');
    expect(cfg.rpcUrl).toBe('https://soroban-rpc.stellar.org');
    expect(cfg.horizonUrl).toBe('https://horizon.stellar.org');
    expect(isNetworkConfigured('mainnet')).toBe(false);
  });

  it('futurenet should be marked unconfigured (not yet deployed)', () => {
    const cfg = DEFAULT_CONFIGS.futurenet;
    expect(cfg.network).toBe('futurenet');
    expect(cfg.rpcUrl).toBe('https://rpc-futurenet.stellar.org');
    expect(isNetworkConfigured('futurenet')).toBe(false);
  });

  it('testnet should be marked configured', () => {
    expect(isNetworkConfigured('testnet')).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Deployment manifests
// ---------------------------------------------------------------------------

describe('DEPLOYMENT_MANIFESTS', () => {
  const manifestDir = path.resolve(__dirname, '../../../deployments');

  it('should match the SDK default configuration for each network', () => {
    for (const network of ['testnet', 'mainnet', 'futurenet'] as const) {
      const manifestPath = path.join(manifestDir, `${network}.json`);
      if (!fs.existsSync(manifestPath)) {
        // No manifest published yet: the SDK config must be unconfigured.
        expect(isNetworkConfigured(network)).toBe(false);
        continue;
      }
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      expect(DEPLOYMENT_MANIFESTS[network]).toEqual(manifest);
      expect(DEFAULT_CONFIGS[network].contracts).toEqual(manifest.contracts);
    }
  });
});

// ---------------------------------------------------------------------------
// StellarIdentitySDK construction with default configs
// ---------------------------------------------------------------------------

describe('StellarIdentitySDK with DEFAULT_CONFIGS', () => {
  it('should construct with the testnet default config', () => {
    expect(() => new StellarIdentitySDK(DEFAULT_CONFIGS.testnet)).not.toThrow();
  });

  it('should throw an actionable error naming the missing deployment for mainnet', () => {
    expect(() => new StellarIdentitySDK(DEFAULT_CONFIGS.mainnet)).toThrow(ConfigurationError);
    try {
      new StellarIdentitySDK(DEFAULT_CONFIGS.mainnet);
    } catch (e) {
      const err = e as ConfigurationError;
      expect(err.code).toBe(ErrorCode.ConfigMissingContract);
      expect(err.message).toMatch(/mainnet/i);
      expect(err.message).toMatch(/deploy/i);
    }
  });

  it('should throw an actionable error naming the missing deployment for futurenet', () => {
    expect(() => new StellarIdentitySDK(DEFAULT_CONFIGS.futurenet)).toThrow(ConfigurationError);
    try {
      new StellarIdentitySDK(DEFAULT_CONFIGS.futurenet);
    } catch (e) {
      const err = e as ConfigurationError;
      expect(err.code).toBe(ErrorCode.ConfigMissingContract);
      expect(err.message).toMatch(/futurenet/i);
      expect(err.message).toMatch(/deploy/i);
    }
  });

  it('assertNetworkConfigured should throw for unconfigured networks', () => {
    expect(() => assertNetworkConfigured('mainnet')).toThrow(ConfigurationError);
    expect(() => assertNetworkConfigured('futurenet')).toThrow(ConfigurationError);
    expect(() => assertNetworkConfigured('testnet')).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// validateContractAddress
// ---------------------------------------------------------------------------

describe('validateContractAddress', () => {
  it('should accept a valid Soroban contract id', () => {
    expect(() => validateContractAddress(VALID_CONTRACT_ID, 'TestContract')).not.toThrow();
    expect(validateContractAddress(VALID_CONTRACT_ID, 'TestContract')).toBe(VALID_CONTRACT_ID);
  });

  it('should reject an arbitrary 64-char hex string', () => {
    expect(() => validateContractAddress(ARBITRARY_HEX_ID, 'TestContract'))
      .toThrow(ConfigurationError);
    try {
      validateContractAddress(ARBITRARY_HEX_ID, 'TestContract');
    } catch (e) {
      expect((e as ConfigurationError).code).toBe(ErrorCode.ConfigInvalidContract);
    }
  });

  it('should throw on empty address', () => {
    expect(() => validateContractAddress(EMPTY_CONTRACT_ID, 'MyContract'))
      .toThrow(ConfigurationError);
    try {
      validateContractAddress(EMPTY_CONTRACT_ID, 'MyContract');
    } catch (e) {
      expect((e as ConfigurationError).code).toBe(ErrorCode.ConfigMissingContract);
      expect((e as ConfigurationError).details.contractName).toBe('MyContract');
    }
  });

  it('should throw on non-hex address', () => {
    expect(() => validateContractAddress('not-a-valid-hex-address-at-all-but-64-chars-long!!!', 'C'))
      .toThrow(ConfigurationError);
  });

  it('should throw on wrong-length address', () => {
    expect(() => validateContractAddress('abcd1234', 'ShortContract'))
      .toThrow(ConfigurationError);
  });

  it('should throw on whitespace-only address', () => {
    expect(() => validateContractAddress('   ', 'SpaceContract'))
      .toThrow(ConfigurationError);
  });
});

// ---------------------------------------------------------------------------
// validateConfig
// ---------------------------------------------------------------------------

describe('validateConfig', () => {
  it('should accept a valid testnet config', () => {
    expect(() => validateConfig(DEFAULT_CONFIGS.testnet)).not.toThrow();
  });

  it('should throw on missing network', () => {
    const bad = { ...DEFAULT_CONFIGS.testnet, network: '' as any };
    expect(() => validateConfig(bad)).toThrow(ConfigurationError);
  });

  it('should throw on invalid network name', () => {
    const bad = { ...DEFAULT_CONFIGS.testnet, network: 'ropsten' as any };
    expect(() => validateConfig(bad)).toThrow(ConfigurationError);
  });

  it('should throw on invalid RPC URL', () => {
    const bad = { ...DEFAULT_CONFIGS.testnet, rpcUrl: 'not-a-url' };
    expect(() => validateConfig(bad)).toThrow(ConfigurationError);
  });

  it('should throw on missing contract address', () => {
    const bad = makeValidConfig({
      contracts: {
        ...DEFAULT_CONFIGS.testnet.contracts,
        didRegistry: '',
      },
    });
    expect(() => validateConfig(bad)).toThrow(ConfigurationError);
  });

  it('should throw on invalid contract address', () => {
    const bad = makeValidConfig({
      contracts: {
        ...DEFAULT_CONFIGS.testnet.contracts,
        didRegistry: INVALID_CONTRACT_ID,
      },
    });
    expect(() => validateConfig(bad)).toThrow(ConfigurationError);
  });

  it('should validate all 5 contract addresses', () => {
    const cfg = makeValidConfig();
    // Should not throw — all addresses are valid
    expect(() => validateConfig(cfg)).not.toThrow();
  });

  it('should throw on mainnet with empty addresses', () => {
    // Mainnet has empty addresses (not yet deployed), so validation should fail
    expect(() => validateConfig(DEFAULT_CONFIGS.mainnet)).toThrow(ConfigurationError);
  });

  it('should throw on futurenet with empty addresses', () => {
    expect(() => validateConfig(DEFAULT_CONFIGS.futurenet)).toThrow(ConfigurationError);
  });
});

// ---------------------------------------------------------------------------
// isConfigValid
// ---------------------------------------------------------------------------

describe('isConfigValid', () => {
  it('should return true for valid config', () => {
    expect(isConfigValid(DEFAULT_CONFIGS.testnet)).toBe(true);
  });

  it('should return false for invalid config', () => {
    const bad = { ...DEFAULT_CONFIGS.testnet, network: 'invalid' as any };
    expect(isConfigValid(bad)).toBe(false);
  });

  it('should return false for config with missing contracts', () => {
    const bad = makeValidConfig({
      contracts: {
        ...DEFAULT_CONFIGS.testnet.contracts,
        didRegistry: '',
      },
    });
    expect(isConfigValid(bad)).toBe(false);
  });

  it('should not throw', () => {
    const bad = { ...DEFAULT_CONFIGS.testnet, network: 'invalid' as any };
    expect(() => isConfigValid(bad)).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// mergeConfig
// ---------------------------------------------------------------------------

describe('mergeConfig', () => {
  it('should merge partial overrides with base config', () => {
    const merged = mergeConfig(DEFAULT_CONFIGS.testnet, {
      rpcUrl: 'http://localhost:8000/soroban/rpc',
    });

    expect(merged.network).toBe('testnet');
    expect(merged.rpcUrl).toBe('http://localhost:8000/soroban/rpc');
    expect(merged.contracts.didRegistry).toBe(DEFAULT_CONFIGS.testnet.contracts.didRegistry);
  });

  it('should override contract addresses', () => {
    const newAddr = VALID_CONTRACT_ID;
    const merged = mergeConfig(DEFAULT_CONFIGS.testnet, {
      contracts: {
        didRegistry: newAddr,
        credentialIssuer: DEFAULT_CONFIGS.testnet.contracts.credentialIssuer,
        reputationScore: DEFAULT_CONFIGS.testnet.contracts.reputationScore,
        zkAttestation: DEFAULT_CONFIGS.testnet.contracts.zkAttestation,
        complianceFilter: DEFAULT_CONFIGS.testnet.contracts.complianceFilter,
      },
    });

    expect(merged.contracts.didRegistry).toBe(newAddr);
    expect(merged.contracts.credentialIssuer).toBe(DEFAULT_CONFIGS.testnet.contracts.credentialIssuer);
  });

  it('should not mutate the base config', () => {
    const base = { ...DEFAULT_CONFIGS.testnet };
    mergeConfig(base, { rpcUrl: 'http://custom.example.com' });

    expect(base.rpcUrl).toBe(DEFAULT_CONFIGS.testnet.rpcUrl);
  });

  it('should merge keypair override', () => {
    const mockKp = { publicKey: () => 'GABC', secret: () => 'SABC' };
    const merged = mergeConfig(DEFAULT_CONFIGS.testnet, { keypair: mockKp as any });

    expect(merged.keypair).toBe(mockKp);
  });
});

// ---------------------------------------------------------------------------
// getRpcUrl / getHorizonUrl / getNetworkPassphrase
// ---------------------------------------------------------------------------

describe('RPC and Horizon URL resolution', () => {
  it('getRpcUrl should return config rpcUrl if set', () => {
    const url = getRpcUrl({ ...DEFAULT_CONFIGS.testnet, rpcUrl: 'http://localhost:8000' });
    expect(url).toBe('http://localhost:8000');
  });

  it('getRpcUrl should return default for testnet', () => {
    const url = getRpcUrl({ ...DEFAULT_CONFIGS.testnet, rpcUrl: undefined });
    expect(url).toBe('https://soroban-testnet.stellar.org');
  });

  it('getRpcUrl should return default for mainnet', () => {
    const url = getRpcUrl({ ...DEFAULT_CONFIGS.mainnet, rpcUrl: undefined });
    expect(url).toBe('https://soroban-rpc.stellar.org');
  });

  it('getRpcUrl should return default for futurenet', () => {
    const url = getRpcUrl({ ...DEFAULT_CONFIGS.futurenet, rpcUrl: undefined });
    expect(url).toBe('https://rpc-futurenet.stellar.org');
  });

  it('getHorizonUrl should return default for each network', () => {
    expect(getHorizonUrl({ ...DEFAULT_CONFIGS.testnet, horizonUrl: undefined }))
      .toBe('https://horizon-testnet.stellar.org');
    expect(getHorizonUrl({ ...DEFAULT_CONFIGS.mainnet, horizonUrl: undefined }))
      .toBe('https://horizon.stellar.org');
    expect(getHorizonUrl({ ...DEFAULT_CONFIGS.futurenet, horizonUrl: undefined }))
      .toBe('https://horizon-futurenet.stellar.org');
  });

  it('getHorizonUrl should return config horizonUrl if set', () => {
    const url = getHorizonUrl({ ...DEFAULT_CONFIGS.testnet, horizonUrl: 'http://local:8000' });
    expect(url).toBe('http://local:8000');
  });

  it('getNetworkPassphrase should return correct passphrase for each network', () => {
    expect(getNetworkPassphrase(DEFAULT_CONFIGS.testnet)).toBe(Networks.TESTNET);
    expect(getNetworkPassphrase(DEFAULT_CONFIGS.mainnet)).toBe(Networks.PUBLIC);
    expect(getNetworkPassphrase(DEFAULT_CONFIGS.futurenet)).toBe(Networks.FUTURENET);
  });
});

// ---------------------------------------------------------------------------
// createCustomConfig
// ---------------------------------------------------------------------------

describe('createCustomConfig', () => {
  it('should create a config derived from testnet', () => {
    const newAddr = VALID_CONTRACT_ID;
    const custom = createCustomConfig({
      rpcUrl: 'http://localhost:8000/soroban/rpc',
      contracts: {
        didRegistry: newAddr,
        credentialIssuer: DEFAULT_CONFIGS.testnet.contracts.credentialIssuer,
        reputationScore: DEFAULT_CONFIGS.testnet.contracts.reputationScore,
        zkAttestation: DEFAULT_CONFIGS.testnet.contracts.zkAttestation,
        complianceFilter: DEFAULT_CONFIGS.testnet.contracts.complianceFilter,
      },
    });

    expect(custom.network).toBe('testnet');
    expect(custom.rpcUrl).toBe('http://localhost:8000/soroban/rpc');
    expect(custom.contracts.didRegistry).toBe(VALID_CONTRACT_ID);
    expect(custom.contracts.credentialIssuer).toBe(DEFAULT_CONFIGS.testnet.contracts.credentialIssuer);
  });

  it('should throw if resulting config is invalid', () => {
    expect(() =>
      createCustomConfig({
        rpcUrl: 'not-a-url',
        contracts: {
          didRegistry: '',
          credentialIssuer: DEFAULT_CONFIGS.testnet.contracts.credentialIssuer,
          reputationScore: DEFAULT_CONFIGS.testnet.contracts.reputationScore,
          zkAttestation: DEFAULT_CONFIGS.testnet.contracts.zkAttestation,
          complianceFilter: DEFAULT_CONFIGS.testnet.contracts.complianceFilter,
        },
      }),
    ).toThrow();
  });
});

// ---------------------------------------------------------------------------
// ConfigBuilder
// ---------------------------------------------------------------------------

describe('ConfigBuilder', () => {
  it('should build a valid config with defaults', () => {
    const config = new ConfigBuilder('testnet').build();
    expect(config.network).toBe('testnet');
    expect(config.contracts.didRegistry).toBe(DEFAULT_CONFIGS.testnet.contracts.didRegistry);
  });

  it('should allow overriding RPC URL', () => {
    const config = new ConfigBuilder('testnet')
      .withRpcUrl('http://localhost:8000/soroban/rpc')
      .build();

    expect(config.rpcUrl).toBe('http://localhost:8000/soroban/rpc');
  });

  it('should allow overriding contract addresses', () => {
    const newAddr = VALID_CONTRACT_ID;
    const config = new ConfigBuilder('testnet')
      .withContract('didRegistry', newAddr)
      .withContract('credentialIssuer', newAddr)
      .build();

    expect(config.contracts.didRegistry).toBe(newAddr);
    expect(config.contracts.credentialIssuer).toBe(newAddr);
  });

  it('should allow overriding horizon URL', () => {
    const config = new ConfigBuilder('testnet')
      .withHorizonUrl('http://localhost:8000')
      .build();

    expect(config.horizonUrl).toBe('http://localhost:8000');
  });

  it('should allow attaching a keypair', () => {
    const mockKp = { publicKey: () => 'GABC', secret: () => 'SABC' };
    const config = new ConfigBuilder('testnet')
      .withKeypair(mockKp)
      .build();

    expect(config.keypair).toBe(mockKp);
  });

  it('should skip validation when build(false)', () => {
    const config = new ConfigBuilder('testnet' as any)
      .withRpcUrl('not-a-url')
      .build(false);

    expect(config.rpcUrl).toBe('not-a-url');
  });

  it('should support mainnet and futurenet', () => {
    const mainnet = new ConfigBuilder('mainnet').build(false);
    expect(mainnet.network).toBe('mainnet');

    const futurenet = new ConfigBuilder('futurenet').build(false);
    expect(futurenet.network).toBe('futurenet');
  });

  it('should be chainable', () => {
    const config = new ConfigBuilder('testnet')
      .withRpcUrl('http://a.com')
      .withHorizonUrl('http://b.com')
      .withContract('didRegistry', VALID_CONTRACT_ID)
      .build(false);

    expect(config.rpcUrl).toBe('http://a.com');
    expect(config.horizonUrl).toBe('http://b.com');
  });
});

// ---------------------------------------------------------------------------
// healthCheck
// ---------------------------------------------------------------------------

describe('healthCheck', () => {
  it('should report unhealthy when RPC is unreachable', async () => {
    const config = makeValidConfig({ rpcUrl: 'http://localhost:19999' });
    const result = await healthCheck(config, 1000);

    expect(result.healthy).toBe(false);
    expect(result.rpcUrl).toBe('http://localhost:19999');
    expect(result.error).toBeDefined();
  });

  it('should return correct network in result', async () => {
    const config = makeValidConfig({ rpcUrl: 'http://localhost:19999' });
    const result = await healthCheck(config, 1000);

    expect(result.network).toBe('testnet');
  });

  it('should measure latency even on failure', async () => {
    const config = makeValidConfig({ rpcUrl: 'http://localhost:19999' });
    const result = await healthCheck(config, 1000);

    expect(typeof result.latencyMs).toBe('number');
    expect(result.latencyMs).toBeGreaterThan(0);
  });
});
