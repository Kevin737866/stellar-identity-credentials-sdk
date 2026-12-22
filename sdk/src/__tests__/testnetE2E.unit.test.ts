import { Keypair } from 'stellar-sdk';
import { StellarIdentitySDK } from '../index';
import { StellarIdentityConfig } from '../types';

jest.mock('stellar-sdk', () => {
  const original = jest.requireActual('stellar-sdk');
  const mockToScAddress = jest.fn().mockReturnValue(Buffer.alloc(32));
  return {
    ...original,
    SorobanRpc: {
      Server: jest.fn().mockImplementation(() => ({
        simulateTransaction: jest.fn().mockResolvedValue({ result: { retval: {} } }),
        getAccount: jest.fn().mockResolvedValue({ sequenceNumber: () => '100' }),
        prepareTransaction: jest.fn().mockResolvedValue({ sign: jest.fn() }),
        sendTransaction: jest.fn().mockResolvedValue({ hash: 'txhash_test', status: 'SUCCESS' }),
        getTransaction: jest.fn().mockResolvedValue({ status: 'SUCCESS', ledger: 12345 }),
      })),
      Api: {
        isSimulationError: jest.fn().mockReturnValue(false),
        GetTransactionStatus: { SUCCESS: 'SUCCESS', FAILED: 'FAILED', NOT_FOUND: 'NOT_FOUND' },
        SimulateTransactionSuccessResponse: class {},
        SimulateTransactionErrorResponse: class {},
      },
    },
    Contract: jest.fn().mockImplementation(() => ({ call: jest.fn().mockReturnValue({}) })),
    TransactionBuilder: jest.fn().mockImplementation(() => ({
      addOperation: jest.fn().mockReturnThis(),
      setTimeout: jest.fn().mockReturnThis(),
      build: jest.fn().mockReturnValue({}),
    })),
    Address: Object.assign(jest.fn().mockImplementation(() => ({ toScAddress: mockToScAddress })), {
      fromString: jest.fn(),
    }),
    nativeToScVal: jest.fn().mockReturnValue({}),
    scValToNative: jest.fn().mockReturnValue(true),
  };
});

/**
 * Unit tests for the Stellar Identity SDK client construction using a mocked
 * Soroban RPC transport.
 *
 * These are NOT network integration tests: stellar-sdk is fully mocked, so no
 * contract call, signature, or network request is ever made. The real
 * testnet end-to-end harness lives in scripts/run-testnet-e2e.ts and is run
 * against Stellar testnet in CI (see .github/workflows/testnet-e2e.yml).
 *
 * The single suite that claims network integration is
 * sdk/src/__tests__/integration/testnet.integration.test.ts; it is skipped by
 * default unless SDK_INTEGRATION=1 is set.
 */

describe('SDK client construction with mocked Soroban RPC transport (unit)', () => {
  const config: StellarIdentityConfig = {
    network: 'testnet',
    contracts: {
      didRegistry: '1111111111111111111111111111111111111111111111111111111111111111',
      credentialIssuer: '2222222222222222222222222222222222222222222222222222222222222222',
      reputationScore: '3333333333333333333333333333333333333333333333333333333333333333',
      zkAttestation: '4444444444444444444444444444444444444444444444444444444444444444',
      complianceFilter: '5555555555555555555555555555555555555555555555555555555555555555',
      schemaRegistry: '6666666666666666666666666666666666666666666666666666666666666666',
    },
    rpcUrl: 'https://soroban-testnet.stellar.org',
  };

  it('constructs all configured registry clients', () => {
    const sdk = new StellarIdentitySDK(config);
    expect(sdk.did).toBeDefined();
    expect(sdk.credentials).toBeDefined();
    expect(sdk.reputation).toBeDefined();
    expect(sdk.schemaRegistry).toBeDefined();
  });

  it('creates a DID through the mocked transaction transport', async () => {
    const sdk = new StellarIdentitySDK(config);
    const keypair = Keypair.random();
    const did = await sdk.did.createDID(keypair, {
      verificationMethods: [{
        id: '#key-1',
        type: 'Ed25519VerificationKey2020',
        controller: keypair.publicKey(),
        publicKey: 'a'.repeat(64),
      }],
      services: [],
    });
    expect(did).toBe(`did:stellar:${keypair.publicKey()}`);
  });

  it('issues a credential and accepts its transaction identifier', async () => {
    const sdk = new StellarIdentitySDK(config);
    const credentialId = await sdk.credentials.issueCredential(Keypair.random(), {
      subject: Keypair.random().publicKey(),
      credentialType: ['VerifiableCredential', 'KYCCredential'],
      credentialData: { kycLevel: 'Tier2' },
      proof: 'test-proof',
    });
    expect(credentialId).toEqual(expect.any(String));
    expect(credentialId.length).toBeGreaterThan(0);
  });

  it('keeps the established reputation score and tier APIs callable', () => {
    const sdk = new StellarIdentitySDK(config);
    expect(sdk.reputation.getReputationTier(800).tier).toBe('Strong');
    expect(sdk.reputation.calculateReputationTrend([500, 600, 700]).trend).toBe('stable');
  });
});
