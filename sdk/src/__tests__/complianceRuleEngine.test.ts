/**
 * Unit tests for Issue #450 — standalone compliance rule-engine contract
 * helpers in sdk/src/compliance.ts.
 *
 * `stellar-sdk` is mocked: every test asserts the exact contract method and
 * encoded argument structure passed to the mocked RPC, without any network
 * call. Error paths are asserted to surface as typed SDK errors.
 */
const mockSendTransaction = jest.fn();
const mockPrepareTransaction = jest.fn();
const mockGetAccount = jest.fn();
const mockSimulateTransaction = jest.fn();
const mockContractCall = jest.fn();
const mockSign = jest.fn();

jest.mock('stellar-sdk', () => ({
  SorobanRpc: {
    Server: jest.fn().mockImplementation(() => ({
      getAccount: mockGetAccount,
      prepareTransaction: mockPrepareTransaction,
      sendTransaction: mockSendTransaction,
      simulateTransaction: mockSimulateTransaction,
    })),
    Api: {
      isSimulationError: jest.fn().mockImplementation(
        (sim: { error?: string }) => Boolean(sim && sim.error),
      ),
    },
  },
  Contract: jest.fn().mockImplementation(() => ({ call: mockContractCall })),
  TransactionBuilder: jest.fn().mockImplementation(() => ({
    addOperation: jest.fn().mockReturnThis(),
    setTimeout: jest.fn().mockReturnThis(),
    build: jest.fn().mockReturnValue({ __tx: true }),
  })),
  Networks: {
    PUBLIC: 'Public Global Stellar Network ; September 2015',
    TESTNET: 'Test SDF Network ; September 2015',
    FUTURENET: 'Test SDF Future Network ; October 2022',
  },
  Address: jest.fn().mockImplementation((value: string) => ({
    toScVal: () => ({ __address: value }),
    toScAddress: () => value,
  })),
  Keypair: {
    random: jest.fn().mockReturnValue({ publicKey: () => 'GDUMMYKETPUBLICKEY' }),
  },
  nativeToScVal: jest.fn((value: unknown, opts?: unknown) => {
    if (typeof value === 'string' || value instanceof Uint8Array || typeof value === 'bigint' || typeof value === 'number' || typeof value === 'boolean') {
      return { __scval: true, value, opts };
    }
    return { __scval: true, value, opts };
  }),
  scValToNative: jest.fn((val: { __native?: unknown }) => val?.__native),
  xdr: {
    ScVal: {
      scvVoid: jest.fn(() => ({ __void: true })),
    },
  },
}));

import {
  encodeStr,
  resolveComplianceConfig,
  setJurisdictionParent,
  registerComplianceRuleWithConditions,
  evaluateComplianceRules,
  batchEvaluateRules,
} from '../compliance';
import {
  ComplianceError,
  ErrorCode,
  NetworkError,
  StellarIdentityError,
} from '../errors';
import { Keypair } from 'stellar-sdk';

const CONFIG = {
  network: 'testnet',
  rpcUrl: 'https://soroban-testnet.stellar.org',
  contracts: {
    didRegistry: 'CDID',
    credentialIssuer: 'CISS',
    reputationScore: 'CREP',
    zkAttestation: 'CZK',
    complianceFilter: 'CCOMPLIANCEFILTER',
    schemaRegistry: 'CSCHEMA',
  },
};

const ADMIN = Keypair.random();
const bytesOf = (value: string) => Array.from(new TextEncoder().encode(value));

function lastCall() {
  expect(mockContractCall).toHaveBeenCalled();
  return mockContractCall.mock.calls[mockContractCall.mock.calls.length - 1];
}

describe('compliance rule engine helper wiring (Issue #450)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockGetAccount.mockResolvedValue({ accountId: () => 'GDUMMYKETPUBLICKEY' });
    mockPrepareTransaction.mockResolvedValue({ sign: mockSign });
    mockSendTransaction.mockResolvedValue({ status: 'SUCCESS' });
    mockContractCall.mockImplementation((method: string, ...args: unknown[]) => ({ method, args }));
  });

  test('encodeStr encodes UTF-8 bytes', () => {
    expect(Array.from(encodeStr('EU-DE'))).toEqual(bytesOf('EU-DE'));
    expect(Array.from(encodeStr(''))).toEqual([]);
  });

  test('resolveComplianceConfig prefers explicit config and requires a contract id', () => {
    const resolved = resolveComplianceConfig(CONFIG);
    expect(resolved.contracts.complianceFilter).toBe('CCOMPLIANCEFILTER');
    expect(resolved.rpcUrl).toBe('https://soroban-testnet.stellar.org');
    expect(resolved.networkPassphrase).toBe('Test SDF Network ; September 2015');

    const old = process.env.STELLAR_COMPLIANCE_CONTRACT_ID;
    delete process.env.STELLAR_COMPLIANCE_CONTRACT_ID;
    delete process.env.COMPLIANCE_FILTER_CONTRACT_ID;
    delete process.env.COMPLIANCE_CONTRACT_ID;
    try {
      expect(() => resolveComplianceConfig()).toThrow(ComplianceError);
    } finally {
      if (old !== undefined) process.env.STELLAR_COMPLIANCE_CONTRACT_ID = old;
    }
  });

  test('setJurisdictionParent submits encoded child/parent bytes', async () => {
    await setJurisdictionParent(ADMIN, 'EU-DE', 'EU', CONFIG);

    const [method, adminArg, childArg, parentArg] = lastCall();
    expect(method).toBe('set_jurisdiction_parent');
    expect(adminArg).toEqual({ __address: ADMIN.publicKey() });
    expect(childArg).toEqual({
      __scval: true,
      value: expect.any(Uint8Array),
      opts: { type: 'bytes' },
    });
    expect(Array.from(childArg.value as Uint8Array)).toEqual(bytesOf('EU-DE'));
    expect(parentArg.value).toBeInstanceOf(Uint8Array);
    expect(Array.from(parentArg.value as Uint8Array)).toEqual(bytesOf('EU'));
    expect(mockSign).toHaveBeenCalledWith(ADMIN);
    expect(mockSendTransaction).toHaveBeenCalled();
  });

  test('registerComplianceRuleWithConditions encodes rule fields and condition map', async () => {
    await registerComplianceRuleWithConditions(
      ADMIN,
      'EU',
      'KYC_REQUIRED',
      'mandatory',
      {
        maxTransactionAmount: 10000,
        minTransactionAmount: 10,
        requiredCredentialType: 'KYCCredential',
        minIdentityVerificationLevel: 2,
      },
      CONFIG,
    );

    const [method, adminArg, jurisdictionArg, requirementArg, enforcementArg, conditionArg] = lastCall();
    expect(method).toBe('register_compliance_rule_with_conditions');
    expect(adminArg).toEqual({ __address: ADMIN.publicKey() });
    expect(Array.from(jurisdictionArg.value as Uint8Array)).toEqual(bytesOf('EU'));
    expect(Array.from(requirementArg.value as Uint8Array)).toEqual(bytesOf('KYC_REQUIRED'));
    expect(Array.from(enforcementArg.value as Uint8Array)).toEqual(bytesOf('mandatory'));

    const condition = conditionArg.value as Record<string, { value?: unknown; opts?: unknown; __void?: boolean }>;
    expect(condition.max_transaction_amount).toEqual({
      __scval: true,
      value: BigInt(10000),
      opts: { type: 'i128' },
    });
    expect(condition.min_transaction_amount).toEqual({
      __scval: true,
      value: BigInt(10),
      opts: { type: 'i128' },
    });
    expect(Array.from(condition.required_credential_type.value as Uint8Array))
      .toEqual(bytesOf('KYCCredential'));
    expect(condition.min_identity_verification_level).toEqual({
      __scval: true,
      value: 2,
      opts: { type: 'u32' },
    });
  });

  test('registerComplianceRuleWithConditions encodes absent condition fields as void', async () => {
    await registerComplianceRuleWithConditions(ADMIN, 'US', 'KYC', 'advisory', {}, CONFIG);

    const conditionArg = lastCall()[5];
    const condition = conditionArg.value as Record<string, { __void?: boolean }>;
    expect(condition.max_transaction_amount.__void).toBe(true);
    expect(condition.min_transaction_amount.__void).toBe(true);
    expect(condition.required_credential_type.__void).toBe(true);
    expect(condition.min_identity_verification_level.__void).toBe(true);
  });

  test('evaluateComplianceRules encodes evaluation input and decodes violations', async () => {
    mockSimulateTransaction.mockResolvedValue({
      result: {
        retval: {
          __native: {
            subject: 'GSUBJECT',
            jurisdiction: bytesOf('EU'),
            violations: [
              {
                jurisdiction: bytesOf('EU'),
                requirement: bytesOf('KYC_REQUIRED'),
                violation_detail: bytesOf('missing KYC'),
              },
            ],
            total_rules_evaluated: 4,
            timestamp: 123,
          },
        },
      },
    });

    const result = await evaluateComplianceRules(
      'GSUBJECT',
      'EU',
      {
        transactionAmount: 250,
        credentialTypes: ['KYCCredential', 'Passport'],
        identityVerificationLevel: 3,
      },
      CONFIG,
    );

    const [method, inputArg] = lastCall();
    expect(method).toBe('evaluate_compliance_rules');
    const input = inputArg.value as Record<string, any>;
    expect(input.subject).toEqual({ __address: 'GSUBJECT' });
    expect(Array.from(input.jurisdiction.value as Uint8Array)).toEqual(bytesOf('EU'));
    expect(input.transaction_amount).toEqual({
      __scval: true,
      value: BigInt(250),
      opts: { type: 'i128' },
    });
    expect(input.credential_types.opts).toEqual({ type: 'bytes' });
    expect(input.credential_types.value).toEqual([
      expect.any(Uint8Array),
      expect.any(Uint8Array),
    ]);
    expect(Array.from(input.credential_types.value[0] as Uint8Array)).toEqual(bytesOf('KYCCredential'));
    expect(input.identity_verification_level).toEqual({
      __scval: true,
      value: 3,
      opts: { type: 'u32' },
    });

    expect(result).toEqual({
      violations: [
        {
          jurisdiction: 'EU',
          requirement: 'KYC_REQUIRED',
          violationDetail: 'missing KYC',
        },
      ],
      totalRulesEvaluated: 4,
    });
  });

  test('batchEvaluateRules encodes every input and maps every result', async () => {
    mockSimulateTransaction.mockResolvedValue({
      result: {
        retval: {
          __native: [
            { violations: [], total_rules_evaluated: 2 },
            {
              violations: [{ jurisdiction: 'US', requirement: 'KYC', violation_detail: 'none' }],
              total_rules_evaluated: 1,
            },
          ],
        },
      },
    });

    const results = await batchEvaluateRules(
      [
        { subject: 'GONE', jurisdiction: 'EU' },
        { subject: 'GTWO', jurisdiction: 'US', credentialTypes: ['KYCCredential'] },
      ],
      CONFIG,
    );

    const [method, inputsArg] = lastCall();
    expect(method).toBe('batch_evaluate_rules');
    const inputs = inputsArg.value as unknown[];
    expect(inputs).toHaveLength(2);
    const first = (inputs[0] as { __scval: boolean; value: Record<string, any> }).value;
    expect(first.subject).toEqual({ __address: 'GONE' });
    expect(Array.from(first.jurisdiction.value as Uint8Array)).toEqual(bytesOf('EU'));
    expect(first.transaction_amount).toEqual({ __void: true });
    expect(first.credential_types.value).toEqual([]);
    expect(first.identity_verification_level).toEqual({ __scval: true, value: 0, opts: { type: 'u32' } });

    expect(results).toEqual([
      { violations: [], totalRulesEvaluated: 2 },
      {
        violations: [{ jurisdiction: 'US', requirement: 'KYC', violationDetail: 'none' }],
        totalRulesEvaluated: 1,
      },
    ]);
  });

  test('contract errors from sendTransaction map to ComplianceError', async () => {
    mockSendTransaction.mockResolvedValue({
      status: 'ERROR',
      errorResult: 'ComplianceFilterError:Unauthorized',
    });
    await expect(setJurisdictionParent(ADMIN, 'EU-DE', 'EU', CONFIG))
      .rejects.toMatchObject({
        name: 'ComplianceError',
        code: ErrorCode.ComplianceUnauthorized,
      });
  });

  test('simulation errors map to typed SDK errors', async () => {
    mockSimulateTransaction.mockResolvedValue({ error: 'ComplianceFilterError:AddressBlocked' });
    await expect(evaluateComplianceRules('GBLOCKED', 'US', {}, CONFIG))
      .rejects.toMatchObject({
        name: 'ComplianceError',
        code: ErrorCode.ComplianceAddressBlocked,
      });

    mockSimulateTransaction.mockResolvedValue({ error: 'rpc simulation timeout' });
    await expect(evaluateComplianceRules('GTIMEOUT', 'US', {}, CONFIG))
      .rejects.toBeInstanceOf(NetworkError);
  });

  test('missing simulation result raises a typed ComplianceError', async () => {
    mockSimulateTransaction.mockResolvedValue({ result: {} });
    await expect(evaluateComplianceRules('GEMPTY', 'US', {}, CONFIG))
      .rejects.toBeInstanceOf(Error);
    await expect(evaluateComplianceRules('GEMPTY', 'US', {}, CONFIG))
      .rejects.toMatchObject({ code: ErrorCode.ContractUnexpectedResult });
  });

  test('missing contract configuration raises ComplianceError', async () => {
    const prev = process.env.STELLAR_COMPLIANCE_CONTRACT_ID;
    delete process.env.STELLAR_COMPLIANCE_CONTRACT_ID;
    delete process.env.COMPLIANCE_FILTER_CONTRACT_ID;
    delete process.env.COMPLIANCE_CONTRACT_ID;
    try {
      await expect(setJurisdictionParent(ADMIN, 'EU-DE', 'EU'))
        .rejects.toMatchObject({ code: ErrorCode.ConfigMissingContract });
    } finally {
      if (prev !== undefined) process.env.STELLAR_COMPLIANCE_CONTRACT_ID = prev;
    }
  });
});
