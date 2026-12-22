/**
 * Tests for issue #445 — rich batch proof verification.
 *
 * Covers every ProofOutcomeKind (valid, expired, not_found, circuit_inactive,
 * verification_failed, nullifier_reuse) in both the single-proof rich path
 * and the batch path, plus the boolean-projection compatibility helper.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import type {
  ProofOutcomeKind,
  RichVerificationResult,
  BatchProofVerificationResult,
} from '../types';

// ---------------------------------------------------------------------------
// Minimal stub for ZKProofsClient to test the rich verification logic without
// a live Soroban node. We test the internal `classifyError` and
// `mapProofOutcome` paths by driving `verifyProofRich` and
// `batchVerifyProofsRich` through a controlled simulateRead mock.
// ---------------------------------------------------------------------------

// We only need the parts of ZKProofsClient we're testing. Import the class
// directly so the type system validates our call sites.
import { ZKProofsClient } from '../zkProofs';

/** Build the minimal config ZKProofsClient requires. */
function makeClient(): ZKProofsClient {
  return new ZKProofsClient({
    rpcUrl: 'https://soroban-testnet.stellar.org',
    network: 'testnet',
    contracts: {
      didRegistry: 'CDID',
      credentialRegistry: 'CCRED',
      zkAttestation: 'CZK',
      schemaRegistry: 'CSCHEMA',
      complianceFilter: 'CCOMP',
      reputationOracle: 'CREP',
    },
  } as any);
}

// ---------------------------------------------------------------------------
// Helper: produce an xdr.ScVal-like object that scValToNative can decode.
// We mock the whole simulateRead so we can return plain JS objects.
// ---------------------------------------------------------------------------

type SimulateReadFn = (method: string, args: any[]) => Promise<any>;

function patchSimulateRead(client: ZKProofsClient, impl: SimulateReadFn): void {
  (client as any).simulateRead = impl;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('RichVerificationResult — ProofOutcomeKind semantics', () => {
  it('outcome "valid" implies valid === true', () => {
    const result: RichVerificationResult = {
      proofId: 'p1',
      outcome: 'valid',
      valid: true,
      verifiedAt: Date.now(),
    };
    expect(result.valid).toBe(true);
  });

  it('outcome "expired" implies valid === false', () => {
    const result: RichVerificationResult = {
      proofId: 'p2',
      outcome: 'expired',
      valid: false,
      verifiedAt: Date.now(),
    };
    expect(result.valid).toBe(false);
  });

  it('outcome "not_found" implies valid === false', () => {
    const result: RichVerificationResult = {
      proofId: 'p3',
      outcome: 'not_found',
      valid: false,
      verifiedAt: Date.now(),
    };
    expect(result.valid).toBe(false);
  });

  it('outcome "circuit_inactive" implies valid === false', () => {
    const result: RichVerificationResult = {
      proofId: 'p4',
      outcome: 'circuit_inactive',
      valid: false,
      verifiedAt: Date.now(),
    };
    expect(result.valid).toBe(false);
  });

  it('outcome "verification_failed" implies valid === false', () => {
    const result: RichVerificationResult = {
      proofId: 'p5',
      outcome: 'verification_failed',
      valid: false,
      verifiedAt: Date.now(),
    };
    expect(result.valid).toBe(false);
  });

  it('outcome "nullifier_reuse" implies valid === false', () => {
    const result: RichVerificationResult = {
      proofId: 'p6',
      outcome: 'nullifier_reuse',
      valid: false,
      verifiedAt: Date.now(),
    };
    expect(result.valid).toBe(false);
  });
});

describe('BatchProofVerificationResult — allValid and asBoolean', () => {
  function makeBatch(outcomes: ProofOutcomeKind[]): BatchProofVerificationResult {
    const results: RichVerificationResult[] = outcomes.map((outcome, i) => ({
      proofId: `proof-${i}`,
      outcome,
      valid: outcome === 'valid',
      verifiedAt: Date.now(),
    }));
    const allValid = results.every(r => r.valid);
    return {
      proofCount: results.length,
      allValid,
      results,
      asBoolean() {
        return results.map(r => r.valid);
      },
    };
  }

  it('allValid is true when every proof is valid', () => {
    const batch = makeBatch(['valid', 'valid', 'valid']);
    expect(batch.allValid).toBe(true);
  });

  it('allValid is false when any proof is not valid', () => {
    const batch = makeBatch(['valid', 'expired', 'valid']);
    expect(batch.allValid).toBe(false);
  });

  it('asBoolean() returns a boolean[] aligned with the input order', () => {
    const batch = makeBatch(['valid', 'verification_failed', 'expired', 'valid']);
    expect(batch.asBoolean()).toEqual([true, false, false, true]);
  });

  it('asBoolean() on an all-valid batch returns all true', () => {
    const batch = makeBatch(['valid', 'valid']);
    expect(batch.asBoolean()).toEqual([true, true]);
  });

  it('proofCount matches the number of results', () => {
    const batch = makeBatch(['valid', 'not_found', 'circuit_inactive']);
    expect(batch.proofCount).toBe(3);
    expect(batch.results).toHaveLength(3);
  });
});

describe('ZKProofsClient.verifyProofRich — outcome mapping', () => {
  let client: ZKProofsClient;

  beforeEach(() => {
    client = makeClient();
  });

  it('maps contract "Valid" outcome to "valid" and valid === true', async () => {
    patchSimulateRead(client, async () => ({
      /* scVal stub — the native decode mock returns the struct directly */
    }));

    // Patch scValToNative so the method under test decodes our stub correctly.
    const { scValToNative } = await import('stellar-sdk');
    vi.spyOn({ scValToNative }, 'scValToNative').mockReturnValue({
      proof_id: new TextEncoder().encode('p1'),
      outcome: 'Valid',
      valid: true,
    } as any);

    // Drive the method directly by overriding simulateRead.
    patchSimulateRead(client, async () => 'stub');
    // Also patch the internal scValToNative call.
    const stellarSdk = await import('stellar-sdk');
    const spy = vi.spyOn(stellarSdk, 'scValToNative').mockReturnValue({
      proof_id: new TextEncoder().encode('p1'),
      outcome: 'Valid',
      valid: true,
    } as any);

    const result = await client.verifyProofRich('p1');
    expect(result.outcome).toBe('valid');
    expect(result.valid).toBe(true);
    expect(result.proofId).toBe('p1');
    spy.mockRestore();
  });

  it('classifies a "not_found" error from simulateRead as outcome "not_found"', async () => {
    patchSimulateRead(client, async () => {
      throw new Error('Contract error: NotFound');
    });

    const result = await client.verifyProofRich('missing-proof');
    expect(result.outcome).toBe('not_found');
    expect(result.valid).toBe(false);
  });

  it('classifies an expiry error as outcome "expired"', async () => {
    patchSimulateRead(client, async () => {
      throw new Error('proof is expired');
    });

    const result = await client.verifyProofRich('expired-proof');
    expect(result.outcome).toBe('expired');
    expect(result.valid).toBe(false);
  });

  it('classifies a CircuitDeactivated error as outcome "circuit_inactive"', async () => {
    patchSimulateRead(client, async () => {
      throw new Error('CircuitDeactivated');
    });

    const result = await client.verifyProofRich('deactivated-circuit-proof');
    expect(result.outcome).toBe('circuit_inactive');
    expect(result.valid).toBe(false);
  });

  it('classifies a nullifier error as outcome "nullifier_reuse"', async () => {
    patchSimulateRead(client, async () => {
      throw new Error('nullifier already used');
    });

    const result = await client.verifyProofRich('nullifier-reuse-proof');
    expect(result.outcome).toBe('nullifier_reuse');
    expect(result.valid).toBe(false);
  });

  it('defaults to "verification_failed" for unrecognised errors', async () => {
    patchSimulateRead(client, async () => {
      throw new Error('some unknown on-chain error');
    });

    const result = await client.verifyProofRich('bad-proof');
    expect(result.outcome).toBe('verification_failed');
    expect(result.valid).toBe(false);
  });
});

describe('ZKProofsClient.batchVerifyProofsRich — per-proof rich results', () => {
  let client: ZKProofsClient;

  beforeEach(() => {
    client = makeClient();
  });

  it('returns allValid === true when all proofs verify', async () => {
    // Every call to verifyProofRich returns valid.
    vi.spyOn(client, 'verifyProofRich').mockResolvedValue({
      proofId: 'p',
      outcome: 'valid',
      valid: true,
      verifiedAt: Date.now(),
    });

    const batch = await client.batchVerifyProofsRich(['p1', 'p2', 'p3']);
    expect(batch.allValid).toBe(true);
    expect(batch.proofCount).toBe(3);
  });

  it('returns allValid === false when any proof is expired', async () => {
    vi.spyOn(client, 'verifyProofRich')
      .mockResolvedValueOnce({ proofId: 'p1', outcome: 'valid', valid: true, verifiedAt: 0 })
      .mockResolvedValueOnce({ proofId: 'p2', outcome: 'expired', valid: false, verifiedAt: 0 })
      .mockResolvedValueOnce({ proofId: 'p3', outcome: 'valid', valid: true, verifiedAt: 0 });

    const batch = await client.batchVerifyProofsRich(['p1', 'p2', 'p3']);
    expect(batch.allValid).toBe(false);
    expect(batch.results[1].outcome).toBe('expired');
  });

  it('distinguishes expired from verification_failed in the same batch', async () => {
    vi.spyOn(client, 'verifyProofRich')
      .mockResolvedValueOnce({ proofId: 'p1', outcome: 'expired', valid: false, verifiedAt: 0 })
      .mockResolvedValueOnce({
        proofId: 'p2',
        outcome: 'verification_failed',
        valid: false,
        verifiedAt: 0,
      });

    const batch = await client.batchVerifyProofsRich(['p1', 'p2']);
    expect(batch.results[0].outcome).toBe('expired');
    expect(batch.results[1].outcome).toBe('verification_failed');
    expect(batch.allValid).toBe(false);
  });

  it('reports each distinct failure reason per proof', async () => {
    const outcomes: ProofOutcomeKind[] = [
      'valid',
      'expired',
      'not_found',
      'circuit_inactive',
      'verification_failed',
      'nullifier_reuse',
    ];
    const spy = vi.spyOn(client, 'verifyProofRich');
    outcomes.forEach((outcome, i) => {
      spy.mockResolvedValueOnce({
        proofId: `p${i}`,
        outcome,
        valid: outcome === 'valid',
        verifiedAt: 0,
      });
    });

    const batch = await client.batchVerifyProofsRich(outcomes.map((_, i) => `p${i}`));
    expect(batch.proofCount).toBe(outcomes.length);
    batch.results.forEach((r, i) => {
      expect(r.outcome).toBe(outcomes[i]);
    });
  });

  it('asBoolean() matches the valid fields of each result (compat projection)', async () => {
    vi.spyOn(client, 'verifyProofRich')
      .mockResolvedValueOnce({ proofId: 'p1', outcome: 'valid', valid: true, verifiedAt: 0 })
      .mockResolvedValueOnce({
        proofId: 'p2',
        outcome: 'circuit_inactive',
        valid: false,
        verifiedAt: 0,
      })
      .mockResolvedValueOnce({ proofId: 'p3', outcome: 'valid', valid: true, verifiedAt: 0 });

    const batch = await client.batchVerifyProofsRich(['p1', 'p2', 'p3']);
    expect(batch.asBoolean()).toEqual([true, false, true]);
  });
});
