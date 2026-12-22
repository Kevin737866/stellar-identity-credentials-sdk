import { describe, it, expect } from 'vitest';
import {
  decodeProofResult,
  decodeCircuitResult,
  ZkDecodingError,
} from '../zkProofs';

/**
 * Golden fixtures mirroring the Rust-side serialization of `ZKProof` and
 * `ZKCircuit` in `src/zk_attestation.rs`.
 *
 * Field order (ZKProof):
 *   0: circuitId
 *   1: proof
 *   2: publicInputs
 *   3: verifierKey
 *   4: expiry
 *   5: nonce
 *   6: verifierAddress
 *
 * Field order (ZKCircuit):
 *   0: circuitId
 *   1: name
 *   2: version
 *   3: verifierKey
 *   4: verifierAddress
 *   5: expiry
 *
 * These fixtures are intentionally plain arrays (the shape `scValToNative`
 * produces for a contract struct) so that a change to the Rust struct order
 * fails the assertions below rather than silently shifting decoded values.
 */

const VALID_ADDRESS = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';
const VALID_VERIFIER_ADDRESS = 'GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBWHF';
const VALID_VERIFIER_KEY = 'verifier-key-material';
const VALID_PROOF = 'proof-bytes';
const VALID_PUBLIC_INPUTS = ['input-1', 'input-2'];

const proofFixture = [
  'circuit-1', // 0: circuitId
  VALID_PROOF, // 1: proof
  VALID_PUBLIC_INPUTS, // 2: publicInputs
  VALID_VERIFIER_KEY, // 3: verifierKey
  1_700_000_000n, // 4: expiry
  42n, // 5: nonce
  VALID_VERIFIER_ADDRESS, // 6: verifierAddress
];

const circuitFixture = [
  'circuit-1', // 0: circuitId
  'My Circuit', // 1: name
  '1.0.0', // 2: version
  VALID_VERIFIER_KEY, // 3: verifierKey
  VALID_VERIFIER_ADDRESS, // 4: verifierAddress
  1_700_000_000n, // 5: expiry
];

describe('ZKProof decoding', () => {
  it('maps every field of the golden fixture to the correct property', () => {
    const decoded = decodeProofResult(proofFixture);

    expect(decoded.circuitId).toBe('circuit-1');
    expect(decoded.proof).toBe(VALID_PROOF);
    expect(decoded.publicInputs).toEqual(VALID_PUBLIC_INPUTS);
    expect(decoded.verifierKey).toBe(VALID_VERIFIER_KEY);
    expect(decoded.expiry).toBe(1_700_000_000n);
    expect(decoded.nonce).toBe(42n);
    expect(decoded.verifierAddress).toBe(VALID_VERIFIER_ADDRESS);
  });

  it('throws a typed error when the tuple is shorter than expected', () => {
    const truncated = proofFixture.slice(0, 6);
    expect(() => decodeProofResult(truncated)).toThrow(ZkDecodingError);
  });

  it('throws a typed error when the tuple is longer than expected', () => {
    const extended = [...proofFixture, 'unexpected-extra-field'];
    expect(() => decodeProofResult(extended)).toThrow(ZkDecodingError);
  });

  it('rejects an invalid verifier address', () => {
    const bad = [...proofFixture];
    bad[6] = 'not-a-valid-address';
    expect(() => decodeProofResult(bad)).toThrow(ZkDecodingError);
  });

  it('rejects an invalid expiry type', () => {
    const bad = [...proofFixture];
    bad[4] = 'not-a-number';
    expect(() => decodeProofResult(bad)).toThrow(ZkDecodingError);
  });

  it('detects a reordered field rather than returning shifted values', () => {
    // Simulate a contract change that swaps verifierKey (3) and expiry (4).
    const reordered = [...proofFixture];
    reordered[3] = proofFixture[4];
    reordered[4] = proofFixture[3];

    // The decoder must fail validation (expiry is now a string, verifierKey a
    // bigint) instead of silently returning shifted values.
    expect(() => decodeProofResult(reordered)).toThrow(ZkDecodingError);
  });

  it('detects a reordered verifierAddress (moved to the expiry slot)', () => {
    // Simulate a contract change that moves verifierAddress into index 4.
    const reordered = [...proofFixture];
    reordered[4] = proofFixture[6];
    reordered[6] = proofFixture[4];

    expect(() => decodeProofResult(reordered)).toThrow(ZkDecodingError);
  });
});

describe('ZKCircuit decoding', () => {
  it('maps every field of the golden fixture to the correct property', () => {
    const decoded = decodeCircuitResult(circuitFixture);

    expect(decoded.circuitId).toBe('circuit-1');
    expect(decoded.name).toBe('My Circuit');
    expect(decoded.version).toBe('1.0.0');
    expect(decoded.verifierKey).toBe(VALID_VERIFIER_KEY);
    expect(decoded.verifierAddress).toBe(VALID_VERIFIER_ADDRESS);
    expect(decoded.expiry).toBe(1_700_000_000n);
  });

  it('throws a typed error when the tuple is shorter than expected', () => {
    const truncated = circuitFixture.slice(0, 5);
    expect(() => decodeCircuitResult(truncated)).toThrow(ZkDecodingError);
  });

  it('throws a typed error when the tuple is longer than expected', () => {
    const extended = [...circuitFixture, 'unexpected-extra-field'];
    expect(() => decodeCircuitResult(extended)).toThrow(ZkDecodingError);
  });

  it('rejects an invalid verifier address', () => {
    const bad = [...circuitFixture];
    bad[4] = 'not-a-valid-address';
    expect(() => decodeCircuitResult(bad)).toThrow(ZkDecodingError);
  });

  it('rejects an invalid expiry type', () => {
    const bad = [...circuitFixture];
    bad[5] = 'not-a-number';
    expect(() => decodeCircuitResult(bad)).toThrow(ZkDecodingError);
  });

  it('detects a reordered field rather than returning shifted values', () => {
    // Simulate a contract change that swaps verifierKey (3) and verifierAddress (4).
    const reordered = [...circuitFixture];
    reordered[3] = circuitFixture[4];
    reordered[4] = circuitFixture[3];

    expect(() => decodeCircuitResult(reordered)).toThrow(ZkDecodingError);
  });

  it('detects a reordered expiry (moved into the verifierAddress slot)', () => {
    const reordered = [...circuitFixture];
    reordered[4] = circuitFixture[5];
    reordered[5] = circuitFixture[4];

    expect(() => decodeCircuitResult(reordered)).toThrow(ZkDecodingError);
  });
});

describe('ZkDecodingError', () => {
  it('names the entry point in the error message', () => {
    try {
      decodeProofResult(proofFixture.slice(0, 3));
      throw new Error('expected decodeProofResult to throw');
    } catch (err) {
      expect(err).toBeInstanceOf(ZkDecodingError);
      expect((err as ZkDecodingError).message).toContain('decodeProofResult');
    }
  });

  it('exposes the expected and actual lengths for shape mismatches', () => {
    try {
      decodeCircuitResult(circuitFixture.slice(0, 2));
      throw new Error('expected decodeCircuitResult to throw');
    } catch (err) {
      expect(err).toBeInstanceOf(ZkDecodingError);
      const decodingError = err as ZkDecodingError;
      expect(decodingError.expectedLength).toBe(6);
      expect(decodingError.actualLength).toBe(2);
    }
  });
});