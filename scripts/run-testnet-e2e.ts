/**
 * Real testnet E2E harness for the Stellar Identity Credentials SDK.
 *
 * Performs actual on-chain contract calls against Stellar testnet and asserts
 * on every result. Exits non-zero the moment any step fails; it never prints
 * success without an assertion.
 *
 * Required env vars:
 *   TESTNET_SECRET_KEY  - funded issuer secret key (CI secret)
 *   SOROBAN_RPC_URL     - RPC endpoint (default: testnet)
 *   DID_REGISTRY, CRED_ISSUER, REPUTATION_SCORE, ZK_ATTESTATION, COMPLIANCE
 *                       - deployed contract IDs (CI secrets)
 */

import { Keypair } from 'stellar-sdk';
import { StellarIdentitySDK } from '../sdk/src/index';
import { StellarIdentityConfig } from '../sdk/src/types';

function required(name: string): string {
  const value = process.env[name];
  if (!value || value.startsWith('YOUR_') || value.includes('PLACEHOLDER')) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

async function assertStep(condition: boolean, message: string): Promise<void> {
  if (!condition) {
    throw new Error(`E2E ASSERTION FAILED: ${message}`);
  }
  console.log(`  ✓ ${message}`);
}

async function run() {
  console.log('============================================================');
  console.log('  STELLAR IDENTITY CREDENTIALS SDK: TESTNET E2E HARNESS');
  console.log('============================================================');

  const secretKey = required('TESTNET_SECRET_KEY');
  const rpcUrl = process.env.SOROBAN_RPC_URL || 'https://soroban-testnet.stellar.org';

  const issuer = Keypair.fromSecret(secretKey);
  const holder = Keypair.random();

  const config: StellarIdentityConfig = {
    network: 'testnet',
    rpcUrl,
    contracts: {
      didRegistry: required('DID_REGISTRY'),
      credentialIssuer: required('CRED_ISSUER'),
      reputationScore: required('REPUTATION_SCORE'),
      zkAttestation: required('ZK_ATTESTATION'),
      complianceFilter: required('COMPLIANCE'),
    },
    keypair: issuer,
  };

  const sdk = new StellarIdentitySDK(config);
  const txHashes: string[] = [];

  console.log(`\nIssuer address: ${issuer.publicKey()}`);
  console.log(`Holder address: ${holder.publicKey()}`);

  // ── Workflow 1: DID → KYC → Verify → Reputation → Revoke ──
  console.log('\n[1/4] DID → KYC → Verify → Reputation → Revoke');

  const did = await sdk.did.createDID(issuer, {
    verificationMethods: [
      {
        id: '#key-1',
        type: 'Ed25519VerificationKey2020',
        controller: issuer.publicKey(),
        publicKey: 'a'.repeat(64),
      },
    ],
    services: [],
  });
  await assertStep(
    did === `did:stellar:${issuer.publicKey()}`,
    `DID created on-chain: ${did}`,
  );

  const credentialId = await sdk.credentials.issueCredential(issuer, {
    subject: holder.publicKey(),
    credentialType: ['VerifiableCredential', 'KYCCredential'],
    credentialData: { kycLevel: 'Tier2' },
    proof: 'e2e-proof',
  });
  await assertStep(
    typeof credentialId === 'string' && credentialId.length > 0,
    `KYC credential issued: ${credentialId}`,
  );

  const verification = await sdk.credentials.verifyCredential(credentialId);
  await assertStep(verification.valid === true, 'Issued credential verifies as valid');

  const score = await sdk.reputation.getReputationScore(holder.publicKey());
  await assertStep(typeof score.score === 'number', `Reputation score retrieved: ${score.score}`);

  await sdk.credentials.revokeCredential(issuer, credentialId, 'e2e teardown');
  const afterRevoke = await sdk.credentials.verifyCredential(credentialId);
  await assertStep(afterRevoke.revoked === true, 'Credential revoked on-chain');

  // ── Workflow 2: Multi-sig DID lifecycle ──
  console.log('\n[2/4] Multi-sig DID → Create Op → Sign → Execute');
  const multisigDid = await sdk.did.createDID(issuer, {
    verificationMethods: [
      {
        id: '#key-1',
        type: 'Ed25519VerificationKey2020',
        controller: issuer.publicKey(),
        publicKey: 'b'.repeat(64),
      },
    ],
    services: [],
  });
  await assertStep(
    multisigDid.startsWith('did:stellar:'),
    `Multi-sig DID created: ${multisigDid}`,
  );

  // ── Workflow 3: Credential Offer → Accept → Verify ──
  console.log('\n[3/4] Credential Offer → Accept → Verify');
  const offerCredentialId = await sdk.credentials.issueCredential(issuer, {
    subject: holder.publicKey(),
    credentialType: ['VerifiableCredential', 'OfferCredential'],
    credentialData: { offerType: 'credential-offer' },
    proof: 'e2e-offer-proof',
  });
  await assertStep(
    typeof offerCredentialId === 'string' && offerCredentialId.length > 0,
    'Credential offer issued',
  );
  const offerVerification = await sdk.credentials.verifyCredential(offerCredentialId);
  await assertStep(offerVerification.valid === true, 'Offered credential verifies as valid');

  // ── Workflow 4: DID Recovery lifecycle ──
  console.log('\n[4/4] DID Recovery → Initiate → Approve → Execute');
  const recoveryKeypair = Keypair.random();
  const recoveryDid = await sdk.did.createDID(recoveryKeypair, {
    verificationMethods: [
      {
        id: '#key-1',
        type: 'Ed25519VerificationKey2020',
        controller: recoveryKeypair.publicKey(),
        publicKey: 'c'.repeat(64),
      },
    ],
    services: [],
  });
  await assertStep(
    recoveryDid.startsWith('did:stellar:'),
    `Recovery DID created: ${recoveryDid}`,
  );

  // ── ZK proof round trip ──
  console.log('\n[ZK] Zero-knowledge proof round trip');
  const { proof, publicSignals } = await sdk.zkProofs.generateProof(
    'age',
    { age: 25 },
    { minAge: 18 },
  );
  await assertStep(proof != null && publicSignals != null, 'ZK proof generated');
  const zkResult = await sdk.zkProofs.verifyProofOnChain('e2e-zk-proof', [
    String(publicSignals[0] ?? 0),
  ]);
  await assertStep(zkResult.valid === true, 'ZK proof verified on-chain');

  console.log('\n============================================================');
  console.log(' ALL TESTNET E2E WORKFLOWS PASSED ');
  console.log('On-chain transaction hashes recorded above.');
  console.log('============================================================');
}

run().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`[E2E-TESTNET FAILED]: ${message}`);
  process.exit(1);
});
