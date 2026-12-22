/**
 * W3C VC data-model conformance tests (issue #505).
 *
 * - Pinned JSON-LD contexts match the digests published by the W3C.
 * - Conformance vectors (spec examples + one negative vector per MUST).
 * - RFC 8785 (JCS) vectors for the canonical serialisation.
 * - Round trip between the on-chain record and the data-model form.
 * - SDK-produced credentials and presentations verify in did-jwt-vc,
 *   an independent VC library.
 */
// ui/__mocks__/stellar-sdk.js is picked up as a manual mock for the whole
// repository; these tests need the real key handling.
jest.unmock('stellar-sdk');

import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { Keypair } from 'stellar-sdk';
import { Resolver } from 'did-resolver';
import { verifyCredential, verifyPresentation } from 'did-jwt-vc';
import type { VerifiableCredential } from '../types';
import {
  PINNED_CONTEXTS,
  VC_V1_CONTEXT,
  VC_V2_CONTEXT,
  STELLAR_CREDENTIAL_ID_PREFIX,
  STELLAR_STATUS_TYPE,
  VcDataModelError,
  W3CVerifiableCredential,
  canonicalize,
  createCredentialJwt,
  createPresentationJwt,
  fromStellarDid,
  fromW3CCredential,
  isUrl,
  stellarDidDocument,
  toStellarDid,
  toW3CCredential,
  toW3CPresentation,
  validateW3CCredential,
  validateW3CPresentation,
} from '../vcDataModel';

interface Vector {
  name: string;
  source: string;
  valid: boolean;
  version?: '2.0' | '1.1';
  error?: string;
  document: unknown;
}

const vectors = JSON.parse(
  readFileSync(join(__dirname, 'vectors', 'vc-data-model.json'), 'utf8')
) as { credentials: Vector[]; presentations: Vector[] };

const issuer = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 1));
const subject = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 2));

function sampleRecord(overrides: Partial<VerifiableCredential> = {}): VerifiableCredential {
  return {
    id: 'cred-1735000000000',
    issuer: issuer.publicKey(),
    subject: subject.publicKey(),
    type: ['KYCVerification', 'VerifiableCredential'],
    credentialData: { verificationLevel: 'Standard', nationality: 'NG', checks: { aml: true, pep: false } },
    issuanceDate: Date.UTC(2026, 0, 2, 3, 4, 5, 678),
    expirationDate: Date.UTC(2027, 0, 2, 3, 4, 5),
    revocation: 'registry:CA3D5KRYM6CB7OWQ6TWYRR3Z4T7GNZLKERYNZGGA5SOAOPIFY6YQGAXE:42',
    ...overrides,
  };
}

const stellarResolver = new Resolver({
  stellar: async (did: string) => ({
    didResolutionMetadata: { contentType: 'application/did+ld+json' },
    didDocument: stellarDidDocument(fromStellarDid(did)) as never,
    didDocumentMetadata: {},
  }),
});

describe('pinned JSON-LD contexts', () => {
  it.each(Object.values(PINNED_CONTEXTS))('vendored $url matches its pinned SHA-256', ctx => {
    const bytes = readFileSync(join(__dirname, '..', '..', 'contexts', ctx.file));
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(ctx.sha256);
    expect(JSON.parse(bytes.toString('utf8'))).toHaveProperty('@context');
  });

  it('pins one context per data-model version', () => {
    expect(PINNED_CONTEXTS[VC_V2_CONTEXT].version).toBe('2.0');
    expect(PINNED_CONTEXTS[VC_V1_CONTEXT].version).toBe('1.1');
  });
});

describe('conformance vectors', () => {
  it.each(vectors.credentials.map(v => [v.name, v] as const))('credential: %s', (_name, v) => {
    const result = validateW3CCredential(v.document, v.version);
    expect(result.valid).toBe(v.valid);
    if (v.error) expect(result.errors.join('\n')).toContain(v.error);
    if (v.valid) expect(result.errors).toEqual([]);
  });

  it.each(vectors.presentations.map(v => [v.name, v] as const))('presentation: %s', (_name, v) => {
    const result = validateW3CPresentation(v.document, v.version);
    expect(result.valid).toBe(v.valid);
    if (v.error) expect(result.errors.join('\n')).toContain(v.error);
  });

  it('rejects non-object documents', () => {
    expect(validateW3CCredential('nope').errors).toEqual(['credential must be a JSON object']);
    expect(validateW3CPresentation([]).errors).toEqual(['presentation must be a JSON object']);
    expect(validateW3CPresentation({ type: 'VerifiablePresentation' }).version).toBeNull();
  });

  it('reports malformed nested values', () => {
    const errors = validateW3CCredential({
      '@context': [VC_V2_CONTEXT, 42],
      type: [],
      issuer: 'did:example:i',
      credentialSubject: [],
      credentialStatus: ['x'],
      credentialSchema: [],
      evidence: { type: 'Evidence', id: 'not a url' },
    }).errors;
    expect(errors).toEqual(
      expect.arrayContaining([
        '@context[1] must be a URL or a context object',
        'type must be one or more terms or URLs',
        'credentialSubject must not be empty',
        'credentialStatus[0] must be an object',
        'credentialSchema must not be empty',
        'evidence.id must be a single URL',
      ])
    );
    expect(validateW3CCredential({ ...vectors.credentials[0].document as object, credentialSubject: ['x'] }).errors)
      .toContain('credentialSubject[0] must be an object');
    expect(
      validateW3CPresentation({ '@context': [VC_V2_CONTEXT], type: 'VerifiablePresentation', verifiableCredential: [1] })
        .errors
    ).toContain('verifiableCredential[0] must be a credential object or a secured credential string');
  });

  it('checks VC 1.1 dates as dateTime', () => {
    const doc = { ...(vectors.credentials[4].document as object), expirationDate: '2030-13-01T00:00:00Z' };
    expect(validateW3CCredential(doc).errors).toContain('expirationDate must be an XML Schema dateTime');
  });

  it('isUrl requires a scheme', () => {
    expect(isUrl('did:stellar:GABC')).toBe(true);
    expect(isUrl('urn:uuid:1')).toBe(true);
    expect(isUrl('GABC')).toBe(false);
    expect(isUrl(7)).toBe(false);
  });
});

describe('canonical serialisation (RFC 8785 JCS)', () => {
  it('matches the RFC 8785 §3.2.2 sample', () => {
    const input = JSON.parse(
      '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],' +
        '"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}'
    );
    expect(canonicalize(input)).toBe(
      '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],' +
        '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    );
  });

  it('sorts keys by UTF-16 code units (RFC 8785 §3.2.3)', () => {
    const input = {
      '\u20ac': 'Euro Sign',
      '\r': 'Carriage Return',
      '\ufb33': 'Hebrew Letter Dalet With Dagesh',
      '1': 'One',
      '\ud83d\ude00': 'Emoji: Grinning Face',
      '\u0080': 'Control',
      '\u00f6': 'Latin Small Letter O With Diaeresis',
    };
    // Compare the text: Object.keys() would list the integer-like key "1" first.
    const order = ['\r', '1', '\u0080', '\u00f6', '\u20ac', '\ud83d\ude00', '\ufb33'] as const;
    const expected = `{${order.map(k => `${JSON.stringify(k)}:${JSON.stringify(input[k])}`).join(',')}}`;
    expect(canonicalize(input)).toBe(expected);
    expect(expected.startsWith('{"\\r":"Carriage Return","1":"One"')).toBe(true);
  });

  it('is independent of member order and drops undefined members', () => {
    expect(canonicalize({ b: 1, a: [true, undefined], c: undefined })).toBe('{"a":[true,null],"b":1}');
    expect(canonicalize({ a: 1, b: 1 })).toBe(canonicalize({ b: 1, a: 1 }));
  });

  it('rejects values JSON cannot represent', () => {
    expect(() => canonicalize(Number.NaN)).toThrow(VcDataModelError);
    expect(() => canonicalize({ f: () => 1 })).toThrow(VcDataModelError);
  });
});

describe('on-chain record <-> data model', () => {
  it('maps a record onto the VC 2.0 data model', () => {
    const vc = toW3CCredential(sampleRecord());
    expect(vc).toEqual({
      '@context': [VC_V2_CONTEXT],
      id: `${STELLAR_CREDENTIAL_ID_PREFIX}cred-1735000000000`,
      type: ['VerifiableCredential', 'KYCVerification'],
      issuer: `did:stellar:${issuer.publicKey()}`,
      credentialSubject: {
        id: `did:stellar:${subject.publicKey()}`,
        verificationLevel: 'Standard',
        nationality: 'NG',
        checks: { aml: true, pep: false },
      },
      validFrom: '2026-01-02T03:04:05.678Z',
      validUntil: '2027-01-02T03:04:05Z',
      credentialStatus: {
        id: `${STELLAR_CREDENTIAL_ID_PREFIX}cred-1735000000000#status`,
        type: STELLAR_STATUS_TYPE,
        revocationReference: sampleRecord().revocation,
      },
    });
    expect(validateW3CCredential(vc)).toEqual({ valid: true, version: '2.0', errors: [] });
  });

  it.each(['2.0', '1.1'] as const)('round-trips a record through the VC %s form', version => {
    const record = sampleRecord({ proof: 'deadbeef' });
    const vc = toW3CCredential(record, { version });
    expect(validateW3CCredential(vc).valid).toBe(true);
    const back = fromW3CCredential(vc, { proof: record.proof });
    expect(back).toEqual({ ...record, type: ['VerifiableCredential', 'KYCVerification'] });
    // A second pass is the identity: the mapping is stable.
    expect(toW3CCredential(back, { version })).toEqual(vc);
  });

  it('round-trips ledger-second timestamps and minimal records', () => {
    const record = sampleRecord({ issuanceDate: 1767323045, expirationDate: undefined, revocation: undefined });
    const vc = toW3CCredential(record, { timestampUnit: 's', additionalContexts: ['https://example.com/ctx/v1'] });
    expect(vc.validFrom).toBe('2026-01-02T03:04:05Z');
    expect(vc).not.toHaveProperty('validUntil');
    expect(vc).not.toHaveProperty('credentialStatus');
    expect(vc['@context']).toEqual([VC_V2_CONTEXT, 'https://example.com/ctx/v1']);
    expect(fromW3CCredential(vc, { timestampUnit: 's' })).toEqual({
      ...record,
      type: ['VerifiableCredential', 'KYCVerification'],
      expirationDate: undefined,
      revocation: undefined,
    } as VerifiableCredential);
  });

  it('keeps ids and DIDs that are already URLs', () => {
    const vc = toW3CCredential(sampleRecord({ id: 'https://issuer.example/vc/1', issuer: 'did:example:issuer' }));
    expect(vc.id).toBe('https://issuer.example/vc/1');
    expect(vc.issuer).toBe('did:example:issuer');
    expect(fromW3CCredential(vc).id).toBe('https://issuer.example/vc/1');
    expect(toStellarDid('did:web:example.com')).toBe('did:web:example.com');
    expect(fromStellarDid('did:stellar:GABC:sub')).toBe('did:stellar:GABC:sub');
  });

  it('accepts an issuer object and ignores foreign status entries', () => {
    const vc = toW3CCredential(sampleRecord());
    const record = fromW3CCredential({
      ...vc,
      issuer: { id: vc.issuer as string, name: 'Issuer' },
      credentialStatus: [{ type: 'BitstringStatusListEntry', id: 'https://e.example/s#1' }],
    });
    expect(record.issuer).toBe(issuer.publicKey());
    expect(record.revocation).toBeUndefined();
  });

  it('refuses records that cannot be expressed as a credential subject', () => {
    expect(() => toW3CCredential(sampleRecord({ credentialData: 'opaque' }))).toThrow(/JSON object/);
    expect(() => toW3CCredential(sampleRecord({ credentialData: { id: 'x' } }))).toThrow(/reserved/);
    expect(() => toW3CCredential(sampleRecord({ issuanceDate: Number.NaN }))).toThrow(/invalid timestamp/);
    expect(() => toW3CCredential(sampleRecord({ issuer: 'has spaces' }))).toThrow(VcDataModelError);
  });

  it('refuses data-model credentials the chain cannot store', () => {
    const vc = toW3CCredential(sampleRecord());
    const subjectClaims = vc.credentialSubject as Record<string, unknown>;
    expect(() => fromW3CCredential({ ...vc, issuer: undefined } as unknown as W3CVerifiableCredential)).toThrow(
      /invalid credential/
    );
    expect(() => fromW3CCredential({ ...vc, credentialSubject: [subjectClaims, subjectClaims] })).toThrow(
      /multi-subject/
    );
    expect(() => fromW3CCredential({ ...vc, credentialSubject: { name: 'x' } })).toThrow(/credentialSubject.id/);
    expect(() => fromW3CCredential({ ...vc, validFrom: undefined })).toThrow(/issuance time/);
    expect(() => fromW3CCredential({ ...vc, validFrom: '9999-99-99T00:00:00Z' })).toThrow(VcDataModelError);
    try {
      fromW3CCredential({ ...vc, type: ['Other'] });
    } catch (e) {
      expect((e as VcDataModelError).errors).toContain('type must include VerifiableCredential');
    }
  });

  it('builds a valid presentation', () => {
    const vc = toW3CCredential(sampleRecord());
    const vp = toW3CPresentation([vc], subject.publicKey(), { id: 'urn:uuid:5c1e' });
    expect(vp).toEqual({
      '@context': [VC_V2_CONTEXT],
      id: 'urn:uuid:5c1e',
      type: ['VerifiablePresentation'],
      holder: `did:stellar:${subject.publicKey()}`,
      verifiableCredential: [vc],
    });
    expect(() => toW3CPresentation([vc], 'not a did')).toThrow(/invalid presentation/);
  });
});

describe('interoperability with an independent verifier (did-jwt-vc)', () => {
  it('publishes an Ed25519 did:stellar DID document', () => {
    const doc = stellarDidDocument(issuer.publicKey()) as { verificationMethod: Array<{ publicKeyBase58: string }> };
    expect(doc).toMatchObject({ id: `did:stellar:${issuer.publicKey()}` });
    // base58 of the raw 32-byte key decodes to 32 bytes (43–44 chars).
    expect(doc.verificationMethod[0].publicKeyBase58).toMatch(/^[1-9A-HJ-NP-Za-km-z]{43,44}$/);
  });

  it('a credential produced by the SDK verifies in did-jwt-vc', async () => {
    const vc = toW3CCredential(sampleRecord(), { version: '1.1' });
    const jwt = await createCredentialJwt(vc, issuer);
    const verified = await verifyCredential(jwt, stellarResolver);
    expect(verified.verified).toBe(true);
    expect(verified.issuer).toBe(`did:stellar:${issuer.publicKey()}`);
    expect(verified.verifiableCredential.credentialSubject).toEqual(vc.credentialSubject);
    expect(verified.verifiableCredential.type).toEqual(vc.type);
    // What the independent library hands back is still a conformant credential
    // that maps back onto the on-chain record.
    const { proof: _proof, ...unsecured } = verified.verifiableCredential;
    expect(validateW3CCredential(unsecured).valid).toBe(true);
    expect(fromW3CCredential(unsecured as W3CVerifiableCredential).credentialData).toEqual(
      sampleRecord().credentialData
    );
  });

  it('did-jwt-vc rejects a credential signed by the wrong key', async () => {
    const vc = toW3CCredential(sampleRecord(), { version: '1.1' });
    const forged = await createCredentialJwt(vc, {
      publicKey: () => issuer.publicKey(),
      rawSecretKey: () => subject.rawSecretKey(),
    });
    await expect(verifyCredential(forged, stellarResolver)).rejects.toThrow(/signature/i);
  });

  it('a presentation produced by the SDK verifies in did-jwt-vc', async () => {
    const vcJwt = await createCredentialJwt(toW3CCredential(sampleRecord(), { version: '1.1' }), issuer);
    const vp = toW3CPresentation([vcJwt], subject.publicKey(), { version: '1.1' });
    const vpJwt = await createPresentationJwt(vp, subject);
    const verified = await verifyPresentation(vpJwt, stellarResolver);
    expect(verified.verified).toBe(true);
    expect(verified.verifiablePresentation.holder).toBe(`did:stellar:${subject.publicKey()}`);
  });

  it('refuses to secure documents that are not VC 1.1', async () => {
    const v2 = toW3CCredential(sampleRecord());
    await expect(createCredentialJwt(v2, issuer)).rejects.toThrow(VcDataModelError);
    const vp2 = toW3CPresentation([v2], subject.publicKey());
    await expect(createPresentationJwt(vp2, subject)).rejects.toThrow(VcDataModelError);
  });
});
