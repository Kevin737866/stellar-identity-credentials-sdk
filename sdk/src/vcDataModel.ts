/**
 * W3C Verifiable Credentials data-model support.
 *
 * The on-chain `VerifiableCredential` record (see `src/lib.rs` and
 * {@link VerifiableCredential}) is a compact, proprietary structure: opaque
 * claim bytes plus a type vector. It is NOT itself a W3C data-model document.
 * This module defines the canonical, data-model-conformant form of a
 * credential and presentation, converts between it and the on-chain record,
 * and validates documents against the normative statements of the
 * VC Data Model 2.0 and 1.1 that can be checked without JSON-LD expansion.
 *
 * See `docs/vc-data-model-conformance.md` for exactly what is and is not
 * covered.
 *
 * @module vcDataModel
 */
import { StrKey } from 'stellar-sdk';
import type { VerifiableCredential } from './types';

// ---------------------------------------------------------------------------
// Pinned contexts
// ---------------------------------------------------------------------------

/** Base context of the VC Data Model 2.0 (W3C Recommendation, 2025). */
export const VC_V2_CONTEXT = 'https://www.w3.org/ns/credentials/v2';
/** Base context of the VC Data Model 1.1. */
export const VC_V1_CONTEXT = 'https://www.w3.org/2018/credentials/v1';

/** Data-model versions this SDK can produce and validate. */
export type VcDataModelVersion = '2.0' | '1.1';

/** A JSON-LD context pinned to an exact document. */
export interface PinnedContext {
  url: string;
  version: VcDataModelVersion;
  /** SHA-256 (hex) of the context document, as published by the W3C. */
  sha256: string;
  /** File under `sdk/contexts/` holding the vendored copy. */
  file: string;
}

/**
 * Contexts the SDK emits, pinned by version and digest. The vendored copies in
 * `sdk/contexts/` are checked against these digests in the test suite, so a
 * silent upstream change cannot alter what the SDK signs.
 */
export const PINNED_CONTEXTS: Readonly<Record<string, PinnedContext>> = Object.freeze({
  [VC_V2_CONTEXT]: {
    url: VC_V2_CONTEXT,
    version: '2.0',
    sha256: '59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734',
    file: 'credentials-v2.jsonld',
  },
  [VC_V1_CONTEXT]: {
    url: VC_V1_CONTEXT,
    version: '1.1',
    sha256: 'ab4ddd9a531758807a79a5b450510d61ae8d147eab966cc9a200c07095b0cdcc',
    file: 'credentials-v1.jsonld',
  },
});

const BASE_CONTEXT: Record<VcDataModelVersion, string> = {
  '2.0': VC_V2_CONTEXT,
  '1.1': VC_V1_CONTEXT,
};

/** Prefix used to turn a bare on-chain credential id into a URL. */
export const STELLAR_CREDENTIAL_ID_PREFIX = 'urn:stellar:credential:';
/** `credentialStatus.type` used for the on-chain revocation reference. */
export const STELLAR_STATUS_TYPE = 'StellarCredentialStatus';

// ---------------------------------------------------------------------------
// Data-model types
// ---------------------------------------------------------------------------

export type JsonLdContext = Array<string | Record<string, unknown>>;

export interface W3CCredentialSubject {
  id?: string;
  [claim: string]: unknown;
}

export interface W3CTypedObject {
  id?: string;
  type: string | string[];
  [key: string]: unknown;
}

/** A credential in the W3C data-model form (unsecured: no proof required). */
export interface W3CVerifiableCredential {
  '@context': JsonLdContext;
  id?: string;
  type: string | string[];
  issuer: string | { id: string; [key: string]: unknown };
  credentialSubject: W3CCredentialSubject | W3CCredentialSubject[];
  /** VC 2.0 */
  validFrom?: string;
  /** VC 2.0 */
  validUntil?: string;
  /** VC 1.1 */
  issuanceDate?: string;
  /** VC 1.1 */
  expirationDate?: string;
  credentialStatus?: W3CTypedObject | W3CTypedObject[];
  credentialSchema?: W3CTypedObject | W3CTypedObject[];
  proof?: W3CTypedObject | W3CTypedObject[];
  [key: string]: unknown;
}

/** A presentation in the W3C data-model form. */
export interface W3CVerifiablePresentation {
  '@context': JsonLdContext;
  id?: string;
  type: string | string[];
  holder?: string | { id: string; [key: string]: unknown };
  verifiableCredential?: Array<W3CVerifiableCredential | string | Record<string, unknown>>;
  proof?: W3CTypedObject | W3CTypedObject[];
  [key: string]: unknown;
}

export interface VcValidationResult {
  valid: boolean;
  /** The data-model version the document was checked against. */
  version: VcDataModelVersion | null;
  errors: string[];
}

/** Raised when a document cannot be represented in the requested form. */
export class VcDataModelError extends Error {
  constructor(message: string, public readonly errors: string[] = []) {
    super(message);
    this.name = 'VcDataModelError';
  }
}

// ---------------------------------------------------------------------------
// Primitive checks
// ---------------------------------------------------------------------------

const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\S+$/;
// XML Schema dateTimeStamp: dateTime with a mandatory timezone.
const DATE_TIME_STAMP_RE =
  /^-?\d{4,}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:([0-5]\d)(\.\d+)?(Z|[+-]((0\d|1[0-3]):[0-5]\d|14:00))$/;
// XML Schema dateTime: timezone optional (VC 1.1 issuanceDate/expirationDate).
const DATE_TIME_RE =
  /^-?\d{4,}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:([0-5]\d)(\.\d+)?(Z|[+-]((0\d|1[0-3]):[0-5]\d|14:00))?$/;

/** True if `value` is an absolute URL (RFC 3986 URI with a scheme). */
export function isUrl(value: unknown): value is string {
  return typeof value === 'string' && SCHEME_RE.test(value);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asArray<T>(value: T | T[]): T[] {
  return Array.isArray(value) ? value : [value];
}

function isTerm(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && !/\s/.test(value);
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

function detectVersion(doc: Record<string, unknown>): VcDataModelVersion | null {
  const ctx = doc['@context'];
  const first = Array.isArray(ctx) ? ctx[0] : ctx;
  if (first === VC_V2_CONTEXT) return '2.0';
  if (first === VC_V1_CONTEXT) return '1.1';
  return null;
}

function checkContext(doc: Record<string, unknown>, version: VcDataModelVersion, errors: string[]): void {
  const ctx = doc['@context'];
  if (ctx === undefined) {
    errors.push('@context is required');
    return;
  }
  if (!Array.isArray(ctx)) {
    errors.push('@context must be an ordered set (array)');
    return;
  }
  if (ctx.length === 0 || ctx[0] !== BASE_CONTEXT[version]) {
    errors.push(`@context must start with ${BASE_CONTEXT[version]}`);
  }
  ctx.forEach((c, i) => {
    if (!(isUrl(c) || isPlainObject(c))) errors.push(`@context[${i}] must be a URL or a context object`);
  });
}

function checkType(doc: Record<string, unknown>, required: string, errors: string[]): void {
  const t = doc.type;
  if (t === undefined) {
    errors.push('type is required');
    return;
  }
  const types = asArray(t);
  if (types.length === 0 || !types.every(isTerm)) {
    errors.push('type must be one or more terms or URLs');
    return;
  }
  if (!types.includes(required)) errors.push(`type must include ${required}`);
}

function checkOptionalId(value: unknown, path: string, errors: string[]): void {
  if (value !== undefined && !isUrl(value)) errors.push(`${path} must be a single URL`);
}

function checkTypedObjects(value: unknown, path: string, errors: string[], idRequired = false): void {
  if (value === undefined) return;
  const items = asArray(value);
  if (items.length === 0) errors.push(`${path} must not be empty`);
  items.forEach((item, i) => {
    const p = Array.isArray(value) ? `${path}[${i}]` : path;
    if (!isPlainObject(item)) {
      errors.push(`${p} must be an object`);
      return;
    }
    if (item.type === undefined || !asArray(item.type as unknown).every(isTerm)) {
      errors.push(`${p}.type is required`);
    }
    if (idRequired && item.id === undefined) errors.push(`${p}.id is required`);
    checkOptionalId(item.id, `${p}.id`, errors);
  });
}

function checkIssuerLike(value: unknown, path: string, errors: string[], required: boolean): void {
  if (value === undefined) {
    if (required) errors.push(`${path} is required`);
    return;
  }
  if (isPlainObject(value)) {
    if (!isUrl(value.id)) errors.push(`${path}.id must be a URL`);
  } else if (!isUrl(value)) {
    errors.push(`${path} must be a URL or an object with an id`);
  }
}

function checkLanguageString(value: unknown, path: string, errors: string[]): void {
  if (value === undefined) return;
  const ok = (v: unknown) => typeof v === 'string' || (isPlainObject(v) && typeof v['@value'] === 'string');
  if (!asArray(value).every(ok)) errors.push(`${path} must be a string or language value object`);
}

/**
 * Validate a credential against the VC data model.
 *
 * The version is taken from the first `@context` entry unless given. Only
 * statements that can be checked on the compact JSON form are enforced; JSON-LD
 * expansion is not performed.
 */
export function validateW3CCredential(doc: unknown, version?: VcDataModelVersion): VcValidationResult {
  const errors: string[] = [];
  if (!isPlainObject(doc)) return { valid: false, version: version ?? null, errors: ['credential must be a JSON object'] };
  const v = version ?? detectVersion(doc);
  if (!v) {
    return { valid: false, version: null, errors: [`@context must start with ${VC_V2_CONTEXT} or ${VC_V1_CONTEXT}`] };
  }

  checkContext(doc, v, errors);
  checkOptionalId(doc.id, 'id', errors);
  checkType(doc, 'VerifiableCredential', errors);
  checkIssuerLike(doc.issuer, 'issuer', errors, true);
  checkLanguageString(doc.name, 'name', errors);
  checkLanguageString(doc.description, 'description', errors);

  const subject = doc.credentialSubject;
  if (subject === undefined) {
    errors.push('credentialSubject is required');
  } else {
    const subjects = asArray(subject);
    if (subjects.length === 0) errors.push('credentialSubject must not be empty');
    subjects.forEach((s, i) => {
      const p = Array.isArray(subject) ? `credentialSubject[${i}]` : 'credentialSubject';
      if (!isPlainObject(s)) {
        errors.push(`${p} must be an object`);
      } else {
        if (Object.keys(s).length === 0) errors.push(`${p} must contain at least one claim`);
        checkOptionalId(s.id, `${p}.id`, errors);
      }
    });
  }

  if (v === '2.0') {
    for (const key of ['validFrom', 'validUntil'] as const) {
      const value = doc[key];
      if (value !== undefined && !(typeof value === 'string' && DATE_TIME_STAMP_RE.test(value))) {
        errors.push(`${key} must be an XML Schema dateTimeStamp`);
      }
    }
  } else {
    if (doc.issuanceDate === undefined) errors.push('issuanceDate is required');
    for (const key of ['issuanceDate', 'expirationDate'] as const) {
      const value = doc[key];
      if (value !== undefined && !(typeof value === 'string' && DATE_TIME_RE.test(value))) {
        errors.push(`${key} must be an XML Schema dateTime`);
      }
    }
  }

  checkTypedObjects(doc.credentialStatus, 'credentialStatus', errors);
  checkTypedObjects(doc.credentialSchema, 'credentialSchema', errors, true);
  checkTypedObjects(doc.proof, 'proof', errors);
  checkTypedObjects(doc.evidence, 'evidence', errors);
  checkTypedObjects(doc.termsOfUse, 'termsOfUse', errors);
  checkTypedObjects(doc.refreshService, 'refreshService', errors);

  return { valid: errors.length === 0, version: v, errors };
}

/** Validate a presentation against the VC data model. */
export function validateW3CPresentation(doc: unknown, version?: VcDataModelVersion): VcValidationResult {
  const errors: string[] = [];
  if (!isPlainObject(doc)) return { valid: false, version: version ?? null, errors: ['presentation must be a JSON object'] };
  const v = version ?? detectVersion(doc);
  if (!v) {
    return { valid: false, version: null, errors: [`@context must start with ${VC_V2_CONTEXT} or ${VC_V1_CONTEXT}`] };
  }

  checkContext(doc, v, errors);
  checkOptionalId(doc.id, 'id', errors);
  checkType(doc, 'VerifiablePresentation', errors);
  checkIssuerLike(doc.holder, 'holder', errors, false);
  checkTypedObjects(doc.proof, 'proof', errors);

  const vcs = doc.verifiableCredential;
  if (vcs !== undefined) {
    asArray(vcs).forEach((vc, i) => {
      const p = `verifiableCredential[${i}]`;
      if (typeof vc === 'string') return; // a secured (e.g. JWT) credential
      if (!isPlainObject(vc)) {
        errors.push(`${p} must be a credential object or a secured credential string`);
        return;
      }
      const types = vc.type === undefined ? [] : asArray(vc.type);
      if (types.includes('EnvelopedVerifiableCredential')) {
        if (typeof vc.id !== 'string' || !vc.id.startsWith('data:')) errors.push(`${p}.id must be a data: URL`);
        return;
      }
      validateW3CCredential(vc, v).errors.forEach(e => errors.push(`${p}: ${e}`));
    });
  }

  return { valid: errors.length === 0, version: v, errors };
}

// ---------------------------------------------------------------------------
// Conversion: on-chain record <-> data model
// ---------------------------------------------------------------------------

export interface ToW3COptions {
  /** Data-model version to emit. Default `'2.0'`. */
  version?: VcDataModelVersion;
  /**
   * Unit of the record's `issuanceDate`/`expirationDate`. The TypeScript SDK
   * uses milliseconds (it compares against `Date.now()`); the contract stores
   * ledger seconds. Default `'ms'`.
   */
  timestampUnit?: 'ms' | 's';
  /** Extra contexts appended after the base context. */
  additionalContexts?: JsonLdContext;
}

export interface FromW3COptions {
  timestampUnit?: 'ms' | 's';
  /** Opaque on-chain proof to attach to the record (not part of the data model). */
  proof?: string;
}

/** Map a Stellar address (or an existing DID/URL) to a DID URL. */
export function toStellarDid(addressOrDid: string): string {
  if (isUrl(addressOrDid)) return addressOrDid;
  return `did:stellar:${addressOrDid}`;
}

/** Inverse of {@link toStellarDid}: `did:stellar:G…` becomes `G…`. */
export function fromStellarDid(did: string): string {
  const m = /^did:stellar:([^:#?/]+)$/.exec(did);
  return m ? m[1] : did;
}

function toDateString(value: number, unit: 'ms' | 's'): string {
  const ms = unit === 's' ? value * 1000 : value;
  const date = new Date(ms);
  if (!Number.isFinite(ms) || Number.isNaN(date.getTime())) {
    throw new VcDataModelError(`invalid timestamp: ${value}`);
  }
  const iso = date.toISOString();
  // Drop a zero fractional part so second-precision values stay compact.
  return iso.endsWith('.000Z') ? `${iso.slice(0, -5)}Z` : iso;
}

function fromDateString(value: string, unit: 'ms' | 's'): number {
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) throw new VcDataModelError(`invalid date: ${value}`);
  return unit === 's' ? Math.floor(ms / 1000) : ms;
}

function orderTypes(types: string[]): string[] {
  const rest = types.filter(t => t !== 'VerifiableCredential');
  return ['VerifiableCredential', ...rest.filter((t, i) => rest.indexOf(t) === i)];
}

/**
 * Convert an on-chain credential record into the canonical W3C data-model
 * form. The result is unsecured: secure it with {@link createCredentialJwt} or
 * another securing mechanism. The record's `proof` (an issuer signature over
 * the raw claim bytes) is not a data-model proof and is not carried across.
 */
export function toW3CCredential(record: VerifiableCredential, options: ToW3COptions = {}): W3CVerifiableCredential {
  const version = options.version ?? '2.0';
  const unit = options.timestampUnit ?? 'ms';
  const claims = record.credentialData;
  if (!isPlainObject(claims)) {
    throw new VcDataModelError('credentialData must be a JSON object to map onto credentialSubject');
  }
  if ('id' in claims) {
    throw new VcDataModelError('credentialData must not contain "id": it is reserved for the subject DID');
  }

  const vc: W3CVerifiableCredential = {
    '@context': [BASE_CONTEXT[version], ...(options.additionalContexts ?? [])],
    id: isUrl(record.id) ? record.id : `${STELLAR_CREDENTIAL_ID_PREFIX}${record.id}`,
    type: orderTypes(record.type),
    issuer: toStellarDid(record.issuer),
    credentialSubject: { id: toStellarDid(record.subject), ...claims },
  };

  const issued = toDateString(record.issuanceDate, unit);
  const expires = record.expirationDate != null ? toDateString(record.expirationDate, unit) : undefined;
  if (version === '2.0') {
    vc.validFrom = issued;
    if (expires) vc.validUntil = expires;
  } else {
    vc.issuanceDate = issued;
    if (expires) vc.expirationDate = expires;
  }

  if (record.revocation) {
    vc.credentialStatus = {
      id: `${vc.id}#status`,
      type: STELLAR_STATUS_TYPE,
      revocationReference: record.revocation,
    };
  }

  const result = validateW3CCredential(vc, version);
  if (!result.valid) throw new VcDataModelError('record does not map to a valid credential', result.errors);
  return vc;
}

/**
 * Convert a data-model credential back into the on-chain record shape.
 * Only single-subject credentials produced by {@link toW3CCredential} (or with
 * the same shape) can be represented on-chain.
 */
export function fromW3CCredential(vc: W3CVerifiableCredential, options: FromW3COptions = {}): VerifiableCredential {
  const result = validateW3CCredential(vc);
  if (!result.valid) throw new VcDataModelError('invalid credential', result.errors);
  if (Array.isArray(vc.credentialSubject)) {
    throw new VcDataModelError('multi-subject credentials cannot be stored on-chain');
  }
  const unit = options.timestampUnit ?? 'ms';
  const { id: subjectId, ...claims } = vc.credentialSubject;
  if (!subjectId) throw new VcDataModelError('credentialSubject.id is required for the on-chain subject');

  const issuer = typeof vc.issuer === 'string' ? vc.issuer : vc.issuer.id;
  const id = vc.id ?? '';
  const issued = result.version === '2.0' ? vc.validFrom : vc.issuanceDate;
  const expires = result.version === '2.0' ? vc.validUntil : vc.expirationDate;
  if (!issued) throw new VcDataModelError('an issuance time (validFrom/issuanceDate) is required on-chain');

  const status = vc.credentialStatus === undefined
    ? undefined
    : asArray(vc.credentialStatus).find(s => asArray(s.type).includes(STELLAR_STATUS_TYPE));

  const record: VerifiableCredential = {
    id: id.startsWith(STELLAR_CREDENTIAL_ID_PREFIX) ? id.slice(STELLAR_CREDENTIAL_ID_PREFIX.length) : id,
    issuer: fromStellarDid(issuer),
    subject: fromStellarDid(subjectId),
    type: asArray(vc.type),
    credentialData: claims,
    issuanceDate: fromDateString(issued, unit),
  };
  if (expires) record.expirationDate = fromDateString(expires, unit);
  if (status && typeof status.revocationReference === 'string') record.revocation = status.revocationReference;
  if (options.proof) record.proof = options.proof;
  return record;
}

/** Build an unsecured data-model presentation. */
export function toW3CPresentation(
  credentials: Array<W3CVerifiableCredential | string>,
  holder: string,
  options: { version?: VcDataModelVersion; id?: string } = {}
): W3CVerifiablePresentation {
  const version = options.version ?? '2.0';
  const vp: W3CVerifiablePresentation = {
    '@context': [BASE_CONTEXT[version]],
    type: ['VerifiablePresentation'],
    holder: toStellarDid(holder),
    verifiableCredential: credentials,
  };
  if (options.id) vp.id = options.id;
  const result = validateW3CPresentation(vp, version);
  if (!result.valid) throw new VcDataModelError('invalid presentation', result.errors);
  return vp;
}

// ---------------------------------------------------------------------------
// Canonical serialisation (RFC 8785, JSON Canonicalization Scheme)
// ---------------------------------------------------------------------------

/**
 * Serialise a JSON value per RFC 8785 (JCS): object members sorted by UTF-16
 * code units, ECMAScript number and string serialisation, no whitespace.
 * This is the byte form the SDK signs for data-model documents.
 */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new VcDataModelError('JCS cannot represent non-finite numbers');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(v => (v === undefined ? 'null' : canonicalize(v))).join(',')}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
  }
  throw new VcDataModelError(`JCS cannot represent a value of type ${typeof value}`);
}

// ---------------------------------------------------------------------------
// did:stellar key material and VC-JWT securing
// ---------------------------------------------------------------------------

/** Minimal DID document for a `did:stellar` account key. */
export function stellarDidDocument(address: string): Record<string, unknown> {
  const did = toStellarDid(address);
  const raw = StrKey.decodeEd25519PublicKey(fromStellarDid(did));
  const keyId = `${did}#key-1`;
  return {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: did,
    verificationMethod: [
      {
        id: keyId,
        type: 'Ed25519VerificationKey2018',
        controller: did,
        publicKeyBase58: encodeBase58(raw),
      },
    ],
    authentication: [keyId],
    assertionMethod: [keyId],
  };
}

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function encodeBase58(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = '';
  while (n > 0n) {
    out = B58_ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = `1${out}`;
  }
  return out;
}

/** The secret material of a Stellar keypair, as needed for EdDSA signing. */
export interface Ed25519KeySource {
  publicKey(): string;
  rawSecretKey(): Buffer | Uint8Array;
}

/**
 * Secure a VC 1.1 credential as a VC-JWT (EdDSA), verifiable by any
 * implementation of the VC-JWT encoding such as `did-jwt-vc`.
 */
export async function createCredentialJwt(vc: W3CVerifiableCredential, issuer: Ed25519KeySource): Promise<string> {
  const result = validateW3CCredential(vc, '1.1');
  if (!result.valid) throw new VcDataModelError('VC-JWT securing requires a valid VC 1.1 credential', result.errors);
  const { createVerifiableCredentialJwt } = await import('did-jwt-vc');
  const { EdDSASigner } = await import('did-jwt');
  const did = toStellarDid(issuer.publicKey());
  return createVerifiableCredentialJwt(
    vc as unknown as Parameters<typeof createVerifiableCredentialJwt>[0],
    { did, signer: EdDSASigner(Uint8Array.from(issuer.rawSecretKey())), alg: 'EdDSA', kid: `${did}#key-1` } as Parameters<
      typeof createVerifiableCredentialJwt
    >[1]
  );
}

/** Secure a VC 1.1 presentation as a VP-JWT (EdDSA). */
export async function createPresentationJwt(vp: W3CVerifiablePresentation, holder: Ed25519KeySource): Promise<string> {
  const result = validateW3CPresentation(vp, '1.1');
  if (!result.valid) throw new VcDataModelError('VP-JWT securing requires a valid VC 1.1 presentation', result.errors);
  const { createVerifiablePresentationJwt } = await import('did-jwt-vc');
  const { EdDSASigner } = await import('did-jwt');
  const did = toStellarDid(holder.publicKey());
  return createVerifiablePresentationJwt(
    vp as unknown as Parameters<typeof createVerifiablePresentationJwt>[0],
    { did, signer: EdDSASigner(Uint8Array.from(holder.rawSecretKey())), alg: 'EdDSA', kid: `${did}#key-1` } as Parameters<
      typeof createVerifiablePresentationJwt
    >[1]
  );
}
