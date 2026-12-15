/**
 * did:web document with two keys, and a resolver for did:web and did:key.
 *
 * - key-1: Ed25519 (Multikey). This is what issuers publish today.
 * - key-2: ML-DSA-65 (Multikey). The post-quantum key, added next to key-1.
 *
 * A verifier that does not know ML-DSA can ignore key-2, and credentials signed with key-1
 * keep verifying.
 */
import type { KeyResolver } from './data-integrity.ts';
import { decodePublicKey, encodePublicKey, type KeyType, publicKeyType } from './multikey.ts';

export interface VerificationMethod {
  id: string;
  type: 'Multikey';
  controller: string;
  publicKeyMultibase: string;
}

/** A verification relationship entry: a DID URL (absolute or relative) or an embedded method */
type RelationshipEntry = string | VerificationMethod;

export interface DidDocument {
  '@context': string[];
  id: string;
  verificationMethod: VerificationMethod[];
  assertionMethod: RelationshipEntry[];
  authentication: RelationshipEntry[];
}

export type Relationship = 'assertionMethod' | 'authentication';

const HOST_PATTERN = /^[a-z0-9.-]+(:\d+)?$/i;
const PATH_SEGMENT_PATTERN = /^[\w.~-]+$/;

/**
 * URL of the DID document of a did:web (W3C did:web method, "Read"). Only the port colon
 * of the host is percent-encoded (`%3A`); other encodings are rejected.
 */
export function didWebUrl(did: string): string {
  if (!did.startsWith('did:web:')) throw new Error(`Not a did:web: ${did}`);
  const [encodedHost, ...path] = did.slice('did:web:'.length).split(':');
  const host = encodedHost.replace(/%3A/gi, ':');
  if (!HOST_PATTERN.test(host) || path.some((segment) => !PATH_SEGMENT_PATTERN.test(segment))) {
    throw new Error(`Unsupported did:web: ${did}`);
  }
  return path.length === 0
    ? `https://${host}/.well-known/did.json`
    : `https://${host}/${path.join('/')}/did.json`;
}

function resolveReference(did: string, reference: string): string {
  return reference.startsWith('#') ? `${did}${reference}` : reference;
}

/** Build the DID document. `keys` maps the fragment (`key-1`) to the key. */
export function buildDidDocument(
  did: string,
  keys: { fragment: string; type: KeyType; publicKey: Uint8Array }[],
): DidDocument {
  const methods = keys.map(
    ({ fragment, type, publicKey }): VerificationMethod => ({
      id: `${did}#${fragment}`,
      type: 'Multikey',
      controller: did,
      publicKeyMultibase: encodePublicKey(type, publicKey),
    }),
  );
  const ids = methods.map((method) => method.id);
  return {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
    id: did,
    verificationMethod: methods,
    assertionMethod: ids,
    authentication: ids,
  };
}

/**
 * Key resolver for `did:web` and `did:key` verification methods. A did:web document comes
 * from `localDocuments` when it is there (offline tests), otherwise over HTTPS. The method
 * must be in the verification relationship that the caller names (`assertionMethod` for
 * credential proofs, `authentication` for JWTs), and the DID must be its controller.
 */
export function createKeyResolver(localDocuments: DidDocument[] = []): KeyResolver {
  return async (verificationMethod, relationship) => {
    const did = verificationMethod.split('#')[0];

    if (did.startsWith('did:key:')) {
      const publicKeyMultibase = did.slice('did:key:'.length);
      const type = publicKeyType(publicKeyMultibase);
      return { type, publicKey: decodePublicKey(type, publicKeyMultibase) };
    }

    let document = localDocuments.find((candidate) => candidate.id === did);
    if (!document) {
      const url = didWebUrl(did);
      const response = await fetch(url, { signal: AbortSignal.timeout(10_000) });
      if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
      document = (await response.json()) as DidDocument;
    }
    if (document.id !== did) throw new Error(`DID document id ${document.id} is not ${did}`);

    const methods = [
      ...(document.verificationMethod ?? []),
      ...(document[relationship] ?? []).filter((entry) => typeof entry === 'object'),
    ];
    const method = methods.find((candidate) => resolveReference(did, candidate.id) === verificationMethod);
    if (!method) throw new Error(`${did} has no verification method ${verificationMethod}`);
    const listed = (document[relationship] ?? []).some(
      (entry) => resolveReference(did, typeof entry === 'string' ? entry : entry.id) === verificationMethod,
    );
    if (!listed) throw new Error(`${verificationMethod} is not in ${relationship} of ${did}`);
    if (method.controller !== did) throw new Error(`${verificationMethod} has controller ${method.controller}, not ${did}`);
    const type = publicKeyType(method.publicKeyMultibase);
    return { type, publicKey: decodePublicKey(type, method.publicKeyMultibase) };
  };
}
