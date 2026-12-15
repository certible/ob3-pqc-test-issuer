/**
 * W3C Data Integrity proofs with RDF Dataset Canonicalization (RDFC-1.0).
 *
 * Both cryptosuites use the same steps (VC Data Integrity 1.0, "Add Proof" and "Verify Proof"):
 *
 * 1. Canonicalize the document without `proof`, and the proof options without `proofValue`
 *    (with the `@context` of the document). RDFC-1.0 uses the hash of the cryptosuite for
 *    its blank node labels (di-quantum-safe, "Common Algorithms: Transform"), so
 *    mldsa65-rdfc-2024 canonicalizes with SHA-384, not with the RDFC-1.0 default SHA-256.
 * 2. hashData = hash(canonical proof options) || hash(canonical document).
 * 3. Sign hashData with the key of `verificationMethod`.
 *
 * | cryptosuite        | spec                              | key       | hash    | proofValue |
 * |--------------------|-----------------------------------|-----------|---------|------------|
 * | eddsa-rdfc-2022    | W3C vc-di-eddsa (Recommendation)  | Ed25519   | SHA-256 | base58btc  |
 * | mldsa65-rdfc-2024  | W3C CCG di-quantum-safe (draft)   | ML-DSA-65 | SHA-384 | base64url  |
 *
 * A credential can carry both proofs as a proof set (`proof` is an array). Each proof signs
 * the document without any proof, so a verifier can check the proof it understands and
 * ignore the other.
 */
import { sha256, sha384 } from '@noble/hashes/sha2.js';
import { base58, base64urlnopad } from '@scure/base';
import jsonld from 'jsonld';
import { type KeyPair, sign, verify } from './algorithms.ts';
import { documentLoader, isBundledContext } from './document-loader.ts';
import type { KeyType } from './multikey.ts';

export type Cryptosuite = 'eddsa-rdfc-2022' | 'mldsa65-rdfc-2024';

interface SuiteSpec {
  keyType: KeyType;
  hash: (data: Uint8Array) => Uint8Array;
  /** hash name for the RDFC-1.0 blank node labels (rdf-canonize messageDigestAlgorithm) */
  canonicalizationHash: 'sha256' | 'sha384';
  multibase: 'z' | 'u';
}

const SUITES: Record<Cryptosuite, SuiteSpec> = {
  'eddsa-rdfc-2022': { keyType: 'Ed25519', hash: sha256, canonicalizationHash: 'sha256', multibase: 'z' },
  'mldsa65-rdfc-2024': { keyType: 'ML-DSA-65', hash: sha384, canonicalizationHash: 'sha384', multibase: 'u' },
};

export interface DataIntegrityProof {
  type: 'DataIntegrityProof';
  cryptosuite: Cryptosuite;
  created: string;
  verificationMethod: string;
  proofPurpose: 'assertionMethod';
  proofValue: string;
}

export type JsonObject = Record<string, unknown> & { '@context': unknown };

export type SignedDocument = JsonObject & { proof: DataIntegrityProof | DataIntegrityProof[] };

/** A resolved verification method: the key type and the raw public key. */
export interface ResolvedKey {
  type: KeyType;
  publicKey: Uint8Array;
}

export type KeyResolver = (
  verificationMethod: string,
  relationship: 'assertionMethod' | 'authentication',
) => Promise<ResolvedKey>;

const encoder = new TextEncoder();

async function canonize(input: Record<string, unknown>, hashName: SuiteSpec['canonicalizationHash']): Promise<string> {
  // safe mode fails on terms that the contexts do not define
  return jsonld.canonize(input, {
    algorithm: 'RDFC-1.0',
    format: 'application/n-quads',
    documentLoader,
    safe: true,
    canonizeOptions: { messageDigestAlgorithm: hashName },
  });
}

async function hashData(
  suite: Cryptosuite,
  document: JsonObject,
  proofOptions: Omit<DataIntegrityProof, 'proofValue'>,
): Promise<Uint8Array> {
  const { hash, canonicalizationHash } = SUITES[suite];
  const { proof: _ignored, ...unsecured } = document;
  const proofConfig = { '@context': document['@context'], ...proofOptions };
  const [canonicalProof, canonicalDocument] = await Promise.all([
    canonize(proofConfig, canonicalizationHash),
    canonize(unsecured, canonicalizationHash),
  ]);
  return new Uint8Array([
    ...hash(encoder.encode(canonicalProof)),
    ...hash(encoder.encode(canonicalDocument)),
  ]);
}

function proofList(document: JsonObject): DataIntegrityProof[] {
  const { proof } = document;
  if (!proof) return [];
  const proofs: unknown[] = Array.isArray(proof) ? proof : [proof];
  if (!proofs.every((item) => typeof item === 'object' && item !== null && !Array.isArray(item))) {
    throw new Error('Each proof must be an object');
  }
  return proofs as DataIntegrityProof[];
}

/**
 * Add a Data Integrity proof to the document. An existing proof stays, and the document
 * gets a proof set.
 */
export async function addProof(
  document: JsonObject,
  options: { cryptosuite: Cryptosuite; keyPair: KeyPair; verificationMethod: string; created: string },
): Promise<SignedDocument> {
  const { cryptosuite, keyPair, verificationMethod, created } = options;
  const spec = SUITES[cryptosuite];
  if (keyPair.type !== spec.keyType) {
    throw new Error(`${cryptosuite} needs an ${spec.keyType} key, not ${keyPair.type}`);
  }
  const proofOptions = {
    type: 'DataIntegrityProof' as const,
    cryptosuite,
    created,
    verificationMethod,
    proofPurpose: 'assertionMethod' as const,
  };
  const signature = sign(keyPair, await hashData(cryptosuite, document, proofOptions));
  const proofValue =
    spec.multibase === 'z' ? `z${base58.encode(signature)}` : `u${base64urlnopad.encode(signature)}`;
  const proofs = [...proofList(document), { ...proofOptions, proofValue }];
  return { ...document, proof: proofs.length === 1 ? proofs[0] : proofs };
}

export interface ProofResult {
  cryptosuite: string;
  verificationMethod: string;
  verified: boolean;
  error?: string;
}

/** Find a key in the nested objects of `value` (not at its root). */
function hasNestedKey(value: unknown, keys: string[], isRoot = true): boolean {
  if (typeof value !== 'object' || value === null) return false;
  if (Array.isArray(value)) return value.some((item) => hasNestedKey(item, keys, false));
  return Object.entries(value).some(
    ([key, child]) => (!isRoot && keys.includes(key)) || hasNestedKey(child, keys, false),
  );
}

/**
 * Reject JSON that canonicalizes to the same RDF as the signed document but shows other
 * text: inline, nested or unknown contexts can rename or hide terms, and `@index` values
 * are not in the RDF at all.
 */
function assertPlainJsonLd(document: JsonObject): void {
  const context = document['@context'];
  if (!Array.isArray(context) || !context.every(isBundledContext)) {
    throw new Error('@context must be a list of known context URLs');
  }
  if ('@index' in document || hasNestedKey(document, ['@index'])) throw new Error('@index is not allowed');
  if (hasNestedKey(document, ['@context'])) throw new Error('@context is allowed only at the top level');
}

/**
 * Verify each proof of the document. A proof with an unknown cryptosuite is not verified.
 * It does not check who the issuer is; see `verifyInput` for that.
 */
export async function verifyProofs(document: JsonObject, resolveKey: KeyResolver): Promise<ProofResult[]> {
  assertPlainJsonLd(document);
  const proofs = proofList(document);
  if (proofs.length === 0) throw new Error('Document has no proof');
  return Promise.all(
    proofs.map(async (proof): Promise<ProofResult> => {
      const result = {
        cryptosuite: String(proof.cryptosuite),
        verificationMethod: String(proof.verificationMethod),
        verified: false,
      };
      try {
        const spec = Object.hasOwn(SUITES, proof.cryptosuite) ? SUITES[proof.cryptosuite] : undefined;
        if (proof.type !== 'DataIntegrityProof' || !spec) {
          throw new Error(`Unsupported proof: ${proof.type} ${proof.cryptosuite}`);
        }
        if (proof.proofPurpose !== 'assertionMethod') throw new Error('proofPurpose is not assertionMethod');
        if (proof.proofValue[0] !== spec.multibase) throw new Error('proofValue has the wrong multibase');
        const signature =
          spec.multibase === 'z'
            ? base58.decode(proof.proofValue.slice(1))
            : base64urlnopad.decode(proof.proofValue.slice(1));
        const key = await resolveKey(proof.verificationMethod, 'assertionMethod');
        if (key.type !== spec.keyType) {
          throw new Error(`${proof.cryptosuite} needs an ${spec.keyType} key, not ${key.type}`);
        }
        const { proofValue: _ignored, ...proofOptions } = proof;
        const data = await hashData(proof.cryptosuite, document, proofOptions);
        const verified = verify(key.type, key.publicKey, data, signature);
        return verified ? { ...result, verified } : { ...result, error: 'Signature does not match' };
      } catch (error) {
        return { ...result, error: error instanceof Error ? error.message : String(error) };
      }
    }),
  );
}
