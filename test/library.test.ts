/**
 * Tests of the library in `src/` that do not need the published files:
 * - W3C CCG test vector for mldsa65-rdfc-2024 (canonicalization, SHA-384, ML-DSA-65, Multikey)
 * - JWT with Ed25519 and ML-DSA-65 keys, checked with Node.js crypto (OpenSSL)
 * - Checks against forged issuers, changed JSON-LD and unsafe did:web values
 */
import assert from 'node:assert/strict';
import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { base64urlnopad } from '@scure/base';
import { keyPairFromSeed } from '../src/algorithms.ts';
import { addProof, type SignedDocument, verifyProofs } from '../src/data-integrity.ts';
import { createKeyResolver, type DidDocument, didWebUrl } from '../src/did.ts';
import { signJwt, verifyJwt } from '../src/jwt.ts';
import { encodePublicKey, encodeSecretKey, type KeyType } from '../src/multikey.ts';
import { verifyInput } from '../src/verify-input.ts';

const readJson = <T>(path: string): T => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8')) as T;

const signedVector = () => readJson<SignedDocument>('./vectors/signed-mldsa65-rdfc-2024.json');
const resolver = createKeyResolver();

/** did:key key pair from a fixed seed */
function didKey(type: KeyType, seedByte: number) {
  const keyPair = keyPairFromSeed(type, new Uint8Array(32).fill(seedByte));
  const multikey = encodePublicKey(type, keyPair.publicKey);
  return { keyPair, kid: `did:key:${multikey}#${multikey}` };
}

describe('W3C CCG test vector mldsa65-rdfc-2024', () => {
  const keys = readJson<{
    mldsa65: { publicKeyHex: string; publicKeyMultibase: string; secretSeedHex: string; secretSeedMultibase: string };
  }>('./vectors/KeysMLDSA65.json').mldsa65;

  it('encodes the Multikey public key and seed like the spec', () => {
    assert.equal(encodePublicKey('ML-DSA-65', Buffer.from(keys.publicKeyHex, 'hex')), keys.publicKeyMultibase);
    assert.equal(encodeSecretKey('ML-DSA-65', Buffer.from(keys.secretSeedHex, 'hex')), keys.secretSeedMultibase);
  });

  it('verifies the signed credential of the spec', async () => {
    const [result] = await verifyProofs(signedVector(), resolver);
    assert.equal(result.error, undefined);
    assert.equal(result.verified, true);
  });

  it('fails when the spec credential changes', async () => {
    const [result] = await verifyProofs({ ...signedVector(), name: 'Changed' }, resolver);
    assert.equal(result.verified, false);
  });

  it('verifyInput rejects it, because the proof key is not the issuer DID', async () => {
    // the spec signs with an ML-DSA did:key, but names a P-256 did:key as issuer
    const result = await verifyInput(JSON.stringify(signedVector()), resolver);
    assert.equal(result.verified, false);
  });
});

describe('JSON-LD checks', () => {
  it('an inline context that renames a term fails', async () => {
    const { name, ...rest } = signedVector();
    const changed = {
      ...rest,
      '@context': [
        ...(rest['@context'] as string[]),
        { display: { '@id': 'https://schema.org/name', '@container': '@index' } },
      ],
      display: { 'ATTACKER TEXT': name },
    };
    await assert.rejects(verifyProofs(changed, resolver), /known context/);
  });

  it('a nested @context fails', async () => {
    const vector = signedVector();
    const changed = {
      ...vector,
      credentialSubject: { '@context': { title: 'https://schema.org/name' }, ...(vector.credentialSubject as object) },
    };
    await assert.rejects(verifyProofs(changed, resolver), /only at the top level/);
  });

  it('@index in the document fails', async () => {
    const vector = signedVector();
    const changed = { ...vector, issuer: { ...(vector.issuer as object), '@index': 'ATTACKER' } };
    await assert.rejects(verifyProofs(changed, resolver), /@index/);
  });
});

describe('eddsa-rdfc-2022', () => {
  it('signs and verifies, and fails when the document changes', async () => {
    const { keyPair, kid } = didKey('Ed25519', 5);
    const { proof: _ignored, ...unsigned } = signedVector();
    const signed = await addProof(unsigned, {
      cryptosuite: 'eddsa-rdfc-2022',
      keyPair,
      verificationMethod: kid,
      created: '2026-12-15T00:00:00Z',
    });
    const [valid] = await verifyProofs(signed, resolver);
    assert.equal(valid.verified, true, valid.error);
    const [changed] = await verifyProofs({ ...signed, name: 'Changed' }, resolver);
    assert.equal(changed.verified, false);
  });

  it('fails with an ML-DSA-65 key', async () => {
    const { keyPair, kid } = didKey('Ed25519', 6);
    const mldsa = didKey('ML-DSA-65', 6);
    const { proof: _ignored, ...unsigned } = signedVector();
    const signed = await addProof(unsigned, {
      cryptosuite: 'eddsa-rdfc-2022',
      keyPair,
      verificationMethod: kid,
      created: '2026-12-15T00:00:00Z',
    });
    const proof = { ...(signed.proof as object), verificationMethod: mldsa.kid };
    const [result] = await verifyProofs({ ...signed, proof } as SignedDocument, resolver);
    assert.match(result.error ?? '', /needs an Ed25519 key/);
  });
});

describe('DID document checks', () => {
  const did = 'did:web:example.com:test';
  const { keyPair } = didKey('Ed25519', 7);
  const method = {
    id: `${did}#key-1`,
    type: 'Multikey' as const,
    controller: did,
    publicKeyMultibase: encodePublicKey('Ed25519', keyPair.publicKey),
  };
  const document = (changes: Partial<DidDocument>): DidDocument => ({
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: did,
    verificationMethod: [method],
    assertionMethod: [method.id],
    authentication: [method.id],
    ...changes,
  });

  it('accepts a listed method, also as a relative reference', async () => {
    const key = await createKeyResolver([document({ assertionMethod: ['#key-1'] })])(method.id, 'assertionMethod');
    assert.equal(key.type, 'Ed25519');
  });

  it('rejects a method that is not in the requested relationship', async () => {
    const resolve = createKeyResolver([document({ authentication: [] })]);
    await assert.rejects(resolve(method.id, 'authentication'), /not in authentication/);
  });

  it('rejects a method with another controller', async () => {
    const resolve = createKeyResolver([document({ verificationMethod: [{ ...method, controller: 'did:web:evil.example' }] })]);
    await assert.rejects(resolve(method.id, 'assertionMethod'), /has controller did:web:evil.example/);
  });
});

describe('JWT', () => {
  for (const type of ['Ed25519', 'ML-DSA-65'] as const) {
    it(`a ${type} JWT verifies with this repository and with Node.js crypto`, async () => {
      const { keyPair, kid } = didKey(type, 1);
      const jwt = signJwt({ did: kid, challenge: 'test' }, keyPair, kid);
      const result = await verifyInput(jwt, resolver);
      assert.deepEqual([result.kind, result.verified], ['jwt', true]);

      const [headerPart, payloadPart, signature] = jwt.split('.');
      const x = base64urlnopad.encode(keyPair.publicKey);
      const jwk = type === 'Ed25519' ? { kty: 'OKP', crv: 'Ed25519', x } : { kty: 'AKP', alg: 'ML-DSA-65', pub: x };
      const publicKey = createPublicKey({ key: jwk, format: 'jwk' });
      assert.ok(
        nodeVerify(null, Buffer.from(`${headerPart}.${payloadPart}`), publicKey, Buffer.from(signature, 'base64url')),
      );
    });
  }

  it('a JWT fails when the payload changes', async () => {
    const { keyPair, kid } = didKey('ML-DSA-65', 2);
    const [headerPart, , signature] = signJwt({ challenge: 'test' }, keyPair, kid).split('.');
    const payload = Buffer.from(JSON.stringify({ challenge: 'changed' })).toString('base64url');
    await assert.rejects(verifyJwt(`${headerPart}.${payload}.${signature}`, resolver), /does not match/);
  });

  it('a JWT whose alg does not match the key type fails', async () => {
    const { keyPair, kid } = didKey('ML-DSA-65', 8);
    const jwt = signJwt({ challenge: 'test' }, keyPair, kid);
    const [, payloadPart, signature] = jwt.split('.');
    const header = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'EdDSA', kid })).toString('base64url');
    await assert.rejects(verifyJwt(`${header}.${payloadPart}.${signature}`, resolver), /alg EdDSA does not match/);
  });

  it('a JWT whose kid is not the challenge did fails', async () => {
    const signer = didKey('Ed25519', 3);
    const other = didKey('Ed25519', 4);
    const result = await verifyInput(signJwt({ did: other.kid }, signer.keyPair, signer.kid), resolver);
    assert.equal(result.verified, false);
  });
});

describe('verifyInput', () => {
  it('rejects input that is neither JSON nor a JWT', async () => {
    await assert.rejects(verifyInput('hello', resolver), /not a JSON credential and not a JWT/);
    await assert.rejects(verifyInput('{ broken', resolver), /not valid JSON/);
  });
});

describe('did:web', () => {
  it('builds the DID document URL', () => {
    assert.equal(didWebUrl('did:web:example.com'), 'https://example.com/.well-known/did.json');
    assert.equal(didWebUrl('did:web:example.com%3A8443:a:b'), 'https://example.com:8443/a/b/did.json');
  });

  it('rejects encoded slashes, empty segments and a query', () => {
    for (const did of ['did:web:example.com:a%2F..%2Fb', 'did:web:evil.com%2Fx', 'did:web:example.com:', 'did:web:example.com?x=1']) {
      assert.throws(() => didWebUrl(did), /Unsupported did:web/, did);
    }
  });
});
