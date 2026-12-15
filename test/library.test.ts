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
import { type SignedDocument, verifyProofs } from '../src/data-integrity.ts';
import { createKeyResolver, didWebUrl } from '../src/did.ts';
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

  it('@index in the document fails', async () => {
    const vector = signedVector();
    const changed = { ...vector, issuer: { ...(vector.issuer as object), '@index': 'ATTACKER' } };
    await assert.rejects(verifyProofs(changed, resolver), /@index/);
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
