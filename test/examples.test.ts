/**
 * Checks of the published files in `docs/` and `keys/` against independent implementations:
 * - Digital Bazaar's eddsa-rdfc-2022 verifier for the Ed25519 proof
 * - Node.js crypto (OpenSSL) for both JWTs and both JWK forms
 */
import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, randomBytes, verify as nodeVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { DataIntegrityProof } from '@digitalbazaar/data-integrity';
import { cryptosuite as eddsaRdfc2022 } from '@digitalbazaar/eddsa-rdfc-2022-cryptosuite';
import * as vc from '@digitalbazaar/vc';
import { keyPairFromSeed } from '../src/algorithms.ts';
import { addProof, verifyProofs, type JsonObject, type SignedDocument } from '../src/data-integrity.ts';
import { createKeyResolver, type DidDocument } from '../src/did.ts';
import { documentLoader } from '../src/document-loader.ts';
import { verifyJwt } from '../src/jwt.ts';
import { KEYS, type KeyFile, keyFileUrl } from '../src/keys.ts';
import { decodePublicKey, decodeSecretKey, encodePublicKey } from '../src/multikey.ts';
import { verifyInput } from '../src/verify-input.ts';

const readJson = <T>(path: string): T => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8')) as T;
const readText = (path: string): string => readFileSync(new URL(path, import.meta.url), 'utf8').trim();

const didDocument = readJson<DidDocument>('../docs/did.json');
const resolver = createKeyResolver([didDocument]);
const credential = readJson<SignedDocument>('../docs/credentials/example.json');
const keyFiles = KEYS.map(({ file }) => JSON.parse(readFileSync(keyFileUrl(file), 'utf8')) as KeyFile);

describe('did.json', () => {
  it('has key-1 (Ed25519) and key-2 (ML-DSA-65) as assertion methods', () => {
    const [key1, key2] = didDocument.verificationMethod;
    assert.equal(key1.id, `${didDocument.id}#key-1`);
    assert.equal(key2.id, `${didDocument.id}#key-2`);
    assert.equal(decodePublicKey('Ed25519', key1.publicKeyMultibase).length, 32);
    assert.equal(decodePublicKey('ML-DSA-65', key2.publicKeyMultibase).length, 1952);
    assert.deepEqual(didDocument.assertionMethod, [key1.id, key2.id]);
  });

  it('publishes the public keys of keys/', () => {
    assert.deepEqual(
      didDocument.verificationMethod.map((method) => method.publicKeyMultibase),
      keyFiles.map((keyFile) => keyFile.publicKeyMultibase),
    );
  });
});

describe('credentials', () => {
  it('example.json has a valid eddsa-rdfc-2022 and a valid mldsa65-rdfc-2024 proof', async () => {
    const results = await verifyProofs(credential, resolver);
    assert.deepEqual(
      results.map(({ cryptosuite, verified }) => ({ cryptosuite, verified })),
      [
        { cryptosuite: 'eddsa-rdfc-2022', verified: true },
        { cryptosuite: 'mldsa65-rdfc-2024', verified: true },
      ],
    );
  });

  it('the single-proof examples verify', async () => {
    for (const file of ['example-ed25519.json', 'example-mldsa65.json']) {
      const results = await verifyProofs(readJson<JsonObject>(`../docs/credentials/${file}`), resolver);
      assert.ok(results.every((result) => result.verified), file);
    }
  });

  it('both proofs fail when the credential changes', async () => {
    const changed = { ...credential, name: 'Changed' };
    const results = await verifyProofs(changed, resolver);
    assert.ok(results.every((result) => !result.verified));
  });

  it('a proof fails when it names the other key', async () => {
    const proofs = credential.proof as { verificationMethod: string }[];
    const swapped = {
      ...credential,
      proof: [{ ...proofs[0], verificationMethod: proofs[1].verificationMethod }, proofs[1]],
    };
    const [result] = await verifyProofs(swapped as JsonObject, resolver);
    assert.equal(result.verified, false);
  });

  it('Digital Bazaar verifies the Ed25519 proof and ignores the ML-DSA proof', async () => {
    const methods = new Map(
      didDocument.verificationMethod.map((method) => [
        method.id,
        { '@context': 'https://w3id.org/security/multikey/v1', ...method },
      ]),
    );
    const loader = async (url: string) => {
      if (url === didDocument.id) {
        return { contextUrl: null, documentUrl: url, document: didDocument };
      }
      const method = methods.get(url);
      if (method) return { contextUrl: null, documentUrl: url, document: method };
      if (url === 'https://w3id.org/security/multikey/v1' || url === 'https://www.w3.org/ns/did/v1') {
        return vc.defaultDocumentLoader(url);
      }
      return documentLoader(url);
    };
    const result = await vc.verifyCredential({
      credential,
      suite: new DataIntegrityProof({ cryptosuite: eddsaRdfc2022 }),
      documentLoader: loader,
    });
    assert.equal(result.verified, true, JSON.stringify(result.error ?? result.results));
  });
});

describe('IIR challenge JWTs', () => {
  for (const [index, { fragment }] of KEYS.entries()) {
    it(`challenge-${fragment}.jwt verifies with this repository and with Node.js crypto`, async () => {
      const jwt = readText(`../docs/iir/challenge-${fragment}.jwt`);
      const { header, payload } = await verifyJwt(jwt, resolver);
      assert.equal(header.kid, `${didDocument.id}#${fragment}`);
      assert.deepEqual(payload, readJson(`../docs/iir/challenge-${fragment}.json`));

      const [headerPart, payloadPart, signature] = jwt.split('.');
      const publicKey = createPublicKey({ key: keyFiles[index].publicKeyJwk, format: 'jwk' });
      assert.ok(
        nodeVerify(null, Buffer.from(`${headerPart}.${payloadPart}`), publicKey, Buffer.from(signature, 'base64url')),
      );
    });

    it(`the private JWK of ${fragment} imports in Node.js and matches the public key`, () => {
      const privateKey = createPrivateKey({ key: keyFiles[index].privateKeyJwk, format: 'jwk' });
      const exported = createPublicKey(privateKey).export({ format: 'jwk' });
      assert.deepEqual(exported, keyFiles[index].publicKeyJwk);
      assert.equal(
        Buffer.from(decodeSecretKey(KEYS[index].type, keyFiles[index].secretKeyMultibase)).toString('base64url'),
        keyFiles[index].privateKeyJwk[KEYS[index].type === 'Ed25519' ? 'd' : 'priv'],
      );
    });
  }

  it('a JWT fails when the payload changes', async () => {
    const [headerPart, , signature] = readText('../docs/iir/challenge-key-2.jwt').split('.');
    const payload = Buffer.from(JSON.stringify({ challenge: 'changed' })).toString('base64url');
    await assert.rejects(verifyJwt(`${headerPart}.${payload}.${signature}`, resolver), /does not match/);
  });
});

describe('verifyInput (CLI and web verifier)', () => {
  it('verifies a credential and a JWT', async () => {
    const fromCredential = await verifyInput(readText('../docs/credentials/example.json'), resolver);
    assert.equal(fromCredential.kind, 'credential');
    assert.equal(fromCredential.verified, true);
    const fromJwt = await verifyInput(readText('../docs/iir/challenge-key-2.jwt'), resolver);
    assert.deepEqual([fromJwt.kind, fromJwt.verified], ['jwt', true]);
  });

  it('reports a changed JWT as not verified', async () => {
    const jwt = readText('../docs/iir/challenge-key-1.jwt');
    const changed = `${jwt.slice(0, -2)}${jwt.at(-2) === 'A' ? 'B' : 'A'}${jwt.slice(-1)}`;
    assert.notEqual(changed, jwt);
    const result = await verifyInput(changed, resolver);
    assert.deepEqual([result.kind, result.verified], ['jwt', false]);
  });
});

describe('issuer binding', () => {
  it('a credential that names the test issuer but is signed by another key fails', async () => {
    const keyPair = keyPairFromSeed('Ed25519', randomBytes(32));
    const multikey = encodePublicKey('Ed25519', keyPair.publicKey);
    const { proof: _ignored, ...unsigned } = credential;
    const forged = await addProof(
      { ...unsigned, name: 'Forged' },
      {
        cryptosuite: 'eddsa-rdfc-2022',
        keyPair,
        verificationMethod: `did:key:${multikey}#${multikey}`,
        created: '2026-12-15T00:00:00Z',
      },
    );
    const [proof] = await verifyProofs(forged, resolver);
    assert.equal(proof.verified, true, 'the signature itself is valid');
    const result = await verifyInput(JSON.stringify(forged), resolver);
    assert.equal(result.verified, false);
  });
});
