/**
 * The published test keys in `keys/`. They are test keys only: anyone can sign with them.
 */
import { readFileSync } from 'node:fs';
import { base64urlnopad } from '@scure/base';
import { type KeyPair, keyPairFromSeed } from './algorithms.ts';
import { decodeSecretKey, encodePublicKey, encodeSecretKey, type KeyType } from './multikey.ts';

export interface KeyFile {
  fragment: string;
  description: string;
  type: 'Multikey';
  publicKeyMultibase: string;
  secretKeyMultibase: string;
  /** The same key as JWK (RFC 8037 OKP for Ed25519, draft-ietf-cose-dilithium AKP for ML-DSA) */
  publicKeyJwk: Record<string, string>;
  privateKeyJwk: Record<string, string>;
}

export const KEYS: { fragment: string; type: KeyType; file: string; description: string }[] = [
  {
    fragment: 'key-1',
    type: 'Ed25519',
    file: 'key-1-ed25519.json',
    description: 'TEST KEY, PUBLIC SECRET. Ed25519 for eddsa-rdfc-2022 and JOSE EdDSA.',
  },
  {
    fragment: 'key-2',
    type: 'ML-DSA-65',
    file: 'key-2-mldsa65.json',
    description:
      'TEST KEY, PUBLIC SECRET. ML-DSA-65 (FIPS 204) for mldsa65-rdfc-2024 and JOSE ML-DSA-65. The secret is the 32-byte seed.',
  },
];

export function keyFileUrl(file: string): URL {
  return new URL(`../keys/${file}`, import.meta.url);
}

/** Describe a key pair as a key file. */
export function toKeyFile(fragment: string, description: string, keyPair: KeyPair): KeyFile {
  const x = base64urlnopad.encode(keyPair.publicKey);
  const d = base64urlnopad.encode(keyPair.secretKey);
  const publicKeyJwk: Record<string, string> =
    keyPair.type === 'Ed25519'
      ? { kty: 'OKP', crv: 'Ed25519', x }
      : { kty: 'AKP', alg: 'ML-DSA-65', pub: x };
  const privateKeyJwk: Record<string, string> =
    keyPair.type === 'Ed25519' ? { ...publicKeyJwk, d } : { ...publicKeyJwk, priv: d };
  return {
    fragment,
    description,
    type: 'Multikey',
    publicKeyMultibase: encodePublicKey(keyPair.type, keyPair.publicKey),
    secretKeyMultibase: encodeSecretKey(keyPair.type, keyPair.secretKey),
    publicKeyJwk,
    privateKeyJwk,
  };
}

/** Load the key pairs from `keys/`, and check that each public key matches its secret. */
export function loadKeyPairs(): { fragment: string; keyPair: KeyPair }[] {
  return KEYS.map(({ fragment, type, file }) => {
    const keyFile = JSON.parse(readFileSync(keyFileUrl(file), 'utf8')) as KeyFile;
    const keyPair = keyPairFromSeed(type, decodeSecretKey(type, keyFile.secretKeyMultibase));
    if (encodePublicKey(type, keyPair.publicKey) !== keyFile.publicKeyMultibase) {
      throw new Error(`${file}: publicKeyMultibase does not match the secret key`);
    }
    return { fragment, keyPair };
  });
}
