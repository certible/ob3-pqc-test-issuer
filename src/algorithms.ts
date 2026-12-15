/**
 * Raw signature functions for the two key types.
 *
 * ML-DSA-65 is FIPS 204 "pure" ML-DSA with an empty context string, as required by the
 * W3C CCG quantum-safe cryptosuites and by the IETF JOSE draft (draft-ietf-cose-dilithium).
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type { KeyType } from './multikey.ts';

export interface KeyPair {
  type: KeyType;
  publicKey: Uint8Array;
  /** Ed25519: 32-byte secret key. ML-DSA-65: 32-byte seed (FIPS 204 key generation input). */
  secretKey: Uint8Array;
}

/** Create a key pair from a 32-byte seed. */
export function keyPairFromSeed(type: KeyType, seed: Uint8Array): KeyPair {
  if (type === 'Ed25519') {
    return { type, publicKey: ed25519.getPublicKey(seed), secretKey: seed };
  }
  return { type, publicKey: ml_dsa65.keygen(seed).publicKey, secretKey: seed };
}

/**
 * Sign a message. ML-DSA-65 signs deterministically here (no extra entropy), so a rebuild
 * of the examples gives the same files. Production signers should use the hedged default.
 */
export function sign(keyPair: KeyPair, message: Uint8Array): Uint8Array {
  if (keyPair.type === 'Ed25519') return ed25519.sign(message, keyPair.secretKey);
  const { secretKey } = ml_dsa65.keygen(keyPair.secretKey);
  return ml_dsa65.sign(message, secretKey, { extraEntropy: false });
}

/** Verify a signature with a raw public key. */
export function verify(
  type: KeyType,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    if (type === 'Ed25519') return ed25519.verify(signature, message, publicKey, { zip215: false });
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
