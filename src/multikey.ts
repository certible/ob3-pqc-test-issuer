/**
 * Multikey encoding of public and secret keys (W3C Controlled Identifiers 1.0, Multikey).
 *
 * - Ed25519 uses base58btc (multibase prefix `z`), as in W3C vc-di-eddsa.
 * - ML-DSA-65 uses base64url without padding (multibase prefix `u`), as in the
 *   W3C CCG draft "Quantum-Safe Cryptosuites" (di-quantum-safe).
 *
 * The multicodec codes come from https://github.com/multiformats/multicodec (status: draft
 * for the ML-DSA codes).
 */
import { base58, base64urlnopad } from '@scure/base';

export type KeyType = 'Ed25519' | 'ML-DSA-65';

interface Codec {
  /** varint bytes of the multicodec code */
  prefix: Uint8Array;
  /** raw key length in bytes */
  length: number;
}

const PUBLIC_CODECS: Record<KeyType, Codec> = {
  // ed25519-pub 0xed
  Ed25519: { prefix: new Uint8Array([0xed, 0x01]), length: 32 },
  // mldsa-65-pub 0x1211
  'ML-DSA-65': { prefix: new Uint8Array([0x91, 0x24]), length: 1952 },
};

const SECRET_CODECS: Record<KeyType, Codec> = {
  // ed25519-priv 0x1300
  Ed25519: { prefix: new Uint8Array([0x80, 0x26]), length: 32 },
  // mldsa-65-priv-seed 0x131b
  'ML-DSA-65': { prefix: new Uint8Array([0x9b, 0x26]), length: 32 },
};

const MULTIBASE: Record<KeyType, 'z' | 'u'> = {
  Ed25519: 'z',
  'ML-DSA-65': 'u',
};

function encode(type: KeyType, codec: Codec, key: Uint8Array): string {
  if (key.length !== codec.length) {
    throw new Error(`${type} key must have ${codec.length} bytes, not ${key.length}`);
  }
  const bytes = new Uint8Array([...codec.prefix, ...key]);
  return MULTIBASE[type] === 'z' ? `z${base58.encode(bytes)}` : `u${base64urlnopad.encode(bytes)}`;
}

function decode(type: KeyType, codec: Codec, value: string): Uint8Array {
  const header = value[0];
  let bytes: Uint8Array;
  if (header === 'z') bytes = base58.decode(value.slice(1));
  else if (header === 'u') bytes = base64urlnopad.decode(value.slice(1));
  else throw new Error(`Unsupported multibase header: ${header}`);
  const prefixMatches = codec.prefix.every((byte, index) => bytes[index] === byte);
  if (!prefixMatches || bytes.length !== codec.prefix.length + codec.length) {
    throw new Error(`Value is not a ${type} Multikey`);
  }
  return bytes.slice(codec.prefix.length);
}

/** Encode a raw public key as `publicKeyMultibase`. */
export function encodePublicKey(type: KeyType, key: Uint8Array): string {
  return encode(type, PUBLIC_CODECS[type], key);
}

/** Encode a raw secret key (Ed25519) or seed (ML-DSA-65) as `secretKeyMultibase`. */
export function encodeSecretKey(type: KeyType, key: Uint8Array): string {
  return encode(type, SECRET_CODECS[type], key);
}

/** Decode a `publicKeyMultibase` to the raw public key. */
export function decodePublicKey(type: KeyType, value: string): Uint8Array {
  return decode(type, PUBLIC_CODECS[type], value);
}

/** Decode a `secretKeyMultibase` to the raw secret key (Ed25519) or seed (ML-DSA-65). */
export function decodeSecretKey(type: KeyType, value: string): Uint8Array {
  return decode(type, SECRET_CODECS[type], value);
}

/** Read the key type from the multicodec prefix of a `publicKeyMultibase`. */
export function publicKeyType(value: string): KeyType {
  for (const type of Object.keys(PUBLIC_CODECS) as KeyType[]) {
    try {
      decodePublicKey(type, value);
      return type;
    } catch {
      // try the next type
    }
  }
  throw new Error('publicKeyMultibase is not an Ed25519 or ML-DSA-65 key');
}
