/**
 * Compact JWS (JWT) signed with a DID key, for example a Credential Engine IIR challenge.
 *
 * | key       | JOSE alg   | spec                                      |
 * |-----------|------------|-------------------------------------------|
 * | Ed25519   | EdDSA      | RFC 8037                                  |
 * | ML-DSA-65 | ML-DSA-65  | IETF draft-ietf-cose-dilithium (draft)    |
 *
 * The header is {"typ":"JWT","alg":<alg>,"kid":<verification method>}, the same as
 * Credential Engine's ce-cli `ce iir challenge sign` uses for Ed25519.
 */
import { base64urlnopad } from '@scure/base';
import { type KeyPair, sign, verify } from './algorithms.ts';
import type { KeyResolver } from './data-integrity.ts';
import type { KeyType } from './multikey.ts';

const ALGORITHMS: Record<KeyType, string> = {
  Ed25519: 'EdDSA',
  'ML-DSA-65': 'ML-DSA-65',
};

interface JwtHeader {
  typ: 'JWT';
  alg: string;
  kid: string;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function encodePart(value: unknown): string {
  return base64urlnopad.encode(encoder.encode(JSON.stringify(value)));
}

/** Sign a JSON payload. `kid` is the DID URL of the verification method. */
export function signJwt(payload: Record<string, unknown>, keyPair: KeyPair, kid: string): string {
  const header: JwtHeader = { typ: 'JWT', alg: ALGORITHMS[keyPair.type], kid };
  const signingInput = `${encodePart(header)}.${encodePart(payload)}`;
  const signature = sign(keyPair, encoder.encode(signingInput));
  return `${signingInput}.${base64urlnopad.encode(signature)}`;
}

/**
 * Verify the signature of a JWT with the key that `kid` names. It checks the signature only,
 * not `exp`: the example challenges in this repository are expired on purpose, and the
 * registry, not this code, decides whether a challenge is still valid.
 */
export async function verifyJwt(
  jwt: string,
  resolveKey: KeyResolver,
): Promise<{ header: JwtHeader; payload: Record<string, unknown> }> {
  const parts = jwt.trim().split('.');
  if (parts.length !== 3) throw new Error('JWT must have 3 parts');
  const [headerPart, payloadPart, signaturePart] = parts;
  const header = JSON.parse(decoder.decode(base64urlnopad.decode(headerPart))) as JwtHeader;
  if (header.typ !== 'JWT') throw new Error(`typ must be JWT, not ${header.typ}`);
  if (typeof header.kid !== 'string') throw new Error('JWT header has no kid');
  const key = await resolveKey(header.kid, 'authentication');
  if (header.alg !== ALGORITHMS[key.type]) {
    throw new Error(`alg ${header.alg} does not match the ${key.type} key ${header.kid}`);
  }
  const verified = verify(
    key.type,
    key.publicKey,
    encoder.encode(`${headerPart}.${payloadPart}`),
    base64urlnopad.decode(signaturePart),
  );
  if (!verified) throw new Error('JWT signature does not match');
  const payload = JSON.parse(decoder.decode(base64urlnopad.decode(payloadPart))) as Record<string, unknown>;
  return { header, payload };
}
