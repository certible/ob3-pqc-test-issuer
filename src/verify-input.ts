/**
 * Verify a text that is a credential (JSON with Data Integrity proofs) or a JWT. A
 * credential proof counts only when its key belongs to the DID in `issuer`. A JWT with a
 * `did` claim (IIR challenge) counts only when `kid` is that method. The CLI
 * (`scripts/verify.ts`) and the web verifier (`web/verifier.ts`) both use this function.
 */
import { type JsonObject, type KeyResolver, type ProofResult, verifyProofs } from './data-integrity.ts';
import { verifyJwt } from './jwt.ts';

export type VerifyResult =
  | { kind: 'credential'; verified: boolean; proofs: ProofResult[] }
  | {
      kind: 'jwt';
      verified: boolean;
      alg?: string;
      kid?: string;
      payload?: Record<string, unknown>;
      error?: string;
    };

const JWT_PATTERN = /^[\w-]+\.[\w-]+\.[\w-]+$/;

function didOf(verificationMethod: string): string {
  return verificationMethod.split('#')[0];
}

function issuerOf(credential: JsonObject): string | undefined {
  const { issuer } = credential;
  if (typeof issuer === 'string') return issuer;
  if (typeof issuer === 'object' && issuer !== null && 'id' in issuer && typeof issuer.id === 'string') {
    return issuer.id;
  }
  return undefined;
}

/** Verify a credential or a JWT. Throws when the text is neither. */
export async function verifyInput(text: string, resolveKey: KeyResolver): Promise<VerifyResult> {
  const input = text.trim();
  if (input.startsWith('{')) {
    let document: JsonObject;
    try {
      document = JSON.parse(input) as JsonObject;
    } catch (error) {
      throw new Error(`Input is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
    const proofs = (await verifyProofs(document, resolveKey)).map((proof) =>
      proof.verified && didOf(proof.verificationMethod) !== issuerOf(document)
        ? { ...proof, verified: false, error: `The key is not from the issuer ${issuerOf(document)}` }
        : proof,
    );
    return { kind: 'credential', verified: proofs.every((proof) => proof.verified), proofs };
  }
  if (JWT_PATTERN.test(input)) {
    try {
      const { header, payload } = await verifyJwt(input, resolveKey);
      // an IIR challenge names the method that must sign it
      if (payload.did !== undefined && payload.did !== header.kid) {
        throw new Error(`The challenge is for ${String(payload.did)}, but ${header.kid} signed it`);
      }
      return { kind: 'jwt', verified: true, alg: header.alg, kid: header.kid, payload };
    } catch (error) {
      return { kind: 'jwt', verified: false, error: error instanceof Error ? error.message : String(error) };
    }
  }
  throw new Error('Input is not a JSON credential and not a JWT');
}
