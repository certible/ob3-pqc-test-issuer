/**
 * Verify a credential (Data Integrity proofs) or a JWT. The DID document comes over HTTPS,
 * unless `--local` is given; then `docs/did.json` is used.
 *
 * Usage: pnpm verify <file or URL> [--local]
 *   pnpm verify docs/credentials/example.json --local
 *   pnpm verify https://certible.github.io/ob3-pqc-test-issuer/iir/challenge-key-2.jwt
 */
import { readFileSync } from 'node:fs';
import { createKeyResolver, type DidDocument } from '../src/did.ts';
import { type VerifyResult, verifyInput } from '../src/verify-input.ts';

const args = process.argv.slice(2);
const local = args.includes('--local');
const source = args.find((arg) => !arg.startsWith('--'));
if (!source) {
  console.error('Usage: pnpm verify <file or URL> [--local]');
  process.exit(1);
}

async function readSource(path: string): Promise<string> {
  if (!/^https?:\/\//.test(path)) return readFileSync(path, 'utf8');
  const response = await fetch(path, { signal: AbortSignal.timeout(10_000) });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.text();
}

const localDocuments = local
  ? [JSON.parse(readFileSync(new URL('../docs/did.json', import.meta.url), 'utf8')) as DidDocument]
  : [];

let result: VerifyResult;
try {
  result = await verifyInput(await readSource(source), createKeyResolver(localDocuments));
} catch (error) {
  console.log(`FAIL ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}
if (result.kind === 'credential') {
  for (const proof of result.proofs) {
    const status = proof.verified ? 'OK  ' : 'FAIL';
    console.log(`${status} ${proof.cryptosuite} ${proof.verificationMethod}${proof.error ? ` (${proof.error})` : ''}`);
  }
} else {
  console.log(result.verified ? `OK   ${result.alg} ${result.kid}` : `FAIL ${result.error}`);
}
if (!result.verified) process.exitCode = 1;
