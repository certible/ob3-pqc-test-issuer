/**
 * Build the published files in `docs/` (GitHub Pages) from the keys in `keys/` and
 * `config.json`. The output is deterministic: a rebuild without changes gives the same files.
 *
 * Usage: pnpm build
 */
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { config } from '../src/config.ts';
import { addProof, type Cryptosuite, type JsonObject } from '../src/data-integrity.ts';
import { buildDidDocument } from '../src/did.ts';
import { exampleChallenge, exampleCredential } from '../src/examples.ts';
import { signJwt } from '../src/jwt.ts';
import { loadKeyPairs } from '../src/keys.ts';

const docs = new URL('../docs/', import.meta.url);
rmSync(docs, { recursive: true, force: true });
mkdirSync(new URL('credentials/', docs), { recursive: true });
mkdirSync(new URL('iir/', docs), { recursive: true });

function write(path: string, content: unknown): void {
  const text = typeof content === 'string' ? content : `${JSON.stringify(content, null, 2)}\n`;
  writeFileSync(new URL(path, docs), text);
  console.log(`docs/${path}`);
}

const keys = loadKeyPairs();
const [key1, key2] = keys;
const method = (fragment: string) => `${config.did}#${fragment}`;

write(
  'did.json',
  buildDidDocument(
    config.did,
    keys.map(({ fragment, keyPair }) => ({ fragment, type: keyPair.type, publicKey: keyPair.publicKey })),
  ),
);

// credentials: one per key, and one with both proofs
const signWith = (document: JsonObject, cryptosuite: Cryptosuite, key: typeof key1) =>
  addProof(document, {
    cryptosuite,
    keyPair: key.keyPair,
    verificationMethod: method(key.fragment),
    created: config.created,
  });
const credential = exampleCredential();
const ed25519Only = await signWith(credential, 'eddsa-rdfc-2022', key1);
const mldsaOnly = await signWith(credential, 'mldsa65-rdfc-2024', key2);
const both = await signWith(ed25519Only, 'mldsa65-rdfc-2024', key2);
write('credentials/example.json', both);
write('credentials/example-ed25519.json', ed25519Only);
write('credentials/example-mldsa65.json', mldsaOnly);

// IIR challenge JWTs, one per key
for (const { fragment, keyPair } of keys) {
  const challenge = exampleChallenge(fragment);
  write(`iir/challenge-${fragment}.json`, challenge);
  write(`iir/challenge-${fragment}.jwt`, `${signJwt(challenge, keyPair, method(fragment))}\n`);
}

write('.nojekyll', '');

