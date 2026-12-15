/**
 * Generate the test keys in `keys/`. Run it once; it refuses to overwrite existing keys,
 * because the published examples and the did.json depend on them.
 *
 * Usage: pnpm generate-keys
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { keyPairFromSeed } from '../src/algorithms.ts';
import { KEYS, keyFileUrl, toKeyFile } from '../src/keys.ts';

const existing = KEYS.filter(({ file }) => existsSync(keyFileUrl(file)));
if (existing.length > 0) {
  console.error(`Keys exist (${existing.map(({ file }) => file).join(', ')}); delete all of keys/ first`);
  process.exit(1);
}

mkdirSync(new URL('../keys/', import.meta.url), { recursive: true });

for (const { fragment, type, file, description } of KEYS) {
  const url = keyFileUrl(file);
  const keyFile = toKeyFile(fragment, description, keyPairFromSeed(type, randomBytes(32)));
  writeFileSync(url, `${JSON.stringify(keyFile, null, 2)}\n`);
  console.log(`Wrote keys/${file}`);
}
