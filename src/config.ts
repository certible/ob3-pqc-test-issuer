/**
 * Settings from `config.json`. Change `did` when the repository moves, then run
 * `pnpm build`. The keys stay the same.
 */
import { readFileSync } from 'node:fs';
import { didWebUrl } from './did.ts';

interface Config {
  /** did:web of the test issuer, e.g. did:web:<owner>.github.io:<repository> */
  did: string;
  /** Fixed `created` time of the proofs, so a rebuild gives the same files */
  created: string;
}

export const config = JSON.parse(
  readFileSync(new URL('../config.json', import.meta.url), 'utf8'),
) as Config;

if (!/^did:web:[^:]+:.+/.test(config.did)) {
  throw new Error('config.json: did must have a path, e.g. did:web:<owner>.github.io:<repository>');
}

/** Base URL of the published files (the folder of did.json). */
export const baseUrl = didWebUrl(config.did).replace(/\/did\.json$/, '');
