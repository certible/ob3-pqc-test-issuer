/**
 * JSON-LD document loader that serves the contexts from `contexts/`. It never fetches from
 * the network, so an unknown context fails the canonicalization. The contexts are JSON
 * imports, so the same code runs in Node.js and, bundled, in the browser.
 */
import citizenshipV4rc1 from '../contexts/citizenship-v4rc1.json' with { type: 'json' };
import credentialsV2 from '../contexts/credentials-v2.json' with { type: 'json' };
import obV3p0 from '../contexts/ob-v3p0-context-3.0.3.json' with { type: 'json' };

const CONTEXTS: Record<string, unknown> = {
  'https://www.w3.org/ns/credentials/v2': credentialsV2,
  'https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json': obV3p0,
  // used by the W3C test vectors only
  'https://w3id.org/citizenship/v4rc1': citizenshipV4rc1,
};

export interface RemoteDocument {
  contextUrl: null;
  documentUrl: string;
  document: unknown;
}

/** True when the context URL is bundled. */
export function isBundledContext(url: unknown): boolean {
  return typeof url === 'string' && Object.hasOwn(CONTEXTS, url);
}

export async function documentLoader(url: string): Promise<RemoteDocument> {
  if (!isBundledContext(url)) throw new Error(`Context not bundled: ${url}`);
  return { contextUrl: null, documentUrl: url, document: CONTEXTS[url] };
}
