/**
 * Browser verifier. `pnpm build` bundles it to `docs/verifier.js`. It uses the same
 * verification code as the CLI and the tests (`src/verify-input.ts`).
 *
 * The DID document of this issuer comes from `./did.json` next to the page, so the page
 * also works on a local server or under another host. Other did:web documents come over
 * HTTPS; their server must allow CORS.
 */
import type { DidDocument } from '../src/did.ts';
import { createKeyResolver } from '../src/did.ts';
import { type VerifyResult, verifyInput } from '../src/verify-input.ts';

const form = document.querySelector<HTMLFormElement>('#verify-form')!;
const input = document.querySelector<HTMLTextAreaElement>('#input')!;
const result = document.querySelector<HTMLDivElement>('#result')!;
const tamperButton = document.querySelector<HTMLButtonElement>('#tamper')!;

const localDocuments: Promise<DidDocument[]> = fetch('did.json')
  .then((response) => (response.ok ? response.json() : []))
  .then((document: DidDocument | []) => (Array.isArray(document) ? [] : [document]))
  .catch(() => []);

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string,
  className?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function status(verified: boolean): HTMLSpanElement {
  return element('span', verified ? '✓ Signature valid' : '✗ Signature invalid', `status ${verified ? 'ok' : 'fail'}`);
}


function render(verifyResult: VerifyResult, milliseconds: number): void {
  const kind = verifyResult.kind === 'credential' ? 'Credential' : 'JWT';
  const heading = element(
    'h3',
    verifyResult.verified ? `✓ ${kind}: all signatures valid` : `✗ ${kind}: not all signatures valid`,
    `status ${verifyResult.verified ? 'ok' : 'fail'}`,
  );
  const list = element('ul');

  if (verifyResult.kind === 'credential') {
    for (const proof of verifyResult.proofs) {
      const item = element('li');
      item.append(status(proof.verified), ' ', element('code', proof.cryptosuite), ' with key ', element('code', proof.verificationMethod));
      if (proof.error) item.append(element('br'), proof.error);
      list.append(item);
    }
  } else {
    const item = element('li');
    item.append(status(verifyResult.verified));
    if (verifyResult.verified) {
      item.append(' alg ', element('code', verifyResult.alg), ' with key ', element('code', verifyResult.kid));
      item.append(element('pre', JSON.stringify(verifyResult.payload, null, 2)));
    } else {
      item.append(' ', verifyResult.error ?? '');
    }
    list.append(item);
  }

  const timing = element(
    'p',
    `Checked in your browser in ${Math.round(milliseconds)} ms. "Signature valid" means: a key of the issuer DID made the signature. It does not mean that the issuer is trustworthy.`,
    'hint',
  );
  result.replaceChildren(heading, list, timing);
}

function showError(message: string): void {
  const heading = element('h3');
  heading.append(element('span', '✗ Cannot verify', 'status fail'));
  result.replaceChildren(heading, element('p', message));
}

let latestRun = 0;

async function verify(): Promise<void> {
  const run = ++latestRun;
  if (!input.value.trim()) {
    showError('Paste a credential or a JWT, or load an example.');
    input.setAttribute('aria-invalid', 'true');
    input.focus();
    return;
  }
  input.removeAttribute('aria-invalid');
  result.replaceChildren(element('p', 'Verifying …'));
  const started = performance.now();
  try {
    const resolver = createKeyResolver(await localDocuments);
    const verifyResult = await verifyInput(input.value, resolver);
    // a slower, older run must not overwrite the result of a newer one
    if (run === latestRun) render(verifyResult, performance.now() - started);
  } catch (error) {
    if (run === latestRun) showError(error instanceof Error ? error.message : String(error));
  }
}

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** The next character in the base64url alphabet, so that repeated clicks do not undo a change. */
function nextCharacter(character: string): string {
  return ALPHABET[(ALPHABET.indexOf(character) + 1) % ALPHABET.length];
}

/** Change one character: the first letter of the credential name, or a character of the JWT payload. */
function tamper(text: string): string {
  const trimmed = text.trim();
  if (trimmed.startsWith('{')) {
    const credential = JSON.parse(trimmed) as Record<string, unknown>;
    const name = typeof credential.name === 'string' ? credential.name : 'Badge';
    return JSON.stringify({ ...credential, name: nextCharacter(name[0]) + name.slice(1) }, null, 2);
  }
  const [header, payload, signature] = trimmed.split('.');
  if (!payload) throw new Error('Input is not a JWT');
  const index = Math.floor(payload.length / 2);
  return `${header}.${payload.slice(0, index)}${nextCharacter(payload[index])}${payload.slice(index + 1)}.${signature}`;
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  void verify();
});

tamperButton.addEventListener('click', () => {
  try {
    input.value = tamper(input.value);
    void verify();
  } catch (error) {
    showError(error instanceof Error ? error.message : String(error));
  }
});

for (const button of document.querySelectorAll<HTMLButtonElement>('[data-example]')) {
  button.addEventListener('click', async () => {
    try {
      const response = await fetch(button.dataset.example!);
      if (!response.ok) throw new Error(`${button.dataset.example}: HTTP ${response.status}`);
      input.value = (await response.text()).trim();
      void verify();
    } catch (error) {
      showError(error instanceof Error ? error.message : String(error));
    }
  });
}
