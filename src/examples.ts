/**
 * The example credential and the example IIR challenge.
 */
import { createHash } from 'node:crypto';
import { baseUrl, config } from './config.ts';
import type { JsonObject } from './data-integrity.ts';

const RECIPIENT_EMAIL = 'test@example.com';
const RECIPIENT_SALT = 'example-salt';

/** Unsigned Open Badges 3.0 OpenBadgeCredential, issued by the test DID. */
export function exampleCredential(): JsonObject {
  return {
    '@context': [
      'https://www.w3.org/ns/credentials/v2',
      'https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json',
    ],
    id: `${baseUrl}/credentials/example.json`,
    type: ['VerifiableCredential', 'OpenBadgeCredential'],
    name: 'Post-Quantum Test Badge',
    issuer: {
      id: config.did,
      type: ['Profile'],
      name: 'Certible post-quantum test issuer (TEST ONLY, keys are public)',
      url: baseUrl,
    },
    validFrom: config.created,
    credentialSubject: {
      type: ['AchievementSubject'],
      identifier: [
        {
          type: 'IdentityObject',
          identityType: 'emailAddress',
          hashed: true,
          // sha256 of the e-mail address followed by the salt
          identityHash: `sha256$${createHash('sha256').update(RECIPIENT_EMAIL + RECIPIENT_SALT).digest('hex')}`,
          salt: RECIPIENT_SALT,
        },
      ],
      achievement: {
        id: 'urn:uuid:5e4f0d4c-6c2e-4a43-9a51-0b7a5f2c6c01',
        type: ['Achievement'],
        name: 'Post-Quantum Test Badge',
        description:
          'Example achievement. The credential has two proofs: eddsa-rdfc-2022 (key-1) and mldsa65-rdfc-2024 (key-2).',
        criteria: { narrative: 'None. This badge is a test vector.' },
      },
    },
  };
}

/**
 * Example Credential Engine IIR challenge (the JSON that the IIR gives per verification
 * method). The values are examples, and `exp` is in the past.
 */
export function exampleChallenge(fragment: string): Record<string, unknown> {
  // exp is the `created` time of the proofs, so the challenge is expired from the start
  const exp = Math.floor(Date.parse(config.created) / 1000);
  return {
    did: `${config.did}#${fragment}`,
    challenge: `00000000-0000-4000-8000-00000000000${fragment.slice(-1)}`,
    aud: 'https://credentialengine.org/iir',
    iat: exp - 24 * 60 * 60,
    exp,
  };
}
