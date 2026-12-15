# Open Badges 3.0 post-quantum test issuer

A test issuer with a `did:web` that has two keys: Ed25519 (`key-1`) and ML-DSA-65 (`key-2`, FIPS 204). The repository publishes the DID document, an Open Badges 3.0 credential with an Ed25519 proof and an ML-DSA proof, and signed Credential Engine IIR challenges for both keys. Use it to test post-quantum support in verifiers and registries.

The page <https://certible.github.io/ob3-pqc-test-issuer/> verifies credentials and JWTs in the browser. Load an example, or paste your own, and change one character to see the signatures fail.

Built and maintained by [Certible](https://certible.com). See [About](#about).

> **Test only.** The private keys are in `keys/` and are public. Anyone can sign as this DID. Do not trust anything that this DID signs, and do not register it in a production registry.

DID: `did:web:certible.github.io:ob3-pqc-test-issuer` (document: <https://certible.github.io/ob3-pqc-test-issuer/did.json>)

## Contents

| Path | Content |
|------|---------|
| `docs/did.json` | DID document: `key-1` Ed25519 and `key-2` ML-DSA-65, both `Multikey`, both in `assertionMethod` |
| `docs/credentials/example.json` | `OpenBadgeCredential` with a proof set: `eddsa-rdfc-2022` (key-1) and `mldsa65-rdfc-2024` (key-2) |
| `docs/credentials/example-ed25519.json` | The same credential with the Ed25519 proof only |
| `docs/credentials/example-mldsa65.json` | The same credential with the ML-DSA proof only |
| `docs/iir/challenge-key-*.json` | Example IIR challenges, one per key. The values are examples, and `exp` is in the past |
| `docs/iir/challenge-key-*.jwt` | The challenges signed as JWT: `alg` `EdDSA` (key-1) and `ML-DSA-65` (key-2) |
| `keys/` | The test keys as Multikey (`publicKeyMultibase`, `secretKeyMultibase`) and as JWK |
| `docs/index.html`, `docs/verifier.js` | The web verifier. `pnpm build` bundles `web/` and `src/` to `docs/verifier.js` |
| `src/` | Signing and verification code (TypeScript). The CLI, the tests and the web verifier use it |
| `test/` | Tests against the W3C test vectors and independent implementations |

GitHub Pages serves `docs/`.

## Formats

All ML-DSA formats come from drafts. They can change.

| Item | Ed25519 (`key-1`) | ML-DSA-65 (`key-2`) | Source for ML-DSA |
|------|-------------------|---------------------|-------------------|
| `publicKeyMultibase` | `z` + base58btc(`0xed01` + 32 bytes) | `u` + base64url(`0x9124` + 1952 bytes) | [multicodec](https://github.com/multiformats/multicodec/blob/master/table.csv) `mldsa-65-pub` (0x1211, draft) |
| `secretKeyMultibase` | `z` + base58btc(`0x8026` + 32 bytes) | `u` + base64url(`0x9b26` + 32-byte seed) | multicodec `mldsa-65-priv-seed` (0x131b, draft) |
| Data Integrity cryptosuite | `eddsa-rdfc-2022` | `mldsa65-rdfc-2024` | [W3C CCG Quantum-Safe Cryptosuites](https://w3c-ccg.github.io/di-quantum-safe/) (CCG draft) |
| Hash, also for RDFC-1.0 | SHA-256 | SHA-384 | di-quantum-safe, "Common Algorithms: Transform" |
| `proofValue` | `z` + base58btc | `u` + base64url | di-quantum-safe |
| JOSE `alg` | `EdDSA` | `ML-DSA-65` | [draft-ietf-cose-dilithium](https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/) |
| JWK | `kty` `OKP`, `crv` `Ed25519` | `kty` `AKP`, `alg` `ML-DSA-65`, `pub`, `priv` (seed) | draft-ietf-cose-dilithium |

ML-DSA signs in "pure" mode with an empty context string. The examples sign deterministically, so a rebuild gives the same files. A production signer should use the default hedged (randomized) signing.

Notes for implementers:

1. RDFC-1.0 uses the hash of the cryptosuite for its blank node labels. With `mldsa65-rdfc-2024`, canonicalize with SHA-384. The RDFC-1.0 default (SHA-256) gives different labels for documents with more than one blank node, and the signature does not verify.
2. Each proof in the proof set signs the credential without any proof. A verifier that does not know ML-DSA can check the Ed25519 proof and ignore the other proof.
3. The JWT header is `{"typ":"JWT","alg":<alg>,"kid":<verification method>}`. The payload is the challenge JSON. This is the format of Credential Engine's [ce-cli](https://github.com/CredentialEngine/ce-cli) `ce iir challenge sign` for Ed25519.

## Verification

The verifier (`pnpm verify` and the web page) checks more than the signature:

- A credential proof counts only when its key belongs to the DID in `issuer`, and the key is in `assertionMethod` of the DID document with the DID as `controller`.
- A JWT counts only when its `kid` is in `authentication` of the DID document. When the payload has a `did` claim (IIR challenge), `kid` must be that method.
- `@context` must be a list of the bundled context URLs, and `@index` is not allowed. Inline contexts and `@index` can change the visible JSON without a change to the signed RDF.
- It does not check `exp` of a JWT, or `validFrom`, `validUntil` and `credentialStatus` of a credential.

The tests check the files with code that this repository does not control:

- `mldsa65-rdfc-2024`: the signed credential and the key encodings of the [di-quantum-safe test vectors](https://github.com/w3c-ccg/di-quantum-safe/tree/main/testVectors) (commit `7024c66`) verify with `src/`.
- `eddsa-rdfc-2022`: Digital Bazaar's `@digitalbazaar/vc` verifies the Ed25519 proof of `example.json`.
- JWT and JWK: Node.js `crypto` (OpenSSL 3.5 or later) imports both JWKs and verifies both JWTs.

## Use

Requirements: Node.js 26 and pnpm 12.

```sh
pnpm install
pnpm test        # tests
pnpm typecheck   # TypeScript check
```

Verify a published file against the live DID document:

```sh
pnpm verify https://certible.github.io/ob3-pqc-test-issuer/credentials/example.json
pnpm verify https://certible.github.io/ob3-pqc-test-issuer/iir/challenge-key-2.jwt
```

Verify a local file against `docs/did.json`:

```sh
pnpm verify docs/credentials/example.json --local
```

Rebuild `docs/` after a change to `config.json`, `src/` or `web/`:

```sh
pnpm build
```

To host the issuer under another DID, set `did` in `config.json` to `did:web:<host>:<path>`, run `pnpm build`, and serve `docs/` at `https://<host>/<path>/`. The keys stay the same. `pnpm generate-keys` makes new keys only when `keys/` is empty.

Preview the web verifier locally:

```sh
python3 -m http.server 8000 --directory docs
```

The page loads the DID document of this issuer from `did.json` next to the page, so the preview works without the GitHub Pages host. For other `did:web` issuers, the browser fetches the DID document over HTTPS, and their server must allow CORS.

## Status

This is a test setup, not a product. Open points:

- No standard defines yet which ML-DSA formats verifiers and registries accept: Open Badges 3.0 (1EdTech) lists `eddsa-rdfc-2022` and `ecdsa-sd-2023`, the W3C quantum-safe cryptosuites are a CCG draft, and the JOSE ML-DSA algorithms are an IETF draft.
- `key-2` is published as `Multikey`. A registry that reads JWK (`JsonWebKey`) needs the same key as `kty` `AKP`; `keys/key-2-mldsa65.json` has it as `publicKeyJwk`.

## About

[Certible](https://certible.com) is an independent certification body for ISTQB®, IREB, iSAQB®, UXQB and TMMi certifications. We also build the software that we run on, including the issuance and verification of the digital badges for our candidates. Our Open Badges 3.0 credentials are signed with an Ed25519 key on a `did:web`.

A certification stays valid for many years, and so does its badge. A signature that a quantum computer can forge later makes every old badge worthless. We want a migration path to post-quantum signatures before that happens, and that path needs registries and verifiers that accept the new keys. This repository gives them something real to test against: a DID, credentials and challenges in the formats that the current drafts define.

We started it for the discussion with Credential Engine in [CredentialEngine/ce-cli#22](https://github.com/CredentialEngine/ce-cli/issues/22). Questions and corrections are welcome as issues.

## License

[MIT](LICENSE), Certible GmbH. The files in `contexts/` and `test/vectors/` are copies from W3C, 1EdTech and the W3C CCG, under their own licenses.
