// Minimal types for JavaScript packages without (current) type definitions.

declare module 'jsonld' {
  interface CanonizeOptions {
    algorithm: 'RDFC-1.0';
    format: 'application/n-quads';
    documentLoader: (url: string) => Promise<unknown>;
    safe: boolean;
    canonizeOptions?: { messageDigestAlgorithm?: string };
  }
  const jsonld: {
    canonize(input: object, options: CanonizeOptions): Promise<string>;
  };
  export default jsonld;
}
