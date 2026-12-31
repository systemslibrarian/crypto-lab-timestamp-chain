/**
 * The hash functions the lab uses. SHA-256 is real. The toy hashes are the
 * first N bits of SHA-256 — a stand-in for an algorithm that has weakened:
 * at 16 or 24 bits a browser finds collisions and second preimages in
 * moments, which is exactly what the renewal exhibit needs to show.
 *
 * sha256 is synchronous (FIPS 180-4, checked against WebCrypto in the tests)
 * so that a collision search can run tens of thousands of hashes quickly.
 */
export type HashAlg = 'sha256' | 'toy16' | 'toy24';
export const HASH_BITS: Readonly<Record<HashAlg, number>> = { sha256: 256, toy16: 16, toy24: 24 };
export const HASH_LABEL: Readonly<Record<HashAlg, string>> = { sha256: 'SHA-256', toy16: 'Toy-16 (SHA-256 cut to 16 bits)', toy24: 'Toy-24 (SHA-256 cut to 24 bits)' };

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const enc = new TextEncoder();
const W = new Uint32Array(64);

export function sha256Bytes(data: Uint8Array): Uint8Array {
  const bitLen = data.length * 8;
  const padded = new Uint8Array(((data.length + 9 + 63) >> 6) << 6);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 4, bitLen >>> 0);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a, h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  for (let off = 0; off < padded.length; off += 64) {
    for (let t = 0; t < 16; t++) W[t] = view.getUint32(off + t * 4);
    for (let t = 16; t < 64; t++) {
      const a = W[t - 15], b = W[t - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) | 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let t = 0; t < 64; t++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[t] + W[t]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => ov.setUint32(i * 4, v));
  return out;
}

export const toHex = (bytes: Uint8Array): string => {
  let s = '';
  for (const b of bytes) s += (b < 16 ? '0' : '') + b.toString(16);
  return s;
};

/** SHA-256 of a UTF-8 string, as lowercase hex. */
export const sha256 = (text: string): string => toHex(sha256Bytes(enc.encode(text)));

/** The digest of `text` under `alg`, as lowercase hex (4 hex digits for Toy-16, 6 for Toy-24). */
export function digest(alg: HashAlg, text: string): string {
  const full = sha256(text);
  return alg === 'sha256' ? full : full.slice(0, HASH_BITS[alg] / 4);
}

/**
 * A birthday search: variants of two documents until their digests under `alg` meet.
 * Returns the first matching pair and how many hashes it took.
 */
export function findCollision(alg: HashAlg, a: (i: number) => string, b: (i: number) => string, limit = 1 << 22): { first: string; second: string; tries: number } | null {
  const seen = new Map<string, number>();
  for (let i = 0; i < limit; i++) {
    seen.set(digest(alg, a(i)), i);
    const j = seen.get(digest(alg, b(i)));
    if (j !== undefined) return { first: a(j), second: b(i), tries: 2 * (i + 1) };
  }
  return null;
}

/** A second-preimage search: variants of a document until one matches a fixed digest. */
export function findSecondPreimage(alg: HashAlg, target: string, variant: (i: number) => string, limit = 1 << 26): { document: string; tries: number } | null {
  for (let i = 0; i < limit; i++) {
    const d = variant(i);
    if (digest(alg, d) === target) return { document: d, tries: i + 1 };
  }
  return null;
}
