/**
 * Merkle trees as RFC 6962 (Certificate Transparency) defines them: leaves are
 * hashed with a 0x00 prefix and inner nodes with 0x01, and a tree of n leaves
 * splits at the largest power of two below n. Bayer, Haber and Stornetta (1993)
 * proposed exactly this use: one published root vouches for a whole round.
 */
import { sha256Bytes, toHex } from './hash';

const fromHex = (h: string): Uint8Array => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const join = (prefix: number, ...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(1 + parts.reduce((n, p) => n + p.length, 0));
  out[0] = prefix;
  let o = 1;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
export const leafHash = (data: string): string => toHex(sha256Bytes(join(0, new TextEncoder().encode(data))));
export const nodeHash = (left: string, right: string): string => toHex(sha256Bytes(join(1, fromHex(left), fromHex(right))));

const split = (n: number): number => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};

/** The root over leaf hashes (already leaf-hashed). */
export function root(leaves: readonly string[]): string {
  if (leaves.length === 0) throw new RangeError('A tree needs at least one leaf.');
  if (leaves.length === 1) return leaves[0];
  const k = split(leaves.length);
  return nodeHash(root(leaves.slice(0, k)), root(leaves.slice(k)));
}

export interface PathStep { readonly side: 'L' | 'R'; readonly hash: string }

/** The audit path for leaf m: the sibling hashes from the leaf up, each with the side it sits on. */
export function path(leaves: readonly string[], m: number): PathStep[] {
  if (leaves.length <= 1) return [];
  const k = split(leaves.length);
  return m < k ? [...path(leaves.slice(0, k), m), { side: 'R', hash: root(leaves.slice(k)) }] : [...path(leaves.slice(k), m - k), { side: 'L', hash: root(leaves.slice(0, k)) }];
}

/** Fold a leaf hash up its path. */
export const climb = (leaf: string, steps: readonly PathStep[]): string => steps.reduce((h, s) => (s.side === 'R' ? nodeHash(h, s.hash) : nodeHash(s.hash, h)), leaf);
