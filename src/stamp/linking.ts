/**
 * Linear linking, as Haber and Stornetta proposed in 1991: each certificate
 * carries the hash of the one before, so a time-stamping service that wants to
 * slip a document in later has to rewrite every link after it — and every so
 * often the newest link is published somewhere many people keep a copy.
 */
import { canonical } from './canonical';
import { sha256 } from './hash';

export interface LogEntry {
  readonly index: number;
  readonly time: string;
  readonly docHash: string;
  readonly prev: string;
  readonly link: string;
}
export interface Publication { readonly afterIndex: number; readonly link: string; readonly time: string }

export const GENESIS = '0'.repeat(64);
export const linkOf = (index: number, time: string, docHash: string, prev: string): string => sha256(canonical({ index, time, docHash, prev }));

export function buildLog(items: readonly { readonly time: string; readonly docHash: string }[]): LogEntry[] {
  const out: LogEntry[] = [];
  let prev = GENESIS;
  items.forEach((it, index) => {
    const link = linkOf(index, it.time, it.docHash, prev);
    out.push({ index, time: it.time, docHash: it.docHash, prev, link });
    prev = link;
  });
  return out;
}

export interface LinkCheck { readonly index: number; readonly ok: boolean; readonly text: string }

/**
 * Check entry i the way a verifier would: recompute each link from i to the first
 * publication at or after i from the entries as the log now shows them, and compare
 * with what was published. Every entry's prev must also be the link before it.
 */
export function verifyEntry(log: readonly LogEntry[], pubs: readonly Publication[], i: number): { ok: boolean; rows: LinkCheck[]; anchor?: Publication } {
  if (!Number.isInteger(i) || i < 0 || i >= log.length) return { ok: false, rows: [{ index: i, ok: false, text: `entry ${i} is not in the log` }] };
  const anchor = pubs.find((p) => p.afterIndex >= i);
  const rows: LinkCheck[] = [];
  if (!anchor) return { ok: false, rows: [{ index: i, ok: false, text: 'no publication yet covers this entry' }] };
  const at = anchor.time.slice(11, 16);
  // The publication must cover entries the log actually has: a shorter log cannot be checked against it.
  if (anchor.afterIndex >= log.length) return { ok: false, rows: [{ index: anchor.afterIndex, ok: false, text: `the publication at ${at} covers entry ${anchor.afterIndex}, which the log does not have` }], anchor };
  let prev = i === 0 ? GENESIS : log[i - 1].link;
  let ok = true;
  for (let k = i; k <= anchor.afterIndex; k++) {
    const e = log[k];
    const recomputed = linkOf(e.index, e.time, e.docHash, prev);
    const good = e.index === k && e.prev === prev && recomputed === e.link;
    rows.push({ index: k, ok: good, text: good ? `entry ${k}: link recomputes` : e.index !== k ? `entry ${k} carries index ${e.index}` : `entry ${k}: link does not recompute from the entry before it` });
    const inOrder = k === 0 || Date.parse(log[k - 1].time) <= Date.parse(e.time);
    if (!inOrder) rows.push({ index: k, ok: false, text: `entry ${k} is dated ${e.time.slice(11, 16)}, before entry ${k - 1} at ${log[k - 1].time.slice(11, 16)}` });
    // A publication can only vouch for entries that existed when it was made.
    const beforePub = Date.parse(e.time) <= Date.parse(anchor.time);
    if (!beforePub) rows.push({ index: k, ok: false, text: `entry ${k} is dated ${e.time.slice(11, 16)}, after the publication at ${at} that covers it` });
    ok &&= good && inOrder && beforePub;
    prev = recomputed;
  }
  const matches = prev === anchor.link;
  rows.push({ index: anchor.afterIndex, ok: matches, text: matches ? `recomputed link matches the one published at ${at}` : `recomputed link ${prev.slice(0, 12)}… differs from the one published at ${at}, ${anchor.link.slice(0, 12)}…` });
  return { ok: ok && matches, rows, anchor };
}
