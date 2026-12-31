/**
 * Evidence records in the manner of RFC 4998 (Evidence Record Syntax). An
 * archive timestamp (ATS) is a TSA token; a chain of them keeps evidence alive
 * as algorithms and keys age:
 *
 *  - hash-tree renewal (RFC 4998 §5.2): before the hash algorithm weakens,
 *    timestamp H'(H'(document) ‖ H'(previous chain)) with a stronger H';
 *  - timestamp renewal (§5.2): before the TSA's key expires or its signature
 *    algorithm weakens, timestamp H(previous archive timestamp).
 *
 * Verification (§5.3): every archive timestamp must have been valid — its
 * hash algorithm not yet weak, its TSA key not yet expired — at the time of the
 * next one, and the last must be valid now.
 * Simplified: one data object, so the reduced hash trees are a single hash.
 */
import { canonical, type Json } from './canonical';
import { digest, sha256, type HashAlg } from './hash';
import { verifyToken, type CheckRow, type Token, type Tsa } from './tsa';
import { ms } from './time';
import type { PublicKey } from './crypto';

export interface ArchiveTimestamp {
  readonly kind: 'initial' | 'hash-tree-renewal' | 'timestamp-renewal';
  readonly token: Token;
}
export type Chain = readonly ArchiveTimestamp[];

/** When each algorithm is considered weak, and until when each TSA key may be relied on. */
export interface Policy {
  readonly weakFrom: Readonly<Partial<Record<HashAlg, string>>>;
  readonly keyValidUntil: ReadonlyMap<string, string>;
  readonly keys: ReadonlyMap<string, PublicKey>;
}

const atsHash = (ats: ArchiveTimestamp): string => sha256(canonical(ats.token as unknown as Json));
const chainHash = (chain: Chain): string => sha256(chain.map(atsHash).join(''));

/** What a renewal timestamps. */
export const renewalImprint = {
  hashTree: (document: string, chain: Chain, alg: HashAlg): string => digest(alg, digest(alg, document) + chainHash(chain)),
  timestamp: (chain: Chain): string => atsHash(chain[chain.length - 1]),
};

export async function stampInitial(tsa: Tsa, document: string, alg: HashAlg, at: string): Promise<Chain> {
  return [{ kind: 'initial', token: await tsa.issue(alg, digest(alg, document), at) }];
}
export async function renewHashTree(tsa: Tsa, document: string, chain: Chain, at: string): Promise<Chain> {
  return [...chain, { kind: 'hash-tree-renewal', token: await tsa.issue('sha256', renewalImprint.hashTree(document, chain, 'sha256'), at) }];
}
export async function renewTimestamp(tsa: Tsa, chain: Chain, at: string): Promise<Chain> {
  return [...chain, { kind: 'timestamp-renewal', token: await tsa.issue('sha256', renewalImprint.timestamp(chain), at) }];
}

export interface EvidenceVerdict { readonly accepted: boolean; readonly rows: CheckRow[]; readonly reason?: string }

/** RFC 4998 §5.3, for one document against its chain, at time `now`. */
export async function verifyEvidence(document: string, chain: Chain, policy: Policy, now: string): Promise<EvidenceVerdict> {
  const rows: CheckRow[] = [];
  const add = (key: string, ok: boolean, text: string): void => {
    rows.push({ key, ok, enforced: true, text });
  };
  for (let i = 0; i < chain.length; i++) {
    const ats = chain[i];
    const info = ats.token.tstInfo;
    const n = i + 1;
    // What this archive timestamp must cover.
    let expected: string;
    if (ats.kind === 'initial') expected = digest(info.messageImprint.hashAlgorithm, document);
    else if (ats.kind === 'hash-tree-renewal') expected = renewalImprint.hashTree(document, chain.slice(0, i), info.messageImprint.hashAlgorithm);
    else expected = renewalImprint.timestamp(chain.slice(0, i));
    const sig = await verifyToken(ats.token, '', { keys: policy.keys });
    add(`ats${n}-signature`, sig.rows[0].ok, `archive timestamp ${n}: ${sig.rows[0].text}`);
    add(`ats${n}-covers`, expected === info.messageImprint.hashedMessage, `archive timestamp ${n} (${ats.kind}) ${expected === info.messageImprint.hashedMessage ? 'covers' : 'does not cover'} ${ats.kind === 'timestamp-renewal' ? 'the archive timestamp before it' : 'this document'}`);
    // Valid until the next archive timestamp (or now, for the last).
    const until = i + 1 < chain.length ? chain[i + 1].token.tstInfo.genTime : now;
    const weak = policy.weakFrom[info.messageImprint.hashAlgorithm];
    const algOk = weak === undefined || ms(until) < ms(weak);
    add(`ats${n}-algorithm`, algOk, `${info.messageImprint.hashAlgorithm} ${algOk ? 'was still sound' : 'was already weak'} at ${until.slice(0, 10)}${weak ? ` (weak from ${weak.slice(0, 10)})` : ''}`);
    const keyUntil = policy.keyValidUntil.get(ats.token.keyid);
    const keyOk = keyUntil !== undefined && ms(until) < ms(keyUntil);
    add(`ats${n}-key`, keyOk, `${info.tsa}’s key ${keyOk ? 'was still valid' : 'had expired'} at ${until.slice(0, 10)}${keyUntil ? ` (valid until ${keyUntil.slice(0, 10)})` : ''}`);
  }
  const failed = rows.find((r) => !r.ok);
  return { accepted: chain.length > 0 && failed === undefined, rows, reason: failed?.text };
}
