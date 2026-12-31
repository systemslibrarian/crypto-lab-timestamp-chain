/**
 * The exhibits' runs. Every outcome is computed by the verifiers in this folder
 * on tokens the simulated authorities sign with real keys.
 */
import { buildLog, linkOf, verifyEntry, type LogEntry, type Publication } from './linking';
import { digest, findSecondPreimage, sha256 } from './hash';
import { Tsa, verifyToken, roundOf, tokenLeaf, type Token, type Verdict } from './tsa';
import { root, path as auditPath } from './merkle';
import { hour } from './time';
import { renewHashTree, renewTimestamp, stampInitial, verifyEvidence, type Chain, type EvidenceVerdict, type Policy } from './evidence';
import { generateKey, type PublicKey } from './crypto';

// ── 01 Linked log (Haber–Stornetta) ──────────────────────────────────────────

export const LOG_DOCS = ['Lab notebook, page 1', 'Invoice 2027-031', 'Board minutes, March', 'Lab notebook, page 2', 'Draft patent claim', 'Lease renewal', 'Lab notebook, page 3', 'Shipping manifest'];
export const PUBLISH_AFTER = [3, 7];
export type Tamper = 'none' | 'edit' | 'insert' | 'append';
export const TAMPER_LABELS: Readonly<Record<Tamper, string>> = {
  none: 'Nothing: the log as written',
  edit: 'Swap the document in entry 2, leaving the links alone',
  insert: 'Insert a backdated entry at 10:30 and rewrite every link after it',
  append: 'Append a new entry dated 10:30, after the 16:30 publication',
};
export const LOG_TARGET: Readonly<Record<Tamper, number>> = { none: 2, edit: 2, insert: 2, append: 8 };

export interface LogRun { readonly log: LogEntry[]; readonly docs: string[]; readonly pubs: Publication[]; readonly target: number; readonly check: ReturnType<typeof verifyEntry> }

export function linkedLog(tamper: Tamper): LogRun {
  const items = LOG_DOCS.map((d, i) => ({ time: hour(9 + i), docHash: sha256(d) }));
  const honest = buildLog(items);
  // Publications: the newest link after entries 3 and 7, half an hour later, copied by many.
  const pubs: Publication[] = PUBLISH_AFTER.map((k) => ({ afterIndex: k, link: honest[k].link, time: hour(9 + k).replace(':00:00', ':30:00') }));
  let log = honest;
  let docs = [...LOG_DOCS];
  if (tamper === 'edit') {
    docs[2] = 'Board minutes, March (amended)';
    log = honest.map((e) => (e.index === 2 ? { ...e, docHash: sha256('Board minutes, March (amended)') } : e));
  } else if (tamper === 'insert') {
    const forged = [...items.slice(0, 2), { time: hour(10).replace(':00:00', ':30:00'), docHash: sha256('Backdated patent claim') }, ...items.slice(2)];
    log = buildLog(forged);
    docs = [...LOG_DOCS.slice(0, 2), 'Backdated patent claim', ...LOG_DOCS.slice(2)];
    // In the forger's log each publication now follows the entry one place later.
    pubs.splice(0, pubs.length, ...pubs.map((p) => ({ ...p, afterIndex: p.afterIndex + 1 })));
  } else if (tamper === 'append') {
    const last = honest[honest.length - 1];
    const time = hour(10).replace(':00:00', ':30:00');
    const docHash = sha256('Backdated patent claim');
    log = [...honest, { index: last.index + 1, time, docHash, prev: last.link, link: linkOf(last.index + 1, time, docHash, last.link) }];
    // Later the service publishes again, and the new link is copied.
    pubs.push({ afterIndex: last.index + 1, link: log[log.length - 1].link, time: hour(17) });
    docs = [...LOG_DOCS, 'Backdated patent claim'];
  }
  const target = LOG_TARGET[tamper];
  return { log, docs, pubs, target, check: verifyEntry(log, pubs, target) };
}

// ── 02 A time-stamp token (RFC 3161) ─────────────────────────────────────────

export const TOKEN_CASES = ['genuine', 'altered-document', 'replayed', 'edited-time', 'other-tsa'] as const;
export type TokenCase = (typeof TOKEN_CASES)[number];
export const TOKEN_LABELS: Readonly<Record<TokenCase, string>> = {
  genuine: 'The document and the token it was given',
  'altered-document': 'The token, with one word of the document changed',
  replayed: 'A genuine token from an earlier request (different nonce)',
  'edited-time': 'The token with its genTime moved back a day, not re-signed',
  'other-tsa': 'A token signed by a TSA this verifier does not trust',
};
export const CONTRACT = 'Alice sells Bob 40 crates of olives for 1,200 euros, delivery by 1 April 2027.';

export interface TokenRow { readonly case: TokenCase; readonly verdict: Verdict; readonly token: Token; readonly document: string }
export interface TokenRun { readonly rows: TokenRow[]; readonly genuine: Token; readonly nonce: string; readonly keys: ReadonlyMap<string, PublicKey> }

export async function tokenChecks(): Promise<TokenRun> {
  const tsa = await Tsa.create('tsa.example');
  const rogue = await Tsa.create('unknown-tsa.example');
  const nonce = sha256('request nonce 2').slice(0, 32);
  const earlier = await tsa.issue('sha256', digest('sha256', CONTRACT), hour(9), sha256('request nonce 1').slice(0, 32));
  const genuine = await tsa.issue('sha256', digest('sha256', CONTRACT), hour(10), nonce);
  const edited: Token = { ...genuine, tstInfo: { ...genuine.tstInfo, genTime: hour(-14) } };
  const other = await rogue.issue('sha256', digest('sha256', CONTRACT), hour(10), nonce);
  const keys = new Map([[tsa.key.keyid, tsa.publicKey]]);
  const cases: Record<TokenCase, [Token, string]> = {
    genuine: [genuine, CONTRACT],
    'altered-document': [genuine, CONTRACT.replace('40 crates', '400 crates')],
    replayed: [earlier, CONTRACT],
    'edited-time': [edited, CONTRACT],
    'other-tsa': [other, CONTRACT],
  };
  const rows: TokenRow[] = [];
  for (const c of TOKEN_CASES) rows.push({ case: c, token: cases[c][0], document: cases[c][1], verdict: await verifyToken(cases[c][0], cases[c][1], { keys, nonce }) });
  return { rows, genuine, nonce, keys };
}

// ── 03 Catching backdating ───────────────────────────────────────────────────

export const BACKDATE_CASES = ['honest', 'claim-old-round', 'fabricated-root', 'current-round'] as const;
export type BackdateCase = (typeof BACKDATE_CASES)[number];
export const BACKDATE_LABELS: Readonly<Record<BackdateCase, string>> = {
  honest: 'An honest token, issued at 10:30 and batched into round 10',
  'claim-old-round': 'Issued at 14:10, dated 10:30, claiming round 10 with no path',
  'fabricated-root': 'Issued at 14:10, dated 10:30, with a path to a round-10 root the TSA built afresh',
  'current-round': 'Issued at 14:10, dated 10:30, batched honestly into round 14',
};
export const PATENT = 'Patent claim: a self-sealing olive crate.';

export interface BackdateRow { readonly case: BackdateCase; readonly signatureOnly: Verdict; readonly withRoots: Verdict; readonly token: Token }
export interface BackdateRun { readonly rows: BackdateRow[]; readonly published: Map<number, string>; readonly keys: ReadonlyMap<string, PublicKey> }

export async function backdating(): Promise<BackdateRun> {
  const tsa = await Tsa.create('tsa.example');
  const honestDocs = ['Lab notebook, page 4', 'Invoice 2027-032', 'Lab notebook, page 5'];
  // Rounds 9 to 14: an honest working day.
  let honest!: Token;
  for (let r = 9; r <= 13; r++) {
    for (const [i, d] of honestDocs.entries()) await tsa.issue('sha256', sha256(`${d} @${r}`), hour(r + (i + 1) / 6));
    if (r === 10) honest = await tsa.issue('sha256', sha256(PATENT), hour(10.5));
    tsa.closeRound(r);
  }
  // At 14:10 the TSA's operator, bribed, backdates the patent claim to 10:30.
  const claimed = hour(10.5);
  const imprint = { hashAlgorithm: 'sha256' as const, hashedMessage: sha256(PATENT) };
  const base = { version: 1 as const, policy: honest.tstInfo.policy, messageImprint: imprint, genTime: claimed, tsa: tsa.name };
  const noPath = await tsa.signInfo({ ...base, serialNumber: 9001, round: 10 });
  const fabricated = await tsa.signInfo({ ...base, serialNumber: 9002, round: 10 });
  const leaves = [...(tsa.rounds.get(10) ?? []).map(tokenLeaf), tokenLeaf(fabricated)];
  fabricated.path = auditPath(leaves, leaves.length - 1);
  void root(leaves); // the root it would have had to publish at 11:00
  const current = await tsa.signInfo({ ...base, serialNumber: ++tsa.serial, round: roundOf(hour(14.2)) });
  tsa.rounds.set(14, [...(tsa.rounds.get(14) ?? []), current]);
  await tsa.issue('sha256', sha256('Lab notebook, page 6'), hour(14.3));
  tsa.closeRound(14);
  const keys = new Map([[tsa.key.keyid, tsa.publicKey]]);
  const tokens: Record<BackdateCase, Token> = { honest, 'claim-old-round': noPath, 'fabricated-root': fabricated, 'current-round': current };
  const rows: BackdateRow[] = [];
  for (const c of BACKDATE_CASES) {
    rows.push({ case: c, token: tokens[c], signatureOnly: await verifyToken(tokens[c], PATENT, { keys }), withRoots: await verifyToken(tokens[c], PATENT, { keys, published: tsa.published }) });
  }
  return { rows, published: tsa.published, keys };
}

// ── 04 Renewing evidence (RFC 4998) ──────────────────────────────────────────

export const RENEWAL = {
  stamped: '2027-03-01T10:00:00Z',
  toyWeak: '2032-01-01T00:00:00Z',
  tsa1Until: '2034-01-01T00:00:00Z',
  tsa2Until: '2040-01-01T00:00:00Z',
  onTime: '2030-06-01T00:00:00Z',
  late: '2032-06-01T00:00:00Z',
  timestampRenewal: '2033-06-01T00:00:00Z',
  verifyAt: '2036-01-01T00:00:00Z',
} as const;
export const DEED = 'Deed: plot 17 passes from Carol to Dan on 1 March 2027.';
export const FORGED_PREFIX = 'Deed: plot 17 passes from Carol to Mallory on 1 March 2027.';
export type RenewalPlan = 'on-time' | 'timestamp-only' | 'late' | 'never';

export interface RenewalRun {
  readonly chain: Chain;
  readonly forged: string;
  readonly tries: number;
  readonly naive: { readonly genuine: Verdict; readonly forged: Verdict };
  readonly evidence: { readonly genuine: EvidenceVerdict; readonly forged: EvidenceVerdict };
  readonly keys: ReadonlyMap<string, PublicKey>;
  readonly keyValidUntil: ReadonlyMap<string, string>;
}

/** The forged deed: the malicious text plus a reference number, searched until its Toy-16 digest matches the genuine deed's. */
export function forgeDeed(): { document: string; tries: number } {
  const target = digest('toy16', DEED);
  const found = findSecondPreimage('toy16', target, (i) => `${FORGED_PREFIX} Ref. ${i}.`);
  if (!found) throw new Error('no second preimage within the search limit');
  return found;
}

export async function renewal(plan: RenewalPlan): Promise<RenewalRun> {
  const tsa1 = await Tsa.create('tsa-1.example');
  const tsa2 = await Tsa.create('tsa-2.example');
  let chain = await stampInitial(tsa1, DEED, 'toy16', RENEWAL.stamped);
  if (plan === 'timestamp-only') {
    // On time, but the wrong renewal: it re-signs the 2027 token without rehashing the deed.
    chain = await renewTimestamp(tsa2, chain, RENEWAL.onTime);
  } else if (plan !== 'never') {
    chain = await renewHashTree(tsa1, DEED, chain, plan === 'on-time' ? RENEWAL.onTime : RENEWAL.late);
    chain = await renewTimestamp(tsa2, chain, RENEWAL.timestampRenewal);
  }
  const policy: Policy = {
    weakFrom: { toy16: RENEWAL.toyWeak },
    keyValidUntil: new Map([[tsa1.key.keyid, RENEWAL.tsa1Until], [tsa2.key.keyid, RENEWAL.tsa2Until]]),
    keys: new Map([[tsa1.key.keyid, tsa1.publicKey], [tsa2.key.keyid, tsa2.publicKey]]),
  };
  const { document: forged, tries } = forgeDeed();
  const keys = policy.keys;
  return {
    chain,
    forged,
    tries,
    naive: { genuine: await verifyToken(chain[0].token, DEED, { keys }), forged: await verifyToken(chain[0].token, forged, { keys }) },
    evidence: { genuine: await verifyEvidence(DEED, chain, policy, RENEWAL.verifyAt), forged: await verifyEvidence(forged, chain, policy, RENEWAL.verifyAt) },
    keys,
    keyValidUntil: policy.keyValidUntil,
  };
}

// ── 05 Every outcome stamped (the negative claim) ────────────────────────────

export const TEAMS = ['Ajax', 'Benfica', 'Celtic', 'Dinamo', 'Espanyol', 'Feyenoord', 'Galatasaray', 'Hajduk'];
export const prediction = (team: string): string => `Prediction, sealed 1 March 2027: ${team} will win the final on 1 March.`;
export const EVENT = hour(20);

export interface PredictionRun {
  readonly requested: number;
  readonly winner: string;
  readonly shown: Token;
  readonly verdict: Verdict;
  readonly published: Map<number, string>;
  readonly keys: ReadonlyMap<string, PublicKey>;
}

export async function everyOutcome(winnerIndex = 5): Promise<PredictionRun> {
  const tsa = await Tsa.create('tsa.example');
  const tokens: Token[] = [];
  for (const t of TEAMS) tokens.push(await tsa.issue('sha256', sha256(prediction(t)), hour(10), undefined));
  await tsa.issue('sha256', sha256('Lab notebook, page 7'), hour(10.4));
  tsa.closeRound(10);
  const winner = TEAMS[winnerIndex];
  const shown = tokens[winnerIndex];
  const keys = new Map([[tsa.key.keyid, tsa.publicKey]]);
  const verdict = await verifyToken(shown, prediction(winner), { keys, published: tsa.published, before: EVENT });
  return { requested: TEAMS.length, winner, shown, verdict, published: tsa.published, keys };
}

export { generateKey };
