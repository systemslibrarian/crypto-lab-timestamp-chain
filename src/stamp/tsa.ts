/**
 * A time-stamping authority in the shape of RFC 3161: the client sends the hash
 * of its document (the message imprint) and a nonce; the TSA returns a signed
 * TSTInfo naming the imprint, the time, a serial number and the nonce. The
 * signature is real ECDSA P-256 over canonical JSON (RFC 3161 uses CMS; the
 * fields and checks are the same).
 *
 * Like the services Bayer, Haber and Stornetta described, this TSA also batches:
 * each hour is a round, every token issued in it is a leaf of that round's
 * Merkle tree, and the root is published when the round closes. The token
 * carries its path to that root.
 */
import { canonical, type Json } from './canonical';
import { generateKey, importPublic, signCanonical, verifyCanonical, type KeyPair, type PublicKey } from './crypto';
import { digest, type HashAlg } from './hash';
import { climb, leafHash, path, root, type PathStep } from './merkle';
import { HOUR, ms } from './time';

export interface TstInfo {
  readonly version: 1;
  readonly policy: string;
  readonly messageImprint: { readonly hashAlgorithm: HashAlg; readonly hashedMessage: string };
  readonly serialNumber: number;
  readonly genTime: string;
  readonly nonce?: string;
  readonly tsa: string;
  /** The hour-long round this token was batched into. */
  readonly round: number;
}

export interface Token {
  readonly tstInfo: TstInfo;
  readonly keyid: string;
  readonly signature: string;
  /** Audit path from this token's leaf to its round's published root; empty until the round closes. */
  path: PathStep[];
}

export const POLICY = 'crypto-lab/timestamp-chain/policy-1';
export const roundOf = (iso: string): number => Math.floor((ms(iso) - Date.parse('2027-03-01T00:00:00Z')) / HOUR);
export const tokenLeaf = (t: Token): string => leafHash(canonical(t.tstInfo as unknown as Json));

export class Tsa {
  serial = 0;
  readonly rounds = new Map<number, Token[]>();
  /** Published roots: what many witnesses hold copies of. */
  readonly published = new Map<number, string>();

  private constructor(readonly name: string, readonly key: KeyPair) {}

  static async create(name: string): Promise<Tsa> {
    return new Tsa(name, await generateKey(name));
  }

  get publicKey(): PublicKey {
    return this.key.publicKey;
  }

  /** Sign a TSTInfo exactly as given: the honest path and the rogue one share it. */
  async signInfo(info: TstInfo): Promise<Token> {
    return { tstInfo: info, keyid: this.key.keyid, signature: await signCanonical(info as unknown as Json, this.key), path: [] };
  }

  /** Answer a request at `now`: the genTime is now, and the token joins this hour's round. */
  async issue(alg: HashAlg, hashedMessage: string, now: string, nonce?: string): Promise<Token> {
    const round = roundOf(now);
    if (this.published.has(round)) throw new Error(`round ${round} is already closed`);
    const info: TstInfo = { version: 1, policy: POLICY, messageImprint: { hashAlgorithm: alg, hashedMessage }, serialNumber: ++this.serial, genTime: now, ...(nonce ? { nonce } : {}), tsa: this.name, round };
    const token = await this.signInfo(info);
    this.rounds.set(round, [...(this.rounds.get(round) ?? []), token]);
    return token;
  }

  /** Close a round: build its tree, give every token its path, publish the root. */
  closeRound(round: number): string {
    const tokens = this.rounds.get(round) ?? [];
    if (tokens.length === 0) throw new Error(`round ${round} is empty`);
    const leaves = tokens.map(tokenLeaf);
    tokens.forEach((t, i) => (t.path = path(leaves, i)));
    const r = root(leaves);
    this.published.set(round, r);
    return r;
  }
}

export interface CheckRow { readonly key: string; readonly ok: boolean; readonly enforced: boolean; readonly text: string }
export interface Verdict { readonly accepted: boolean; readonly rows: CheckRow[]; readonly reason?: string }

export interface VerifyOptions {
  /** The TSA keys this verifier trusts, by key id. */
  readonly keys: ReadonlyMap<string, PublicKey>;
  readonly nonce?: string;
  /** Published round roots. With these, a token must sit in the root published for its round. */
  readonly published?: ReadonlyMap<number, string>;
  /** Accept only tokens dated before this time (the event a document must predate). */
  readonly before?: string;
}

/** The checks a relying party makes on one token for one document. */
export async function verifyToken(token: Token, document: string, opt: VerifyOptions): Promise<Verdict> {
  const rows: CheckRow[] = [];
  const add = (key: string, ok: boolean, text: string): void => {
    rows.push({ key, ok, enforced: true, text });
  };
  const info = token.tstInfo;
  const pk = opt.keys.get(token.keyid);
  const sigOk = pk !== undefined && (await verifyCanonical(info as unknown as Json, token.signature, await importPublic(pk)));
  add('signature', sigOk, pk === undefined ? 'signed by a key this verifier does not trust' : sigOk ? `signature by ${info.tsa} verifies` : 'signature does not verify over these fields');
  const d = digest(info.messageImprint.hashAlgorithm, document);
  add('imprint', d === info.messageImprint.hashedMessage, `${info.messageImprint.hashAlgorithm} of the document is ${d.slice(0, 16)}${d.length > 16 ? '…' : ''}; the token names ${info.messageImprint.hashedMessage.slice(0, 16)}${info.messageImprint.hashedMessage.length > 16 ? '…' : ''}`);
  if (opt.nonce !== undefined) add('nonce', info.nonce === opt.nonce, info.nonce === opt.nonce ? 'nonce matches the request' : 'nonce is not the one in this request: a replayed or substituted token');
  if (opt.published) {
    const claimed = roundOf(info.genTime);
    const pub = opt.published.get(info.round);
    const sameRound = claimed === info.round;
    const inRoot = pub !== undefined && climb(tokenLeaf(token), token.path) === pub;
    add('round', sameRound, sameRound ? `genTime ${info.genTime.slice(11, 16)} lies in round ${info.round}` : `genTime ${info.genTime.slice(11, 16)} lies in round ${claimed}, but the token says round ${info.round}`);
    add('inclusion', inRoot, pub === undefined ? `no root published for round ${info.round}` : inRoot ? `path leads to the root published for round ${info.round}` : `path does not lead to the root published for round ${info.round}`);
  }
  if (opt.before !== undefined) add('before', ms(info.genTime) < ms(opt.before), `genTime ${info.genTime} is ${ms(info.genTime) < ms(opt.before) ? 'before' : 'not before'} ${opt.before}`);
  const failed = rows.find((r) => !r.ok);
  return { accepted: failed === undefined, rows, reason: failed?.text };
}
