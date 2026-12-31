/**
 * The Challenge: get one document time-stamped, then present a DIFFERENT
 * document that the verifier accepts with that same token.
 *
 * oracle.stamp(document) — once per game — returns what the TSA issued: the
 * hash algorithm, the imprint, the time, the serial number and the nonce, and
 * in the renewed exercise the evidence record's renewals too. Return
 * {"document": <a different string>}. You win when the verifier accepts it.
 *
 * The page signs real ECDSA tokens and runs the real verifiers in
 * src/stamp/tsa.ts and src/stamp/evidence.ts; the Python kit decides from the
 * hashes alone, and python/fixtures/cases.json pins that the two agree.
 *
 * Each game draws 16 random bytes: the request's nonce. Exact best success:
 * toy16 1, toy24 1 (a birthday search, about 2^12 hashes a side), renewed 0,
 * sha256 0.
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { digest, type HashAlg } from '../stamp/hash';
import { Tsa, verifyToken } from '../stamp/tsa';
import { renewHashTree, renewTimestamp, verifyEvidence, type Chain, type Policy } from '../stamp/evidence';
import { RENEWAL } from '../stamp/scenarios';

export const EXERCISES = {
  toy16: { alg: 'toy16', renewed: false, label: 'A token over a 16-bit hash' },
  toy24: { alg: 'toy24', renewed: false, label: 'A token over a 24-bit hash' },
  renewed: { alg: 'toy16', renewed: true, label: 'The 16-bit token, renewed with SHA-256 before the break' },
  sha256: { alg: 'sha256', renewed: false, label: 'A token over SHA-256' },
} as const satisfies Record<string, { alg: HashAlg; renewed: boolean; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;
export const GAME_BYTES = 16;
export const MAX_DOCUMENT = 2000;

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const STAMP_MESSAGE = `stamp takes one document: a non-empty string of at most ${MAX_DOCUMENT} characters.`;
export const RETURN_MESSAGE = `Return {"document": <a string of at most ${MAX_DOCUMENT} characters>}.`;
export const ONCE_MESSAGE = 'This game stamps one document.';
export const FIRST_MESSAGE = 'Stamp a document first: call oracle.stamp(document).';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface StampAnswer { readonly document: string }
const isDocument = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= MAX_DOCUMENT;

interface World { tsa1: Tsa; tsa2: Tsa; policy: Policy }
let shared: Promise<World> | undefined;
const world = (): Promise<World> =>
  (shared ??= (async () => {
    const tsa1 = await Tsa.create('tsa-1.example');
    const tsa2 = await Tsa.create('tsa-2.example');
    const policy: Policy = {
      weakFrom: { toy16: RENEWAL.toyWeak, toy24: RENEWAL.toyWeak },
      keyValidUntil: new Map([[tsa1.key.keyid, RENEWAL.tsa1Until], [tsa2.key.keyid, RENEWAL.tsa2Until]]),
      keys: new Map([[tsa1.key.keyid, tsa1.publicKey], [tsa2.key.keyid, tsa2.publicKey]]),
    };
    return { tsa1, tsa2, policy };
  })());

/** The verifier each exercise uses. Exported for the fixtures test. */
export async function judge(id: ExerciseId, stamped: string, presented: string, nonce = '00'.repeat(GAME_BYTES)): Promise<{ won: boolean; reason?: string; chain: Chain }> {
  const ex = EXERCISES[id];
  const { tsa1, tsa2, policy } = await world();
  const token = await tsa1.issue(ex.alg, digest(ex.alg, stamped), RENEWAL.stamped, nonce);
  let chain: Chain = [{ kind: 'initial', token }];
  if (ex.renewed) {
    chain = await renewHashTree(tsa1, stamped, chain, RENEWAL.onTime);
    chain = await renewTimestamp(tsa2, chain, RENEWAL.timestampRenewal);
  }
  if (presented === stamped) return { won: false, reason: 'that is the document you had stamped', chain };
  const v = ex.renewed ? await verifyEvidence(presented, chain, policy, RENEWAL.verifyAt) : await verifyToken(token, presented, { keys: policy.keys, nonce });
  return { won: v.accepted, reason: v.reason, chain };
}

export async function createStampGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<StampAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const nonce = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
  const transcript: StudentQuery[] = [];
  let stamped: string | undefined;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): StampAnswer => {
    checkOpen();
    if (stamped === undefined) return fail(new Error(FIRST_MESSAGE));
    const ok = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && Object.keys(raw).length === 1 && isDocument((raw as Record<string, unknown>).document);
    if (!ok) return fail(new TypeError(RETURN_MESSAGE));
    return { document: (raw as StampAnswer).document };
  };
  return {
    oracles: Object.freeze({
      stamp: async (argument: unknown) => {
        checkOpen();
        try {
          if (stamped !== undefined) throw new RangeError(ONCE_MESSAGE);
          if (!isDocument(argument)) throw new TypeError(STAMP_MESSAGE);
          stamped = argument;
        } catch (error) {
          return fail(error);
        }
        const { chain } = await judge(id, stamped, stamped, nonce);
        checkOpen();
        const info = chain[0].token.tstInfo;
        transcript.push({ method: 'stamp', input: `${stamped.length} characters`, output: `${info.messageImprint.hashAlgorithm} ${info.messageImprint.hashedMessage.slice(0, 12)}${info.messageImprint.hashedMessage.length > 12 ? '…' : ''}` });
        const view: WireValue = {
          hashAlgorithm: info.messageImprint.hashAlgorithm,
          hashedMessage: info.messageImprint.hashedMessage,
          genTime: info.genTime,
          serialNumber: info.serialNumber,
          nonce: info.nonce ?? '',
          tsa: info.tsa,
          renewals: chain.slice(1).map((a) => ({ kind: a.kind, hashAlgorithm: a.token.tstInfo.messageImprint.hashAlgorithm, genTime: a.token.tstInfo.genTime })),
        };
        return view;
      },
    }),
    parseResult,
    finish: async (answer: StampAnswer) => {
      const a = parseResult(answer);
      closed = true;
      const { won, reason } = await judge(id, stamped!, a.document, nonce);
      return {
        won,
        title: won ? 'Accepted: a different document, the same token' : 'Refused',
        detail: won ? `The verifier accepted your ${a.document.length}-character document with the token issued for the one you stamped.` : `The verifier refused it: ${reason ?? ''}.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, hashAlgorithm: ex.alg, renewed: ex.renewed },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
