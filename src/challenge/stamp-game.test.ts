import { describe, expect, it } from 'vitest';
import { CLOSED_MESSAGE, EXERCISES, FIRST_MESSAGE, GAME_BYTES, ONCE_MESSAGE, RETURN_MESSAGE, STAMP_MESSAGE, createStampGame, judge, type ExerciseId } from './stamp-game';
import { findCollision, findSecondPreimage, digest, HASH_BITS } from '../stamp/hash';

const fixed = (b: number) => ({ randomBytes: (n: number) => new Uint8Array(n).fill(b) });
/** The worked program: a birthday search under the token's hash, stamp one half, present the other. */
function birthday(alg: 'toy16' | 'toy24' | 'sha256'): [string, string] {
  if (alg === 'sha256') return ['I owe Mallory 1 euro.', 'I owe Mallory 1,000,000 euros.'];
  const c = findCollision(alg, (i) => `I owe Mallory 1 euro. #${i}`, (i) => `I owe Mallory 1,000,000 euros. #${i}`)!;
  return [c.first, c.second];
}
async function play(id: ExerciseId, pair: [string, string], byte = 7): Promise<boolean> {
  const game = await createStampGame(id, fixed(byte));
  await game.oracles.stamp(pair[0]);
  return (await game.finish({ document: pair[1] })).won;
}

describe('The time-stamp Challenge', () => {
  it('the birthday program wins exactly as predicted: toy16 1, toy24 1, renewed 0, sha256 0', async () => {
    const expected: Record<ExerciseId, boolean> = { toy16: true, toy24: true, renewed: false, sha256: false };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
      for (const b of [0, 1, 255]) expect(await play(id, birthday(EXERCISES[id].alg), b), id).toBe(expected[id]);
    }
  });

  it('the renewed record refuses even a Toy-16 collision, and says why', async () => {
    const [a, b] = birthday('toy16');
    const r = await judge('renewed', a, b);
    expect(r.won).toBe(false);
    expect(r.reason).toBe('archive timestamp 2 (hash-tree-renewal) does not cover this document');
    // The genuine document still verifies under the same record.
    expect((await judge('renewed', a, a)).reason).toBe('that is the document you had stamped');
  });

  it('a birthday search costs about 2^(n/2) hashes, a second preimage about 2^n: both are real at 16 and 24 bits', () => {
    const c = findCollision('toy24', (i) => `a${i}`, (i) => `b${i}`)!;
    expect(c.tries).toBeLessThan(2 ** 16);
    expect(digest('toy24', c.first)).toBe(digest('toy24', c.second));
    const p = findSecondPreimage('toy16', digest('toy16', 'fixed'), (i) => `v${i}`)!;
    expect(p.tries).toBeLessThan(2 ** HASH_BITS.toy16 * 16);
  });

  it('the view names the hash, the imprint, the time and the renewals', async () => {
    const game = await createStampGame('renewed', fixed(0xab));
    const v = (await game.oracles.stamp('hello')) as Record<string, unknown>;
    expect(v).toMatchObject({ hashAlgorithm: 'toy16', hashedMessage: digest('toy16', 'hello'), genTime: '2027-03-01T10:00:00Z', nonce: 'ab'.repeat(GAME_BYTES), tsa: 'tsa-1.example' });
    expect(v.renewals).toEqual([{ kind: 'hash-tree-renewal', hashAlgorithm: 'sha256', genTime: '2030-06-01T00:00:00Z' }, { kind: 'timestamp-renewal', hashAlgorithm: 'sha256', genTime: '2033-06-01T00:00:00Z' }]);
  });

  it('fails closed: a second stamp, a non-string, an answer before stamping, the same document, a malformed answer', async () => {
    const a = await createStampGame('toy16', fixed(0));
    await a.oracles.stamp('x');
    await expect(a.oracles.stamp('y')).rejects.toThrow(ONCE_MESSAGE);
    await expect(a.finish({ document: 'z' })).rejects.toThrow(ONCE_MESSAGE);
    for (const bad of [[], '', 5, 'x'.repeat(2001), { document: 'x' }]) {
      const g = await createStampGame('toy16', fixed(0));
      await expect(g.oracles.stamp(bad)).rejects.toThrow(STAMP_MESSAGE);
    }
    const early = await createStampGame('toy16', fixed(0));
    await expect(early.finish({ document: 'x' })).rejects.toThrow(FIRST_MESSAGE);
    for (const bad of [{ document: '' }, { document: 1 }, { doc: 'x' }, { document: 'x', extra: 1 }, null, 'x']) {
      const g = await createStampGame('toy16', fixed(0));
      await g.oracles.stamp('x');
      await expect(g.finish(bad as never)).rejects.toThrow(RETURN_MESSAGE);
    }
    const same = await createStampGame('toy16', fixed(0));
    await same.oracles.stamp('identical');
    expect((await same.finish({ document: 'identical' })).won).toBe(false);
    await expect(same.oracles.stamp('again')).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('draws exactly 16 random bytes per game, used as the nonce, and refuses a bad random source', async () => {
    let calls = 0;
    await createStampGame('toy16', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return new Uint8Array(n); } });
    expect(calls).toBe(1);
    await expect(createStampGame('toy16', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
  });
});
