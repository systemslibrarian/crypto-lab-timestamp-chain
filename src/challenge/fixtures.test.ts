/**
 * Shared browser/Python fixtures: for each exercise, pairs (stamped, presented)
 * and whether the page's real verifier — ECDSA tokens, RFC 4998 evidence —
 * accepts the presented document. The Python kit decides the same cases from
 * the hashes alone and must agree with every one.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, judge, type ExerciseId } from './stamp-game';
import { findCollision } from '../stamp/hash';

interface Case { exercise: ExerciseId; stamped: string; presented: string; won: boolean }
const CASES = resolve('python/fixtures/cases.json');

async function compute(): Promise<Case[]> {
  const c16 = findCollision('toy16', (i) => `Stamped ${i}`, (i) => `Presented ${i}`)!;
  const c24 = findCollision('toy24', (i) => `Stamped ${i}`, (i) => `Presented ${i}`)!;
  const pairs: [string, string][] = [
    ['A deed.', 'A deed.'],
    ['A deed.', 'A different deed.'],
    [c16.first, c16.second],
    [c24.first, c24.second],
    ['Ünïcödé: ☃', 'Ünïcödé: ☃ '],
  ];
  const out: Case[] = [];
  for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const [s, p] of pairs) out.push({ exercise: id, stamped: s, presented: p, won: (await judge(id, s, p)).won });
  return out;
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: the real verifier gives every recorded outcome', async () => {
    const cases = await compute();
    if (process.env.WRITE_FIXTURES) writeFileSync(CASES, `${JSON.stringify({ cases }, null, 1)}\n`);
    const recorded = (JSON.parse(readFileSync(CASES, 'utf8')) as { cases: Case[] }).cases;
    expect(recorded).toEqual(cases);
    // A Toy-24 collision is also a Toy-16 collision; only the unrenewed toy exercises are ever won.
    expect(recorded.filter((c) => c.won).map((c) => c.exercise)).toEqual(['toy16', 'toy16', 'toy24']);
  });
});
