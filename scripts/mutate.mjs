#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'the log check ignores dates: an entry dated before its predecessor passes',
    file: 'src/stamp/linking.ts',
    anchor: '    const inOrder = k === 0 || Date.parse(log[k - 1].time) <= Date.parse(e.time);',
    replace: '    const inOrder = true || k === 0 || Date.parse(log[k - 1].time) <= Date.parse(e.time);',
    owner: UNIT('the honest log verifies against its publication'),
  },
  {
    id: 'M02', what: 'the log check never compares with the publication: a relinked log passes',
    file: 'src/stamp/linking.ts',
    anchor: '  const matches = prev === anchor.link;',
    replace: '  const matches = prev === anchor.link || prev.length > 0;',
    owner: CLAIM('the linked log: every link recomputed with node:crypto'),
  },
  {
    id: 'M03', what: 'the token check ignores the imprint: any document passes',
    file: 'src/stamp/tsa.ts',
    anchor: "  add('imprint', d === info.messageImprint.hashedMessage, ",
    replace: "  add('imprint', d.length > 0, ",
    owner: UNIT('each check refuses its own case'),
  },
  {
    id: 'M04', what: 'the nonce is not compared: a replayed token passes',
    file: 'src/stamp/tsa.ts',
    anchor: "  if (opt.nonce !== undefined) add('nonce', info.nonce === opt.nonce, ",
    replace: "  if (opt.nonce !== undefined) add('nonce', true, ",
    owner: UNIT('each check refuses its own case'),
  },
  {
    id: 'M05', what: 'the signature is not verified: an edited genTime passes',
    file: 'src/stamp/tsa.ts',
    anchor: '  const sigOk = pk !== undefined && (await verifyCanonical(info as unknown as Json, token.signature, await importPublic(pk)));',
    replace: '  const sigOk = pk !== undefined && ((await verifyCanonical(info as unknown as Json, token.signature, await importPublic(pk))) || true);',
    owner: CLAIM('the token: signature, imprint and nonce re-verified'),
  },
  {
    id: 'M06', what: 'the round is not checked against genTime: a token batched honestly into a later round passes',
    file: 'src/stamp/tsa.ts',
    anchor: '    const sameRound = claimed === info.round;',
    replace: '    const sameRound = claimed >= 0;',
    owner: CLAIM('backdating: every backdated token is validly signed'),
  },
  {
    id: 'M07', what: 'inclusion is not checked: any token claiming a published round passes',
    file: 'src/stamp/tsa.ts',
    anchor: '    const inRoot = pub !== undefined && climb(tokenLeaf(token), token.path) === pub;',
    replace: '    const inRoot = pub !== undefined && (climb(tokenLeaf(token), token.path) === pub || true);',
    owner: UNIT('a signature alone accepts every backdated token'),
  },
  {
    id: 'M08', what: 'leaves hashed with the interior-node prefix (RFC 6962 domain separation lost)',
    file: 'src/stamp/merkle.ts',
    anchor: 'toHex(sha256Bytes(join(0, new TextEncoder().encode(data))))',
    replace: 'toHex(sha256Bytes(join(1, new TextEncoder().encode(data))))',
    owner: UNIT('roots match a hand computation with node:crypto'),
  },
  {
    id: 'M09', what: 'evidence ignores when a hash was declared weak: renewing late still counts',
    file: 'src/stamp/evidence.ts',
    anchor: '    const algOk = weak === undefined || ms(until) < ms(weak);',
    replace: '    const algOk = weak === undefined || ms(until) < ms(weak) || true;',
    owner: UNIT('renewed late or never'),
  },
  {
    id: 'M10', what: 'evidence does not check what a renewal covers: the forged deed passes the record (shown on the page)',
    file: 'src/stamp/evidence.ts',
    anchor: "    add(`ats${n}-covers`, expected === info.messageImprint.hashedMessage, ",
    replace: "    add(`ats${n}-covers`, expected === info.messageImprint.hashedMessage || ats.kind === 'hash-tree-renewal', ",
    owner: CLAIM('renewal: the Toy-16 second preimage is real'),
  },
  {
    id: 'M11', what: 'evidence ignores TSA key expiry',
    file: 'src/stamp/evidence.ts',
    anchor: '    const keyOk = keyUntil !== undefined && ms(until) < ms(keyUntil);',
    replace: '    const keyOk = keyUntil !== undefined;',
    owner: UNIT('a record whose last timestamp outlives its TSA key'),
  },
  {
    id: 'M13', what: 'a toy hash keeps one hex digit too many',
    file: 'src/stamp/hash.ts',
    anchor: "  return alg === 'sha256' ? full : full.slice(0, HASH_BITS[alg] / 4);",
    replace: "  return alg === 'sha256' ? full : full.slice(0, HASH_BITS[alg] / 4 + 1);",
    owner: UNIT('toy hashes are SHA-256 cut to 16 or 24 bits'),
  },
  {
    id: 'M14', what: 'the token card shows an imprint the token does not carry (display)',
    file: 'src/ui/tokenPanel.ts',
    anchor: "      ['messageImprint', `${info.messageImprint.hashAlgorithm}: ${info.messageImprint.hashedMessage}`],",
    replace: "      ['messageImprint', `${info.messageImprint.hashAlgorithm}: ${info.messageImprint.hashedMessage.slice(1)}0`],",
    owner: CLAIM('the token: signature, imprint and nonce re-verified'),
  },
  {
    id: 'M15', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/outcomesPanel.ts',
    anchor: "      passed ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What a time-stamp does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',\n",
    replace: '',
    owner: CLAIM('the negative claim: every check passes on a prediction stamped ten hours before kick-off'),
  },
  {
    id: 'M16', what: 'a check inside the fixture not enforced: the before-the-event check (§4.1d bite, assertion 2)',
    file: 'src/stamp/tsa.ts',
    anchor: "  if (opt.before !== undefined) add('before', ",
    replace: "  if (opt.before !== undefined) rows.push({ key: 'before', ok: true, enforced: false, text: 'not checked' });\n  if (opt.before === '') add('before', ",
    owner: CLAIM('the negative claim: every check passes on a prediction stamped ten hours before kick-off'),
  },
  {
    id: 'M17', what: 'evidence lets a timestamp renewal stand in for rehashing the document (TC1)',
    file: 'src/stamp/evidence.ts',
    anchor: '      const bindOk = weak === undefined || ms(bindUntil) < ms(weak);',
    replace: '      const bindOk = weak === undefined || ms(bindUntil) < ms(weak) || chain.length > 1;',
    owner: UNIT('a timestamp-only renewal before the break'),
  },
  {
    id: 'M18', what: 'malformed evidence records are not screened before coverage is computed (TC2)',
    file: 'src/stamp/evidence.ts',
    anchor: '  const malformed = chainStructure(chain, now);',
    replace: "  const malformed = chain.length === 0 ? chainStructure(chain, now) : undefined;",
    owner: UNIT('malformed records are refused with a reason'),
  },
  {
    id: 'M19', what: 'the log check accepts an entry dated after the publication that covers it (TC4)',
    file: 'src/stamp/linking.ts',
    anchor: '    const beforePub = Date.parse(e.time) <= Date.parse(anchor.time);',
    replace: '    const beforePub = Date.parse(e.time) <= Date.parse(anchor.time) || k >= 0;',
    owner: UNIT('the log check refuses an index outside the log'),
  },
  {
    id: 'M20', what: 'the log check stops silently at the end of a truncated log (TC4)',
    file: 'src/stamp/linking.ts',
    anchor: '  if (anchor.afterIndex >= log.length) return',
    replace: '  if (anchor.afterIndex >= log.length + 100) return',
    owner: UNIT('the log check refuses an index outside the log'),
  },
  {
    id: 'M12', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
