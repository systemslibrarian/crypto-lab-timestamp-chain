import { createHash, createPublicKey, verify } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON; this file re-hashes it with
 * node:crypto over a canonical JSON written here, verifies every ECDSA signature
 * with node:crypto, climbs every Merkle path with RFC 6962's prefixes, and checks
 * each decision against the rules of Haber–Stornetta, RFC 3161 and RFC 4998 as
 * written out in the tests.
 */
const canon = (v: unknown): string => {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`;
  return `{${Object.keys(v as object).sort().map((k) => `${JSON.stringify(k)}:${canon((v as Record<string, unknown>)[k])}`).join(',')}}`;
};
const sha = (s: string | Buffer): string => createHash('sha256').update(s).digest('hex');
const toy = (bits: number, s: string): string => sha(Buffer.from(s, 'utf8')).slice(0, bits / 4);
const leaf = (info: unknown): string => sha(Buffer.concat([Buffer.from([0]), Buffer.from(canon(info), 'utf8')]));
const node = (l: string, r: string): string => sha(Buffer.concat([Buffer.from([1]), Buffer.from(l, 'hex'), Buffer.from(r, 'hex')]));
const climb = (start: string, path: { side: 'L' | 'R'; hash: string }[]): string => path.reduce((h, s) => (s.side === 'R' ? node(h, s.hash) : node(s.hash, h)), start);
const roundOf = (iso: string): number => Math.floor((Date.parse(iso) - Date.parse('2027-03-01T00:00:00Z')) / 3_600_000);

type Info = { version: number; policy: string; messageImprint: { hashAlgorithm: string; hashedMessage: string }; serialNumber: number; genTime: string; nonce?: string; tsa: string; round: number };
type Token = { tstInfo: Info; keyid: string; signature: string; path: { side: 'L' | 'R'; hash: string }[] };
type Keys = Record<string, { keyval: { public: string } }>;
function sigOk(t: Token, keys: Keys): boolean {
  const k = keys[t.keyid];
  if (!k) return false;
  const raw = Buffer.from(k.keyval.public, 'hex');
  const key = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: raw.subarray(1, 33).toString('base64url'), y: raw.subarray(33, 65).toString('base64url') }, format: 'jwk' });
  // The key id is SHA-256 of the canonical public key.
  if (sha(canon(k)) !== t.keyid) return false;
  return verify('sha256', Buffer.from(canon(t.tstInfo)), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(t.signature, 'hex'));
}
async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

test.describe('displayed claims', () => {
  test('the linked log: every link recomputed with node:crypto; each forgery caught by the check the page names', async ({ page }) => {
    await boot(page, 'dark');
    type Entry = { index: number; time: string; docHash: string; prev: string; link: string; document: string };
    type Log = { entries: Entry[]; publications: { afterIndex: number; link: string; time: string }[] };
    const linkOf = (e: Entry, prev: string): string => sha(canon({ index: e.index, time: e.time, docHash: e.docHash, prev }));
    // Honest: every link recomputes from the genesis value, each document hash is SHA-256 of its text, and the published values are the links after entries 3 and 7.
    const honest = await raw<Log>(page, 'lg-raw');
    let prev = '0'.repeat(64);
    for (const e of honest.entries) {
      expect(e.docHash).toBe(sha(e.document));
      expect(e.prev).toBe(prev);
      expect(linkOf(e, prev)).toBe(e.link);
      prev = e.link;
    }
    expect(honest.publications.map((p) => [p.afterIndex, p.link, p.time])).toEqual([[3, honest.entries[3].link, '2027-03-01T12:30:00Z'], [7, honest.entries[7].link, '2027-03-01T16:30:00Z']]);
    await expect(page.locator('#lg-out .verdict[data-verdict="holds"]')).toBeVisible();
    const published = honest.publications[0].link;

    // Edit: entry 2's document changes and its stored link does not recompute.
    await page.locator('#lg-tamper').selectOption('edit');
    const edited = await raw<Log>(page, 'lg-raw');
    expect(linkOf(edited.entries[2], edited.entries[1].link)).not.toBe(edited.entries[2].link);
    await expect(page.locator('#lg-checks')).toContainText('entry 2: link does not recompute from the entry before it');
    await expect(page.locator('#lg-out .verdict[data-verdict="caught"]')).toBeVisible();

    // Insert and relink: every link recomputes, but the value after the old entry 3 (now 4) is not the one printed at 12:30.
    await page.locator('#lg-tamper').selectOption('insert');
    const inserted = await raw<Log>(page, 'lg-raw');
    prev = '0'.repeat(64);
    for (const e of inserted.entries) {
      expect(linkOf(e, prev)).toBe(e.link);
      prev = e.link;
    }
    expect(inserted.entries[2]).toMatchObject({ time: '2027-03-01T10:30:00Z', document: 'Backdated patent claim' });
    expect(inserted.publications[0]).toMatchObject({ afterIndex: 4, link: published });
    expect(inserted.entries[4].link).not.toBe(published);
    await expect(page.locator('#lg-checks')).toContainText('differs from the one published at 12:30');

    // Append: honestly linked and published at 17:00, but dated 10:30 after an entry at 16:00.
    await page.locator('#lg-tamper').selectOption('append');
    const appended = await raw<Log>(page, 'lg-raw');
    const last = appended.entries[8];
    expect(linkOf(last, appended.entries[7].link)).toBe(last.link);
    expect(appended.publications.at(-1)).toMatchObject({ afterIndex: 8, link: last.link });
    expect(Date.parse(last.time)).toBeLessThan(Date.parse(appended.entries[7].time));
    await expect(page.locator('#lg-checks')).toContainText('entry 8 is dated 10:30, before entry 7 at 16:00');
    await expect(page.locator('#lg-out .verdict[data-verdict="caught"]')).toBeVisible();
  });

  test('the token: signature, imprint and nonce re-verified with node:crypto for all five cases, and a live edit refused', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /A time-stamp token/);
    await expect(page.locator('#tk-result .verdict[data-verdict="accepted"]')).toBeVisible();
    type Data = { trustedKeys: Keys; nonce: string; cases: { case: string; document: string; token: Token }[] };
    const data = await raw<Data>(page, 'tk-raw');
    const contract = 'Alice sells Bob 40 crates of olives for 1,200 euros, delivery by 1 April 2027.';
    const decide = (c: Data['cases'][number]): string | null => {
      if (!sigOk(c.token, data.trustedKeys)) return 'signature';
      if (sha(c.document) !== c.token.tstInfo.messageImprint.hashedMessage) return 'imprint';
      if (c.token.tstInfo.nonce !== data.nonce) return 'nonce';
      return null;
    };
    const failed = Object.fromEntries(data.cases.map((c) => [c.case, decide(c)]));
    expect(failed).toEqual({ genuine: null, 'altered-document': 'imprint', replayed: 'nonce', 'edited-time': 'signature', 'other-tsa': 'signature' });
    const genuine = data.cases[0].token;
    expect(genuine.tstInfo).toMatchObject({ version: 1, genTime: '2027-03-01T10:00:00Z', tsa: 'tsa.example', messageImprint: { hashAlgorithm: 'sha256', hashedMessage: sha(contract) } });
    // The edited time really is the only change, and it is a day earlier.
    const edited = data.cases.find((c) => c.case === 'edited-time')!.token;
    expect({ ...edited.tstInfo, genTime: genuine.tstInfo.genTime }).toEqual(genuine.tstInfo);
    expect(edited.tstInfo.genTime).toBe('2027-02-28T10:00:00Z');
    for (const c of data.cases) await expect(page.locator(`#tk-table tr[data-case="${c.case}"]`)).toHaveAttribute('data-accepted', String(failed[c.case] === null));
    // The page shows the imprint it signed.
    await expect(page.locator('#tk-token [data-field="messageImprint"]')).toHaveText(`sha256: ${sha(contract)}`);
    // Live: one character changed.
    await page.locator('#tk-doc').fill(`${contract} `);
    await page.locator('#tk-verify').click();
    await expect(page.locator('#tk-result .verdict[data-verdict="refused"]')).toBeVisible();
    await expect(page.locator('#tk-checks [data-check="imprint"]')).toHaveAttribute('data-ok', 'false');
    await expect(page.locator('#tk-checks [data-check="imprint"]')).toContainText(sha(`${contract} `).slice(0, 16));
  });

  test('backdating: every backdated token is validly signed; none reaches the round root RFC 6962 hashing gives', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Catching backdating/);
    await expect(page.locator('#bd-out .verdict[data-verdict="backdating-caught"]')).toBeVisible();
    type Data = { document: string; trustedKeys: Keys; published: Record<string, string>; cases: { case: string; token: Token }[] };
    const data = await raw<Data>(page, 'bd-raw');
    expect(Object.keys(data.published)).toEqual(['9', '10', '11', '12', '13', '14']);
    const withRoots = (t: Token): string | null => {
      if (!sigOk(t, data.trustedKeys)) return 'signature';
      if (sha(data.document) !== t.tstInfo.messageImprint.hashedMessage) return 'imprint';
      if (roundOf(t.tstInfo.genTime) !== t.tstInfo.round) return 'round';
      if (climb(leaf(t.tstInfo), t.path) !== data.published[String(t.tstInfo.round)]) return 'inclusion';
      return null;
    };
    const out = Object.fromEntries(data.cases.map((c) => [c.case, { sig: sigOk(c.token, data.trustedKeys), roots: withRoots(c.token) }]));
    expect(out).toEqual({
      honest: { sig: true, roots: null },
      'claim-old-round': { sig: true, roots: 'inclusion' },
      'fabricated-root': { sig: true, roots: 'inclusion' },
      'current-round': { sig: true, roots: 'round' },
    });
    // All three backdated tokens claim 10:30, the honest token's time.
    for (const c of data.cases) expect(c.token.tstInfo.genTime).toBe('2027-03-01T10:30:00Z');
    // The fabricated path climbs to a real root — just not the one published for round 10.
    const fab = data.cases.find((c) => c.case === 'fabricated-root')!.token;
    expect(fab.path.length).toBeGreaterThan(0);
    expect(climb(leaf(fab.tstInfo), fab.path)).not.toBe(data.published['10']);
    for (const c of data.cases) {
      await expect(page.locator(`#bd-table tr[data-case="${c.case}"] td[data-verifier="signature"]`)).toHaveAttribute('data-accepted', 'true');
      await expect(page.locator(`#bd-table tr[data-case="${c.case}"] td[data-verifier="roots"]`)).toHaveAttribute('data-accepted', String(out[c.case].roots === null));
    }
    await expect(page.locator('#bd-out .verdict')).toContainText('SIGNATURES ALONE ACCEPT 3 OF 3 BACKDATED TOKENS; WITH THE PUBLISHED ROOTS, 0.');
    // What each part proves is stated, including the limit: backdating inside an open round is not caught.
    expect(await page.locator('#bd-proves tbody tr').evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.part))).toEqual(['gentime', 'root', 'imprint', 'limits']);
    await expect(page.locator('#bd-out')).toContainText('backdates a token inside the round that is still open, by up to an hour here, is not caught');
  });

  test('renewal: the Toy-16 second preimage is real, and the evidence rule decides each plan as RFC 4998 §5.3 does', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Renewing evidence/);
    type Data = { deed: string; forged: string; chain: { kind: string; token: Token }[]; policy: { weakFrom: { toy16: string }; keyValidUntil: Record<string, string>; keys: Keys }; verifiedAt: string };
    // The evidence rule, written out: a well-formed chain; each archive timestamp signed by a trusted key,
    // covering what it must, with its hash not yet weak and its key not yet expired until the next one was
    // made (or until now); and the hash binding the document sound until the next hash-tree renewal.
    const evidence = (d: Data, doc: string): string | null => {
      const atsHash = (t: Token): string => sha(canon(t));
      const kinds = d.chain.map((a) => a.kind);
      const times = d.chain.map((a) => Date.parse(a.token.tstInfo.genTime));
      if (kinds[0] !== 'initial' || kinds.lastIndexOf('initial') !== 0) return 'structure';
      if (times.some((t, i) => i > 0 && !(t > times[i - 1])) || times.at(-1)! > Date.parse(d.verifiedAt)) return 'structure';
      for (let i = 0; i < d.chain.length; i++) {
        const { kind, token } = d.chain[i];
        const alg = token.tstInfo.messageImprint.hashAlgorithm;
        const h = (s: string): string => (alg === 'sha256' ? sha(s) : toy(16, s));
        if (!sigOk(token, d.policy.keys)) return `${i + 1}-signature`;
        const prior = d.chain.slice(0, i).map((a) => atsHash(a.token)).join('');
        const expected = kind === 'initial' ? h(doc) : kind === 'hash-tree-renewal' ? h(h(doc) + sha(prior)) : atsHash(d.chain[i - 1].token);
        if (expected !== token.tstInfo.messageImprint.hashedMessage) return `${i + 1}-covers`;
        const until = i + 1 < d.chain.length ? d.chain[i + 1].token.tstInfo.genTime : d.verifiedAt;
        if (alg === 'toy16' && Date.parse(until) >= Date.parse(d.policy.weakFrom.toy16)) return `${i + 1}-algorithm`;
        if (kind !== 'timestamp-renewal') {
          const next = d.chain.slice(i + 1).find((a) => a.kind === 'hash-tree-renewal');
          const bindUntil = next ? next.token.tstInfo.genTime : d.verifiedAt;
          if (alg === 'toy16' && Date.parse(bindUntil) >= Date.parse(d.policy.weakFrom.toy16)) return `${i + 1}-binding`;
        }
        if (!(Date.parse(until) < Date.parse(d.policy.keyValidUntil[token.keyid]))) return `${i + 1}-key`;
      }
      return null;
    };
    const expectations: [string, string | null, string | null, string][] = [
      ['on-time', null, '2-covers', 'evidence-holds'],
      ['timestamp-only', '1-binding', '1-binding', 'evidence-lost'],
      ['late', '1-algorithm', '1-algorithm', 'evidence-lost'],
      ['never', '1-algorithm', '1-algorithm', 'evidence-lost'],
    ];
    for (const [plan, genuine, forged, v] of expectations) {
      await page.locator('#rn-plan').selectOption(plan);
      await expect(page.locator(`#rn-out .verdict[data-verdict="${v}"]`)).toBeVisible({ timeout: 30_000 });
      const d = await raw<Data>(page, 'rn-raw');
      // A real second preimage: same Toy-16 digest, different document and different SHA-256.
      expect(d.forged).not.toBe(d.deed);
      expect(toy(16, d.forged)).toBe(toy(16, d.deed));
      expect(sha(d.forged)).not.toBe(sha(d.deed));
      expect(d.forged.startsWith('Deed: plot 17 passes from Carol to Mallory')).toBe(true);
      expect(d.chain.map((a) => a.kind)).toEqual(plan === 'never' ? ['initial'] : plan === 'timestamp-only' ? ['initial', 'timestamp-renewal'] : ['initial', 'hash-tree-renewal', 'timestamp-renewal']);
      expect([evidence(d, d.deed), evidence(d, d.forged)], plan).toEqual([genuine, forged]);
      await expect(page.locator('#rn-table tr[data-row="evidence-genuine"]')).toHaveAttribute('data-accepted', String(genuine === null));
      await expect(page.locator('#rn-table tr[data-row="evidence-forged"]')).toHaveAttribute('data-accepted', 'false');
      // The 2027 token alone, checked for signature and hash only, accepts the forgery whatever the plan.
      await expect(page.locator('#rn-table tr[data-row="naive-forged"]')).toHaveAttribute('data-accepted', 'true');
      await expect(page.locator('#rn-forgery [data-field="forged"]')).toContainText(d.forged);
      // The legend names every event of the chain.
      expect(await page.locator('#rn-legend li[data-kind]').evaluateAll((n) => n.map((e) => (e as HTMLElement).dataset.kind))).toEqual(d.chain.map((a) => a.kind));
    }
    // The timestamp-only record fails on the binding alone: every token check passes.
    await page.locator('#rn-plan').selectOption('timestamp-only');
    await expect(page.locator('#rn-out .verdict[data-verdict="evidence-lost"]')).toContainText('the hash that binds the deed must be renewed too');
    expect(await page.locator('#rn-checks [data-check]').evaluateAll((n) => n.filter((e) => (e as HTMLElement).dataset.ok === 'false').map((e) => (e as HTMLElement).dataset.check))).toEqual(['ats1-binding']);
  });

  test('the negative claim: every check passes on a prediction stamped ten hours before kick-off, one of eight', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Every outcome stamped/);
    const out = page.locator('#oc-out');
    for (const [team, index] of [['Feyenoord', '5'], ['Ajax', '0']] as const) {
      await page.locator('#oc-winner').selectOption(index);
      await page.locator('#oc-run').click();
      // 1. Reached.
      await expect(out.locator('.verdict[data-verdict="all-checks-passed-not-a-forecast"]')).toBeVisible();
      await expect(out.locator('[data-field="document"]')).toHaveText(`Prediction, sealed 1 March 2027: ${team} will win the final on 1 March.`);
      // 2. Every check the verifier makes is enforced and green.
      expect(await out.locator('#oc-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`))).toEqual(
        ['signature', 'imprint', 'round', 'inclusion', 'before'].map((k) => `${k}:true`),
      );
      await expect(out.locator('#oc-checks [data-enforced="false"]')).toHaveCount(0);
      // Independently: the signature, the hash, the round, the path to the published root and the time before kick-off.
      type Data = { document: string; token: Token; published: Record<string, string>; trustedKeys: Keys; kickOff: string };
      const d = await raw<Data>(page, 'oc-raw');
      expect(sigOk(d.token, d.trustedKeys)).toBe(true);
      expect(d.token.tstInfo.messageImprint.hashedMessage).toBe(sha(d.document));
      expect(roundOf(d.token.tstInfo.genTime)).toBe(d.token.tstInfo.round);
      expect(climb(leaf(d.token.tstInfo), d.token.path)).toBe(d.published[String(d.token.tstInfo.round)]);
      expect(Date.parse(d.token.tstInfo.genTime)).toBeLessThan(Date.parse(d.kickOff));
      expect(d.kickOff).toBe('2027-03-01T20:00:00Z');
      // 3. The limitation is stated, visibly.
      const claim = out.locator('.negative-claim[data-claim="negative"]');
      await expect(claim).toBeVisible();
      await expect(claim).toContainText('A time-stamp proves that a document existed by a certain time. It does not prove that the document was the only one');
      await expect(claim).toContainText('every check passes');
      // And the reason: all eight outcomes had been stamped.
      await expect(out.locator('#oc-all li')).toHaveCount(8);
      await expect(out.locator('#oc-all li[data-shown="true"]')).toHaveAttribute('data-team', team);
    }
  });
});
