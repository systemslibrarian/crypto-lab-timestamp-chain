import { createHash, createPublicKey, verify } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { canonical } from './canonical';
import { digest, findCollision, findSecondPreimage, sha256, sha256Bytes, toHex } from './hash';
import { climb, leafHash, nodeHash, path, root } from './merkle';
import { buildLog, verifyEntry } from './linking';
import { Tsa } from './tsa';
import { hour } from './time';
import { backdating, CONTRACT, everyOutcome, forgeDeed, linkedLog, renewal, tokenChecks, DEED, prediction, RENEWAL, TEAMS } from './scenarios';
import { renewHashTree, stampInitial, verifyEvidence } from './evidence';

const nodeSha = (s: string | Buffer): string => createHash('sha256').update(s).digest('hex');

describe('Hashes', () => {
  it('the synchronous SHA-256 matches node:crypto on the FIPS 180-4 vectors and on lengths across block boundaries', () => {
    expect(sha256('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(sha256('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
    for (let n = 0; n < 200; n++) {
      const s = 'é'.repeat(n % 7) + 'x'.repeat(n);
      expect(sha256(s), String(n)).toBe(nodeSha(s));
    }
    expect(toHex(sha256Bytes(new Uint8Array(1000).fill(97)))).toBe(nodeSha(Buffer.alloc(1000, 97)));
  });

  it('toy hashes are SHA-256 cut to 16 or 24 bits; collisions and second preimages are found and are real', () => {
    expect(digest('toy16', 'abc')).toBe('ba78');
    expect(digest('toy24', 'abc')).toBe('ba7816');
    const c = findCollision('toy24', (i) => `honest ${i}`, (i) => `evil ${i}`)!;
    expect(c.first).not.toBe(c.second);
    expect(digest('toy24', c.first)).toBe(digest('toy24', c.second));
    expect(nodeSha(c.first).slice(0, 6)).toBe(nodeSha(c.second).slice(0, 6));
    const p = findSecondPreimage('toy16', digest('toy16', DEED), (i) => `x ${i}`)!;
    expect(nodeSha(p.document).slice(0, 4)).toBe(nodeSha(DEED).slice(0, 4));
    // The forged deed is found deterministically, and differs from the deed.
    const f = forgeDeed();
    expect(f.document).not.toBe(DEED);
    expect(digest('toy16', f.document)).toBe(digest('toy16', DEED));
    expect(digest('sha256', f.document)).not.toBe(digest('sha256', DEED));
  });
});

describe('Merkle trees (RFC 6962)', () => {
  it('roots match a hand computation with node:crypto, and every audit path climbs to the root', () => {
    const lh = (s: string) => nodeSha(Buffer.concat([Buffer.from([0]), Buffer.from(s)]));
    const nh = (a: string, b: string) => nodeSha(Buffer.concat([Buffer.from([1]), Buffer.from(a, 'hex'), Buffer.from(b, 'hex')]));
    const L = ['a', 'b', 'c'].map(lh);
    expect(L.map((x, i) => x === leafHash(['a', 'b', 'c'][i]))).toEqual([true, true, true]);
    expect(root(L)).toBe(nh(nh(L[0], L[1]), L[2]));
    expect(nodeHash(L[0], L[1])).toBe(nh(L[0], L[1]));
    for (let n = 1; n <= 13; n++) {
      const leaves = Array.from({ length: n }, (_, i) => lh(`leaf ${i}`));
      const r = root(leaves);
      for (let m = 0; m < n; m++) expect(climb(leaves[m], path(leaves, m))).toBe(r);
      if (n > 1) expect(climb(lh('not a leaf'), path(leaves, 0))).not.toBe(r);
    }
  });
});

describe('Linked log (Haber–Stornetta)', () => {
  it('the honest log verifies against its publication; each tamper is caught, and where', () => {
    const honest = linkedLog('none');
    expect(honest.check.ok).toBe(true);
    const edit = linkedLog('edit');
    expect(edit.check.ok).toBe(false);
    expect(edit.check.rows.find((r) => !r.ok)?.text).toBe('entry 2: link does not recompute from the entry before it');
    // A full rewrite makes every link recompute — and still misses the published value.
    const insert = linkedLog('insert');
    expect(insert.check.ok).toBe(false);
    expect(insert.check.rows.slice(0, -1).every((r) => r.ok)).toBe(true);
    expect(insert.check.rows.at(-1)!.text).toContain('differs from the one published at 12:30');
    // Appended after the last publication and published itself: the dates are out of order.
    const append = linkedLog('append');
    expect(append.check.ok).toBe(false);
    expect(append.check.rows.find((r) => !r.ok)?.text).toBe('entry 8 is dated 10:30, before entry 7 at 16:00');
    // A link is SHA-256 of the canonical entry and the previous link.
    const log = buildLog([{ time: hour(9), docHash: sha256('x') }]);
    expect(log[0].link).toBe(nodeSha(canonical({ index: 0, time: hour(9), docHash: sha256('x'), prev: '0'.repeat(64) })));
    expect(verifyEntry(log, [], 0).ok).toBe(false);
  });

  it('the log check refuses an index outside the log, a publication beyond its end, and an entry dated after the publication covering it', () => {
    const { log, pubs } = linkedLog('none');
    for (const i of [-1, 8, 2.5]) expect(verifyEntry(log, pubs, i).rows).toEqual([{ index: i, ok: false, text: `entry ${i} is not in the log` }]);
    // A truncated log: the 16:30 publication covers entry 7, which a five-entry copy does not have.
    expect(verifyEntry(log.slice(0, 5), pubs, 4).rows).toEqual([{ index: 7, ok: false, text: 'the publication at 16:30 covers entry 7, which the log does not have' }]);
    // An entry claiming a time after the publication that covers it (links rebuilt honestly around it).
    const late = buildLog(log.map((e, k) => ({ time: k === 3 ? hour(13) : e.time, docHash: e.docHash })));
    const pub = [{ afterIndex: 3, link: late[3].link, time: hour(12.5) }];
    const v = verifyEntry(late, pub, 2);
    expect(v.ok).toBe(false);
    expect(v.rows.filter((r) => !r.ok).map((r) => r.text)).toEqual(['entry 3 is dated 13:00, after the publication at 12:30 that covers it']);
    // An entry whose stored index is not its position.
    const shifted = log.map((e) => (e.index === 2 ? { ...e, index: 5 } : e));
    expect(verifyEntry(shifted, pubs, 2).rows[0].text).toBe('entry 2 carries index 5');
  });
});

describe('Time-stamp tokens', () => {
  it('a token is a real ECDSA P-256 signature over the canonical TSTInfo, verified here with node:crypto', async () => {
    const tsa = await Tsa.create('t');
    const tok = await tsa.issue('sha256', sha256(CONTRACT), hour(10), 'ab'.repeat(16));
    const raw = Buffer.from(tsa.publicKey.keyval.public, 'hex');
    const key = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: raw.subarray(1, 33).toString('base64url'), y: raw.subarray(33).toString('base64url') }, format: 'jwk' });
    expect(verify('sha256', Buffer.from(canonical(tok.tstInfo as never)), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(tok.signature, 'hex'))).toBe(true);
    expect(tok.tstInfo).toMatchObject({ version: 1, serialNumber: 1, genTime: '2027-03-01T10:00:00Z', round: 10, nonce: 'ab'.repeat(16) });
  });

  it('each check refuses its own case: altered document, replay, edited time, untrusted TSA', async () => {
    const run = await tokenChecks();
    const by = Object.fromEntries(run.rows.map((r) => [r.case, r.verdict]));
    expect(by.genuine.accepted).toBe(true);
    const failed = (c: string) => by[c].rows.filter((r) => !r.ok).map((r) => r.key);
    expect(failed('altered-document')).toEqual(['imprint']);
    expect(failed('replayed')).toEqual(['nonce']);
    expect(failed('edited-time')).toEqual(['signature']);
    expect(failed('other-tsa')).toEqual(['signature']);
  });
});

describe('Catching backdating', () => {
  it('a signature alone accepts every backdated token; published round roots refuse all three', async () => {
    const run = await backdating();
    const by = Object.fromEntries(run.rows.map((r) => [r.case, r]));
    for (const c of ['honest', 'claim-old-round', 'fabricated-root', 'current-round']) expect(by[c].signatureOnly.accepted, c).toBe(true);
    expect(by.honest.withRoots.accepted).toBe(true);
    expect(by['claim-old-round'].withRoots.reason).toBe('path does not lead to the root published for round 10');
    expect(by['fabricated-root'].withRoots.reason).toBe('path does not lead to the root published for round 10');
    expect(by['current-round'].withRoots.reason).toBe('genTime 10:30 lies in round 10, but the token says round 14');
    expect(by['fabricated-root'].token.path.length).toBeGreaterThan(0);
  });
});

describe('Evidence renewal (RFC 4998)', () => {
  it('renewed on time, the deed verifies in 2036 and the Toy-16 forgery does not; a naive check accepts the forgery', async () => {
    const run = await renewal('on-time');
    expect(run.chain.map((a) => a.kind)).toEqual(['initial', 'hash-tree-renewal', 'timestamp-renewal']);
    expect(run.naive.forged.accepted).toBe(true);
    expect(run.evidence.genuine.accepted).toBe(true);
    expect(run.evidence.forged.accepted).toBe(false);
    expect(run.evidence.forged.reason).toBe('archive timestamp 2 (hash-tree-renewal) does not cover this document');
  });

  it('renewed late or never, the evidence is lost for the genuine deed too', async () => {
    const late = await renewal('late');
    expect(late.evidence.genuine.accepted).toBe(false);
    expect(late.evidence.genuine.reason).toBe('toy16 was already weak at 2032-06-01 (weak from 2032-01-01)');
    const never = await renewal('never');
    expect(never.evidence.genuine.accepted).toBe(false);
    expect(never.evidence.genuine.reason).toBe('toy16 was already weak at 2036-01-01 (weak from 2032-01-01)');
    expect(never.naive.forged.accepted).toBe(true);
  });

  it('a timestamp-only renewal before the break keeps the token alive but not the document binding: both deeds refused', async () => {
    const run = await renewal('timestamp-only');
    expect(run.chain.map((a) => a.kind)).toEqual(['initial', 'timestamp-renewal']);
    const binding = 'the document is bound only by toy16 at 2036-01-01, after it was declared weak (2032-01-01); a timestamp renewal does not rehash the document';
    expect(run.evidence.genuine).toMatchObject({ accepted: false, reason: binding });
    expect(run.evidence.forged).toMatchObject({ accepted: false, reason: binding });
    // Every other check passes: the token chain itself is sound.
    expect(run.evidence.genuine.rows.filter((r) => !r.ok).map((r) => r.key)).toEqual(['ats1-binding']);
    // Checked before the break, the same record still holds.
    const policy = { weakFrom: { toy16: RENEWAL.toyWeak }, keyValidUntil: run.keyValidUntil, keys: run.keys };
    expect((await verifyEvidence(DEED, run.chain, policy, '2031-12-31T00:00:00Z')).accepted).toBe(true);
  });

  it('malformed records are refused with a reason before any coverage is computed, never with an exception', async () => {
    const run = await renewal('on-time');
    const policy = { weakFrom: { toy16: RENEWAL.toyWeak }, keyValidUntil: run.keyValidUntil, keys: run.keys };
    const [initial, tree, stamp] = run.chain;
    const retimed = (a: typeof tree, genTime: string) => ({ ...a, token: { ...a.token, tstInfo: { ...a.token.tstInfo, genTime } } });
    const cases: [string, Parameters<typeof verifyEvidence>[1], string, string][] = [
      ['empty', [], RENEWAL.verifyAt, 'the evidence record is empty'],
      ['renewal first (no predecessor)', [stamp], RENEWAL.verifyAt, 'the first archive timestamp must be the initial one'],
      ['two initial timestamps', [initial, initial, tree], RENEWAL.verifyAt, 'archive timestamp 2 is a second initial timestamp'],
      ['out of order', [initial, stamp, tree], RENEWAL.verifyAt, 'archive timestamp 3 is not later than the one before it'],
      ['dated after verification', [initial, tree, stamp], '2033-01-01T00:00:00Z', 'archive timestamp 3 is dated after the verification time'],
      ['invalid date', [initial, retimed(tree, 'not a date'), stamp], RENEWAL.verifyAt, 'archive timestamp 2 has no valid genTime'],
      ['invalid verification time', [initial, tree, stamp], 'soon', 'the verification time "soon" is not a date'],
      ['unknown kind', [initial, { ...tree, kind: 'renewal' as never }], RENEWAL.verifyAt, 'archive timestamp 2 has an unknown kind'],
    ];
    for (const [name, chain, now, reason] of cases) {
      const v = await verifyEvidence(DEED, chain, policy, now);
      expect(v, name).toMatchObject({ accepted: false, reason });
      expect(v.rows, name).toEqual([{ key: 'structure', ok: false, enforced: true, text: reason }]);
    }
  });

  it('a record whose last timestamp outlives its TSA key is refused for the key, though every hash is sound', async () => {
    const tsa1 = await Tsa.create('tsa-1.example');
    let chain = await stampInitial(tsa1, DEED, 'toy16', RENEWAL.stamped);
    chain = await renewHashTree(tsa1, DEED, chain, RENEWAL.onTime);
    const policy = { weakFrom: { toy16: RENEWAL.toyWeak }, keyValidUntil: new Map([[tsa1.key.keyid, RENEWAL.tsa1Until]]), keys: new Map([[tsa1.key.keyid, tsa1.publicKey]]) };
    const before = await verifyEvidence(DEED, chain, policy, '2033-12-31T00:00:00Z');
    expect(before.accepted).toBe(true);
    const after = await verifyEvidence(DEED, chain, policy, RENEWAL.verifyAt);
    expect(after.accepted).toBe(false);
    expect(after.reason).toBe('tsa-1.example’s key had expired at 2036-01-01 (valid until 2034-01-01)');
  });
});

describe('Every outcome stamped', () => {
  it('the token for the winning prediction passes every check, before the event and inside a published root', async () => {
    const run = await everyOutcome(5);
    expect(run.requested).toBe(TEAMS.length);
    expect(run.verdict.accepted).toBe(true);
    expect(run.verdict.rows.map((r) => r.key)).toEqual(['signature', 'imprint', 'round', 'inclusion', 'before']);
    expect(run.shown.tstInfo.messageImprint.hashedMessage).toBe(sha256(prediction('Feyenoord')));
    // Any other outcome would have passed just as well.
    for (let i = 0; i < TEAMS.length; i++) expect((await everyOutcome(i)).verdict.accepted).toBe(true);
  });
});
