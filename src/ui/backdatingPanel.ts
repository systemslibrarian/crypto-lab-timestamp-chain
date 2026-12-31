import { BACKDATE_LABELS, PATENT, backdating, type BackdateRun } from '../stamp/scenarios';
import type { Verdict } from '../stamp/tsa';
import { h, note, panelIntro, rawData, threatModel, toneChip, verdict } from './dom';

const cell = (v: Verdict, key: string, backdated: boolean): HTMLElement =>
  h(
    'td',
    { 'data-verifier': key, 'data-accepted': String(v.accepted) },
    v.accepted ? (backdated ? toneChip('alarm', 'accepted — fooled', 'fooled') : toneChip('optimal', 'accepted', 'accepted')) : toneChip('ok', 'refused', 'refused'),
    v.accepted ? '' : h('span', { class: 'row-note' }, v.reason ?? ''),
  );

export function renderBackdatingPanel(root: HTMLElement): void {
  const out = h('div', { id: 'bd-out', 'aria-live': 'polite', 'aria-busy': 'true' });
  root.replaceChildren(
    panelIntro(
      'Catching backdating',
      'A token is signed by the TSA, so the TSA can sign any time it likes. At 14:10 its operator is bribed to date a patent claim 10:30 — before a rival’s filing at 11:00. On signatures alone, a verifier cannot tell.',
      'The fix is the linking idea of exhibit 01, applied to the TSA itself. Every hour the TSA closes a round: it builds a Merkle tree over that hour’s tokens and publishes the root, where the TSA can no longer change it. A token carries its round and the path from its leaf to that root. To backdate now, the operator must get the token into a root that was published hours ago.',
    ),
    out,
    threatModel({
      attacker: 'The TSA’s own operator.',
      access: 'The TSA’s signing key, its clock and its unpublished rounds.',
      trusted: 'The round roots already published (copied by many); SHA-256; the verifier’s own clock for the event the document must predate.',
      success: 'A verifier accepts a token dated earlier than the time it was actually issued.',
      notShown: 'Backdating inside a round that is still open. Publication bounds how far back a dishonest TSA can date a token; it does not make the TSA’s clock honest.',
    }),
  );
  void backdating().then((run: BackdateRun) => {
    out.removeAttribute('aria-busy');
    const fooledSig = run.rows.filter((r) => r.case !== 'honest' && r.signatureOnly.accepted).length;
    const fooledRoots = run.rows.filter((r) => r.case !== 'honest' && r.withRoots.accepted).length;
    out.replaceChildren(
      h('h3', {}, 'Round roots published so far'),
      h('ul', { class: 'chip-list', id: 'bd-roots', role: 'list' }, ...[...run.published.entries()].map(([round, rootHex]) => h('li', { 'data-round': String(round) }, h('span', { class: 'pill' }, `round ${round} (${String(round).padStart(2, '0')}:00–${String(round + 1).padStart(2, '0')}:00)`), ' ', h('code', {}, `${rootHex.slice(0, 16)}…`)))),
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Four tokens for the patent claim, judged two ways', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'bd-table' },
          h('caption', { class: 'sr-caption' }, 'Each token for the patent claim: what a signature-only verifier and a verifier with the published roots decide'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Token for the patent claim'), h('th', { scope: 'col' }, 'Signature only'), h('th', { scope: 'col' }, 'With the published roots'))),
          h('tbody', {}, ...run.rows.map((r) => h('tr', { 'data-case': r.case }, h('th', { scope: 'row' }, BACKDATE_LABELS[r.case]), cell(r.signatureOnly, 'signature', r.case !== 'honest'), cell(r.withRoots, 'roots', r.case !== 'honest')))),
        ),
      ),
      rawData('bd-raw', 'The tokens, published roots and TSA key as data', { document: PATENT, trustedKeys: Object.fromEntries(run.keys), published: Object.fromEntries(run.published), cases: run.rows.map((r) => ({ case: r.case, token: r.token })) }),
      verdict(fooledRoots === 0 ? 'pass' : 'alarm', `SIGNATURES ALONE ACCEPT ${fooledSig} OF 3 BACKDATED TOKENS; WITH THE PUBLISHED ROOTS, ${fooledRoots}.`),
      note('caveat', 'The honest token passes both ways. What the roots add is not a better signature but a commitment the TSA made in public before the fact — the same move Haber and Stornetta made with the newspaper.'),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', fooledRoots === 0 ? 'backdating-caught' : 'backdating-missed');
  });
}
