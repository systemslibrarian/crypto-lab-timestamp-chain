import { DEED, RENEWAL, renewal, type RenewalPlan, type RenewalRun } from '../stamp/scenarios';
import { digest } from '../stamp/hash';
import { checkList } from './checks';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, toneChip, verdict } from './dom';

const SVG = 'http://www.w3.org/2000/svg';
function s<K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string | number>, text?: string): SVGElementTagNameMap[K] {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
  if (text) n.textContent = text;
  return n;
}

const PLAN_LABELS: [RenewalPlan, string][] = [
  ['on-time', 'Renew in mid-2030, before Toy-16 is declared weak'],
  ['late', 'Renew in mid-2032, after Toy-16 is declared weak'],
  ['never', 'Never renew'],
];
const year = (iso: string): number => {
  const d = new Date(iso);
  return d.getUTCFullYear() + (d.getUTCMonth() + d.getUTCDate() / 31) / 12;
};

/** A timeline of the record: when each archive timestamp was made, and when its hash and key stopped being sound. */
function timeline(run: RenewalRun): SVGSVGElement {
  const W = 640, H = 190, x0 = 40, x1 = 620, from = 2027, to = 2037;
  const x = (iso: string): number => x0 + ((year(iso) - from) / (to - from)) * (x1 - x0);
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart timeline', role: 'img', 'aria-labelledby': 'rn-chart-title rn-chart-desc', id: 'rn-chart' });
  svg.append(s('title', { id: 'rn-chart-title' }, 'The deed’s evidence record over time'));
  const desc = run.chain.map((a, i) => `archive timestamp ${i + 1} (${a.kind}, ${a.token.tstInfo.messageImprint.hashAlgorithm}) on ${a.token.tstInfo.genTime.slice(0, 10)}`).join('; ');
  svg.append(s('desc', { id: 'rn-chart-desc' }, `${desc}. Toy-16 is declared weak on ${RENEWAL.toyWeak.slice(0, 10)}; TSA-1’s key expires ${RENEWAL.tsa1Until.slice(0, 10)}; the deed is checked on ${RENEWAL.verifyAt.slice(0, 10)}.`));
  for (let y = from; y <= to; y++) {
    const px = x0 + ((y - from) / (to - from)) * (x1 - x0);
    svg.append(s('line', { x1: px, x2: px, y1: 20, y2: H - 30, class: 'grid' }));
    svg.append(s('text', { x: px, y: H - 12, 'text-anchor': 'middle', class: 'tick' }, String(y)));
  }
  const band = (fromIso: string, label: string, y: number, cls: string): void => {
    svg.append(s('rect', { x: x(fromIso), y, width: x1 - x(fromIso), height: 14, class: cls }));
    svg.append(s('text', { x: x(fromIso) + 4, y: y + 11, class: 'chart-label band-label' }, label));
  };
  band(RENEWAL.toyWeak, 'Toy-16 weak', 22, 'band-weak');
  band(RENEWAL.tsa1Until, 'TSA-1 key expired', 40, 'band-weak');
  run.chain.forEach((a, i) => {
    const px = x(a.token.tstInfo.genTime);
    const y = 78 + i * 28;
    const end = i + 1 < run.chain.length ? x(run.chain[i + 1].token.tstInfo.genTime) : x(RENEWAL.verifyAt);
    svg.append(s('line', { x1: px, x2: end, y1: y, y2: y, class: 'curve' }));
    svg.append(s('circle', { cx: px, cy: y, r: 5, class: 'marker-dot' }));
    const label = `ATS ${i + 1} · ${a.token.tstInfo.messageImprint.hashAlgorithm} · ${a.token.tstInfo.tsa.replace('.example', '').toUpperCase()}`;
    const right = px > W / 2;
    svg.append(s('text', { x: right ? px - 8 : px + 8, y: right ? y + 4 : y - 8, 'text-anchor': right ? 'end' : 'start', class: 'chart-label' }, label));
  });
  const v = x(RENEWAL.verifyAt);
  svg.append(s('line', { x1: v, x2: v, y1: 60, y2: H - 30, class: 'threshold-line' }));
  svg.append(s('text', { x: v + 4, y: H - 36, class: 'chart-label' }, 'check'));
  return svg;
}

export function renderRenewalPanel(root: HTMLElement): void {
  const plan = select('rn-plan', PLAN_LABELS, 'on-time');
  const out = h('div', { id: 'rn-out', 'aria-live': 'polite' });
  let generation = 0;
  async function render(): Promise<void> {
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    const run = await renewal(plan.value as RenewalPlan);
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    const row = (label: string, key: string, accepted: boolean, reason?: string): HTMLElement =>
      h('tr', { 'data-row': key, 'data-accepted': String(accepted) }, h('th', { scope: 'row' }, label), h('td', {}, accepted ? toneChip(key.endsWith('forged') ? 'alarm' : 'optimal', accepted && key.endsWith('forged') ? 'accepted — fooled' : 'accepted', 'accepted') : toneChip('ok', 'refused', 'refused')), h('td', { class: 'row-note' }, accepted ? 'every check passes' : reason ?? ''));
    const fooled = run.evidence.forged.accepted;
    out.replaceChildren(
      h('figure', { class: 'lifetime-figure' }, timeline(run)),
      h(
        'div',
        { class: 'forgery-card', id: 'rn-forgery' },
        h('h3', {}, 'The forgery, searched for in this page'),
        h('p', {}, `By 2036 Toy-16 is long broken. Mallory searched for a deed in her own favour with the same Toy-16 hash as Carol’s: ${run.tries.toLocaleString('en-US')} tries.`),
        h('dl', { class: 'msg-fields' },
          h('dt', {}, 'Genuine deed'), h('dd', { 'data-field': 'genuine' }, DEED, ' ', h('code', {}, `toy16 ${digest('toy16', DEED)}`)),
          h('dt', {}, 'Forged deed'), h('dd', { 'data-field': 'forged' }, run.forged, ' ', h('code', {}, `toy16 ${digest('toy16', run.forged)}`)),
          h('dt', {}, 'SHA-256 of each'), h('dd', {}, h('code', {}, `${digest('sha256', DEED).slice(0, 16)}… vs ${digest('sha256', run.forged).slice(0, 16)}…`)),
        ),
      ),
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Both deeds, judged on the 2027 token alone and on the whole record', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'rn-table' },
          h('caption', { class: 'sr-caption' }, 'Each deed, checked in 2036 on the original token alone and on the evidence record'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Checked in 2036'), h('th', { scope: 'col' }, 'Decision'), h('th', { scope: 'col' }, 'Why'))),
          h('tbody', {},
            row('Genuine deed, 2027 token alone', 'naive-genuine', run.naive.genuine.accepted, run.naive.genuine.reason),
            row('Forged deed, 2027 token alone', 'naive-forged', run.naive.forged.accepted, run.naive.forged.reason),
            row('Genuine deed, whole evidence record', 'evidence-genuine', run.evidence.genuine.accepted, run.evidence.genuine.reason),
            row('Forged deed, whole evidence record', 'evidence-forged', run.evidence.forged.accepted, run.evidence.forged.reason),
          ),
        ),
      ),
      rawData('rn-raw', 'The evidence record, keys and policy as data', { deed: DEED, forged: run.forged, chain: run.chain, policy: { weakFrom: { toy16: RENEWAL.toyWeak }, keyValidUntil: Object.fromEntries(run.keyValidUntil), keys: Object.fromEntries(run.keys) }, verifiedAt: RENEWAL.verifyAt }),
      h('details', { class: 'disclosure' }, h('summary', {}, 'Every check on the genuine deed’s record'), checkList('rn-checks', run.evidence.genuine.rows, 'The evidence record’s checks')),
      run.evidence.genuine.accepted
        ? verdict('pass', 'THE RECORD STILL PROVES THE GENUINE DEED — AND REFUSES THE FORGERY. Each archive timestamp was made while the one before it was still sound.')
        : verdict('fail', `THE RECORD NO LONGER PROVES EVEN THE GENUINE DEED — ${run.evidence.genuine.reason}. A chain of evidence is only as strong as its weakest link at the time the next one was added.`),
      fooled ? verdict('alarm', 'THE FORGERY PASSES THE RECORD.') : '',
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', run.evidence.genuine.accepted ? 'evidence-holds' : 'evidence-lost');
  }
  plan.addEventListener('change', () => void render());
  root.replaceChildren(
    panelIntro(
      'Renewing evidence',
      'A token is a signature over a hash. Signatures and hashes age: keys expire, and hash functions are broken. A deed must still be provable decades later, after both have gone. RFC 4998, Evidence Record Syntax, keeps it provable by renewing: before an algorithm weakens, have a new time-stamp made over the document and the old evidence with a stronger hash; before a key expires, time-stamp the last time-stamp.',
      'Carol’s deed was stamped in 2027 with Toy-16, a 16-bit hash, so its break is something this page can carry out. Toy-16 is declared weak from 2032 and TSA-1’s key expires in 2034. Pick when the record is renewed, then check both deeds in 2036.',
    ),
    h('div', { class: 'controls' }, control('rn-plan', 'Renewal', selectWrap(plan), 'A hash-tree renewal uses SHA-256 over the deed and the earlier evidence (TSA-1); a timestamp renewal in 2033 re-signs it before TSA-1’s key expires (TSA-2).')),
    out,
    note('caveat', 'The rule the verifier applies: each archive timestamp must have been sound — its hash not yet weak and its key not yet expired — until the moment the next one was made, and the last one must be sound now. Renewing late cannot rescue a record: once the hash was weak, an attacker could have made the forgery first.'),
    threatModel({
      attacker: 'Someone with decades to wait and, eventually, the means to break an old hash.',
      access: 'The genuine deed and its evidence record; any computing power that becomes available.',
      trusted: 'Each TSA until its key expires; each hash until it is declared weak; a policy that says when.',
      success: 'A verifier accepts a different deed with the genuine record.',
      notShown: 'Real algorithm-retirement dates, which are a policy decision. ERS also renews whole archives with one hash tree; this record holds one deed.',
    }),
  );
  void render();
}
