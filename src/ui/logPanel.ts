import { TAMPER_LABELS, linkedLog, type Tamper } from '../stamp/scenarios';
import { clock } from '../stamp/time';
import { control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const CAUGHT: Readonly<Record<Tamper, string>> = {
  none: '',
  edit: 'CAUGHT — the edited entry no longer hashes into the link after it.',
  insert: 'CAUGHT — every link recomputes, because the forger rewrote them all; but the copy printed at 12:30 cannot be rewritten.',
  append: 'CAUGHT — the new entry is honestly linked and published, but its date runs backwards: a log proves only that it came after 16:00.',
};
const short = (x: string): string => `${x.slice(0, 10)}…`;

export function renderLogPanel(root: HTMLElement): void {
  const tamper = select('lg-tamper', Object.entries(TAMPER_LABELS) as [Tamper, string][], 'none');
  const out = h('div', { id: 'lg-out', 'aria-live': 'polite' });
  function render(): void {
    const t = tamper.value as Tamper;
    const run = linkedLog(t);
    const published = new Map(run.pubs.map((p) => [p.afterIndex, p]));
    const rows = run.log.map((e) => {
      const pub = published.get(e.index);
      const doc = run.docs[e.index];
      return h(
        'tr',
        { 'data-entry': String(e.index), class: e.index === run.target ? 'row-mine' : undefined },
        h('th', { scope: 'row', class: 'num' }, String(e.index)),
        h('td', { class: 'num' }, clock(e.time)),
        h('td', {}, doc),
        h('td', {}, h('code', {}, short(e.prev))),
        h('td', {}, h('code', {}, short(e.link))),
        h('td', { 'data-published': pub ? pub.time : '' }, pub ? h('span', { class: 'pill pill-ok' }, `published ${clock(pub.time)}`) : ''),
      );
    });
    const chain = h(
      'ol',
      { class: 'link-chain', 'aria-label': 'The log as a chain: each link hashes the one before it' },
      ...run.log.map((e) => h('li', { class: published.has(e.index) ? 'link-node link-published' : 'link-node', 'data-entry': String(e.index), 'data-target': String(e.index === run.target) }, h('span', { class: 'link-index' }, `#${e.index}`), h('span', { class: 'link-time' }, clock(e.time)), published.has(e.index) ? h('span', { class: 'link-pub' }, '📰 published') : '')),
    );
    const caught = !run.check.ok;
    out.replaceChildren(
      chain,
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'The linked log, entry by entry', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'lg-table' },
          h('caption', { class: 'sr-caption' }, 'Each entry: its time, document, the link it hashes in and its own link'),
          h('thead', {}, h('tr', {}, ...['#', 'Time', 'Document', 'Previous link', 'This link', 'Published'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...rows),
        ),
      ),
      rawData('lg-raw', 'The log and its publications as data', { entries: run.log.map((e) => ({ ...e, document: run.docs[e.index] })), publications: run.pubs }),
      h('h3', {}, `Checking entry ${run.target}${run.check.anchor ? ` against the publication at ${clock(run.check.anchor.time)}` : ''}`),
      h('ul', { class: 'check-list', id: 'lg-checks', role: 'list', 'aria-label': 'The verifier’s checks' }, ...run.check.rows.map((r) => h('li', { class: `check ${r.ok ? 'check-pass' : 'check-fail'}`, 'data-ok': String(r.ok) }, h('span', { class: 'check-icon', 'aria-hidden': 'true' }, r.ok ? '✓' : '✕'), h('span', {}, r.text)))),
      caught
        ? verdict('pass', CAUGHT[t])
        : verdict('pass', 'THE ENTRY CHECKS OUT — its links recompute up to a value printed in public at the time.'),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', caught ? 'caught' : 'holds');
  }
  tamper.addEventListener('change', render);
  root.replaceChildren(
    panelIntro(
      'A linked log',
      'Haber and Stornetta (1991) asked how to date a document without trusting whoever keeps the clock. Their answer: put each request in a log, and make every entry hash in the entry before it. Then a date cannot be changed without changing every later entry — and every so often the newest link is printed somewhere nobody can recall, such as a newspaper.',
      'Here eight documents are logged at hourly intervals from 09:00, and the newest link is published at 12:30 and 16:30. Each link is SHA-256 over the entry’s index, time, document hash and the previous link. Pick what a forger does and watch which check catches it.',
    ),
    h('div', { class: 'controls' }, control('lg-tamper', 'The forger', selectWrap(tamper), 'The forger controls the log’s storage, but not the copies already printed.')),
    out,
    threatModel({
      attacker: 'Whoever keeps the log, after the fact.',
      access: 'Every entry: they can edit, insert, reorder and recompute links.',
      trusted: 'The values already published, held by many people; SHA-256.',
      success: 'A verifier accepts a document or a date that was not in the log when the link covering it was published.',
      notShown: 'Entries after the last publication: until the next one, they can still be rewritten. That gap is why the publication interval matters.',
    }),
  );
  render();
}
