import { EVENT, TEAMS, everyOutcome, prediction } from '../stamp/scenarios';
import { clock } from '../stamp/time';
import { checkList } from './checks';
import { control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

export const NEGATIVE_CLAIM =
  'A time-stamp proves that a document existed by a certain time. It does not prove that the document was the only one: a forecaster who stamps every possible outcome can later show just the one that came true, and every check passes.';

export function renderOutcomesPanel(root: HTMLElement): void {
  const winner = select('oc-winner', TEAMS.map((t, i) => [String(i), t]), '5');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'oc-run' }, 'Play the final and check the forecast');
  const out = h('div', { id: 'oc-out', 'aria-live': 'polite' });
  let generation = 0;
  async function render(): Promise<void> {
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    const r = await everyOutcome(Number(winner.value));
    if (mine !== generation) return;
    out.removeAttribute('aria-busy');
    const info = r.shown.tstInfo;
    const passed = r.verdict.accepted;
    out.replaceChildren(
      h('h3', {}, 'What Mallory shows after the final'),
      h('dl', { class: 'msg-fields', id: 'oc-shown' },
        h('dt', {}, 'Document'), h('dd', { 'data-field': 'document' }, prediction(r.winner)),
        h('dt', {}, 'Token genTime'), h('dd', { 'data-field': 'genTime' }, `${info.genTime} (round ${info.round})`),
        h('dt', {}, 'Kick-off'), h('dd', { 'data-field': 'event' }, EVENT),
      ),
      checkList('oc-checks', r.verdict.rows),
      rawData('oc-raw', 'The token shown, the published roots and the TSA key as data', { document: prediction(r.winner), token: r.shown, published: Object.fromEntries(r.published), trustedKeys: Object.fromEntries(r.keys), kickOff: EVENT }),
      passed
        ? verdict('alarm', `EVERY CHECK PASSES — the forecast “${r.winner} will win” was stamped at ${clock(info.genTime)}, ten hours before kick-off. It is not a forecast.`)
        : verdict('fail', `REFUSED — ${r.verdict.reason}.`),
      passed ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What a time-stamp does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',
      h(
        'details',
        { class: 'disclosure', id: 'oc-hidden' },
        h('summary', {}, `What the verifier never sees: the ${r.requested} predictions Mallory had stamped`),
        h('ol', { class: 'plain-list', id: 'oc-all' }, ...TEAMS.map((t) => h('li', { 'data-team': t, 'data-shown': String(t === r.winner) }, prediction(t), t === r.winner ? ' — the one shown' : ' — kept back'))),
      ),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', passed ? 'all-checks-passed-not-a-forecast' : 'refused');
  }
  run.addEventListener('click', () => void render());
  root.replaceChildren(
    panelIntro(
      'Every outcome stamped',
      'On the morning of 1 March 2027, Mallory says she can call the evening’s final. She sends eight predictions — one for each team in the competition — to the TSA of exhibit 03 at 10:00, and keeps the tokens. Kick-off is at 20:00.',
      'After the final she shows the one prediction that came true. Every check a verifier can make — the signature, the hash, the round, the published root, and that the token predates kick-off — is made here, on real tokens.',
    ),
    h('div', { class: 'controls' }, control('oc-winner', 'Who wins the final', selectWrap(winner)), h('div', { class: 'action-row' }, run)),
    out,
    threatModel({
      attacker: 'The person who asks for the time-stamps.',
      access: 'An honest TSA; as many requests as they care to pay for.',
      trusted: 'The TSA, its published roots, SHA-256 and ECDSA P-256 — all of which work as designed here.',
      success: 'A verifier treats a time-stamped prediction as evidence of foresight.',
      notShown: 'A remedy. Proving that a document was the only one needs something outside the token: committing in public to a single hash, or a log of everything a person stamped.',
    }),
  );
  void render();
}
