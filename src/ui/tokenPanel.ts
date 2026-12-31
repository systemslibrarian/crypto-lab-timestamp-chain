import { CONTRACT, TOKEN_LABELS, tokenChecks, type TokenRun } from '../stamp/scenarios';
import { verifyToken } from '../stamp/tsa';
import { checkList } from './checks';
import { h, panelIntro, rawData, threatModel, toneChip, verdict } from './dom';

export function renderTokenPanel(root: HTMLElement): void {
  const out = h('div', { id: 'tk-out', 'aria-live': 'polite', 'aria-busy': 'true' });
  const doc = h('textarea', { id: 'tk-doc', class: 'msg-input', rows: 3, spellcheck: 'false', 'aria-describedby': 'tk-doc-help' }) as HTMLTextAreaElement;
  doc.value = CONTRACT;
  const verify = h('button', { type: 'button', class: 'btn btn-primary', id: 'tk-verify' }, 'Verify this text against the token');
  const result = h('div', { id: 'tk-result', 'aria-live': 'polite' });
  let run: TokenRun | undefined;

  async function check(): Promise<void> {
    if (!run) return;
    const v = await verifyToken(run.genuine, doc.value, { keys: run.keys, nonce: run.nonce });
    result.replaceChildren(
      checkList('tk-checks', v.rows),
      v.accepted ? verdict('pass', 'ACCEPTED — this is the text the TSA saw at 10:00.') : verdict('fail', `REFUSED — ${v.reason}.`),
    );
    result.querySelector('.verdict')?.setAttribute('data-verdict', v.accepted ? 'accepted' : 'refused');
  }
  verify.addEventListener('click', () => void check());

  root.replaceChildren(
    panelIntro(
      'A time-stamp token',
      'Most time-stamping today goes through a trusted time-stamping authority (TSA), as RFC 3161 specifies. The requester sends a hash of the document — never the document — and a random nonce. The TSA returns a signed token: the hash, the time, a serial number, the nonce and its own name, all under one signature.',
      'Here the TSA signs with ECDSA P-256 and the document is hashed with SHA-256. Below are the token it issued for a contract at 10:00, and five things a relying party might be handed.',
    ),
    out,
    h('h3', {}, 'Try it yourself'),
    h('div', { class: 'control' }, h('label', { for: 'tk-doc' }, 'Document text'), doc, h('p', { class: 'help', id: 'tk-doc-help' }, 'Change a single character — even a space — and verify again.')),
    h('div', { class: 'action-row' }, verify),
    result,
    threatModel({
      attacker: 'Anyone who holds a token and wants it to vouch for something else.',
      access: 'Genuine tokens, earlier tokens, and their own signing keys.',
      trusted: 'The TSA’s key and clock; SHA-256; ECDSA P-256.',
      success: 'A verifier accepts a token for a document, time or request it was not issued for.',
      notShown: 'A dishonest TSA. A token is only as good as the TSA’s clock and honesty: exhibit 03.',
    }),
  );

  void tokenChecks().then((r) => {
    run = r;
    out.removeAttribute('aria-busy');
    const info = r.genuine.tstInfo;
    const fields: [string, string][] = [
      ['messageImprint', `${info.messageImprint.hashAlgorithm}: ${info.messageImprint.hashedMessage}`],
      ['genTime', info.genTime],
      ['serialNumber', String(info.serialNumber)],
      ['nonce', info.nonce ?? ''],
      ['tsa', info.tsa],
      ['policy', info.policy],
      ['signature', `${r.genuine.signature.slice(0, 32)}…`],
    ];
    out.replaceChildren(
      h('figure', { class: 'token-card', id: 'tk-token' }, h('figcaption', {}, 'The token the TSA returned at 10:00'), h('dl', { class: 'msg-fields' }, ...fields.flatMap(([k, v]) => [h('dt', {}, k), h('dd', { 'data-field': k }, h('code', {}, v))]))),
      h(
        'div',
        { class: 'table-wrap', role: 'region', 'aria-label': 'Five tokens and documents a verifier is handed', tabindex: '0' },
        h(
          'table',
          { class: 'compare-table', id: 'tk-table' },
          h('caption', { class: 'sr-caption' }, 'What the verifier is handed, and what it decides'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'The verifier is handed'), h('th', { scope: 'col' }, 'Decision'), h('th', { scope: 'col' }, 'The check that decides'))),
          h('tbody', {}, ...r.rows.map((row) => h('tr', { 'data-case': row.case, 'data-accepted': String(row.verdict.accepted) }, h('th', { scope: 'row' }, TOKEN_LABELS[row.case]), h('td', {}, row.verdict.accepted ? toneChip('optimal', 'accepted', 'accepted') : toneChip('ok', 'refused', 'refused')), h('td', { class: 'row-note' }, row.verdict.accepted ? 'every check passes' : row.verdict.reason ?? '')))),
        ),
      ),
      rawData('tk-raw', 'The tokens, documents and trusted key as data', { trustedKeys: Object.fromEntries(r.keys), nonce: r.nonce, cases: r.rows.map((row) => ({ case: row.case, document: row.document, token: row.token })) }),
      h('p', { class: 'help' }, 'Moving the time is the one thing a holder would most like to do, and the one thing the signature forbids: genTime is inside the signed fields.'),
    );
    void check();
  });
}
