import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createStampGame, EXERCISES, type ExerciseId, type StampAnswer } from './challenge/stamp-game';
import { withReading } from './reading';

export const PYTHON_BIRTHDAY = `import hashlib


def forge(oracle) -> dict:
    # Find two documents whose hashes agree in the bits the token keeps, BEFORE stamping:
    # a birthday search needs about 2^(n/2) hashes a side. Stamp one, present the other.
    # The 16-bit and 24-bit tokens keep 4 and 6 hex digits; aim for 6, which also covers 4.
    keep = 6
    small, large = {}, {}
    i = 0
    while True:
        a = f"I owe Mallory 1 euro. #{i}"
        b = f"I owe Mallory 1,000,000 euros. #{i}"
        ha = hashlib.sha256(a.encode()).hexdigest()[:keep]
        hb = hashlib.sha256(b.encode()).hexdigest()[:keep]
        small[ha] = a
        large[hb] = b
        if hb in small:
            first, second = small[hb], b
            break
        if ha in large:
            first, second = a, large[ha]
            break
        i += 1
    oracle.stamp(first)
    return {"document": second}
`;

export const PYTHON_UNRELATED = `def forge(oracle) -> dict:
    # Control: stamp one document and present an unrelated one. Without a
    # collision the imprint does not match, under any of the hashes.
    oracle.stamp("I owe Mallory 1 euro.")
    return {"document": "I owe Mallory 1,000,000 euros."}
`;

export const PYTHON_STARTER = `import hashlib


def forge(oracle) -> dict:
    # Have one document stamped; you get back the token's hash algorithm and imprint.
    token = oracle.stamp("I owe Mallory 1 euro.")
    # token["hashAlgorithm"]: "toy16", "toy24" or "sha256". The toy hashes are the first
    # 4 or 6 hex digits of hashlib.sha256(text.encode()).hexdigest().
    # token["renewals"]: any later archive timestamps that also vouch for the document.
    # TODO: present a DIFFERENT document the verifier accepts with that token.
    return {"document": "I owe Mallory 1,000,000 euros."}
`;

const JS_BIRTHDAY = `async function forge(oracle) {
  const hex = async (s) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))), (b) => b.toString(16).padStart(2, '0')).join('').slice(0, 6);
  const small = new Map(), large = new Map();
  for (let i = 0; ; i++) {
    const a = \`I owe Mallory 1 euro. #\${i}\`, b = \`I owe Mallory 1,000,000 euros. #\${i}\`;
    const ha = await hex(a), hb = await hex(b);
    small.set(ha, a); large.set(hb, b);
    if (small.has(hb)) { await oracle.stamp(small.get(hb)); return { document: b }; }
    if (large.has(ha)) { await oracle.stamp(a); return { document: large.get(ha) }; }
  }
}`;
const JS_CONTROL = `async function forge(oracle) {
  await oracle.stamp('I owe Mallory 1 euro.');
  return { document: 'I owe Mallory 1,000,000 euros.' };
}`;
const starter = JS_CONTROL;

const apiHint = 'async function forge(oracle) returns { document }. await oracle.stamp(document) takes one string, once, and returns the token: { hashAlgorithm, hashedMessage, genTime, serialNumber, nonce, tsa, renewals }.';
const pythonApiHint = 'def forge(oracle) -> dict: return {"document": str}. Call oracle.stamp(document) once, with one string of at most 2000 characters. It returns {"hashAlgorithm", "hashedMessage", "genTime", "serialNumber", "nonce", "tsa", "renewals": [{"kind", "hashAlgorithm", "genTime"}]}.';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def forge(oracle) -&gt; dict</code>. It returns <code>{"document": ...}</code>: a string different from the one you had stamped.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>token = oracle.stamp(text)</code>. A program that starts with <code>async def</code> must write <code>await oracle.stamp(text)</code>.'],
  ['Return shapes', 'The token is a dict. <code>"hashedMessage"</code> is hex: the first 4 (Toy-16), 6 (Toy-24) or all 64 (SHA-256) hex digits of <code>hashlib.sha256(text.encode()).hexdigest()</code>.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in text documents and hex hashes. Use hashlib.sha256 from the standard library; the shared byte helpers are not needed here.';
    helpers.dataset.labReference = 'timestamp-chain';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'timestamp-chain';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  toy16: { best: '100%', why: 'The token signs a 16-bit hash. A birthday search finds two documents with the same 16 bits in a few hundred hashes; stamp the harmless one and the signature vouches for the other just as well.', control: 'Success 0%: two documents chosen without a search almost never share even 16 bits of hash.' },
  toy24: { best: '100%', why: 'Twenty-four bits take a few thousand hashes a side: still instant. A collision found before stamping beats any hash short enough to search, however honest the TSA.', control: 'Success 0%: no collision, no win.' },
  renewed: { best: '0%', why: 'The same 16-bit token, but in 2030 — before Toy-16 was declared weak — the record was renewed under SHA-256 over the document itself. A Toy-16 collision is not a SHA-256 collision, so the renewal refuses the second document.', control: 'Success 0%.' },
  sha256: { best: '0%', why: 'A birthday search on 256 bits needs about 2^128 hashes. Nothing the program can do in four seconds comes close.', control: 'Success 0%.' },
};

function exercise(id: ExerciseId): StudentExercise<StampAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `A time-stamping authority will stamp one document for you, and signs a ${ex.alg === 'sha256' ? 'SHA-256' : ex.alg === 'toy16' ? '16-bit' : '24-bit'} hash of it${ex.renewed ? ', a record later renewed under SHA-256' : ''}. Present a different document that the verifier accepts with that token.`,
    inputHint: 'oracle.stamp(document) returns the token: its hash algorithm, imprint, time, nonce and any renewals.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: `Success rate = games in which the verifier accepts a document other than the one stamped ÷ games. Each game uses a new request nonce. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: `The page signs a real ECDSA P-256 time-stamp token over your document's hash and runs the real verifier${ex.renewed ? ', the RFC 4998-style evidence check across both renewals,' : ''} on the document you present. You cannot sign anything: you choose what to stamp and what to present.`,
      budget: 'One call of oracle.stamp in each game, then one answer.',
      predict: 'Before you run: for which hash lengths can a collision be found in time, and what does renewing the record change?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_BIRTHDAY,
      pythonSource: PYTHON_BIRTHDAY,
      title: 'Birthday search before stamping',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_UNRELATED,
        title: 'Control: present an unrelated document',
        prediction: e.control,
        explanation: 'The control shows the token is doing its job: without a collision, changing the document changes the imprint and the verifier refuses it.',
      },
    },
    createGame: () => createStampGame(id),
  };
}

export const stampExercises: readonly StudentExercise<StampAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountStampChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: stampExercises,
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Write a Python program that gets one document time-stamped and then presents a different one the verifier accepts — and find out which hash lengths, and which renewals, stop you.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'A time-stamp token signs a hash, not a document. If you can find two documents with the same hash before you ask for the stamp, the token vouches for both. Four tokens differ in the hash they sign and whether the record was renewed.',
    rules: 'Your program may call oracle.stamp(document) once and must return {"document": text}, a different string of at most 2000 characters. You win when the verifier accepts it. A second call, a malformed document or answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, with a new request nonce. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, the length of the document you stamped and the imprint its token names.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each exercise whether a collision can be found within the time limit.',
        'Run the starter, the birthday program and the unrelated-document control on each exercise. Do the results match your predictions?',
        'Explain why the renewed record refuses a Toy-16 collision that the bare token accepts, and why the renewal had to come before the break.',
        'Exhibit 04 shows the same renewal on a timeline. Say what happens to a record renewed after the hash was declared weak.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what a time-stamp token proves and what it cannot.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-timestamp-chain/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'timestamp-chain-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'timestamp-chain-forgery-experiment.json',
    onMount: adaptQuickReference,
  });
}
