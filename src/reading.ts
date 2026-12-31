import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const HS91 = '10.1007/BF00196791';
const BHS93 = '10.1007/978-1-4613-9323-8_24';
const BLLV98 = '10.1007/BFb0055749';
const RFC3161 = '10.17487/RFC3161';
const RFC4998 = '10.17487/RFC4998';
const RFC6962 = '10.17487/RFC6962';
const KK06 = '10.1007/11761679_12';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [HS91]: 'Haber and Stornetta (J. Cryptology 1991)',
  [BHS93]: 'Bayer, Haber and Stornetta (Sequences II, 1993)',
  [BLLV98]: 'Buldas et al. (CRYPTO 1998)',
  [RFC3161]: 'RFC 3161',
  [RFC4998]: 'RFC 4998',
  [RFC6962]: 'RFC 6962',
  [KK06]: 'Kelsey and Kohno (EUROCRYPT 2006)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-log': [
    { paper: HS91, why: 'Proposes two ways to keep a time-stamping service from backdating: linking, in which each certificate hashes in the one issued before it, so that changing one means changing every later one; and distributed trust, in which witnesses chosen at random sign the document’s hash.' },
    { paper: BLLV98, why: 'Linking schemes in which the order of any two time-stamps can be checked with a certificate of logarithmic size, so that the service is held to account rather than trusted.' },
  ],
  'panel-token': [
    { paper: RFC3161, why: 'Section 2.4.1: the request carries a hash of the document, not the document, and an optional nonce. Section 2.4.2 defines TSTInfo, whose fields this token keeps: version, policy, messageImprint, serialNumber, genTime, nonce and tsa. Section 2.1 requires the TSA to time-stamp only a hash, and not to examine it beyond checking its length.' },
    { paper: HS91, why: 'Has the client send only a hash of its document, so the service never sees the content.' },
  ],
  'panel-backdating': [
    { paper: BHS93, why: 'Proposes building each round’s requests into a tree and fixing only its root, so that a certificate is a short path to a value settled when the round closed.' },
    { paper: RFC6962, why: 'Section 2.1: the Merkle Tree Hash this exhibit uses, with a 0x00 prefix for leaves and 0x01 for interior nodes, and the audit paths that prove a leaf is in a tree.' },
    { paper: BLLV98, why: 'The aim this exhibit shares: a service that would be caught backdating need not be trusted not to.' },
  ],
  'panel-renewal': [
    { paper: RFC4998, why: 'Section 5.2 defines the two renewals this exhibit runs: a timestamp renewal, before the TSA’s key or signature algorithm weakens, and a hash-tree renewal over the data and the earlier evidence, before the hash algorithm weakens. Section 5.3 requires each archive timestamp to be valid at the time the next one was made.' },
    { paper: BHS93, why: 'Proposes renewing a time-stamp before its hash or signature can be broken, by time-stamping the document together with its old certificate under a newer algorithm.' },
  ],
  'panel-outcomes': [
    { paper: KK06, why: 'The Nostradamus attack: commit to one hash before an event, then afterwards herd any chosen message to it, for an iterated n-bit hash at a cost well below a second-preimage search. This exhibit needs no attack at all: an honest TSA and eight requests do the same job.' },
    { paper: RFC3161, why: 'A token states when one hash was stamped; nothing in it records what else the same requester had stamped.' },
  ],
  challenge: [
    { paper: RFC3161, why: 'The token vouches for the hash the requester sent, so it vouches equally for any document with the same hash under the named algorithm.' },
    { paper: HS91, why: 'Rests the scheme on a collision-resistant hash: a client who can find two documents with one hash can stamp one and later claim the other.' },
    { paper: RFC4998, why: 'A hash-tree renewal with a stronger hash over the data itself, made before the old hash weakens, is what the renewed exercise checks.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-log': 'A linked log',
  'panel-token': 'A time-stamp token',
  'panel-backdating': 'Catching backdating',
  'panel-renewal': 'Renewing evidence',
  'panel-outcomes': 'Every outcome stamped',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
