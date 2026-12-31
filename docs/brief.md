# NEW DEMO BRIEF — Timestamp Chain

| Field | Value |
|---|---|
| Repo | `crypto-lab-timestamp-chain` |
| Title | Timestamp Chain |
| Subtitle | Linked logs · RFC 3161 tokens · backdating · RFC 4998 evidence renewal |
| Category | Protocols / applied hashing and signatures |
| Port | 4765 |
| Accent | dark `#f5d76e`, light `#806300` |
| Primary sources | Haber and Stornetta, J. Cryptology 1991; Bayer, Haber and Stornetta, Sequences II 1993; Buldas et al., CRYPTO 1998; RFC 3161; RFC 4998; RFC 6962; Kelsey and Kohno, EUROCRYPT 2006 |

No brief for this lab existed in the 2026-11-23 brief set; this one was written before the build, from the roadmap line "hash-linked timestamps (Haber–Stornetta), timestamp-authority tokens, how backdating is caught, and renewing evidence as algorithms weaken (RFC 4998)".

## 1. Scope

- A linked log (Haber–Stornetta): each link is SHA-256 over canonical JSON of the entry's index, time, document hash and previous link; links are published at fixed times. A verifier recomputes from an entry to the first publication covering it, and checks the dates run forward.
- An RFC 3161-shaped token: TSTInfo with version, policy, messageImprint, serialNumber, genTime, nonce, tsa, signed with ECDSA P-256 over canonical JSON (not DER/CMS). The verifier checks the signature, the imprint and, when the request had one, the nonce.
- Rounds (Bayer–Haber–Stornetta): each hour the TSA builds an RFC 6962 Merkle tree over the hour's tokens and publishes the root. A token carries its round and an audit path; a verifier with the published roots checks the round matches genTime and the path leads to that round's root.
- Evidence renewal, an RFC 4998-inspired model (§1.2, §5.2–5.3) for one data object, not byte-compatible: an initial archive timestamp, a hash-tree renewal (SHA-256 over the document's hash and the earlier chain) and a timestamp renewal (SHA-256 over the previous token). The chain must be well formed (one initial timestamp first, renewals strictly later, none after the verification time). Each archive timestamp must have been sound — hash not yet weak, key not yet expired — until the next one was made, and the last until now; separately, the hash binding the document must stay sound until the next hash-tree renewal, because a timestamp renewal does not rehash the document.
- Toy hashes: Toy-16 and Toy-24 are SHA-256 cut to 16 and 24 bits, so collisions and second preimages can be found in the page.

## 2. Security / correctness invariants

- SHA-256 agrees with node:crypto; the Merkle tree hash matches RFC 6962 §2.1 (0x00 leaves, 0x01 nodes).
- A token's genTime, round and imprint are inside the signed fields; editing any of them fails the signature.
- A change to any logged entry, an insertion, an entry dated before its predecessor or after the publication covering it, an index outside the log, or a publication beyond the log's end fails verification.
- A backdated token whose round is closed cannot be included in that round's published root; a token batched honestly into a later round fails the round check.
- A hash-tree renewal made before the hash is declared weak keeps the genuine document provable and refuses a Toy-16 second preimage; renewal after, none, or a timestamp renewal alone loses the genuine document too.

## 3. Exhibits

1. A linked log — four forgeries (none, edit, insert-and-relink, append backdated) against the publications.
2. A time-stamp token — the genuine token and five cases a verifier might be handed; an editable document checked live.
3. Catching backdating — three backdated tokens, signature-only versus with published roots.
4. Renewing evidence — three renewal plans on a timeline, a Toy-16 second preimage searched in the page, both deeds checked in 2036.
5. Every outcome stamped — the negative claim.
6. Challenge — one stamp, two documents.

## 4. Negative claim

A time-stamp proves that a document existed by a certain time. It does not prove that the document was the only one: a forecaster who stamps every possible outcome can later show just the one that came true, and every check passes.

## 5. Non-goals

DER/CMS encoding, accuracy and ordering fields, TSA certificates and their revocation, multiple data objects per evidence record, real algorithm-retirement dates, real networks and real clocks.
