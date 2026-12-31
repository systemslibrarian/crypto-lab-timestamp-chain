# Timestamp Chain

**Linked logs · RFC 3161 tokens · backdating · RFC 4998 evidence renewal**

Browser-based trusted time-stamping — a Haber–Stornetta linked log, RFC 3161 tokens and published Merkle round roots side by side, with real ECDSA P-256 and SHA-256, a 16-bit hash broken in the page to show why RFC 4998 evidence must be renewed before the break, and eight stamped predictions that each pass every check

## What It Is

A signature says who made a document; a time-stamp says when it existed. That claim is worth something only if nobody — not even whoever keeps the clock — can move it afterwards, and only if it outlives the keys and hash functions it was made with. Haber and Stornetta (1991) proposed linking: each record hashes in the one before it, so a date cannot change without changing everything after it, and the newest link is published where nobody can recall it. Today most time-stamps come from a time-stamping authority (TSA) as RFC 3161 tokens: a signed statement of a document's hash and the time. Publishing round roots, as Bayer, Haber and Stornetta (1993) proposed, holds even a dishonest TSA to the times it committed to; RFC 4998 evidence records keep a token provable for decades by renewing it before its hash or key weakens — and only a renewal that rehashes the document repairs a weakening document hash.

This lab runs all of it in the page. Signatures are real ECDSA P-256 over canonical JSON, made with keys generated in the browser; hashes are SHA-256, and the Merkle trees follow RFC 6962. Two toy hashes, SHA-256 cut to 16 and 24 bits, make collisions and second preimages something the page can actually find. What is simulated: the clock, the newspaper and the decades. **Not production software — a teaching demo.**

## Exhibits

1. **A linked log** — eight entries, links published at 12:30 and 16:30; edit an entry, insert a backdated one and relink everything, or append one dated in the past, and see which check catches it.
2. **A time-stamp token** — the token a TSA issued for a contract, and five things a verifier might be handed: the genuine pair, a changed document, a replayed token, an edited time, another TSA. Edit the document and verify it yourself.
3. **Catching backdating** — a bribed TSA dates a patent claim three and a half hours early. Signatures alone accept all three backdated tokens; with the published round roots, none. A table separates what the signed time, the published root and the imprint each prove, and what they rest on.
4. **Renewing evidence** — a deed stamped with a 16-bit hash in 2027; renew it on time, on time but only the time-stamp, late, or never; a second preimage of the deed is searched for in the page and both deeds are checked in 2036. A timeline says what each event proves, and a checklist lists what real preservation keeps besides the chain. The renewal model is RFC 4998-inspired, for one document, and not byte-compatible.
5. **Every outcome stamped** — the negative claim: eight predictions stamped, the winner's shown, every check passes.
6. **Challenge** — `def forge(oracle) -> dict:` in Python: get one document stamped and present another.

## When to Use It

- To see why a log of hashes resists rewriting, and why publication is what anchors it.
- To see what an RFC 3161 token covers, and what a nonce is for.
- To see why a TSA can be caught backdating, and how far back it still can.
- To see why long-lived evidence must be renewed before, not after, its algorithms weaken.
- **Do NOT** read a time-stamp as proof that a document was the only one made: exhibit 05.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-timestamp-chain/

## What Can Go Wrong

A log whose links are never published can be rewritten end to end. A verifier that checks only the signature accepts any time the TSA chose to sign. A token over a hash short enough to search vouches for a second document as well as the first. Evidence renewed after its hash was declared weak proves nothing, not even the genuine document — and evidence whose time-stamps were renewed on time but whose document hash never was is no stronger than that hash. And a time-stamp never shows how many other documents the requester had stamped.

## Real-World Usage

- RFC 3161 tokens time-stamp code signatures, signed PDFs and long-term signature formats.
- Haber and Stornetta's company published the root of its hash chain in the New York Times; publishing the head of a log is how Certificate Transparency and transparency logs anchor theirs.
- RFC 4998 evidence records are used by long-term archives that must keep documents provable after the algorithms that signed them are retired.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-timestamp-chain/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 29 tests in 5 files** — SHA-256 against node:crypto and the FIPS 180-4 vectors; the toy hashes and the collisions and second preimages found under them; RFC 6962 roots and audit paths against a hand computation; the linked log under each forgery, and its range, coverage and publication-time checks; tokens verified with node:crypto and each check refusing its own case; backdating with and without roots; renewal on time, with a timestamp renewal only, late and never, a record outliving its TSA key, and eight malformed records refused with a reason; the negative-claim token; the Challenge game, its fail-closed paths and the 20 shared fixture cases.
- **Native Python kit: 15 tests** — the same game decided from the hashes, the 20 shared fixture cases the real verifiers produced, the worked birthday program and control, an oracle that offers `stamp` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command. Passes on Python 3.14.
- **Claims suite (Playwright): 20 tests** — five displayed-claim tests that re-derive the page from the evidence each exhibit publishes (every link and document hash recomputed, every token signature and key id verified with node:crypto, every Merkle path climbed with RFC 6962's prefixes, the Toy-16 second preimage re-hashed, the RFC 4998-inspired rule — chain structure, coverage, algorithm, key and document binding — written out and applied to all four plans, the trust-assumptions table, and the negative-claim fixture for two winners), the reading section, and the Challenge's identity, exact runs, fail-closed paths, lifecycle, sharing and accessibility states.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 32 of 32 killed** — 20 in `scripts/mutate.mjs` (dates ignored in the log, no comparison with the publication, entries dated after their publication, a truncated log, the imprint, the nonce and the signature unchecked, the round and inclusion unchecked, RFC 6962 domain separation lost, weak hashes, uncovered renewals, expired keys, a timestamp renewal standing in for rehashing the document and malformed chains accepted in evidence, a toy hash one digit long, a wrong imprint shown, both §4.1d bites and an accessibility bite) and 12 in `mutations/check-student-challenge.mjs` (inverted scorer, the stamped document counted as a win, renewal skipped, the renewed record checked on its first token, the wrong digest signed, the nonce, a second stamp, the length cap, sticky failure, any answer, an answer before stamping, the random source). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> A time-stamp proves that a document existed by a certain time. It does not prove that the document was the only one: a forecaster who stamps every possible outcome can later show just the one that came true, and every check passes.

Evidence fixture (exhibit 05, Feyenoord): the one token shown passes every check — the signature, the hash, genTime in its round, the path to the published round-10 root, and genTime before the 20:00 kick-off — **EVERY CHECK PASSES**. The seven other predictions, stamped in the same minute, are never shown to the verifier.

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md). Section references were checked against the published RFCs; the DOI checks are in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Everything runs on the main thread. The Toy-16 second-preimage search takes some tens of thousands of SHA-256 calls (well under a second); each exhibit signs at most a few dozen tokens.

## Non-goals

DER/CMS encoding and byte-compatible RFC 4998 evidence records (the renewal model here is RFC 4998-inspired, for one document), the accuracy and ordering fields, TSA certificates and their revocation, evidence records over many data objects, real algorithm-retirement dates, and real clocks.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The founding paper.** Stuart Haber and W. Scott Stornetta, “How to Time-Stamp a Digital Document,” Journal of Cryptology 3(2), 1991, pp. 99–111. [doi:10.1007/BF00196791](https://doi.org/10.1007/BF00196791). A linked log: Proposes two ways to keep a time-stamping service from backdating: linking, in which each certificate hashes in the one issued before it, so that changing one means changing every later one; and distributed trust, in which witnesses chosen at random sign the document’s hash. A time-stamp token: Has the client send only a hash of its document, so the service never sees the content. Challenge: Rests the scheme on a collision-resistant hash: a client who can find two documents with one hash can stamp one and later claim the other.
- **Rounds, trees and renewal.** Dave Bayer, Stuart Haber and W. Scott Stornetta, “Improving the Efficiency and Reliability of Digital Time-Stamping,” in Sequences II: Methods in Communication, Security, and Computer Science, Springer, 1993, pp. 329–334. [doi:10.1007/978-1-4613-9323-8_24](https://doi.org/10.1007/978-1-4613-9323-8_24). Catching backdating: Proposes building each round’s requests into a tree and fixing only its root, so that a certificate is a short path to a value settled when the round closed. Renewing evidence: Proposes renewing a time-stamp before its hash or signature can be broken, by time-stamping the document together with its old certificate under a newer algorithm.
- **Accountable time-stamping.** Ahto Buldas, Peeter Laud, Helger Lipmaa and Jan Villemson, “Time-Stamping with Binary Linking Schemes,” CRYPTO 1998, LNCS 1462, pp. 486–501. [doi:10.1007/BFb0055749](https://doi.org/10.1007/BFb0055749). A linked log: Linking schemes in which the order of any two time-stamps can be checked with a certificate of logarithmic size, so that the service is held to account rather than trusted. Catching backdating: The aim this exhibit shares: a service that would be caught backdating need not be trusted not to.
- **The token standard.** Carlisle Adams, Pat Cain, Denis Pinkas and Robert Zuccherato, “Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP),” RFC 3161, August 2001. [doi:10.17487/RFC3161](https://doi.org/10.17487/RFC3161). A time-stamp token: Section 2.4.1: the request carries a hash of the document, not the document, and an optional nonce. Section 2.4.2 defines TSTInfo, whose fields this token keeps: version, policy, messageImprint, serialNumber, genTime, nonce and tsa. Section 2.1 requires the TSA to time-stamp only a hash, and not to examine it beyond checking its length. Every outcome stamped: A token states when one hash was stamped; nothing in it records what else the same requester had stamped. Challenge: The token vouches for the hash the requester sent, so it vouches equally for any document with the same hash under the named algorithm.
- **Long-term evidence.** Tobias Gondrom, Ralf Brandner and Ulrich Pordesch, “Evidence Record Syntax (ERS),” RFC 4998, August 2007. [doi:10.17487/RFC4998](https://doi.org/10.17487/RFC4998). Renewing evidence: Section 5.2 defines the two renewals this exhibit runs: a timestamp renewal, before the TSA’s key or signature algorithm weakens, and a hash-tree renewal over the data and the earlier evidence, before the hash algorithm weakens. Section 5.3 requires each archive timestamp to be valid at the time the next one was made. Challenge: A hash-tree renewal with a stronger hash over the data itself, made before the old hash weakens, is what the renewed exercise checks.
- **Merkle tree hashing.** Ben Laurie, Adam Langley and Emilia Kasper, “Certificate Transparency,” RFC 6962, June 2013. [doi:10.17487/RFC6962](https://doi.org/10.17487/RFC6962). Catching backdating: Section 2.1: the Merkle Tree Hash this exhibit uses, with a 0x00 prefix for leaves and 0x01 for interior nodes, and the audit paths that prove a leaf is in a tree.
- **Predicting with a hash.** John Kelsey and Tadayoshi Kohno, “Herding Hash Functions and the Nostradamus Attack,” EUROCRYPT 2006, LNCS 4004, pp. 183–200. [doi:10.1007/11761679_12](https://doi.org/10.1007/11761679_12). Every outcome stamped: The Nostradamus attack: commit to one hash before an event, then afterwards herd any chosen message to it, for an iterated n-bit hash at a cost well below a second-preimage search. This exhibit needs no attack at all: an honest TSA and eight requests do the same job.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Hash Hunt](https://systemslibrarian.github.io/crypto-lab-hash-hunt/)
- [Merkle Tree Proofs](https://systemslibrarian.github.io/crypto-lab-merkle-proofs/)
- [Commit Gate](https://systemslibrarian.github.io/crypto-lab-commit-gate/)
- [Collision Vault](https://systemslibrarian.github.io/crypto-lab-collision-vault/)
- [Pulse Chain](https://systemslibrarian.github.io/crypto-lab-pulse-chain/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. A TSA stamps one document for you; your Python `forge(oracle)` calls `oracle.stamp(document)` once and returns `{"document": text}`. You win when the verifier accepts a different document with that token.

- **A token over a 16-bit hash:** a birthday search before stamping — success 1.
- **A token over a 24-bit hash:** the same search, a few thousand hashes a side — success 1.
- **The 16-bit token, renewed with SHA-256 before the break:** the renewal covers SHA-256 of the document — success 0.
- **A token over SHA-256:** success 0.

Download `timestamp-chain-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
