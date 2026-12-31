# Claims and their evidence — Timestamp Chain

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| The synchronous SHA-256 agrees with node:crypto; Toy-16 and Toy-24 are SHA-256 cut to 4 and 6 hex digits, and the collisions and second preimages the page finds are real | computed | unit `the synchronous SHA-256 matches node:crypto…`, `toy hashes are SHA-256 cut to 16 or 24 bits…` | FIPS 180-4 | Toy hashes exist so a search fits in a page; nothing real uses them |
| Merkle roots and audit paths follow RFC 6962 (0x00 leaves, 0x01 nodes) | computed | unit `roots match a hand computation with node:crypto…` | RFC 6962 §2.1 | — |
| The linked log: every link recomputes; an edit breaks the next link; an insert with every link rewritten still differs from the value published at 12:30; an appended entry dated 10:30 after 16:00 fails the date order; an index outside the log, a publication beyond its end and an entry dated after its publication are refused | computed | unit `the honest log verifies against its publication…`, `the log check refuses an index outside the log…`; claims `the linked log: every link recomputed with node:crypto…` | Haber and Stornetta 1991 | Entries after the last publication can still be rewritten |
| A token is an ECDSA P-256 signature over its canonical TSTInfo; the altered document fails the imprint, the earlier token the nonce, the edited genTime and the unknown TSA the signature | computed (WebCrypto) | unit `a token is a real ECDSA P-256 signature…`, `each check refuses its own case…`; claims `the token: signature, imprint and nonce re-verified…` | RFC 3161 §2.1, §2.4.1, §2.4.2 | Canonical JSON instead of DER/CMS |
| Signatures alone accept all three backdated tokens; with the published round roots none passes — two fail inclusion, one the round check | computed | unit `a signature alone accepts every backdated token…`; claims `backdating: every backdated token is validly signed…` | Bayer, Haber and Stornetta 1993; RFC 6962 | Backdating within a round still open is not caught |
| Renewed on time with a hash-tree renewal, the record proves the genuine deed in 2036 and refuses a Toy-16 second preimage found in the page; renewed late, never, or with a timestamp renewal alone, it proves neither; a record whose TSA key expired is refused for the key; malformed records are refused with a reason | computed | unit `renewed on time…`, `renewed late or never…`, `a timestamp-only renewal before the break…`, `a record whose last timestamp outlives its TSA key…`, `malformed records are refused…`; claims `renewal: the Toy-16 second preimage is real…` | RFC 4998 §1.2, §5.2, §5.3 | An RFC 4998-inspired model for one document, not byte-compatible; retirement dates are this page's policy |
| Challenge: the birthday program wins 1, 1, 0, 0; the Python kit's decisions match the real verifiers on 20 shared cases | computed | unit `the birthday program wins exactly as predicted…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_wins_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted…` | RFC 3161; Haber and Stornetta 1991 | A four-second budget per game |
| Negative claim | computed | claims `the negative claim: every check passes on a prediction stamped ten hours before kick-off, one of eight` | Kelsey and Kohno 2006; RFC 3161 | See below |

## Negative claim

> A time-stamp proves that a document existed by a certain time. It does not prove that the document was the only one: a forecaster who stamps every possible outcome can later show just the one that came true, and every check passes.

Fixture: exhibit 05, any winner (the default is Feyenoord). The token shown: signature ✓, imprint ✓, genTime 10:00 in round 10 ✓, path to the published round-10 root ✓, genTime before the 20:00 kick-off ✓ — **EVERY CHECK PASSES**. The claims suite re-verifies each of these with node:crypto, for two different winners, and confirms that all eight predictions were stamped.

No cryptographic check could catch this: the TSA, the hash and the signature all work as designed. Showing that a document was the only one needs something outside the token, such as a single hash committed in public before the event.

## Mutations

`scripts/mutate.mjs`: 20 of 20 killed (`mutations/observed.json`). `mutations/check-student-challenge.mjs`: 12 of 12 killed (`docs/evidence/student-challenge-mutations.json`).
