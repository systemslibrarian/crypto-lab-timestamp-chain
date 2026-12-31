# Challenge: one stamp, two documents

The Challenge tab and the Python kit run the same game. A time-stamping
authority (TSA) will stamp one document for you. Afterwards you present a
document of your choice. You win if it is a different document and the
verifier accepts it with the token you were given.

## Game contract

- **One game.** The page draws 16 random bytes with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call.
  They are the request nonce the token carries.
- **Exercises.** `toy16` (the token signs SHA-256 cut to its first 16 bits),
  `toy24` (cut to 24 bits), `renewed` (the 16-bit token of 1 March 2027, whose
  record was renewed with SHA-256 in June 2030 by a hash-tree renewal and in
  June 2033 by a timestamp renewal, checked in 2036) and `sha256`.
- **Request.** One call to `oracle.stamp(document)`: a non-empty string of at
  most 2000 characters. It returns the token's `hashAlgorithm`,
  `hashedMessage`, `genTime`, `serialNumber`, `nonce` and `tsa`, and the
  `renewals` the record carries (kind, hash and time of each).
- **Answer.** `{"document": text}`, a string of at most 2000 characters.
- **Win.** The answer differs from the stamped document and the verifier
  accepts it. On the page the token is signed with ECDSA P-256 and checked by
  the same verifier as exhibit 02; the `renewed` record is checked by the
  RFC 4998-style verifier of exhibit 04. The kit decides from the hashes, and
  `python/fixtures/cases.json` pins 20 cases on which the two must agree.
- **Fail-closed.** A second call, a document that is not a string or is too
  long, a malformed answer, an answer before any stamp, an exception or a
  time-out (4 seconds per game) stops the batch, and the batch gives no
  success rate.

## Predictions derived before implementation

- `toy16` and `toy24`: a birthday search before stamping needs about 2^8 and
  2^12 hashes a side, a moment's work. Stamp one half, present the other.
  Success 1.
- `renewed`: a Toy-16 collision still matches the 2027 token, but the hash-tree
  renewal covers SHA-256 of the document itself, and a Toy-16 collision is not
  a SHA-256 collision. Success 0.
- `sha256`: a collision needs about 2^128 hashes. Success 0.
- **Worked program** (a birthday search on 24 bits, which covers 16) reaches
  1, 1, 0, 0. **Control** (stamp one document, present an unrelated one)
  reaches 0 everywhere.

The unit suite plays the worked program on three different nonces for each
exercise; the Python suite runs it through the separate-process runner.

## Negative controls and interpretation

- Presenting the stamped document itself is not a win, and an answer before a
  stamp ends the run: neither is counted as a loss.
- A win at 16 or 24 bits is not a flaw in RFC 3161, which names the hash. It is
  what any token over a hash short enough to search is worth.
- The `renewed` exercise shows why renewal must come before the break: a record
  renewed after Toy-16 was declared weak is refused even for the genuine
  document, as exhibit 04 shows.

## Further reading

- **The token standard.** Adams, Cain, Pinkas and Zuccherato, “Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP),” RFC 3161. [doi:10.17487/RFC3161](https://doi.org/10.17487/RFC3161)
- **Long-term evidence.** Gondrom, Brandner and Pordesch, “Evidence Record Syntax (ERS),” RFC 4998. [doi:10.17487/RFC4998](https://doi.org/10.17487/RFC4998)
- **Rounds, trees and renewal.** Bayer, Haber and Stornetta, “Improving the Efficiency and Reliability of Digital Time-Stamping,” Sequences II, 1993. [doi:10.1007/978-1-4613-9323-8_24](https://doi.org/10.1007/978-1-4613-9323-8_24)
- **Accountable time-stamping.** Buldas, Laud, Lipmaa and Villemson, “Time-Stamping with Binary Linking Schemes,” CRYPTO 1998. [doi:10.1007/BFb0055749](https://doi.org/10.1007/BFb0055749)
- **Merkle tree hashing.** Laurie, Langley and Kasper, “Certificate Transparency,” RFC 6962. [doi:10.17487/RFC6962](https://doi.org/10.17487/RFC6962)
- **Predicting with a hash.** Kelsey and Kohno, “Herding Hash Functions and the Nostradamus Attack,” EUROCRYPT 2006. [doi:10.1007/11761679_12](https://doi.org/10.1007/11761679_12)
- **The founding paper.** Haber and Stornetta, “How to Time-Stamp a Digital Document,” Journal of Cryptology, 1991. [doi:10.1007/BF00196791](https://doi.org/10.1007/BF00196791)
