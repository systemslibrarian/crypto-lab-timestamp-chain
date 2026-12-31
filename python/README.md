# Timestamp Chain — Python kit

Get one document time-stamped, then present a different one the verifier accepts, in plain Python.

```bash
python run_game.py starters/stamp.py --exercise toy16
python run_game.py solutions/birthday.py --exercise toy24 --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def forge(oracle) -> dict:`. It calls
`oracle.stamp(document)` once, with a non-empty string of at most 2000
characters, and returns `{"document": text}`. You win when the text differs
from the one you stamped and the verifier accepts it with the token.

As on the page, your program runs in a separate Python process. It receives an
oracle with the method `stamp` and nothing else. A second call, a malformed
document or answer, an exception or more than 4 seconds ends the whole run.

## Exercises

- `toy16`: the token signs SHA-256 cut to its first 16 bits (4 hex digits).
- `toy24`: cut to 24 bits (6 hex digits).
- `renewed`: the 16-bit token, whose record was renewed with SHA-256 in 2030 —
  before Toy-16 was declared weak in 2032 — and checked in 2036.
- `sha256`: the full SHA-256.

## Files

- `labkit/game.py` — the game. The page signs real ECDSA tokens and runs the
  real verifiers; a token vouches for a hash, so this kit decides from the
  hashes. `decide()` writes out the rule.
- `fixtures/cases.json` — 20 cases the page's verifiers decided, which
  `decide()` must match.
- `starters/stamp.py` — stamps one document and presents an unrelated one.
- `solutions/birthday.py` — a birthday search on 24 bits before stamping:
  success 1, 1, 0, 0.
- `solutions/unrelated.py` — the control: no collision, so never a win.
