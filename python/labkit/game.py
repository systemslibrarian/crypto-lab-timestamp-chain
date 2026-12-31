"""Native mirror of the Timestamp Chain Challenge: one token, a different document.

For this classroom game only. The page signs real ECDSA tokens and runs the
real verifiers (src/challenge/stamp-game.ts). This kit decides the same games
from the hashes alone: a token vouches for a hash, so what decides the game is
whether your document has the stamped document's hash under every algorithm
the verifier checks. python/fixtures/cases.json pins that decide() and the
page's verifiers agree.
"""

import hashlib
import secrets

GAME_BYTES = 16
MAX_DOCUMENT = 2000
BITS = {"sha256": 256, "toy16": 16, "toy24": 24}

EXERCISES = {
    "toy16": {"alg": "toy16", "renewed": False},
    "toy24": {"alg": "toy24", "renewed": False},
    "renewed": {"alg": "toy16", "renewed": True},
    "sha256": {"alg": "sha256", "renewed": False},
}
RENEWALS = [
    {"kind": "hash-tree-renewal", "hashAlgorithm": "sha256", "genTime": "2030-06-01T00:00:00Z"},
    {"kind": "timestamp-renewal", "hashAlgorithm": "sha256", "genTime": "2033-06-01T00:00:00Z"},
]

# The same refusal texts as the page (src/challenge/stamp-game.ts).
STAMP_MESSAGE = f"stamp takes one document: a non-empty string of at most {MAX_DOCUMENT} characters."
RETURN_MESSAGE = f'Return {{"document": <a string of at most {MAX_DOCUMENT} characters>}}.'
ONCE_MESSAGE = "This game stamps one document."
FIRST_MESSAGE = "Stamp a document first: call oracle.stamp(document)."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def digest(alg, text):
    """SHA-256 of the UTF-8 text, as hex; the toy hashes keep the first 16 or 24 bits."""
    full = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return full[: BITS[alg] // 4]


def decide(exercise, stamped, presented):
    """True when the verifier accepts the presented document with the stamped document's token."""
    ex = EXERCISES[exercise]
    if presented == stamped:
        return False
    if digest(ex["alg"], presented) != digest(ex["alg"], stamped):
        return False  # the token's imprint
    if ex["renewed"]:
        # The SHA-256 hash-tree renewal covers SHA-256 of the document itself.
        return digest("sha256", presented) == digest("sha256", stamped)
    return True


def _is_document(value):
    return type(value) is str and 0 < len(value) <= MAX_DOCUMENT


class StampGame:
    """One game with a one-call, sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle
    with the method stamp and nothing else, as the page does.
    """

    def __init__(self, exercise="toy16", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        self._nonce = bytes(data).hex()
        self._stamped = None
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def stamp(self, document=None):
        """stamp(document) -> dict: the token the TSA issued. Once per game."""
        self._check_open()
        try:
            if self._stamped is not None:
                raise GameError(ONCE_MESSAGE)
            if not _is_document(document):
                raise GameError(STAMP_MESSAGE)
            self._stamped = document
        except Exception as error:
            return self._fail(error)
        ex = EXERCISES[self._exercise]
        return {
            "hashAlgorithm": ex["alg"],
            "hashedMessage": digest(ex["alg"], document),
            "genTime": "2027-03-01T10:00:00Z",
            "nonce": self._nonce,
            "tsa": "tsa-1.example",
            "renewals": [dict(r) for r in RENEWALS] if ex["renewed"] else [],
        }

    def finish(self, answer):
        """Score once: True when the verifier accepts the presented document."""
        self._check_open()
        if self._stamped is None:
            self._fail(GameError(FIRST_MESSAGE))
        if not (type(answer) is dict and set(answer) == {"document"} and _is_document(answer["document"])):
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        return decide(self._exercise, self._stamped, answer["document"])


def fixture_result(case):
    """Decide one shared fixture case from the hashes."""
    return decide(case["exercise"], case["stamped"], case["presented"])
