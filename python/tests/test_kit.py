import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    CLOSED_MESSAGE,
    EXERCISES,
    FIRST_MESSAGE,
    GAME_BYTES,
    ONCE_MESSAGE,
    RETURN_MESSAGE,
    STAMP_MESSAGE,
    GameError,
    StampGame,
    decide,
    digest,
    fixture_result,
)

WORKED = (ROOT / "solutions" / "birthday.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "unrelated.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "stamp.py").read_text(encoding="utf-8")
# The birthday program: a collision in the bits the token keeps wins toy16 and toy24, never renewed or sha256.
EXPECTED = {"toy16": 1, "toy24": 1, "renewed": 0, "sha256": 0}
GOOD = "def forge(oracle):\n    oracle.stamp('a')\n    return {'document': 'b'}\n"


def byte(b):
    return lambda n: bytes([b]) * n


def wins(exercise, source, games=range(4)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(StampGame(exercise, byte(g)))[0] for g in games)


def play(source, exercise="toy16", b=0):
    return run_game.play(source, exercise, StampGame(exercise, byte(b)))


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))["cases"]
        self.assertEqual(len(cases), 20)
        for case in cases:
            self.assertEqual(fixture_result(case), case["won"], case)

    def test_toy_hashes_are_truncated_sha256(self):
        self.assertEqual(digest("toy16", "abc"), "ba78")
        self.assertEqual(digest("toy24", "abc"), "ba7816")
        self.assertEqual(digest("sha256", "abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_worked_program_wins_exactly_as_predicted(self):
        for exercise, expected in EXPECTED.items():
            self.assertEqual(wins(exercise, WORKED), 4 * expected, exercise)
        for exercise in EXERCISES:
            self.assertEqual(wins(exercise, CONTROL, range(2)), 0, exercise)
            self.assertEqual(wins(exercise, STARTER, range(2)), 0, exercise)

    def test_the_renewal_is_what_stops_the_collision(self):
        # The same Toy-16 collision: accepted on the bare token, refused once renewed with SHA-256.
        a, b = "x", None
        i = 0
        seen = {}
        while b is None:
            d = f"doc {i}"
            h = digest("toy16", d)
            if h in seen:
                a, b = seen[h], d
            seen[h] = d
            i += 1
        self.assertTrue(decide("toy16", a, b))
        self.assertFalse(decide("renewed", a, b))
        self.assertFalse(decide("toy16", a, a))

    def test_one_call_arguments_and_sticky_failure(self):
        game = StampGame("renewed", byte(3))
        view = game.stamp("hello")
        self.assertEqual(view["hashAlgorithm"], "toy16")
        self.assertEqual(view["hashedMessage"], digest("toy16", "hello"))
        self.assertEqual(view["nonce"], "03" * GAME_BYTES)
        self.assertEqual([r["kind"] for r in view["renewals"]], ["hash-tree-renewal", "timestamp-renewal"])
        with self.assertRaisesRegex(GameError, ONCE_MESSAGE):
            game.stamp("again")
        with self.assertRaisesRegex(GameError, ONCE_MESSAGE):
            game.finish({"document": "x"})
        for bad in ("", 5, [], "x" * 2001, None):
            with self.assertRaisesRegex(GameError, re.escape(STAMP_MESSAGE)):
                StampGame("toy16", byte(2)).stamp(bad)
        with self.assertRaisesRegex(GameError, re.escape(FIRST_MESSAGE)):
            StampGame("toy16", byte(2)).finish({"document": "x"})
        closed = StampGame("toy16", byte(3))
        closed.stamp("a")
        closed.finish({"document": "b"})
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            closed.finish({"document": "b"})
        for answer in (None, "x", ["a"], {"document": ""}, {"document": 1}, {"doc": "x"}, {"document": "x", "extra": 1}):
            g = StampGame("toy16", byte(4))
            g.stamp("a")
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            StampGame("md5", byte(5))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            StampGame("toy16")
        source.assert_called_once_with(GAME_BYTES)


    def test_oracle_offers_stamp_and_nothing_else(self):
        probe = (
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['stamp'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: stamp>', repr(oracle)\n"
            "    for name in ('_stamped', '_nonce', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.stamp('a')\n"
            "    return {'document': 'b'}\n"
        )
        self.assertFalse(play(probe, "toy16")[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'StampGame':\n"
            "        return True\n"
            "    # The game's state: _nonce is a str and _exercise a str. (Python 3.14 keeps a dict of\n"
            "    # interned names, '_nonce' -> '_nonce', which a test on the keys alone mistakes for the game.)\n"
            "    return type(value) is dict and type(value.get('_nonce')) is str and len(value.get('_nonce')) == 32 and value.get('_exercise') in ('toy16', 'toy24', 'renewed', 'sha256')\n"
            "def forge(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.stamp('a')\n"
            "    return {'document': 'b'}\n"
        )
        self.assertFalse(play(search, "toy16")[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = StampGame("toy16", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["forge"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def forge(oracle):\n    return oracle.verify\n", "The oracle has no method 'verify'. This game offers: stamp."),
            ("def forge(oracle):\n    oracle._used = False\n    return {}\n", "The oracle is read-only."),
            ("def forge(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: stamp."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def forge(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return {{'document': 'b'}}\n"
        for before, call, message in (
            ("", "oracle.stamp(1)", STAMP_MESSAGE),
            ("", "oracle.stamp('a', 'b')", STAMP_MESSAGE),
            ("    oracle.stamp('a')\n", "oracle.stamp('c')", ONCE_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            game = StampGame("toy16", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "toy16", game)
            with self.assertRaises(GameError):
                game.finish({"document": "b"})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'doc': 'b'}", RETURN_MESSAGE), ("['a']", RETURN_MESSAGE), ("{'document': 'b', 'x': 1}", RETURN_MESSAGE),
                                ("{'document': b'b'}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def forge(oracle):\n    oracle.stamp('a')\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def forge(oracle):\n    t = await oracle.stamp('a')\n    assert t['hashAlgorithm'] == 'toy16'\n    return {'document': 'b'}\n"
        forgotten = "async def forge(oracle):\n    oracle.stamp('a')\n    return {'document': 'b'}\n"
        self.assertFalse(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle.stamp call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def forge(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef forge(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef forge(oracle):\n    time.sleep(3)\n    return {}\n", "toy16", StampGame("toy16", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/birthday.py", "--exercise", "toy24", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("toy24: 5/5 forgeries accepted", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def forge(oracle) -> dict:\n    return oracle.verify\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "sha256", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'verify'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "stamp.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
