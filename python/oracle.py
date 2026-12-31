"""Public constructor and shared fixture adapter."""

from labkit.game import StampGame, fixture_result


def create_game(exercise="toy16", random_bytes=None):
    """Create one fresh game: you get one document stamped."""
    return StampGame(exercise) if random_bytes is None else StampGame(exercise, random_bytes)


__all__ = ["create_game", "fixture_result"]
