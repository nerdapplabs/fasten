"""The limit rule every stream and audit read shares (persistent-streams §4)."""
from __future__ import annotations


def read_limit(limit: int) -> int:
    """``limit`` when it is a whole number of 1 or more. A read with a limit of
    zero or less is refused (persistent-streams §4), so a caller's mistake is
    an error, not an empty page."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError(f"fasten: limit must be a whole number of 1 or more (got {limit!r})")
    return limit
