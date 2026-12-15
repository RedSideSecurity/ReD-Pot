"""Cursors and pages of the console read API (CE 1.0.2, API v2).

A page is {rows, next, partial, scanned_to_ts}. `next` is an opaque cursor: base64url (no padding) of a JSON list of
at most 3 ints / short timestamp strings, at most CURSOR_MAX characters. The length and alphabet are checked BEFORE
anything is decoded, then the decoded list is checked item by item; anything else raises BadCursor (HTTP 400
{"error": "bad_cursor"}, fixed text). A cursor that points below the retained data simply gives an empty last page.
"""
import base64
import json
import re
from collections import namedtuple

CURSOR_MAX = 64
ID_MAX = (1 << 53) - 1        # largest id a cursor carries (also exact in JavaScript)
_ALPHABET = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_TS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{1,15}Z?", re.ASCII)

Page = namedtuple("Page", "rows next partial scanned_to_ts")


class BadCursor(ValueError):
    """Malformed cursor (HTTP 400 {"error": "bad_cursor"})."""


def enc(items):
    raw = json.dumps(list(items), separators=(",", ":")).encode("ascii")
    s = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if len(s) > CURSOR_MAX:
        raise ValueError("cursor too long")
    return s


def dec(s, kinds):
    """Decode cursor `s` whose items have the kinds in `kinds` (a tuple of "int" / "ts", or a set of such tuples:
    one of them must match). -> list. BadCursor on anything else."""
    if not isinstance(s, str) or len(s) > CURSOR_MAX or not _ALPHABET.fullmatch(s):
        raise BadCursor("bad cursor")
    try:
        v = json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        raise BadCursor("bad cursor") from None
    options = kinds if isinstance(kinds, (set, frozenset)) else {tuple(kinds)}
    if isinstance(v, list):
        for k in options:
            if len(v) == len(k) and all(_ok(x, t) for x, t in zip(v, k)):
                return v
    raise BadCursor("bad cursor")


def _ok(x, kind):
    if kind == "int":
        return type(x) is int and 0 <= x <= ID_MAX
    if kind == "ts":
        return isinstance(x, str) and _TS.fullmatch(x) is not None
    return False


def as_dict(p):
    d = {"rows": p.rows, "next": p.next, "partial": bool(p.partial)}
    if p.partial and p.scanned_to_ts:
        d["scanned_to_ts"] = p.scanned_to_ts
    return d
