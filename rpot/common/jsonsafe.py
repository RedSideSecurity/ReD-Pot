"""JSON without NaN / Infinity (pentest re-test R-4, CE 1.0.2).

Python's json module reads and writes the non-standard tokens NaN, Infinity and -Infinity (and turns an overflowing
number such as 1e999 into inf). A browser's JSON.parse refuses them, so one stored event holding such a value broke
the whole Events view, and alerts.json got lines that are not JSON.

* loads_strict(): the sensor API. A non-finite number is refused (NonFinite, a ValueError).
* loads_lenient(): rows stored before this fix. A non-finite number comes back as its text ("NaN", "Infinity", ...),
  so the console shows it as text instead of failing.
* finite() / dumps_safe(): every JSON the console writes (API answers, map cache, alert lines, the events table)
  is standard JSON; a non-finite float in it is written as its text.
"""
import json
import math


class NonFinite(ValueError):
    """A NaN / Infinity / -Infinity token, or a number too big for a float."""


def _reject_constant(name):
    raise NonFinite(name)


def _strict_float(s):
    v = float(s)
    if not math.isfinite(v):
        raise NonFinite(s[:32])
    return v


def loads_strict(raw):
    """json.loads that refuses NaN, Infinity, -Infinity and numbers that overflow to inf (raises NonFinite)."""
    return json.loads(raw, parse_constant=_reject_constant, parse_float=_strict_float)


def _float_or_text(s):
    v = float(s)
    return v if math.isfinite(v) else s


def loads_lenient(text):
    """json.loads for stored text: non-finite numbers come back as their text, never as a float."""
    return json.loads(text, parse_constant=str, parse_float=_float_or_text)


def _ftext(v):
    return "NaN" if v != v else ("Infinity" if v > 0 else "-Infinity")


def finite(v):
    """`v` with every non-finite float (in dicts, lists and tuples) replaced by its text."""
    if isinstance(v, float):
        return v if math.isfinite(v) else _ftext(v)
    if isinstance(v, dict):
        return {k: finite(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [finite(x) for x in v]
    return v


def dumps_safe(obj, **kw):
    """json.dumps that always gives standard JSON. The common case costs one dump (allow_nan=False); only an object
    holding a non-finite float is copied through finite() and dumped again."""
    kw["allow_nan"] = False
    try:
        return json.dumps(obj, **kw)
    except ValueError:
        return json.dumps(finite(obj), **kw)
