"""Operator setting for the decoy event flood limits (the emit gate in rpot/common/events.py).

`install.sh decoy-limits [--bulk-rate N] [--other-rate N] [--per-source-min N]` stores the chosen values:
  manager host       rpot.json  "floodgate": {"bulk_rate": N, "other_rate": N, "per_source_min": N}
  remote decoy host  conf/floodgate.json (root 0600, the same object)
and every decoy compose generator (rpotctl compose_text, the installer's sensor compose text and its update path)
writes them into each decoy's environment as RPOT_EMIT_*.

Only values that differ from the default are stored, and a variable is written only when it is stored: a default
install keeps a byte-identical compose file (an update recreates no decoy for it), and the decoy's own defaults stay
the single source when nothing is set.

Stdlib only: the installer loads this file by path (it never imports the rpot package); rpotctl imports it."""

# key in the stored object, environment variable, min, max, default, command-line flag
LIMITS = (
    ("bulk_rate", "RPOT_EMIT_BULK_RATE", 10, 2000, 50, "--bulk-rate"),
    ("other_rate", "RPOT_EMIT_OTHER_RATE", 10, 5000, 100, "--other-rate"),
    ("per_source_min", "RPOT_EMIT_PER_SOURCE_MIN", 15, 6000, 60, "--per-source-min"),
)
KEYS = tuple(x[0] for x in LIMITS)
ENV_NAMES = tuple(x[1] for x in LIMITS)
DEFAULTS = {x[0]: x[4] for x in LIMITS}
CONFIG_KEY = "floodgate"            # rpot.json
CONF_FILE = "floodgate.json"        # remote decoy host: <dir>/conf/floodgate.json
FILE_MAX = 4096
UNITS = {"bulk_rate": "bulk events/s per decoy", "other_rate": "other events/s per decoy",
         "per_source_min": "bulk events/min per type + source"}
_BY_KEY = {x[0]: x for x in LIMITS}


def _bounds_text(key):
    _k, _e, lo, hi, default, flag = _BY_KEY[key]
    return flag, f"a whole number in {lo}..{hi} (default {default})"


def check_value(key, v):
    """A stored or requested value -> int, or ValueError naming the flag and its bounds (a bool is never an int)."""
    _k, _e, lo, hi, _d, _f = _BY_KEY[key]
    if type(v) is not int or not lo <= v <= hi:
        flag, txt = _bounds_text(key)
        raise ValueError(f"{flag} {str(v)[:20]!r}: {txt}")
    return v


def parse_arg(key, text):
    """A command-line value: 1-6 ASCII decimal digits only (no sign, spaces, 0x or 1e3), then the bounds."""
    t = "" if text is None else str(text)
    if not (1 <= len(t) <= 6 and t.isascii() and t.isdigit()):
        flag, txt = _bounds_text(key)
        raise ValueError(f"{flag} {t[:20]!r}: {txt}")
    return check_value(key, int(t))


def clean(obj):
    """Stored object (rpot.json "floodgate" / conf/floodgate.json, maybe edited by hand) -> (values, problems).
    values: known keys with valid non-default values only (what the generators write); problems: one text per
    ignored entry. None = nothing set."""
    if obj is None:
        return {}, []
    if not isinstance(obj, dict):
        return {}, [f"{CONFIG_KEY} is not an object: ignored (defaults in effect)"]
    out, bad = {}, []
    for k, v in obj.items():
        if k not in _BY_KEY:
            bad.append(f"{CONFIG_KEY}.{str(k)[:40]}: unknown setting, ignored")
            continue
        try:
            v = check_value(k, v)
        except ValueError as e:
            bad.append(f"{CONFIG_KEY}.{k}: {e}; ignored (default {DEFAULTS[k]} in effect)")
            continue
        if v != DEFAULTS[k]:
            out[k] = v
    return {k: out[k] for k in KEYS if k in out}, bad


def merge(cur, changes):
    """Clean values + changes {key: int} -> the new clean values (a value equal to its default is dropped)."""
    new = dict(cur or {})
    for k, v in (changes or {}).items():
        check_value(k, v)
        if v == DEFAULTS[k]:
            new.pop(k, None)
        else:
            new[k] = v
    return {k: new[k] for k in KEYS if k in new}


def effective(values):
    """The limits a decoy runs with: stored values over the defaults."""
    return {k: (values or {}).get(k, DEFAULTS[k]) for k in KEYS}


def env_pairs(values):
    """[(ENV_NAME, "N")] for the stored values only, in a fixed order. Validated again here, so only an int within
    bounds ever reaches a compose file (no YAML injection from a hand-edited file)."""
    return [(env, str(check_value(k, values[k]))) for k, env, *_ in LIMITS if k in (values or {})]


def env_lines(values, indent=6):
    """Compose `environment:` lines for env_pairs(values)."""
    return [f"{' ' * indent}{env}: \"{v}\"" for env, v in env_pairs(values)]


def describe(values):
    """Text lines for `install.sh decoy-limits` (show)."""
    eff = effective(values)
    out = []
    for k, env, lo, hi, default, flag in LIMITS:
        src = "set" if k in (values or {}) else "default"
        out.append(f"{flag:<17} {eff[k]:>5}  {UNITS[k]:<34} ({src}; default {default}, allowed {lo}..{hi}; {env})")
    return out
