"""Test stand-in for the installer's database helper container (RC-111).

The real helper (redpot_install.db_helper) runs the child code in a throwaway container as uid/gid DECOY_UID (10001)
with the console volume and a fresh output dir bind-mounted. The child refuses to run as root (_CHILD_PRELUDE.open_db).

The stand-in runs the same child code (prelude included) as a local process, with the container paths mapped to the
test files:
  * as a non-root user (the lab runs the suite as uid 10001): as that user, the prelude's owner check set to its uid;
  * as root (CI runs the suite with sudo): like `docker run --user 10001:10001`, the child drops to DECOY_UID before
    any of the child code runs. The fixture database files are given to DECOY_UID (as rpotctl compose leaves the
    console volume), and the test directories above the database and the output dir get o+x (search only) for the run,
    since a bind mount needs no path walk but a local process does. The modes are restored afterwards. Only
    directories inside the test's own temp root (itself strictly inside the temp dir) are touched.
"""
import contextlib
import os
import subprocess
import sys
import tempfile

ROOT_HOST = os.geteuid() == 0 or os.getegid() == 0


def helper_uid(R):
    """uid the stand-in child runs as (= what the installer must expect as the owner of the copy)."""
    return R.DECOY_UID if ROOT_HOST else os.geteuid()


class NonRootOs:
    """`os` for the prelude executed in-process by a root test run: geteuid/getegid report `uid`, the rest is os."""

    def __init__(self, uid):
        self.geteuid = self.getegid = lambda: uid

    def __getattr__(self, name):
        return getattr(os, name)


def give_to_helper(R, db):
    """As root: the fixture database (+ -wal/-shm) owned by DECOY_UID, as the console container leaves it."""
    if not ROOT_HOST:
        return
    for f in (db, db + "-wal", db + "-shm"):
        if os.path.lexists(f) and not os.path.islink(f):
            os.chown(f, R.DECOY_UID, R.DECOY_UID, follow_symlinks=False)


def _inside(p, top):
    return p != top and p.startswith(top.rstrip("/") + "/")


@contextlib.contextmanager
def _searchable(paths, top):
    """As root: o+x on every directory from `top` (included) down to each of `paths` (included), restored after."""
    top = os.path.realpath(top)
    if not ROOT_HOST:
        yield
        return
    if not _inside(top, os.path.realpath(tempfile.gettempdir())):
        raise AssertionError(f"stand-in: the test root {top} is not a temp directory")
    saved = {}
    try:
        for p in paths:
            p = os.path.realpath(p)
            if not (p == top or _inside(p, top)):
                raise AssertionError(f"stand-in: {p} is not inside the test root {top}")
            chain = []
            while p != top:
                chain.append(p)
                p = os.path.dirname(p)
            chain.append(top)
            for d in chain:
                if d in saved or not os.path.isdir(d) or os.path.islink(d):
                    continue
                if not (d == top or _inside(d, top)):
                    raise AssertionError(f"stand-in: refusing to change {d}")
                mode = os.lstat(d).st_mode & 0o7777
                saved[d] = mode
                os.chmod(d, mode | 0o001)
        yield
    finally:
        for d, mode in saved.items():
            with contextlib.suppress(OSError):
                os.chmod(d, mode)


def child_argv(R, code, args, db, out_dir):
    """argv of the local child: the container paths mapped to the fixture, the prelude's owner uid = helper_uid()."""
    uid = helper_uid(R)
    prelude = R._CHILD_PRELUDE
    marker = f"\nUID = {R.DECOY_UID}\n"
    if marker not in prelude:
        raise AssertionError("stand-in: _CHILD_PRELUDE no longer sets UID as expected")
    prelude = prelude.replace(marker, f"\nUID = {uid}\n", 1)
    drop = (f"import os as _o\n_o.setgroups([])\n_o.setgid({uid})\n_o.setuid({uid})\n"
            f"assert _o.geteuid() == {uid} and _o.getegid() == {uid}\n") if ROOT_HOST else ""
    a = [db if x == R.HELPER_DB else (out_dir + x[len(R.HELPER_OUT):] if out_dir and x.startswith(R.HELPER_OUT + "/")
                                      else x) for x in args]
    return [sys.executable, "-I", "-c", drop + prelude + code, *a]


def run_child(R, code, args, timeout, db, top, out_dir=None, heartbeat=None, streaming=True):
    """Run the helper child for `code` like db_helper does. top = the test's temp root (see module doc)."""
    argv = child_argv(R, code, args, db, out_dir)
    give_to_helper(R, db)
    with _searchable([os.path.dirname(db)] + ([out_dir] if out_dir else []), top):
        if streaming:
            return R.run_streaming(argv, timeout, heartbeat)
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
