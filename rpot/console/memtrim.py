"""Give free heap memory back to the OS (RC-79, QA N-1).

The console runs in a 384 MiB container. Every request thread frees its SQLite page cache when the request ends
(SharedDB.release), and readers drop their caches whenever ingest changes the database. glibc keeps those freed
4 KiB pages inside its per-thread malloc arenas and does not return them to the kernel when live allocations sit
around them, so the process RSS only ever grows. In the lab (4-week DB, map / list reads plus 300 ev/s), 253 MiB was free
inside malloc while RSS stayed at 373 MiB after the load ended. One malloc_trim(0) took RSS down to 193 MiB.

Trimmer: a daemon thread that checks every EVERY_S seconds how much memory is free inside malloc (mallinfo2) and,
when that is at least MIN_FREE, calls malloc_trim(0) (glibc releases the free pages of every arena with
madvise; live memory is untouched). No-op where glibc is not the C library (musl, macOS): available is False.
The image also sets MALLOC_ARENA_MAX=2 (fewer arenas, less memory stranded per thread).
"""
import ctypes
import ctypes.util
import threading
import time

EVERY_S = 20.0          # s between two checks
MIN_FREE = 16 << 20     # bytes free inside malloc before a trim is worth it


class _MallInfo2(ctypes.Structure):
    _fields_ = [(n, ctypes.c_size_t) for n in ("arena", "ordblks", "smblks", "hblks", "hblkhd", "usmblks",
                                               "fsmblks", "uordblks", "fordblks", "keepcost")]


def _libc():
    try:
        lib = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6")
        trim = lib.malloc_trim
    except (OSError, AttributeError):
        return None, None
    trim.argtypes, trim.restype = [ctypes.c_size_t], ctypes.c_int
    info = getattr(lib, "mallinfo2", None)            # glibc >= 2.33
    if info is not None:
        info.argtypes, info.restype = [], _MallInfo2
    return trim, info


class Trimmer:
    def __init__(self, every=EVERY_S, min_free=MIN_FREE, log=None, clock=time.monotonic):
        self.every, self.min_free, self.clock = float(every), int(min_free), clock
        self.log = log or (lambda m: print(m, flush=True))
        self._trim, self._info = _libc()
        self._stop = threading.Event()
        self.thread = None
        self.trims = 0          # malloc_trim calls made (tests, diagnostics)
        self.checks = 0

    @property
    def available(self):
        return self._trim is not None

    def free_bytes(self):
        """Bytes free inside malloc (all arenas), or None when mallinfo2 is not there."""
        if self._info is None:
            return None
        return int(self._info().fordblks)

    def check(self):
        """One check: trim when enough is free (or when the amount cannot be read). -> trimmed?"""
        if self._trim is None:
            return False
        self.checks += 1
        free = self.free_bytes()
        if free is not None and free < self.min_free:
            return False
        self._trim(0)
        self.trims += 1
        return True

    def run(self):
        while not self._stop.wait(self.every):
            try:
                self.check()
            except Exception as e:          # noqa: BLE001  never take the console down for this
                self.log(f"[ReD-Pot manager] WARNING: memory trim failed: {type(e).__name__}")
                return

    def start(self):
        if self.available and self.thread is None:
            self.thread = threading.Thread(target=self.run, daemon=True, name="mem-trim")
            self.thread.start()
        return self

    def stop(self, wait=2.0):
        self._stop.set()
        if self.thread is not None:
            self.thread.join(wait)
