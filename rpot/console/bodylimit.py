"""Request body limits of the console's two HTTPS listeners (CE 1.0.2 pentest P-2 / P-3).

The console runs in a 384 MiB container and both listeners can be reachable before any login, so no request may
cost much memory before it is authenticated, and none may cost much after:

* Sizes are checked on Content-Length BEFORE the body is read (413). cheroot gets the same cap
  (max_request_body_size), so an over-size body is refused before the application runs.
* Sensor API: a decoy's POST /api/ingest is authenticated (who()) before its body is read; the body is then read in
  CHUNK pieces and a gzip body is inflated as a stream with a hard output cap (INGEST_MAX): never the whole 32 MiB of
  a 32 KB "gzip bomb". POST /api/enroll carries its credential (the one-time token) inside the JSON body, so it has
  to be parsed first: its body is capped at ENROLL_MAX (decompressed too), behind the per-address rate limit.
* Big bodies (past BIG_BODY decompressed) need one of BIG_SLOTS slots for read + parse, so parallel requests cannot
  multiply the peak. A request that gets no slot within BIG_WAIT s is answered 503 (the decoy retries the batch).
* UI port: UI_MAX for every route (the UI has no upload), LOGIN_MAX for /login, form part limits set.
* DrainUnread: a body the application did not read is discarded in CHUNK pieces before the answer goes out
  (cheroot reads the rest of an unread body in ONE read() call, i.e. one allocation of the whole remainder).

Sizes of real traffic: a decoy POST takes at most 500 events / 2 MiB of JSON (events.DRAIN_MAX_BYTES, measured with
json.dumps defaults, which is never smaller than the compact body that is sent); only one event larger than that goes
alone, and decoy events are capped field by field (clean()). INGEST_MAX = 2 x that batch cap. The relay forwards
the decoy's body as it is. Enrollment sends {"token", "info": {hostname, version}}: well under 1 KiB.
"""
import threading
import time
import zlib

KIB, MIB = 1024, 1024 * 1024
CHUNK = 64 * KIB
INGEST_MAX = 4 * MIB          # POST /api/ingest: decompressed JSON, and bytes on the wire
ENROLL_MAX = 16 * KIB         # POST /api/enroll: decompressed JSON, and bytes on the wire
SENSOR_OTHER_MAX = 4 * KIB    # any other sensor-API request (GET /api/config, /healthz): no body expected
UI_MAX = 64 * KIB             # every UI route (incident status note, fleet forms): no uploads in the UI
LOGIN_MAX = 4 * KIB           # POST /login: one token field (<= 200 characters are used)
FORM_PARTS = 16               # UI forms: field count limit (multipart; urlencoded parsing ignores it, so the
FORM_MEMORY = 16 * KIB        # body caps above are what bound /login)
BIG_BODY = 256 * KIB          # an ingest body past this (decompressed) needs a BodySlots slot
BIG_SLOTS = 2
BIG_WAIT = 5.0


class TooLarge(Exception):
    """Body over its cap (HTTP 413)."""


class BadBody(Exception):
    """Broken gzip stream or unsupported Content-Encoding (HTTP 400 / 415)."""

    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


class NoSlot(Exception):
    """No big-body slot free within the wait (HTTP 503, Retry-After)."""


class BodySlots:
    """At most `n` big bodies are read and parsed at once (a small semaphore; small bodies never wait)."""

    def __init__(self, n=BIG_SLOTS, wait=BIG_WAIT):
        self._sem = threading.BoundedSemaphore(n)
        self.n, self.wait = n, wait

    def hold(self):
        return _Hold(self)


class _Hold:
    """Context for one request: grow(size) takes a slot the first time `size` passes BIG_BODY."""

    def __init__(self, slots):
        self.slots, self.held = slots, False

    def grow(self, size):
        if not self.held and size > BIG_BODY:
            if not self.slots._sem.acquire(timeout=self.slots.wait):
                raise NoSlot("busy")
            self.held = True

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        if self.held:
            self.held = False
            self.slots._sem.release()
        return False


def content_length(environ):
    """Declared body size, None when absent (chunked or no body); -1 when malformed."""
    v = environ.get("CONTENT_LENGTH")
    if v in (None, ""):
        return None
    try:
        n = int(v)
    except ValueError:
        return -1
    return n if n >= 0 else -1


def encoding(environ):
    """'gzip' or 'identity'; anything else raises BadBody(415)."""
    e = (environ.get("HTTP_CONTENT_ENCODING") or "").strip().lower()
    if e in ("", "identity"):
        return "identity"
    if e == "gzip":
        return "gzip"
    raise BadBody("unsupported content encoding", 415)


def read_body(stream, limit, gz=False, declared=None, grow=None):
    """The request body, at most `limit` bytes on the wire AND after decompression, read in CHUNK pieces.
    gzip bodies are inflated as a stream: the output never grows past limit + 1 bytes before TooLarge.
    grow(n) is called with the decompressed size so far (BodySlots). Returns a bytearray (json.loads takes it)."""
    if declared is not None and (declared < 0 or declared > limit):
        raise TooLarge("payload too large")
    d = zlib.decompressobj(16 + zlib.MAX_WBITS) if gz else None
    out = bytearray()
    wire = 0
    while True:
        chunk = stream.read(CHUNK)
        if not chunk:
            break
        wire += len(chunk)
        if wire > limit:
            raise TooLarge("payload too large")
        if d is None:
            out += chunk
            if grow is not None:
                grow(len(out))
            continue
        if d.eof:
            raise BadBody("bad gzip")                   # data after the end of the gzip member
        buf = chunk
        while buf:                                      # inflate in CHUNK steps: a 64 KiB piece of a bomb may
            try:                                        # expand to megabytes; never more than CHUNK at once
                piece = d.decompress(buf, min(CHUNK, limit + 1 - len(out)))
            except zlib.error:
                raise BadBody("bad gzip") from None
            out += piece
            if len(out) > limit:
                raise TooLarge("payload too large")
            if grow is not None:
                grow(len(out))
            if d.eof:
                if d.unused_data:
                    raise BadBody("bad gzip")
                break
            buf = d.unconsumed_tail
    if d is not None and wire and not d.eof:
        raise BadBody("bad gzip")                       # truncated stream
    return out


class DrainUnread:
    """WSGI wrapper: after the application has answered, a request body it did not read is read and thrown away
    in CHUNK pieces (at most `cap` bytes; cheroot's own max_request_body_size refuses more), so the server does
    not read the remainder in one allocation. Only for a known Content-Length (cheroot never drains chunked)."""

    def __init__(self, app, cap):
        self.app, self.cap = app, cap

    def __call__(self, environ, start_response):
        status = []

        def sr(st, headers, exc_info=None):
            status.append(st)
            return start_response(st, headers, exc_info) if exc_info is not None else start_response(st, headers)
        res = self.app(environ, sr)
        if status and status[-1].startswith("413"):
            return res                    # cheroot closes the connection after a 413: nothing to drain
        inp = environ.get("wsgi.input")
        left = getattr(inp, "remaining", 0)
        if isinstance(left, int) and 0 < left <= self.cap:
            try:
                while inp.read(CHUNK):
                    pass
            except OSError:
                pass
        return res


# --------------------------------------------------------------------------------------- quiet client disconnects
CLIENT_GONE_ERRNOS = {9, 32, 103, 104, 107, 108, 110}     # EBADF EPIPE ECONNABORTED ECONNRESET ENOTCONN ESHUTDOWN ETIMEDOUT


def client_gone(exc):
    """True for the errors a socket raises when the client went away (aborted download, reset, TLS EOF)."""
    import ssl
    if isinstance(exc, (ConnectionError, ssl.SSLZeroReturnError, ssl.SSLEOFError)):
        return True
    if isinstance(exc, ssl.SSLError):
        return "EOF" in str(exc) or "BAD_LENGTH" in str(exc) or "SHUTDOWN" in str(exc).upper()
    return isinstance(exc, OSError) and exc.errno in CLIENT_GONE_ERRNOS


class QuietLog:
    """cheroot error_log replacement: a client that went away mid-response (e.g. an aborted export download) gives
    one short line, at most one per `every` s, instead of a traceback. Anything else is logged as cheroot does."""

    def __init__(self, name, orig, every=60.0, out=None, clock=time.monotonic):
        self.name, self.orig, self.every, self.out, self.clock = name, orig, every, out, clock
        self.last, self.skipped = None, 0
        self._lock = threading.Lock()

    def __call__(self, msg="", level=20, traceback=False):
        import sys
        exc = sys.exc_info()[1]
        if exc is not None and client_gone(exc):
            with self._lock:
                now = self.clock()
                if self.last is not None and now - self.last < self.every:
                    self.skipped += 1
                    return
                n, self.skipped, self.last = self.skipped, 0, now
            print(f"[ReD-Pot manager] {self.name}: a client closed its connection before the answer was complete "
                  f"({type(exc).__name__})" + (f" ({n} more since the last note)" if n else ""),
                  file=self.out or sys.stdout, flush=True)
            return
        self.orig(msg, level=level, traceback=traceback)
