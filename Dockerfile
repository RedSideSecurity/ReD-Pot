# ReD-Pot by RedSide Security — one image for console and every role sensor.
# Base image pinned by digest (RC-92, P-6): the multi-arch index digest of python:3.13-slim (Python 3.13.18, Debian,
# published 2026-11-24). A rebuilt or re-pushed tag cannot change what we build on. To bump (new Python patch or
# Debian security fixes), take the index digest of the tag and replace it here, then run the full suite:
#   docker buildx imagetools inspect python:3.13-slim        (first "Digest:" line = the index digest)
# Keep the tag in front of the digest: it documents the line we follow; Docker uses only the digest.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ARG SRC_SHA=unknown
ARG VERSION=dev
LABEL org.opencontainers.image.title="ReD-Pot" \
      org.opencontainers.image.description="ReD-Pot internal-network deception (console + decoy sensors) by RedSide Security" \
      org.opencontainers.image.source="https://github.com/RedSideSecurity/ReD-Pot" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="RedSide Security" \
      org.opencontainers.image.version="${VERSION}" \
      io.redside.src-sha256="${SRC_SHA}" \
      io.redside.edition="community"
# B8 (1.0.1): SQLite temp files (big sorts, e.g. a 24 h GROUP BY, ~19 MB at 350k events) go to the data volume, not
# the 16 MB /tmp tmpfs ("database or disk is full"). Read once when the process starts; the console creates the dir.
# RC-79: at most 2 glibc malloc arenas (default 8 per CPU): the console has ~60 threads, and memory freed in one
# arena could not be reused by another or given back (QA N-1, 384 MiB container).
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SQLITE_TMPDIR=/var/lib/rpot/tmp MALLOC_ARENA_MAX=2
WORKDIR /opt/rpot
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends libcap2-bin \
 && rm -rf /var/lib/apt/lists/* \
 && cp "$(readlink -f /usr/local/bin/python3)" /usr/local/bin/python-lowports \
 && setcap cap_net_bind_service=+ep /usr/local/bin/python-lowports \
 && useradd -r -u 10001 -d /var/lib/rpot -s /usr/sbin/nologin rpot \
 && mkdir -p /var/lib/rpot /etc/rpot /srv/rpot/baits /run/rpot && chown rpot:rpot /var/lib/rpot /run/rpot
# pip (with its vendored urllib3/msgpack) and bundled setuptools wheels are not needed at runtime: remove
RUN python -m pip uninstall -y pip setuptools wheel 2>/dev/null; \
    rm -rf /usr/local/lib/python3*/ensurepip /usr/local/lib/python3*/site-packages/setuptools* /usr/local/bin/pip* || true
COPY rpot ./rpot
COPY roles ./roles
COPY rpotctl.py ./
COPY deploy/entrypoint.sh /usr/local/bin/rpot
RUN chmod 755 /usr/local/bin/rpot
# F5: no setuid/setgid file may remain (a decoy RCE must not reach euid 0 through su/passwd/mount ...).
# Host-network decoys drop root with setpriv (util-linux) in the entrypoint: the build fails if it is missing.
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
 && test -z "$(find / -xdev -perm /6000 -type f)" \
 && command -v setpriv >/dev/null
USER rpot
# No image HEALTHCHECK (RC-92): this one image runs the console AND every decoy. A HEALTHCHECK would start a
# process every interval inside each decoy, as root in host-network decoys (they start as root and drop to uid
# 10001 in the entrypoint); a decoy must not get a recurring root process or a timing tell. Docker Compose does
# not act on the health status (no restart), and the installer already checks the console's /healthz itself
# after install and update. Stated explicitly so a base image can never bring one in.
HEALTHCHECK NONE
ENTRYPOINT ["rpot"]
CMD ["console"]
