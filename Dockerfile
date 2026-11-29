# Dockerfile -- nervus' container image (ADR-0034), built by GitHub at each release for Intel/AMD and
# 64-bit ARM (.github/workflows/image.yml), and run by compose.yaml beside it.
#
# It installs exactly the tree it is built from, as install.sh does: named by tools/release-name, its
# libraries from requirements.lock with every file checked against its SHA-256, then nervus itself with
# nothing more fetched. The base is a Debian-based Python image named by its digest, so a build takes the
# same one until this line is changed. nervus runs as its own account, never as root; its files are
# root's, and the compose file runs it with them read-only.

FROM python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# What nervus runs besides Python: age, which locks its backups to the recovery key (ADR-0027);
# ssh-keygen, which makes its keys at setup; and ip, which reads the machine's addresses for setup's
# question and nervus' certificate.
RUN apt-get update \
 && apt-get install -y --no-install-recommends age openssh-client iproute2 \
 && rm -rf /var/lib/apt/lists/*

# nervus' own account, with no login. Its storage is a volume mounted at /var/lib/nervus.
RUN groupadd --system --gid 10001 nervus \
 && useradd --system --uid 10001 --gid nervus --home-dir /var/lib/nervus --no-create-home \
      --shell /usr/sbin/nologin nervus

COPY . /opt/nervus/tree

# The release's name first, from the tree as copied, which the start compares with the release that last
# ran on the storage (question 5); then the lock checked as this release's, and the venv built from it.
RUN python -I /opt/nervus/tree/tools/release-name --full /opt/nervus/tree > /opt/nervus/RELEASE \
 && python -I /opt/nervus/tree/tools/lock-libraries --check /opt/nervus/tree > /dev/null \
 && python -m venv /opt/nervus/.venv \
 && /opt/nervus/.venv/bin/pip install --no-cache-dir --quiet --require-hashes \
      -r /opt/nervus/tree/requirements.lock \
 && /opt/nervus/.venv/bin/pip install --no-cache-dir --quiet --no-deps --no-index --no-build-isolation \
      /opt/nervus/tree \
 && /opt/nervus/.venv/bin/pip check

# nervus' settings, in a systemd unit's shape, where nervus-ctl reads them; its drop-in folder a link into
# the storage, where setup writes the installation's own flags.
RUN install -d -m 0755 /etc/systemd/system \
 && install -m 0644 /opt/nervus/tree/deploy/container/nervus.service /etc/systemd/system/nervus.service \
 && ln -s /var/lib/nervus/nervus.service.d /etc/systemd/system/nervus.service.d \
 && install -d -o nervus -g nervus -m 0700 /var/lib/nervus

ENV PATH=/opt/nervus/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /var/lib/nervus
USER nervus
EXPOSE 8000 8443

# Up as its clients need it (ADR-0029 question 7): MCP and the web UI answering over HTTPS checked against
# nervus' own root, and its off switch readable. `docker compose up --wait` waits on it.
HEALTHCHECK --interval=30s --timeout=40s --start-period=90s --start-interval=2s --retries=3 \
    CMD ["nervus-container", "health"]

CMD ["nervus-container", "start"]
