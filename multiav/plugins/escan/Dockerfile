# Build context: multiav/plugins (docker build -f escan/Dockerfile .)
# Needs the eScan for Linux .deb package(s) from MicroWorld (eScan): put them in escan/vendor/.
# eScan's installer and update behaviour inside containers is unverified; treat as experimental.
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-escan" \
      org.opencontainers.image.description="eScan for Linux for MultiAV (experimental)"

COPY common/require-vendor-files.sh /usr/local/sbin/require-vendor-files
COPY escan/vendor/ /tmp/vendor/
RUN sh /usr/local/sbin/require-vendor-files escan "*.deb" \
    && apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends /tmp/vendor/*.deb \
    && rm -rf /tmp/vendor /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY escan/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh \
    && avscan update

WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
