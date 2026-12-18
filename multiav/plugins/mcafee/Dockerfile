# Build context: multiav/plugins (docker build -f mcafee/Dockerfile .)
# Needs the Trellix Command Line Scanner for Linux 64-bit (e.g. cls-l64-706-e.tar.gz, from your
# Trellix grant or evaluation): put the .tar.gz in mcafee/vendor/. DATs are then downloaded
# from Trellix's public common updater by `avscan update`.
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-mcafee" \
      org.opencontainers.image.description="Trellix (McAfee) Command Line Scanner for MultiAV"

COPY common/require-vendor-files.sh /usr/local/sbin/require-vendor-files
COPY mcafee/vendor/ /tmp/vendor/
RUN sh /usr/local/sbin/require-vendor-files mcafee "*.tar.gz" \
    && mkdir -p /usr/local/uvscan \
    && for archive in /tmp/vendor/*.tar.gz; do tar -xzf "$archive" -C /usr/local/uvscan; done \
    && test -x /usr/local/uvscan/uvscan \
    && rm -rf /tmp/vendor

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1 \
    LD_LIBRARY_PATH=/usr/local/uvscan
COPY common /opt/multiav/common
COPY mcafee/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner \
    && chown -R scanner /usr/local/uvscan \
    && su scanner -s /bin/sh -c "avscan update"

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
