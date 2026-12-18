# Build context: multiav/plugins (docker build -f ikarus/Dockerfile .)
# Needs the IKARUS T3 Linux files from IKARUS (demo or licensed): t3scan_l64, libT3_l64.so,
# t3sigs.vdb and, for updates, t3update_l64. Put them in ikarus/vendor/. Experimental.
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-ikarus" \
      org.opencontainers.image.description="IKARUS T3 scanner for MultiAV (experimental)"

COPY common/require-vendor-files.sh /usr/local/sbin/require-vendor-files
COPY ikarus/vendor/ /tmp/vendor/
RUN sh /usr/local/sbin/require-vendor-files ikarus t3scan_l64 libT3_l64.so t3sigs.vdb \
    && mkdir -p /opt/ikarus \
    && find /tmp/vendor -maxdepth 1 -type f ! -name README.md -exec cp {} /opt/ikarus/ \; \
    && chmod 0755 /opt/ikarus/t3scan_l64 \
    && if [ -f /opt/ikarus/t3update_l64 ]; then chmod 0755 /opt/ikarus/t3update_l64; fi \
    && rm -rf /tmp/vendor

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1 \
    LD_LIBRARY_PATH=/opt/ikarus
COPY common /opt/multiav/common
COPY ikarus/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner \
    && chown -R scanner /opt/ikarus \
    && su scanner -s /bin/sh -c "date -u +%Y%m%d > /opt/multiav/UPDATED"

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
