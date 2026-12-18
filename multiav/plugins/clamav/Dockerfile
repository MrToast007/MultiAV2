# Build context: multiav/plugins (docker build -f clamav/Dockerfile .)
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-clamav" \
      org.opencontainers.image.description="ClamAV scanner for MultiAV"

RUN apt-get update -qq \
    && apt-get install -yq --no-install-recommends clamav clamav-freshclam ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY clamav/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner \
    && chown -R scanner /var/lib/clamav /var/log/clamav \
    && su scanner -s /bin/sh -c "freshclam --stdout" \
    && su scanner -s /bin/sh -c "date -u +%Y%m%d > /opt/multiav/UPDATED"

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
