# Build context: multiav/plugins (docker build -f floss/Dockerfile .)
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-floss" \
      org.opencontainers.image.description="Mandiant FLOSS string extraction for MultiAV"

ARG FLOSS_VERSION=3.2.0
RUN apt-get update -qq \
    && apt-get install -yq --no-install-recommends ca-certificates curl unzip \
    && curl -fsSL -o /tmp/floss.zip \
       "https://github.com/mandiant/flare-floss/releases/download/v${FLOSS_VERSION}/floss-v${FLOSS_VERSION}-linux.zip" \
    && unzip -q /tmp/floss.zip -d /usr/local/bin \
    && chmod 0755 /usr/local/bin/floss \
    && rm /tmp/floss.zip \
    && apt-get purge -y --auto-remove curl unzip \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY floss/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
