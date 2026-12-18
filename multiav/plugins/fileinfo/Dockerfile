# Build context: multiav/plugins (docker build -f fileinfo/Dockerfile .)
# TrID (https://mark0.net/soft-trid-e.html) is AGPL-3.0 code with definitions free for
# non-commercial use only. Build with --build-arg INCLUDE_TRID=0 to leave it out. If mark0.net
# cannot be reached (it may refuse some cloud networks), the image is built without TrID and
# reports "TrID is not installed in this image"; the other tools still work.
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-fileinfo" \
      org.opencontainers.image.description="libmagic, ssdeep, TrID and ExifTool for MultiAV"

ARG INCLUDE_TRID=1
ARG PPDEEP_VERSION=20260221

RUN apt-get update -qq \
    && apt-get install -yq --no-install-recommends file libimage-exiftool-perl ca-certificates curl unzip \
    && pip install --no-cache-dir "ppdeep==${PPDEEP_VERSION}" \
    && if [ "$INCLUDE_TRID" = "1" ]; then \
         if curl -fsSL -o /tmp/trid.zip https://mark0.net/download/trid.zip \
            && curl -fsSL -o /tmp/triddefs.zip https://mark0.net/download/triddefs.zip \
            && unzip -tq /tmp/trid.zip && unzip -tq /tmp/triddefs.zip; then \
           mkdir -p /opt/trid \
           && unzip -q /tmp/trid.zip -d /opt/trid \
           && unzip -q /tmp/triddefs.zip -d /opt/trid; \
         else \
           echo "WARNING: could not download TrID from mark0.net; building FileInfo without TrID" >&2; \
         fi; \
         rm -f /tmp/trid.zip /tmp/triddefs.zip; \
       fi \
    && apt-get purge -y --auto-remove unzip \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY fileinfo/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner \
    && if [ -d /opt/trid ]; then chown -R scanner /opt/trid; fi \
    && su scanner -s /bin/sh -c "date -u +%Y%m%d > /opt/multiav/UPDATED"

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
