# Build context: multiav/plugins (docker build -f windows-defender/Dockerfile .)
# Runs Microsoft's mpengine.dll through https://github.com/taviso/loadlibrary (x64 client).
# The engine and definitions are downloaded from Microsoft at build and update time; check
# Microsoft's terms for your use before enabling this scanner.
# loadlibrary compiles with -march=native, so build the image on the host that runs it.
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-windows-defender" \
      org.opencontainers.image.description="Microsoft Defender engine via loadlibrary for MultiAV"

ARG LOADLIBRARY_REF=master

RUN apt-get update -qq \
    && apt-get install -yq --no-install-recommends \
       build-essential cmake git ca-certificates curl cabextract libimage-exiftool-perl \
    && git clone https://github.com/taviso/loadlibrary.git /opt/loadlibrary \
    && cd /opt/loadlibrary \
    && git checkout "$LOADLIBRARY_REF" \
    && git submodule update --init --recursive \
    && make mpclient_x64 \
    && mkdir -p engine/x64 \
    && curl -fsSL -o /tmp/mpam-fe.exe "https://go.microsoft.com/fwlink/?LinkID=121721&arch=x64" \
    && cabextract -q -d engine/x64 /tmp/mpam-fe.exe \
    && rm /tmp/mpam-fe.exe \
    && apt-get purge -y --auto-remove build-essential cmake git \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY windows-defender/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner \
    && chown -R scanner /opt/loadlibrary/engine \
    && su scanner -s /bin/sh -c "date -u +%Y%m%d > /opt/multiav/UPDATED"

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
