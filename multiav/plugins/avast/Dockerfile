# Build context: multiav/plugins (docker build -f avast/Dockerfile .)
# Needs your Avast Business Antivirus for Linux license: put license.avastlic in avast/vendor/.
# Packages come from Avast's public repository (https://repo.avcdn.net/linux-av/deb).
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-avast" \
      org.opencontainers.image.description="Avast Business Antivirus for Linux for MultiAV"

COPY common/require-vendor-files.sh /usr/local/sbin/require-vendor-files
COPY avast/vendor/ /tmp/vendor/
RUN sh /usr/local/sbin/require-vendor-files avast license.avastlic \
    && apt-get update -qq \
    && apt-get install -yq --no-install-recommends ca-certificates curl \
    && curl -fsSL -o /etc/apt/trusted.gpg.d/avast.asc https://repo.avcdn.net/linux-av/doc/avast-gpg-key.asc \
    && echo "deb https://repo.avcdn.net/linux-av/deb debian-trixie release" > /etc/apt/sources.list.d/avast.list \
    && apt-get update -qq \
    && apt-get install -yq --no-install-recommends avast \
    && install -m 0640 /tmp/vendor/license.avastlic /etc/avast/license.avastlic \
    && rm -rf /tmp/vendor /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY avast/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh \
    && avscan update

WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
