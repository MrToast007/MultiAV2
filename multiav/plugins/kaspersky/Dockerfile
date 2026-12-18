# Build context: multiav/plugins (docker build -f kaspersky/Dockerfile .)
# Needs Kaspersky Endpoint Security for Linux 12 (kesl_*.deb) and a license key file (*.key):
# put both in kaspersky/vendor/. KESL is built for systemd hosts, so this image is experimental.
# Kaspersky software and updates are banned for US customers (since 29 Sep 2024).
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-kaspersky" \
      org.opencontainers.image.description="Kaspersky Endpoint Security for Linux for MultiAV (experimental)"

COPY common/require-vendor-files.sh /usr/local/sbin/require-vendor-files
COPY kaspersky/vendor/ /tmp/vendor/
COPY kaspersky/autoinstall.ini /tmp/autoinstall.ini
RUN sh /usr/local/sbin/require-vendor-files kaspersky "kesl_*.deb" "*.key" \
    && apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends perl /tmp/vendor/kesl_*.deb \
    && key_file="$(ls /tmp/vendor/*.key | head -n 1)" \
    && sed -i "s|@LICENSE_KEY@|${key_file}|" /tmp/autoinstall.ini \
    && /opt/kaspersky/kesl/bin/kesl-setup.pl --autoinstall=/tmp/autoinstall.ini \
    && rm -rf /tmp/vendor /tmp/autoinstall.ini /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY kaspersky/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh

WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
