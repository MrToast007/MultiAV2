# Build context: multiav/plugins (docker build -f drweb/Dockerfile .)
# Needs a Dr.Web key file: put drweb32.key in drweb/vendor/ (a 30-day demo key works).
# Packages come from Dr.Web's public repository (https://repo.drweb.com/drweb/debian).
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-drweb" \
      org.opencontainers.image.description="Dr.Web for Linux for MultiAV"

ARG DRWEB_RELEASE=11.1
COPY common/require-vendor-files.sh /usr/local/sbin/require-vendor-files
COPY drweb/vendor/ /tmp/vendor/
RUN sh /usr/local/sbin/require-vendor-files drweb drweb32.key \
    && apt-get update -qq \
    && apt-get install -yq --no-install-recommends ca-certificates curl gnupg \
    && curl -fsSL https://repo.drweb.com/drweb/drweb.key | gpg --dearmor -o /etc/apt/trusted.gpg.d/drweb.gpg \
    && echo "deb https://repo.drweb.com/drweb/debian ${DRWEB_RELEASE} non-free" > /etc/apt/sources.list.d/drweb.list \
    && apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends drweb-file-servers \
    && install -m 0640 /tmp/vendor/drweb32.key /etc/opt/drweb.com/drweb32.key \
    && rm -rf /tmp/vendor /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY drweb/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh \
    && avscan update

WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
