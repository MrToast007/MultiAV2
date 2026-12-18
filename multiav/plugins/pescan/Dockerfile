# Build context: multiav/plugins (docker build -f pescan/Dockerfile .)
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-pescan" \
      org.opencontainers.image.description="PE file analysis (pefile) for MultiAV"

ARG PEFILE_VERSION=2024.8.26
RUN pip install --no-cache-dir "pefile==${PEFILE_VERSION}"

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY pescan/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
