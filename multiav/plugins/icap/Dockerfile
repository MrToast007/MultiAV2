# Build context: multiav/plugins (docker build -f icap/Dockerfile .)
# A thin client: the antivirus itself runs on your ICAP server. MultiAV passes ICAP_URL,
# ICAP_MODE and ICAP_NAME per [ICAP:<Name>] section in config.cfg.
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-icap" \
      org.opencontainers.image.description="ICAP antivirus client for MultiAV"

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY icap/icap_client.py /opt/multiav/icap_client.py
COPY icap/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
