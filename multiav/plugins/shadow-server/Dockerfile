# Build context: multiav/plugins (docker build -f shadow-server/Dockerfile .)
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-shadow-server" \
      org.opencontainers.image.description="Shadowserver Bin Check lookup for MultiAV"

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY shadow-server/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
