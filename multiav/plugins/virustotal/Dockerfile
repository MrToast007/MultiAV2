# Build context: multiav/plugins (docker build -f virustotal/Dockerfile .)
# The API key is passed at run time as VT_API_KEY; it is never baked into the image.
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-virustotal" \
      org.opencontainers.image.description="VirusTotal hash lookup for MultiAV"

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY virustotal/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
