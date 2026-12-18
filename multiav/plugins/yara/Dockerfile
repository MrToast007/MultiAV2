# Build context: multiav/plugins (docker build -f yara/Dockerfile .)
# Rules: YARA Forge "core" set (https://github.com/YARAHQ/yara-forge), refreshed by `avscan update`.
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-yara" \
      org.opencontainers.image.description="YARA scanner with YARA Forge rules for MultiAV"

ARG YARA_PYTHON_VERSION=4.5.4
RUN pip install --no-cache-dir "yara-python==${YARA_PYTHON_VERSION}"

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY yara/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner \
    && su scanner -s /bin/sh -c "avscan update"

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
