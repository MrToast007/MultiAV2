# Build context: multiav/plugins (docker build -f nsrl/Dockerfile .)
# The RDSv3 SQLite database is mounted at run time (see DATABASE_PATH in config.cfg).
# Download it from https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl
# and add indexes once so lookups stay fast:
#   sqlite3 rds.db "CREATE INDEX IF NOT EXISTS idx_file_sha1 ON FILE(sha1);
#                   CREATE INDEX IF NOT EXISTS idx_file_md5 ON FILE(md5);"
FROM python:3.13-slim-trixie

LABEL org.opencontainers.image.title="multiav-nsrl" \
      org.opencontainers.image.description="NSRL RDSv3 hash lookup for MultiAV"

ENV PYTHONPATH=/opt/multiav/common:/opt/multiav PYTHONDONTWRITEBYTECODE=1
COPY common /opt/multiav/common
COPY nsrl/engine.py /opt/multiav/engine.py
RUN sh /opt/multiav/common/install.sh scanner && mkdir -p /opt/nsrl

USER scanner
WORKDIR /malware
ENTRYPOINT ["avscan"]
CMD ["--version"]
