#!/bin/sh
# Shared setup for every MultiAV scanner image. Run as root during docker build,
# after the engine module was copied to /opt/multiav/engine.py.
set -eu

SCANNER_USER="${1:-root}"

cat > /usr/local/bin/avscan <<'EOF'
#!/bin/sh
exec python3 -m multiav_plugin "$@"
EOF
chmod 0755 /usr/local/bin/avscan

mkdir -p /malware /opt/multiav
date -u +%Y%m%d > /opt/multiav/BUILDTIME

if [ "$SCANNER_USER" != "root" ]; then
    useradd --system --no-log-init --home-dir /opt/multiav --shell /usr/sbin/nologin "$SCANNER_USER"
    chown -R "$SCANNER_USER" /malware /opt/multiav
fi

# smoke test: the plugin must at least load and report its version
python3 -m multiav_plugin --version
