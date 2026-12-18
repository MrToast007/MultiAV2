#!/bin/sh
# Fail the docker build with a clear message when a licensed engine's vendor
# files were not supplied. Usage: require-vendor-files.sh ENGINE PATTERN...
set -eu

ENGINE="$1"
shift
for pattern in "$@"; do
    # shellcheck disable=SC2086
    if ! ls /tmp/vendor/$pattern >/dev/null 2>&1; then
        echo "MultiAV: the $ENGINE image needs vendor files that are not in the repository." >&2
        echo "MultiAV: missing /tmp/vendor/$pattern; see multiav/plugins/$ENGINE/vendor/README.md" >&2
        exit 1
    fi
done
