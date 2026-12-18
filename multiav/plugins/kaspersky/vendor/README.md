# Vendor files for the kaspersky image

MultiAV cannot download Kaspersky Endpoint Security for Linux 12 for you. Put these files in this folder before building:

- `kesl_*.deb` - the KESL package for Debian/Ubuntu, amd64.
- `*.key` - your license key file (a trial key works where trials are offered).

KESL is designed for systemd hosts; this image starts its service by hand and is experimental. Kaspersky products and updates are banned for US customers since 29 September 2024.

Everything in this folder except this README is ignored by git, so license files are never committed.
Only the `kaspersky` image build can see this folder (see `kaspersky/Dockerfile.dockerignore`).
Build from a local checkout (the default `PLUGIN_BUILD_CONTEXT`), not from a git URL, because these files are not in the repository.
