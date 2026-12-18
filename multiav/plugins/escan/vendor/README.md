# Vendor files for the escan image

MultiAV cannot download eScan for Linux for you. Put these files in this folder before building:

- The eScan for Linux `.deb` package(s) for amd64 from MicroWorld (eScan).

This image is experimental: eScan's installer and updater were not tested in containers.

Everything in this folder except this README is ignored by git, so license files are never committed.
Only the `escan` image build can see this folder (see `escan/Dockerfile.dockerignore`).
Build from a local checkout (the default `PLUGIN_BUILD_CONTEXT`), not from a git URL, because these files are not in the repository.
