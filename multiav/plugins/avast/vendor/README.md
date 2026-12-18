# Vendor files for the avast image

MultiAV cannot download Avast Business Antivirus for Linux for you. Put these files in this folder before building:

- `license.avastlic` - your license file. Get it from Avast with your activation code (the `avastlic` tool in the `avast-license` package can download it).

The Avast packages themselves come from Avast's public apt repository during the build.

Everything in this folder except this README is ignored by git, so license files are never committed.
Only the `avast` image build can see this folder (see `avast/Dockerfile.dockerignore`).
Build from a local checkout (the default `PLUGIN_BUILD_CONTEXT`), not from a git URL, because these files are not in the repository.
