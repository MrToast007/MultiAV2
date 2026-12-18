# Vendor files for the ikarus image

MultiAV cannot download IKARUS T3 command-line scanner for Linux for you. Put these files in this folder before building:

- `t3scan_l64` - the scanner binary.
- `libT3_l64.so` - the T3 engine library.
- `t3sigs.vdb` - the signature database.
- `t3update_l64` - optional, the updater (without it, update by replacing t3sigs.vdb and rebuilding).

IKARUS provides these files with a demo or commercial license on request. This image is experimental.

Everything in this folder except this README is ignored by git, so license files are never committed.
Only the `ikarus` image build can see this folder (see `ikarus/Dockerfile.dockerignore`).
Build from a local checkout (the default `PLUGIN_BUILD_CONTEXT`), not from a git URL, because these files are not in the repository.
