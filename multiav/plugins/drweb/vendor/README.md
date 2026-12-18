# Vendor files for the drweb image

MultiAV cannot download Dr.Web for Linux 11.1 for you. Put these files in this folder before building:

- `drweb32.key` - your Dr.Web key file. A 30-day demo key from https://download.drweb.com/demoreq/ works.

The Dr.Web packages themselves come from Dr.Web's public apt repository during the build.

Everything in this folder except this README is ignored by git, so license files are never committed.
Only the `drweb` image build can see this folder (see `drweb/Dockerfile.dockerignore`).
Build from a local checkout (the default `PLUGIN_BUILD_CONTEXT`), not from a git URL, because these files are not in the repository.
