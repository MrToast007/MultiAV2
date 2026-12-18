# Vendor files for the mcafee image

MultiAV cannot download Trellix (McAfee) Command Line Scanner for Linux 64-bit for you. Put these files in this folder before building:

- The scanner archive, e.g. `cls-l64-706-e.tar.gz`, from your Trellix product grant or evaluation.

Virus definitions (DATs) are downloaded from Trellix's public update server (update.nai.com) during the build and by `avscan update`.

Everything in this folder except this README is ignored by git, so license files are never committed.
Only the `mcafee` image build can see this folder (see `mcafee/Dockerfile.dockerignore`).
Build from a local checkout (the default `PLUGIN_BUILD_CONTEXT`), not from a git URL, because these files are not in the repository.
