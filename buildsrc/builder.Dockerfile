# The build environment of the SBOM connector's Go programs: Debian bookworm
# (glibc 2.36, older than the edge image's, so the programs run there) with
# the aarch64 cross-compiler for the arm64 package.
ARG GO_IMAGE
FROM ${GO_IMAGE}
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
 && rm -rf /var/lib/apt/lists/*
