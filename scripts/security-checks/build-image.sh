#!/usr/bin/env bash
# Builds one of the repo's images. Usage: build-image.sh <tag> <build-context> [docker build args...]
# The one place the actual `docker build` invocation lives -- CI and local runs call this instead
# of duplicating the command, so a built image is byte-for-byte the same regardless of caller.
# Extra args pass straight to `docker build` (e.g. --build-arg AIDW_LATEST_REFRESH=<run id>).
# --pull: always build on the newest base image (mcr.microsoft.com/dotnet/sdk:10.0 floats on .NET
# security patches). A cached base layer kept a fixed .NET 10.0.10 runtime in the image after
# 10.0.13 shipped the fix for GHSA-846f-f764-76mx, and NuGet audit then failed every .NET restore.
set -euo pipefail

TAG="$1"
CONTEXT="$2"
shift 2
docker build --pull "$@" -t "$TAG" "$CONTEXT"
