#!/usr/bin/env bash
# For a set of paths, the sha256 THE IMAGE HAS -- read from a fresh container
# that has never been touched, so it cannot have drifted.
#
#   pristine-hashes.sh <image> <paths-file>   ->  TSV: <path>\t<sha256|MISSING>
#
# This is the ground truth the runtime inventory is diffed against for any path
# the SBOM does not name. A path that is not in the image at all is the
# strongest possible statement of drift: code is executing that did not exist
# when the SBOM was taken.
#
# The paths go in through `docker run -e`, not through a `VAR=x docker run ...`
# prefix. The framework's preamble names that exact mistake: in
# `VAR=x cmd --file $VAR/f` the expansion happens BEFORE the assignment, so the
# command reads a path nobody was testing. Here the expansion happens inside the
# container, in a single-quoted script, from an environment variable docker set.
set -euo pipefail

IMAGE="${1:?usage: pristine-hashes.sh <image> <paths-file>}"
PATHS_FILE="${2:?usage: pristine-hashes.sh <image> <paths-file>}"
[ -s "$PATHS_FILE" ] || { echo "pristine-hashes: ${PATHS_FILE} is empty -- refusing to report a hash set for no paths" >&2; exit 3; }

SRD_PATHS="$(tr '\n' ' ' < "$PATHS_FILE")"
export SRD_PATHS

# --entrypoint /bin/sh is not optional: this image's ENTRYPOINT is the workload,
# which ignores its argv and sleeps forever. Learned by hanging a probe for two
# minutes on exactly that.
docker run --rm --entrypoint /bin/sh -e SRD_PATHS "$IMAGE" -c '
for p in $SRD_PATHS; do
  if [ -f "$p" ]; then
    printf "%s\t%s\n" "$p" "$(sha256sum "$p" | cut -d" " -f1)"
  else
    printf "%s\tMISSING\n" "$p"
  fi
done'
