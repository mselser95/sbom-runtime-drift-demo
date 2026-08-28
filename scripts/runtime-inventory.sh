#!/usr/bin/env bash
# Enumerate what is ACTUALLY EXECUTING inside a running container.
#
#   runtime-inventory.sh <container> <pid|self>
#
# Emits TSV on stdout, one row per distinct file-backed EXECUTABLE mapping:
#
#   path \t ondisk_sha256 \t mapped_inode \t ondisk_inode \t mapped_is_still_at_path \t apk_owner
#
# Choices, each of which was forced by a measurement:
#
#  * `$2 ~ /x/` -- only executable mappings. A read-only mapping of a data file
#    is not code running; the property is what the CPU can be made to execute
#    in this address space.
#
#  * `$6 ~ /^\//` -- only FILE-BACKED mappings. Anonymous mappings ([heap],
#    [stack], JIT pages) have no file to inventory, and inventing rows for them
#    would be worse than naming the gap, which the README does.
#
#  * THE HASH IS OF THE PATH, NOT OF THE MAPPING -- because hashing the mapping
#    is not possible here, and that is measured rather than assumed. The kernel
#    exposes the mapped inode at /proc/<pid>/map_files/<range>, but OPENING one
#    of those links requires CAP_SYS_ADMIN; in a default-capability container
#    it fails with `Operation not permitted` (measured, and confirmed in the
#    other direction: with `--cap-add SYS_ADMIN` the same sha256sum succeeds).
#    Granting CAP_SYS_ADMIN to a workload so that a drift detector can read it
#    is a worse security posture than the drift being detected, so this script
#    does not.
#
#    What IS readable without any capability is the map_files SYMLINK TARGET and
#    the inode number in /proc/<pid>/maps field 5. Between them they answer the
#    question that matters: is the file at this path still the file this process
#    mapped? A `(deleted)` suffix, or an inode that no longer matches, means the
#    on-disk bytes are NOT the executing bytes -- and the checker must then
#    refuse to compare them rather than report the path's hash as if it were the
#    process's. Reporting the path's hash for a replaced file is a FALSE
#    POSITIVE this script produced before the columns below existed; it is what
#    forced them.
#
# The <pid> argument exists because of a control: `self` inventories the
# `docker exec` shell instead of the workload, which is the natural mistake an
# operator makes and which sees NONE of the drift. SRD_CONTROL=exec-shell-maps
# exercises it.
set -euo pipefail

CONTAINER="${1:?usage: runtime-inventory.sh <container> <pid|self>}"
PID="${2:?usage: runtime-inventory.sh <container> <pid|self>}"

# -i so the heredoc reaches the container's shell. `sh -s "$PID"` makes the
# argument $1 inside; the heredoc marker is quoted so the HOST shell expands
# nothing in the body.
docker exec -i "$CONTAINER" /bin/sh -s "$PID" <<'INNER'
set -u
pid="$1"
# Resolve `self` to a NUMBER immediately. /proc/self is relative to whichever
# process reads it, and this script reads /proc twice from two different
# processes (awk, then the loop's shell) -- so a literal `self` would enumerate
# awk's address space and then resolve inodes against the subshell's. That is
# not a hypothetical: it made the exec-shell control report two bogus UNLINKED
# rows for files whose inodes matched exactly.
if [ "$pid" = "self" ]; then pid=$$; fi
maps="/proc/${pid}/maps"
[ -r "$maps" ] || { echo "cannot read ${maps}" >&2; exit 3; }

# WHICH PROCESS ANSWERED is the load-bearing fact of this whole enumeration, so
# it is emitted rather than assumed. It goes to stderr to keep stdout a clean
# TSV; run-demo.sh captures and prints it.
echo "runtime-inventory: enumerated pid=${pid} exe=$(readlink "/proc/${pid}/exe" 2>/dev/null || echo '?') in container" >&2

# One row per PATH: the first executable mapping of an object is enough, and a
# second row for the same file would double-count it in every total.
awk '$2 ~ /x/ && $6 ~ /^\// && !seen[$6]++ { print $1"\t"$5"\t"$6 }' "$maps" |
while IFS="$(printf '\t')" read -r range mapped_ino path; do
  ondisk_sha="-"
  ondisk_ino="-"
  if [ -f "$path" ]; then
    ondisk_sha="$(sha256sum "$path" 2>/dev/null | cut -d' ' -f1)"
    [ -n "$ondisk_sha" ] || ondisk_sha="-"
    ondisk_ino="$(stat -c '%i' "$path" 2>/dev/null || true)"
    [ -n "$ondisk_ino" ] || ondisk_ino="-"
  fi

  # readlink on a map_files entry needs no capability; OPENING it does.
  link="$(readlink "/proc/${pid}/map_files/${range}" 2>/dev/null || true)"
  still="yes"
  case "$link" in
    *" (deleted)") still="no" ;;
  esac
  [ "$ondisk_ino" = "$mapped_ino" ] || still="no"
  [ -n "$link" ] || still="unknown"

  # `apk info --who-owns` exits non-zero for a path no package owns -- which is
  # the INTERESTING case, so its failure must not kill the loop.
  owner="$(apk info --who-owns "$path" 2>/dev/null | sed -n 's/.* is owned by //p' || true)"
  [ -n "$owner" ] || owner="-"

  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$path" "$ondisk_sha" "$mapped_ino" "$ondisk_ino" "$still" "$owner"
done
INNER
