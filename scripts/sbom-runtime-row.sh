#!/usr/bin/env bash
# A REFERENCE probe row for dimension 9 (Security -- supply chain, `sbom`).
#
# It is NOT in the installed verify-standard.sh. That file HAS an `sbom` row and
# this repo does not claim to copy it: the installed row answers a different
# question -- "does a job using sbom.yaml exist, and is it ordered before the
# job that deletes the image artifact?" (verify-standard.sh, the PYSBOM block).
# That is a build-graph property. It is satisfied in full by a pipeline that
# produces a perfect SBOM of an image whose running process then loads code
# nobody declared.
#
# This row answers the question that starts after the build:
#
#     is everything EXECUTING in the running artifact something the SBOM
#     inventoried, byte for byte?
#
# Three outcomes, three exit codes, mirroring the shape of the existing rows:
#     0  PASS  every executing object is byte-identical to the inventoried artifact
#     1  FAIL  drift, a decayed citation, or an empty inventory
#     2  NA    the spec carries a ratified decline
#
# Usage:  sbom-runtime-row.sh <spec.yaml>
# Env:    SRD_ROW_MODE=package-db-only
#             compare the SBOM against the container's PACKAGE DATABASE instead
#             of its running process. This is the shape most SBOM tooling ships
#             and it is kept here on purpose, so the non-vacuity step can watch
#             it PASS over the identical evidence the runtime check fails.
#         SRD_ROW_MODE=path-only
#             compare executing objects to the SBOM by PATH and ignore the
#             SHA-256. The second weaker check, and it exists because mutating
#             this row showed the hash predicate was doing no work until a
#             masquerade case (a declared library overwritten in place) was
#             added. Kept so that finding stays measurable.
set -uo pipefail

SPEC="${1:-}"
MODE="${SRD_ROW_MODE:-runtime}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"   # repo root: this script lives in scripts/

case "$MODE" in
  runtime|package-db-only|path-only) ;;
  *) echo "sbom-runtime: FAIL  unknown SRD_ROW_MODE='${MODE}'" >&2; exit 1 ;;
esac

if [ -z "$SPEC" ]; then
  echo "sbom-runtime: FAIL  no spec given" >&2
  exit 1
fi
if [ ! -f "$SPEC" ]; then
  echo "sbom-runtime: FAIL  spec '${SPEC}' not found" >&2
  exit 1
fi

# --- parse the (deliberately tiny) spec with awk, not a YAML library ----------
specval() { # specval <file> <key> -> value under sbom_runtime_attestation:
  awk -v k="$2" '
    /^[^[:space:]]/ { inblk = ($0 ~ /^sbom_runtime_attestation:/) }
    inblk && $1 == k":" { $1=""; sub(/^[[:space:]]+/,""); print; exit }
  ' "$1"
}

STATUS="$(specval "$SPEC" status)"
DECLINE="$(specval "$SPEC" decline)"

# A ratified decline is the only way to render NA. No probe can tell an honest
# decline from a convenient one; only the human who ratified it can. The row's
# job is to REQUIRE that a human wrote a reason, not to judge it.
if [ "$STATUS" = "declined" ]; then
  if [ -z "$DECLINE" ]; then
    echo "sbom-runtime: FAIL  status is 'declined' but no 'decline:' reason is recorded" >&2
    exit 1
  fi
  DECLINE="${DECLINE#\"}"; DECLINE="${DECLINE%\"}"
  echo "sbom-runtime: NA    ${DECLINE}"
  exit 2
fi

if [ "$STATUS" != "implemented" ]; then
  echo "sbom-runtime: FAIL  spec declares neither status: implemented nor status: declined" >&2
  exit 1
fi

SBOM_REL="$(specval "$SPEC" sbom)"
INV_REL="$(specval "$SPEC" runtime_inventory)"
PRIS_REL="$(specval "$SPEC" pristine_hashes)"
PKGS_REL="$(specval "$SPEC" installed_packages)"

need_file() { # need_file <relpath> <key-name>  -> echoes abs path or fails
  local rel="$1" key="$2" abs
  if [ -z "$rel" ]; then
    echo "sbom-runtime: FAIL  status is implemented but no '${key}:' is named" >&2
    return 1
  fi
  abs="${HERE}/${rel}"
  if [ ! -f "$abs" ]; then
    # The decayed-citation case: the spec names an artifact that was renamed or
    # deleted. A gate that cannot tell a live citation from a dead one certifies
    # whatever the spec claims.
    echo "sbom-runtime: FAIL  named ${key} '${rel}' does not exist" >&2
    return 1
  fi
  printf '%s' "$abs"
}

SBOM="$(need_file "$SBOM_REL" sbom)" || exit 1

if [ "$MODE" = "package-db-only" ]; then
  PKGS="$(need_file "$PKGS_REL" installed_packages)" || exit 1
  OUT="$(python3 "${HERE}/scripts/packagedb-check.py" --sbom "$SBOM" --installed "$PKGS" 2>&1)"
  RC=$?
  printf '%s\n' "$OUT" | sed 's/^/  /'
  if [ "$RC" -eq 0 ]; then
    echo "sbom-runtime: PASS  package database agrees with the SBOM (mode=package-db-only -- NO RUNNING PROCESS WAS EXAMINED)"
    exit 0
  fi
  echo "sbom-runtime: FAIL  package drift (mode=package-db-only)" >&2
  exit 1
fi

INV="$(need_file "$INV_REL" runtime_inventory)" || exit 1
PRIS="$(need_file "$PRIS_REL" pristine_hashes)" || exit 1

CHECK_MODE=full
if [ "$MODE" = "path-only" ]; then CHECK_MODE=path-only; fi
OUT="$(python3 "${HERE}/scripts/runtime-check.py" --sbom "$SBOM" --inventory "$INV" --pristine "$PRIS" --mode "$CHECK_MODE" 2>&1)"
RC=$?
printf '%s\n' "$OUT" | sed 's/^/  /'
case "$RC" in
  0) if [ "$CHECK_MODE" = "path-only" ]; then
       echo "sbom-runtime: PASS  every executing object's PATH appears in the SBOM (mode=path-only -- BYTES NOT CHECKED)"
     else
       echo "sbom-runtime: PASS  every executing object is byte-identical to the inventoried artifact"
     fi
     exit 0 ;;
  # Both of these exit 1, and they must SAY different things. "the inventory was
  # empty" and "the inventory contained drift" are different facts about the
  # world, and a row that renders them with one sentence is one refactor away
  # from rendering them with one exit code.
  1) case "$OUT" in
       *"EMPTY: the runtime inventory has no rows"*)
         echo "sbom-runtime: FAIL  the runtime inventory has ZERO rows -- nothing was compared" >&2 ;;
       *)
         echo "sbom-runtime: FAIL  runtime drift: an executing object is not what the SBOM inventoried" >&2 ;;
     esac
     exit 1 ;;
  *) echo "sbom-runtime: FAIL  the runtime check could not run (exit ${RC})" >&2; exit 1 ;;
esac
