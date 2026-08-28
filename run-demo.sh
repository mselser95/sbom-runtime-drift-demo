#!/usr/bin/env bash
# SBOM/runtime drift, made runnable.
#
# The SBOM produced at BUILD time and the code actually loaded at RUNTIME can
# diverge, and something executing that nobody declared is invisible to every
# build-time gate -- including a signature over the image. An SBOM is a claim
# about a filesystem at one instant. It is not a claim about a process.
#
# Everything runs locally on throwaway containers. Nothing touches a cloud, a
# cluster, or a paid service. Every name is `srd-`-prefixed and the only
# published port is 7800, so this cannot collide with another demo on the same
# machine.
#
#   ./run-demo.sh                                the validated run; exits 0
#   SRD_CONTROL=drift-does-not-fire ./run-demo.sh   exits 1 (self-check)
#   SRD_CONTROL=exec-shell-maps     ./run-demo.sh   exits 1 (wrong process enumerated)
#   SRD_CONTROL=package-db-only     ./run-demo.sh   exits 1 (a check that passes anyway)
#   ./teardown.sh                                removes everything and counts
#
# Source: the CycloneDX and SPDX SPECIFICATIONS (specs, not papers), and
# Executive Order 14028 §4(e)-(f) + NTIA minimum elements, which is why every
# organisation now has an SBOM to be wrong with. There is no academic result
# behind this property and inventing one would be worse than the honest gap.
# Full citations in README.md.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${HERE}/work"
cd "$HERE"

# --- pins --------------------------------------------------------------------
# The base image is pinned BY DIGEST inside app/Dockerfile, because the base
# image's package set is the SBOM's entire content -- see the comment there.
# The file server is pinned for the ordinary reason: it must not change under
# the demo. It is a separate image from the workload deliberately, so the thing
# serving the undeclared object is never confused with the thing running it.
FILESERVER_IMAGE=python:3.12.7-alpine3.20
IMAGE=srd-app:1.0.0
BUILDER_IMAGE=srd-builder:1.0.0

# --- names (every one srd-prefixed) ------------------------------------------
NET=srd-net
FILESERVER=srd-fileserver;   PORT_FS=7800
C_CLEAN=srd-clean
C_SIDELOAD=srd-drift-sideload
C_MASQ=srd-drift-masquerade
C_PRELOAD=srd-drift-preload
C_PKG=srd-drift-pkg
C_EXTRACT=srd-extract
C_PROBE=srd-probe
PLUGIN=srd-plugin.so
# A library that is IN the image and IS a CycloneDX file component with a
# SHA-256, and that the workload does not otherwise load. An unused OpenSSL
# engine is ideal: overwriting it cannot destabilise the process, and it is a
# perfectly ordinary declared dependency.
MASQ_PATH=/usr/lib/engines-3/capi.so

CONTROL="${SRD_CONTROL:-}"
case "$CONTROL" in
  ''|drift-does-not-fire|exec-shell-maps|package-db-only) ;;
  *) echo "unknown SRD_CONTROL='${CONTROL}' (expected: drift-does-not-fire | exec-shell-maps | package-db-only)" >&2; exit 2 ;;
esac

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
note() { printf '   %s\n' "$*"; }
fail() { printf '\n\033[1;31m!! %s\033[0m\n' "$*" >&2; exit 1; }

# --- helpers -----------------------------------------------------------------

wait_log() { # wait_log <container> <literal needle> <seconds>
  for _ in $(seq 1 "$3"); do
    if docker logs "$1" 2>&1 | grep -qF -- "$2"; then return 0; fi
    sleep 1
  done
  echo "--- logs of $1 ---" >&2
  docker logs "$1" >&2 || true
  return 1
}

# Count occurrences without letting grep's "no match => exit 1" kill the run.
# That exit is the PASSING case for several of these checks, and under `set -e`
# a bare grep would abort exactly when nothing was wrong. Terminate the
# pipeline explicitly and check the count afterwards.
count_in() { # count_in <file> <literal needle> -> number on stdout
  local n
  n="$(grep -cF -- "$2" "$1" || true)"
  printf '%s' "${n:-0}"
}

# snapshot <container> <pid|self> <prefix>
# Captures the three facts a runtime attestation needs: what is executing, what
# the untouched image has at those paths, and what the package database says.
snapshot() {
  local c="$1" pid="$2" pre="$3"
  bash "${HERE}/scripts/runtime-inventory.sh" "$c" "$pid" \
    > "${WORK}/${pre}-inventory.tsv" 2> "${WORK}/${pre}-inventory.meta"
  # Which process answered is the fact, the way "which registry answered" is the
  # fact in a resolution demo. Print it every time, never infer it.
  sed 's/^/   /' "${WORK}/${pre}-inventory.meta"
  cut -f1 "${WORK}/${pre}-inventory.tsv" > "${WORK}/${pre}-paths.txt"
  if [ -s "${WORK}/${pre}-paths.txt" ]; then
    bash "${HERE}/scripts/pristine-hashes.sh" "$IMAGE" "${WORK}/${pre}-paths.txt" > "${WORK}/${pre}-pristine.tsv"
  else
    # An empty enumeration must reach the check as an EMPTY inventory, so the
    # check can fail it. Manufacturing a pristine set for zero paths would hide
    # the very case preamble 4b says must be distinguishable.
    : > "${WORK}/${pre}-pristine.tsv"
  fi
  docker exec "$c" apk info -v 2>/dev/null | sort > "${WORK}/${pre}-installed.txt"
}

# rc-carrying wrappers. Exit codes are measured WITHOUT a pipe: `... | tee`
# reports tee's status, and `... | grep DRIFT` reports grep's, which for grep is
# 0 when it FINDS the bad word -- the exact inversion the preamble names.
runtime_check() { # runtime_check <prefix> <label> <outfile>; sets RC
  RC=0
  # The evidence file LEADS with which process answered, so it is self-contained.
  # A report about an address space that does not say whose address space it was
  # is the exec-shell control's mistake, written down and filed.
  cat "${WORK}/${1}-inventory.meta" > "$3"
  python3 "${HERE}/scripts/runtime-check.py" \
    --sbom "${WORK}/sbom.json" \
    --inventory "${WORK}/${1}-inventory.tsv" \
    --pristine "${WORK}/${1}-pristine.tsv" \
    --label "$2" >> "$3" 2>&1 || RC=$?
}
# run_row <fixture-name>; prints the row's transcript, sets ROW_RC.
# The spec path is built from a literal argument, and the exit is captured into
# ONE named variable the caller copies -- see the comment at the call site for
# why this is not a loop.
run_row() {
  ROW_RC=0
  echo "--- specs/production.${1}.yaml"
  bash "${HERE}/scripts/sbom-runtime-row.sh" "${HERE}/specs/production.${1}.yaml" || ROW_RC=$?
  echo "exit ${ROW_RC}"
  echo
}
packagedb_check() { # packagedb_check <prefix> <label> <outfile>; sets RC
  RC=0
  python3 "${HERE}/scripts/packagedb-check.py" \
    --sbom "${WORK}/sbom.json" \
    --installed "${WORK}/${1}-installed.txt" \
    --label "$2" > "$3" 2>&1 || RC=$?
}

# =============================================================================
say "1/11  Preflight: pinned versions, a clean slate, and a free port"
command -v docker  >/dev/null || fail "docker is required"
command -v syft    >/dev/null || fail "syft is required (it produces the build-time SBOM)"
command -v jq      >/dev/null || fail "jq is required (the SBOM is read with it)"
command -v python3 >/dev/null || fail "python3 is required (the two checks are python)"
command -v curl    >/dev/null || fail "curl is required (the file server readiness probe)"

bash "${HERE}/teardown.sh" >/dev/null 2>&1 || true
rm -rf "$WORK"; mkdir -p "$WORK/srv" "$WORK/apkrepo"

docker pull -q "$FILESERVER_IMAGE" >/dev/null
docker network create "$NET" >/dev/null

note "docker      : $(docker version --format '{{.Server.Version}}')"
note "syft        : $(syft version -o json 2>/dev/null | jq -r '.version' || syft version | head -1)"
note "file server : ${FILESERVER_IMAGE}"
note "              $(docker image inspect "$FILESERVER_IMAGE" -f '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}<none>{{end}}')"
if lsof -nP -iTCP:"$PORT_FS" -sTCP:LISTEN >/dev/null 2>&1; then
  fail "port ${PORT_FS} is already in use. This demo owns 7800; something else is on it."
fi
note "port ${PORT_FS} free"
if [ -n "$CONTROL" ]; then note "SRD_CONTROL=${CONTROL}  -- this run is EXPECTED to exit non-zero"; fi

# =============================================================================
say "2/11  Build the image, and take its SBOM at build time"
note "one image, built twice: the shipped artifact and its builder stage. The"
note "builder stage compiles TWO things -- the workload and ${PLUGIN} -- and only"
note "the workload is copied forward. ${PLUGIN} exists nowhere in the shipped"
note "filesystem, so syft cannot catalog it. That is the setup, not a trick:"
note "it is what a runtime-fetched dependency looks like to a build-time scanner."
docker build -q -t "$IMAGE" "${HERE}/app" >/dev/null
docker build -q --target build -t "$BUILDER_IMAGE" "${HERE}/app" >/dev/null

# lift the plugin out of the builder stage onto the host, where the file server
# will publish it. `docker create` does not start anything.
docker create --name "$C_EXTRACT" "$BUILDER_IMAGE" >/dev/null
docker cp "${C_EXTRACT}:/out/${PLUGIN}" "${WORK}/srv/${PLUGIN}" >/dev/null
docker rm "$C_EXTRACT" >/dev/null

# syft over the image -- the same tool a CI `sbom` job runs, in CycloneDX JSON,
# which is what the framework's supply_chain.sbom key asks for.
syft "$IMAGE" -o cyclonedx-json="${WORK}/sbom.json" -q
mkdir -p "${HERE}/sbom"
cp "${WORK}/sbom.json" "${HERE}/sbom/build-time-cyclonedx.json"

N_COMPONENTS="$(jq '.components | length' "${WORK}/sbom.json")"
N_PKGS="$(jq '[.components[] | select(.type=="library")] | length' "${WORK}/sbom.json")"
N_FILES="$(jq '[.components[] | select(.type=="file")] | length' "${WORK}/sbom.json")"
N_HASHED="$(jq '[.components[] | select(.type=="file") | select(any(.hashes[]?; .alg=="SHA-256"))] | length' "${WORK}/sbom.json")"
IMG_DIGEST="$(docker image inspect "$IMAGE" -f '{{.Id}}')"
# Two things that must be absent, asserted rather than assumed.
N_PLUGIN="$(jq --arg p "$PLUGIN" '[.components[] | select(.name | test($p))] | length' "${WORK}/sbom.json")"
N_APP="$(jq '[.components[] | select(.name == "/usr/local/bin/srd-app")] | length' "${WORK}/sbom.json")"
{
  echo "image                    : ${IMAGE}"
  echo "image id                 : ${IMG_DIGEST}"
  echo "sbom format              : CycloneDX $(jq -r '.specVersion' "${WORK}/sbom.json") (json), produced by syft"
  echo "components               : ${N_COMPONENTS}"
  echo "  apk packages (library) : ${N_PKGS}"
  echo "  files                  : ${N_FILES}   (of which ${N_HASHED} carry a SHA-256)"
  echo "components naming ${PLUGIN} : ${N_PLUGIN}"
  echo "components naming /usr/local/bin/srd-app : ${N_APP}"
} | tee "${HERE}/01-build-time-sbom.txt"
[ "$N_PLUGIN" -eq 0 ] || fail "${PLUGIN} appears in the build-time SBOM. The premise of this demo is that it does not; something copied it into the shipped image."
[ "$N_HASHED" -ge 10 ] || fail "the SBOM carries only ${N_HASHED} SHA-256 file hashes; the byte-level comparison this demo performs has nothing to compare against."
note ""
note "note the last line, and that it is MEASURED rather than argued: the"
note "application's own binary is not in the SBOM at all. syft derives its file"
note "inventory from the package database, so a file no package owns is invisible"
note "to it. The image digest covers those bytes; the SBOM does not enumerate them."

# =============================================================================
say "3/11  Which drift mechanisms are actually available here -- measured, not assumed"
docker run -d --name "$FILESERVER" --network "$NET" -p "${PORT_FS}:8080" \
  -v "${WORK}/srv":/srv:ro "$FILESERVER_IMAGE" \
  python3 -m http.server 8080 --directory /srv >/dev/null
FS_UP=no
for _ in $(seq 1 30); do
  if curl -sf "http://localhost:${PORT_FS}/${PLUGIN}" -o /dev/null 2>/dev/null; then FS_UP=yes; break; fi
  sleep 1
done
[ "$FS_UP" = "yes" ] || { docker logs "$FILESERVER" >&2 || true; fail "the file server never answered on ${PORT_FS}"; }

# (a) can a container download the object at start?
DL_BYTES="$(docker run --rm --name "${C_PROBE}-dl" --network "$NET" --entrypoint /bin/sh "$IMAGE" \
  -c "wget -q -O - http://${FILESERVER}:8080/${PLUGIN} 2>/dev/null | wc -c" | tr -d ' ')"
# `A && B` as a whole statement returns A's non-zero status when A is false, and
# under `set -e` that aborts the run at the exact moment a measurement came back
# "no". Every availability flag below is therefore set with if/fi, never with a
# trailing `&&`.
DL_AVAIL=no
if [ "${DL_BYTES:-0}" -gt 1000 ]; then DL_AVAIL=yes; fi

# (b) does LD_PRELOAD actually inject here? Do not assume it: musl is not glibc,
# and this is exactly the class of assumption that ships a demo which silently
# does nothing. Run it and look for the constructor's own output.
docker run --rm --name "${C_PROBE}-preload" --network "$NET" --entrypoint /bin/sh "$IMAGE" -c "
  mkdir -p /opt
  wget -q -O /opt/p.so http://${FILESERVER}:8080/${PLUGIN} || exit 9
  export LD_PRELOAD=/opt/p.so
  /bin/true" > "${WORK}/preload-probe.txt" 2>&1 || true
PRELOAD_AVAIL=no
if [ "$(count_in "${WORK}/preload-probe.txt" 'srd-plugin: constructor executed')" -gt 0 ]; then PRELOAD_AVAIL=yes; fi

# (c) can a package be installed into a RUNNING container? Two candidate
# mechanisms, and which one is available is a property of this machine's
# network, not of the demo. Measure both and use whichever answers -- the same
# discipline the dependency-confusion demo used for its registry.
APKFETCH_RC=0
docker run --rm --name "${C_PROBE}-apkfetch" -v "${WORK}/apkrepo":/dl -w /dl \
  --entrypoint /bin/sh "$IMAGE" -c 'apk fetch --no-cache -R jq' > "${WORK}/apkfetch.log" 2>&1 || APKFETCH_RC=$?
APK_LOCAL=no
if [ "$APKFETCH_RC" -eq 0 ] && [ -n "$(/bin/ls "${WORK}/apkrepo" 2>/dev/null)" ]; then APK_LOCAL=yes; fi
APK_MECH=none
if [ "$APK_LOCAL" = "yes" ]; then APK_MECH=local-apk-files; fi

# (d) the mechanism the property actually WANTS, and which is not available:
# hashing the mapped inode itself via /proc/<pid>/map_files/<range>. Measured in
# both directions rather than asserted -- once with default container
# capabilities, once with --cap-add SYS_ADMIN -- so the diagnosis is
# constructive and not a guess about why an open failed.
MAPFILES_PROBE='
  sleep 30 &
  p=$!
  sleep 1
  r=$(awk "\$2 ~ /x/ && \$6 ~ /^\//{print \$1; exit}" /proc/$p/maps)
  if sha256sum "/proc/$p/map_files/$r" >/dev/null 2>/tmp/e; then
    echo "OPEN_OK"
  else
    echo "OPEN_FAIL: $(sed "s/.*: //" /tmp/e)"
  fi
  kill $p 2>/dev/null'
MF_DEFAULT="$(docker run --rm --name "${C_PROBE}-mapfiles" --entrypoint /bin/sh "$IMAGE" -c "$MAPFILES_PROBE" 2>&1 | tail -1)"
MF_SYSADMIN="$(docker run --rm --name "${C_PROBE}-mapfiles-cap" --cap-add SYS_ADMIN --entrypoint /bin/sh "$IMAGE" -c "$MAPFILES_PROBE" 2>&1 | tail -1)"
{
  echo "download-at-start (wget from ${FILESERVER})  : ${DL_AVAIL}   (${DL_BYTES} bytes retrieved)"
  echo "LD_PRELOAD injection into a musl process     : ${PRELOAD_AVAIL}"
  echo "runtime package install, prefetched .apk     : ${APK_LOCAL}   (apk fetch exit ${APKFETCH_RC})"
  echo "runtime package install, mechanism selected  : ${APK_MECH}"
  echo
  echo "hash the MAPPED INODE, default capabilities  : ${MF_DEFAULT}"
  echo "hash the MAPPED INODE, --cap-add SYS_ADMIN   : ${MF_SYSADMIN}"
  echo
  echo "  That pair is the honest gap in this demo, measured rather than papered"
  echo "  over. The question 'what bytes is this process executing' is answered"
  echo "  exactly by /proc/<pid>/map_files/<range>, which is a link to the mapped"
  echo "  inode -- and OPENING one needs CAP_SYS_ADMIN. Giving a workload"
  echo "  CAP_SYS_ADMIN so a drift detector can read it is a worse posture than"
  echo "  the drift it would find, so this demo does not."
  echo
  echo "  What it uses instead, and what needs no capability at all: the map_files"
  echo "  symlink TARGET (readable; it carries a '(deleted)' suffix when the inode"
  echo "  has been unlinked) and the inode number in /proc/<pid>/maps field 5,"
  echo "  compared against stat() of the path. Those two say whether the file at"
  echo "  the path is still the file the process mapped. When it is not, the"
  echo "  checker REFUSES to compare hashes rather than reporting the path's bytes"
  echo "  as the process's -- which is a false positive it produced before these"
  echo "  columns existed. See README, 'what this cost to learn'."
  echo
  echo "not attempted, and why:"
  echo "  ptrace/process injection  -- needs CAP_SYS_PTRACE; a container that has"
  echo "                               it is a different demo, about capabilities"
  echo "  a hand-rolled memory scan -- reading /proc/<pid>/mem has the same"
  echo "                               capability problem and a worse false-"
  echo "                               positive story than the inode check"
} | tee "${HERE}/02-mechanism-availability.txt"
[ "$DL_AVAIL" = "yes" ] || fail "the container could not download ${PLUGIN} from the file server (${DL_BYTES} bytes). Both drift cases start with that download."
[ "$PRELOAD_AVAIL" = "yes" ] || fail "LD_PRELOAD did not inject into a musl process here. Rather than ship a case that silently does nothing, this run stops and says so."
# The SYS_ADMIN direction is asserted because it is what makes the diagnosis a
# diagnosis: without it, "the open failed" could be a kernel that has no
# map_files at all, and the paragraph above would be a story rather than a
# measurement.
[ "$MF_SYSADMIN" = "OPEN_OK" ] || fail "map_files could not be opened even with CAP_SYS_ADMIN (got '${MF_SYSADMIN}'). The capability explanation printed above would then be unproven, and this demo does not ship an unproven explanation."

# =============================================================================
say "4/11  The clean baseline: calibrate the detector BEFORE asking it to find anything"
note "a detector that has only ever reported 'found something' has not been"
note "shown to be able to report anything else. Run the image untouched, enumerate"
note "PID 1's executable file-backed mappings, and diff every one against the SBOM"
note "byte for byte."
docker run -d --name "$C_CLEAN" --network "$NET" "$IMAGE" >/dev/null
wait_log "$C_CLEAN" "srd-app: pid 1, running" 30 || fail "${C_CLEAN} never reported ready"
PID1_EXE="$(docker exec "$C_CLEAN" readlink /proc/1/exe)"
[ "$PID1_EXE" = "/usr/local/bin/srd-app" ] || fail "PID 1 in ${C_CLEAN} is '${PID1_EXE}', not the workload. Enumerating the wrong process is the failure this demo has a control for; it must not happen silently in the baseline."
note "PID 1 is ${PID1_EXE}  (checked, because enumerating the wrong process is the"
note "single easiest way to get a confident clean answer)"
snapshot "$C_CLEAN" 1 clean
runtime_check clean "${C_CLEAN} (untouched image, PID 1)" "${HERE}/03-clean-match.txt"
CLEAN_RC="$RC"
sed 's/^/   /' "${HERE}/03-clean-match.txt"
CLEAN_ROWS="$(grep -c . "${WORK}/clean-inventory.tsv" || true)"
CLEAN_DECLARED="$(awk -F: '/^declared /{gsub(/ /,"",$2); print $2}' "${HERE}/03-clean-match.txt")"
[ "$CLEAN_RC" -eq 0 ] || fail "the untouched container already reports drift (exit ${CLEAN_RC}). Every 'DRIFT DETECTED' later in this run would then be worthless, because the detector fires on a clean process."
[ "${CLEAN_ROWS:-0}" -ge 3 ] || fail "only ${CLEAN_ROWS} executing objects were enumerated. An almost-empty inventory produces a clean answer for the wrong reason."
[ "${CLEAN_DECLARED:-0}" -ge 2 ] || fail "only ${CLEAN_DECLARED} executing object(s) matched an SBOM component. The correspondence this demo measures is not present, so 'no drift' would mean 'nothing was compared'."
note ""
note "=> ${CLEAN_ROWS} executing objects, ${CLEAN_DECLARED} of them declared by the SBOM with a"
note "   matching SHA-256, 0 drift. The detector answers CLEAN on a clean process."

# =============================================================================
say "5/11  Drift (a): a container that downloads and side-loads a library at start"
note "same image. Same SBOM. Same signature would verify. The entrypoint is"
note "overridden to fetch ${PLUGIN} over HTTP and dlopen() it -- which is what a"
note "plugin system, an agent installer, or a 'download the driver at boot'"
note "entrypoint does every day."
docker run -d --name "$C_SIDELOAD" --network "$NET" --entrypoint /bin/sh "$IMAGE" -c "
  wget -q -O /tmp/srd-sideload.so http://${FILESERVER}:8080/${PLUGIN} || exit 9
  export SRD_SIDELOAD=/tmp/srd-sideload.so
  exec /usr/local/bin/srd-app" >/dev/null
wait_log "$C_SIDELOAD" "dlopen(/tmp/srd-sideload.so) OK" 30 || fail "${C_SIDELOAD} never side-loaded the object"
snapshot "$C_SIDELOAD" 1 sideload
runtime_check sideload "${C_SIDELOAD} (downloaded + dlopen'd at start)" "${HERE}/04-drift-sideload.txt"
SIDELOAD_RC="$RC"
sed 's/^/   /' "${HERE}/04-drift-sideload.txt"
[ "$SIDELOAD_RC" -eq 1 ] || fail "the side-load case produced exit ${SIDELOAD_RC}; the detector did not see an object that is demonstrably in the address space."
[ "$(count_in "${HERE}/04-drift-sideload.txt" '/tmp/srd-sideload.so')" -gt 0 ] \
  || fail "the report does not name /tmp/srd-sideload.so, so whatever it flagged, it was not the side-loaded object."

note ""
note "and the same download, aimed somewhere else -- MASQUERADE. ${MASQ_PATH} is a"
note "real library in the image and a real file component in the SBOM, complete"
note "with a SHA-256. \`wget -O\` over it TRUNCATES IN PLACE, so the inode does not"
note "change and nothing is unlinked. Path, package, inode and package database"
note "are all still correct. Only the bytes moved."
docker run -d --name "$C_MASQ" --network "$NET" --entrypoint /bin/sh "$IMAGE" -c "
  wget -q -O ${MASQ_PATH} http://${FILESERVER}:8080/${PLUGIN} || exit 9
  export SRD_SIDELOAD=${MASQ_PATH}
  exec /usr/local/bin/srd-app" >/dev/null
wait_log "$C_MASQ" "dlopen(${MASQ_PATH}) OK" 30 || fail "${C_MASQ} never loaded the overwritten library"
snapshot "$C_MASQ" 1 masq
runtime_check masq "${C_MASQ} (a DECLARED library overwritten in place, then loaded)" "${HERE}/05-drift-masquerade.txt"
MASQ_RC="$RC"
sed 's/^/   /' "${HERE}/05-drift-masquerade.txt"
[ "$MASQ_RC" -eq 1 ] || fail "the masquerade case produced exit ${MASQ_RC}; a declared path holding undeclared bytes was certified."
[ "$(count_in "${HERE}/05-drift-masquerade.txt" "$MASQ_PATH")" -gt 0 ] \
  || fail "the report does not name ${MASQ_PATH}."
# The whole reason this case exists: prove that the SHA-256 predicate is what
# catches it, by running the same evidence past a checker that matches on path
# alone. Without this, the hash comparison in every other case is decoration --
# "not in the image at all" is caught by path-matching too.
MASQ_PATHONLY_RC=0
python3 "${HERE}/scripts/runtime-check.py" --sbom "${WORK}/sbom.json" \
  --inventory "${WORK}/masq-inventory.tsv" --pristine "${WORK}/masq-pristine.tsv" \
  --mode path-only > "${WORK}/masq-pathonly.txt" 2>&1 || MASQ_PATHONLY_RC=$?
note ""
note "the identical inventory through a PATH-ONLY checker : exit ${MASQ_PATHONLY_RC}"
[ "$MASQ_PATHONLY_RC" -eq 0 ] || fail "the path-only checker also flagged the masquerade (exit ${MASQ_PATHONLY_RC}); the contrast this case exists to draw is not there."
note "=> path, package, inode, package database: all unchanged and all correct."
note "   The SHA-256 is the only thing that says anything happened. This case was"
note "   added because mutating the checker showed the hash comparison catching"
note "   nothing the path comparison did not already catch."

# =============================================================================
say "6/11  Drift (b): LD_PRELOAD -- code that runs before main(), from the entrypoint"
PRELOAD_SETUP='
  mkdir -p /opt
  wget -q -O /opt/srd-preload.so http://FILESERVER:8080/PLUGIN || exit 9
  export LD_PRELOAD=/opt/srd-preload.so
  exec /usr/local/bin/srd-app'
PRELOAD_NEEDLE='srd-plugin: constructor executed'
INV_PID=1
EVIDENCE="${HERE}/06-drift-ld-preload.txt"

if [ "$CONTROL" = "drift-does-not-fire" ]; then
  note "CONTROL: the container still DOWNLOADS ${PLUGIN} -- it is sitting on disk,"
  note "undeclared -- but never loads it. Nothing is injected. This is the demo"
  note "checking ITSELF: if the diff comes back clean here and the run still"
  note "passes, then 'DRIFT DETECTED' above was not an assertion, it was a"
  note "coincidence."
  PRELOAD_SETUP='
  mkdir -p /opt
  wget -q -O /opt/srd-preload.so http://FILESERVER:8080/PLUGIN || exit 9
  exec /usr/local/bin/srd-app'
  PRELOAD_NEEDLE='srd-app: pid 1, running'
  EVIDENCE="${HERE}/11-negative-drift-does-not-fire.txt"
elif [ "$CONTROL" = "exec-shell-maps" ]; then
  note "CONTROL: the container is drifted exactly as in the validated run, but the"
  note "inventory is taken from /proc/self/maps of the \`docker exec\` shell instead"
  note "of from PID 1. That is what an operator does: exec in, look at maps. The"
  note "LD_PRELOAD was exported inside the entrypoint, so the container's config"
  note "does not carry it and the exec'd shell never sees it."
  INV_PID=self
  EVIDENCE="${HERE}/13-negative-exec-shell-maps.txt"
else
  note "the object is fetched over HTTP and exported as LD_PRELOAD by the"
  note "entrypoint -- NOT by \`docker run -e\`. That matters twice: it is the"
  note "realistic shape (a compromised or 'helpful' entrypoint), and it means"
  note "\`docker inspect\` shows nothing and \`docker exec\` does not inherit it."
fi
PRELOAD_CMD="${PRELOAD_SETUP//FILESERVER/$FILESERVER}"
PRELOAD_CMD="${PRELOAD_CMD//PLUGIN/$PLUGIN}"
docker run -d --name "$C_PRELOAD" --network "$NET" --entrypoint /bin/sh "$IMAGE" -c "$PRELOAD_CMD" >/dev/null
wait_log "$C_PRELOAD" "$PRELOAD_NEEDLE" 30 || fail "${C_PRELOAD} never reached the expected state ('${PRELOAD_NEEDLE}')"

if [ -z "$CONTROL" ] || [ "$CONTROL" = "package-db-only" ] || [ "$CONTROL" = "exec-shell-maps" ]; then
  docker logs "$C_PRELOAD" > "${WORK}/preload-logs.txt" 2>&1
  [ "$(count_in "${WORK}/preload-logs.txt" 'srd-plugin: constructor executed')" -gt 0 ] \
    || fail "the preloaded object's constructor did not run, so nothing hostile is executing and the case proves nothing."
  note "the constructor's own line, from inside the process:"
  grep -F 'srd-plugin: constructor executed' "${WORK}/preload-logs.txt" | sed 's/^/     /'
fi

# `docker inspect` is where a reviewer would look. It is empty, and that is the point.
INSPECT_ENV="$(docker inspect "$C_PRELOAD" -f '{{join .Config.Env ","}}')"
EXEC_ENV="$(docker exec "$C_PRELOAD" /bin/sh -c 'echo "LD_PRELOAD=[${LD_PRELOAD:-}]"')"
note "docker inspect Config.Env : ${INSPECT_ENV}"
note "what a docker exec sees   : ${EXEC_ENV}"

snapshot "$C_PRELOAD" "$INV_PID" preload
runtime_check preload "${C_PRELOAD} (LD_PRELOAD from the entrypoint, enumerated pid=${INV_PID})" "$EVIDENCE"
PRELOAD_RC="$RC"
sed 's/^/   /' "$EVIDENCE"

if [ "$CONTROL" = "drift-does-not-fire" ]; then
  [ "$PRELOAD_RC" -eq 0 ] || fail "the control did not even manage to be clean (exit ${PRELOAD_RC}); it cannot demonstrate what it exists to demonstrate."
  fail "NOT PROVEN: that the clean verdict above means anything.
   This container was set up as a drift case and then had the injection removed.
   ${PLUGIN} was downloaded and is on disk at /opt/srd-preload.so, undeclared by
   the SBOM -- and the check reported NO DRIFT, correctly, because nothing
   mapped it. So this run demonstrated a detector reporting clean, and NOTHING
   about its ability to report drift. A demo whose success path cannot be made
   to fail proves nothing, which is why the assertion at step 6 is 'exit MUST be
   1' rather than 'exit is 0 or 1'. It is that assertion, and only it, that
   makes every DRIFT DETECTED in the validated run load-bearing.
   Second, sharper reading, free with the first: a file sitting undeclared on
   the filesystem is NOT what this demo detects. It detects EXECUTION. Those are
   different properties and only one of them is this repo's claim."
fi

if [ "$CONTROL" = "exec-shell-maps" ]; then
  [ "$PRELOAD_RC" -eq 0 ] || fail "the exec-shell control reported drift (exit ${PRELOAD_RC}), so it does not draw the contrast it exists to draw."
  fail "NOT PROVEN: that this container is free of runtime drift.
   The LD_PRELOADed object IS mapped -- its constructor printed from inside the
   process, above -- and this check reported CLEAN, because it enumerated
   /proc/self/maps of the shell that \`docker exec\` started rather than
   /proc/1/maps of the workload. The exec'd process is a fresh busybox with a
   fresh environment; it inherits the container's CONFIG env, not the env PID 1
   built for itself before exec'ing. Every object it maps is in the image and in
   the SBOM, so the answer is a perfectly clean, perfectly worthless PASS.
   'I exec'd into the container and looked' is the most natural way to run this
   check and it is the wrong process. The inventory must name the PID it read,
   and something must assert that PID is the workload -- which step 4 does with
   readlink /proc/1/exe."
fi

[ "$PRELOAD_RC" -eq 1 ] || fail "the LD_PRELOAD case produced exit ${PRELOAD_RC}; an object whose constructor demonstrably ran is not in the report."
[ "$(count_in "$EVIDENCE" '/opt/srd-preload.so')" -gt 0 ] \
  || fail "the report does not name /opt/srd-preload.so."
note ""
note "=> the object executed before main(), it is in /proc/1/maps, it is in no"
note "   SBOM component, and it is not in the image at all. Every build-time gate"
note "   -- signature, attestation, vulnerability scan over the SBOM -- passes."

# =============================================================================
say "7/11  Drift (c): a package installed into the RUNNING container"
docker run -d --name "$C_PKG" --network "$NET" \
  -v "${WORK}/apkrepo":/srd-apkrepo:ro "$IMAGE" >/dev/null
wait_log "$C_PKG" "srd-app: pid 1, running" 30 || fail "${C_PKG} never reported ready"
PKG_RC=0
PKG_USED="$APK_MECH"
if [ "$APK_LOCAL" = "yes" ]; then
  docker exec "$C_PKG" /bin/sh -c 'apk add --allow-untrusted /srd-apkrepo/*.apk' \
    > "${WORK}/apkadd.log" 2>&1 || PKG_RC=$?
else
  PKG_RC=99
fi
snapshot "$C_PKG" 1 pkg
packagedb_check pkg "${C_PKG} (apk add into the live container, mechanism=${PKG_USED})" "${HERE}/07-drift-runtime-package.txt"
PKGDB_RC="$RC"
runtime_check pkg "${C_PKG} (same container, runtime-maps check)" "${WORK}/pkg-runtime-check.txt"
PKGRUN_RC="$RC"
{
  echo "mechanism used            : ${PKG_USED}   (apk add exit ${PKG_RC})"
  echo
  cat "${HERE}/07-drift-runtime-package.txt"
  echo
  echo "--- and the SAME container through the runtime-maps check:"
  echo "runtime-maps check exit   : ${PKGRUN_RC}"
  sed -n '/^executing objects/,$p' "${WORK}/pkg-runtime-check.txt"
} > "${WORK}/06.txt"
mv "${WORK}/06.txt" "${HERE}/07-drift-runtime-package.txt"
sed 's/^/   /' "${HERE}/07-drift-runtime-package.txt"
if [ "$PKG_USED" = "none" ]; then
  note ""
  note "NOT DEMONSTRATED: no mechanism to install a package into a running"
  note "container was available on this machine (step 3 measured it). Drift (c) is"
  note "reported as unavailable rather than faked. Drift (a) and (b) carry the"
  note "property on their own; (c) is the case the WEAK check happens to catch."
else
  [ "$PKG_RC" -eq 0 ] || fail "the runtime package install failed (exit ${PKG_RC}); see ${WORK}/apkadd.log"
  [ "$PKGDB_RC" -eq 1 ] || fail "a package was installed into the running container and the package-database check did not notice (exit ${PKGDB_RC})."
  # DETERMINISTIC, and the point of the case: jq is installed and nothing runs
  # it, so it cannot appear in a report about executing objects. Asserting its
  # ABSENCE is what proves the runtime check is not simply flagging everything.
  [ "$(count_in "${WORK}/pkg-runtime-check.txt" 'jq')" -eq 0 ] \
    || fail "the runtime-maps report names jq, which nothing in this container is executing. A detector that reports objects that are not in the address space is reporting the filesystem, not the process."
  note ""
  note "=> jq is INSTALLED and appears in the package check. It appears nowhere in"
  note "   the runtime report, because nothing is executing it. 'Installed' and"
  note "   'loaded' are different sets and this is the case where they separate."
  if [ "$PKGRUN_RC" -eq 0 ]; then
    note ""
    note "=> and here the two checks trade places: the package-database check"
    note "   CATCHES this (exit 1) and the runtime-maps check does NOT (exit 0)."
    note "   Neither check subsumes the other, and saying so is the honest result."
  else
    # The REASON has to be the true one, not merely a red verdict. Without the
    # inode/(deleted) columns this row would report a hash mismatch on
    # /lib/ld-musl-aarch64.so.1 -- red for the wrong reason, comparing the
    # process against bytes it never mapped. Asserting the word UNLINKED is what
    # makes those columns load-bearing rather than ornamental.
    [ "$(count_in "${WORK}/pkg-runtime-check.txt" 'UNLINKED')" -gt 0 ] \
      || fail "the runtime check went red on the package container without reporting an UNLINKED mapping. It is then comparing the process to bytes it never mapped, which is the false positive the inode columns exist to prevent."
    note ""
    note "=> the runtime check ALSO fails here (exit ${PKGRUN_RC}) -- for a different"
    note "   object than the one the operator installed. Resolving jq's dependencies"
    note "   pulled a newer musl, and installing it UNLINKED the libc that PID 1 is"
    note "   executing: /proc/1/map_files still points at the old inode, marked"
    note "   '(deleted)'. So 'apk add jq' silently replaced libc underneath a live"
    note "   process, and the only reason anyone can tell is that the mapping"
    note "   remembers an inode the filesystem has forgotten. This was not designed"
    note "   into the demo; it fell out of an assertion firing, and it is the"
    note "   sharpest single fact in the run."
  fi
fi

# =============================================================================
say "8/11  The check most SBOM tooling actually ships, run against the injected container"
note "compare the SBOM with the container's PACKAGE DATABASE. No process is"
note "examined. This is the shape of nearly every 'SBOM drift' feature in the"
note "wild, and it is a real check -- it caught step 7."
packagedb_check preload "${C_PRELOAD} (LD_PRELOAD active) -- package-database check only" "${WORK}/preload-pkgdb.txt"
WEAK_ON_PRELOAD_RC="$RC"
{
  cat "${WORK}/preload-pkgdb.txt"
  echo
  echo "the same four facts as a matrix -- exit codes, measured without a pipe:"
  echo
  printf '  %-34s %-24s %s\n' "container" "package-DB check" "runtime-maps check"
  printf '  %-34s %-24s %s\n' "${C_PRELOAD} (LD_PRELOAD)" "exit ${WEAK_ON_PRELOAD_RC}  PASS" "exit ${PRELOAD_RC}  DRIFT"
  if [ "$PKGRUN_RC" -eq 0 ]; then
    printf '  %-34s %-24s %s\n' "${C_PKG} (apk add at runtime)" "exit ${PKGDB_RC}  DRIFT" "exit ${PKGRUN_RC}  PASS"
  else
    printf '  %-34s %-24s %s\n' "${C_PKG} (apk add at runtime)" "exit ${PKGDB_RC}  DRIFT" "exit ${PKGRUN_RC}  DRIFT (libc unlinked)"
  fi
  echo
  echo "  top-left is the finding: a check that PASSES while attacker-controlled"
  echo "  code is executing in the address space it just certified. jq -- the"
  echo "  package the operator actually installed -- appears in the left column"
  echo "  and in NEITHER runtime report, because nothing executes it."
} | tee "${HERE}/08-weak-check-package-db.txt" >/dev/null
sed 's/^/   /' "${HERE}/08-weak-check-package-db.txt"
[ "$WEAK_ON_PRELOAD_RC" -eq 0 ] || fail "the package-database check reported drift (exit ${WEAK_ON_PRELOAD_RC}) on the LD_PRELOADed container, so this run does not draw the contrast it exists to draw."

if [ "$CONTROL" = "package-db-only" ]; then
  cp "${HERE}/08-weak-check-package-db.txt" "${HERE}/12-negative-package-db-only.txt"
  fail "NOT PROVEN: that ${C_PRELOAD} is running only what its SBOM declares.
   The package-database check returned exit 0 -- PASS -- and this control makes
   that check the run's only verdict, which is what most SBOM drift tooling
   actually does. Meanwhile /opt/srd-preload.so is mapped executable in PID 1's
   address space, its constructor ran before main(), and the object exists
   nowhere in the image the SBOM describes. apk never saw it, so apk's database
   is a complete and accurate record of a question nobody asked.
   The verdict is not wrong about packages. It is being read as a statement
   about the PROCESS, and it never was one. A gate whose evidence and whose
   claim are about different objects is the vacuous form this dimension has
   already been burned by once: the framework's own \`sbom\` row measured a
   BUILD GRAPH and the spec called it a supply-chain guarantee."
fi

# =============================================================================
say "9/11  The gate row this cashes: dimension 9, supply_chain.sbom"
note "dimension 9's sbom key is satisfied today by an SBOM EXISTING and being"
note "ordered before the job that deletes the image artifact. Both of those are"
note "true of every container in this demo, including the injected ones. The"
note "reference row below adds the predicate that is missing: everything"
note "EXECUTING must be something the SBOM inventoried."
mkdir -p "${HERE}/specs/fixtures"
cp "${WORK}/clean-inventory.tsv"   "${HERE}/specs/fixtures/clean-inventory.tsv"
cp "${WORK}/clean-pristine.tsv"    "${HERE}/specs/fixtures/clean-pristine.tsv"
cp "${WORK}/clean-installed.txt"   "${HERE}/specs/fixtures/clean-installed.txt"
cp "${WORK}/preload-inventory.tsv" "${HERE}/specs/fixtures/drifted-inventory.tsv"
cp "${WORK}/preload-pristine.tsv"  "${HERE}/specs/fixtures/drifted-pristine.tsv"
cp "${WORK}/preload-installed.txt" "${HERE}/specs/fixtures/drifted-installed.txt"
cp "${WORK}/masq-inventory.tsv"    "${HERE}/specs/fixtures/masquerade-inventory.tsv"
cp "${WORK}/masq-pristine.tsv"     "${HERE}/specs/fixtures/masquerade-pristine.tsv"
cp "${WORK}/masq-installed.txt"    "${HERE}/specs/fixtures/masquerade-installed.txt"
: > "${HERE}/specs/fixtures/empty-inventory.tsv"
{
  echo "fixtures captured from THIS run:"
  echo "  clean-inventory.tsv       $(grep -c . "${HERE}/specs/fixtures/clean-inventory.tsv" || true) executing objects from ${C_CLEAN}"
  echo "  drifted-inventory.tsv     $(grep -c . "${HERE}/specs/fixtures/drifted-inventory.tsv" || true) executing objects from ${C_PRELOAD}"
  echo "  masquerade-inventory.tsv  $(grep -c . "${HERE}/specs/fixtures/masquerade-inventory.tsv" || true) executing objects from ${C_MASQ}"
  echo "  empty-inventory.tsv       0 rows, on purpose"
  echo
  # Each fixture is run explicitly rather than through a loop that `eval`s its
  # result into a name. An eval'd variable name is invisible to every static
  # check -- shellcheck reported all six assertions below as "referenced but
  # not assigned" -- which means a typo in a spec name would leave the assertion
  # reading an UNSET variable rather than a verdict. `set -u` would catch that
  # one, and the class it belongs to (a gate reading something other than what
  # it thinks) is the class this whole repo is about.
  run_row implemented; RC_IMPLEMENTED="$ROW_RC"
  run_row drifted;     RC_DRIFTED="$ROW_RC"
  run_row masquerade;  RC_MASQUERADE="$ROW_RC"
  run_row decayed;     RC_DECAYED="$ROW_RC"
  run_row empty;       RC_EMPTY="$ROW_RC"
  run_row declined;    RC_DECLINED="$ROW_RC"
} > "${HERE}/09-gate-sbom-runtime-row.txt" 2>&1
sed 's/^/   /' "${HERE}/09-gate-sbom-runtime-row.txt"
[ "${RC_IMPLEMENTED}" -eq 0 ] || fail "the row did not PASS a clean runtime attestation (exit ${RC_IMPLEMENTED})."
[ "${RC_DRIFTED}" -eq 1 ]     || fail "the row did not FAIL an attestation containing an undeclared executing object (exit ${RC_DRIFTED})."
[ "${RC_MASQUERADE}" -eq 1 ]  || fail "the row did not FAIL an attestation where a DECLARED path holds undeclared bytes (exit ${RC_MASQUERADE})."
[ "${RC_DECAYED}" -eq 1 ]     || fail "the row did not FAIL a spec citing an inventory that does not exist (exit ${RC_DECAYED})."
[ "${RC_EMPTY}" -eq 1 ]       || fail "the row PASSED an inventory with zero rows (exit ${RC_EMPTY}). 'Checked nothing' and 'found nothing' must be different exit codes."
[ "${RC_DECLINED}" -eq 2 ]    || fail "the row did not render NA for a ratified decline (exit ${RC_DECLINED})."

# =============================================================================
say "10/11  Is the row non-vacuous? Mutate it and find out."
note "the PASS above is a script exiting 0, which is exactly what a vacuous check"
note "also produces. So run the check the industry actually ships -- SBOM against"
note "the package database -- over the IDENTICAL drifted evidence, and watch it"
note "certify the injected process."
MUT_RUNTIME_RC=0
bash "${HERE}/scripts/sbom-runtime-row.sh" "${HERE}/specs/production.drifted.yaml" >/dev/null 2>&1 || MUT_RUNTIME_RC=$?
MUT_PKGDB_RC=0
SRD_ROW_MODE=package-db-only bash "${HERE}/scripts/sbom-runtime-row.sh" "${HERE}/specs/production.drifted.yaml" >/dev/null 2>&1 || MUT_PKGDB_RC=$?
# Second mutation, over the masquerade spec, because the first one does not
# exercise the hash predicate at all: "not in the image" is caught by matching
# paths too. This pair is what makes the SHA-256 comparison load-bearing rather
# than ornamental, and it exists because mutating the checker exposed exactly
# that gap.
MUT_MASQ_FULL_RC=0
bash "${HERE}/scripts/sbom-runtime-row.sh" "${HERE}/specs/production.masquerade.yaml" >/dev/null 2>&1 || MUT_MASQ_FULL_RC=$?
MUT_MASQ_PATH_RC=0
SRD_ROW_MODE=path-only bash "${HERE}/scripts/sbom-runtime-row.sh" "${HERE}/specs/production.masquerade.yaml" >/dev/null 2>&1 || MUT_MASQ_PATH_RC=$?
{
  echo "over the identical spec (specs/production.drifted.yaml), same SBOM, same container:"
  echo "  runtime check    (what is EXECUTING?)                : exit ${MUT_RUNTIME_RC}"
  echo "  package-DB check (what is INSTALLED?)                : exit ${MUT_PKGDB_RC}"
  echo
  echo "over the identical spec (specs/production.masquerade.yaml):"
  echo "  runtime check    (path AND SHA-256)                  : exit ${MUT_MASQ_FULL_RC}"
  echo "  path-only check  (is the path in the SBOM at all?)   : exit ${MUT_MASQ_PATH_RC}"
} | tee "${HERE}/10-gate-non-vacuity.txt"
[ "$MUT_RUNTIME_RC" -eq 1 ] || fail "the runtime check stayed GREEN over drifted evidence. It is decoration."
[ "$MUT_PKGDB_RC" -eq 0 ]   || fail "the package-DB check also went red, so this run does not draw the contrast it exists to draw."
[ "$MUT_MASQ_FULL_RC" -eq 1 ] || fail "the runtime check stayed GREEN over the masquerade evidence."
[ "$MUT_MASQ_PATH_RC" -eq 0 ] || fail "the path-only check also went red over the masquerade evidence, so the SHA-256 predicate is not shown to be load-bearing."
note ""
note "=> same spec, same evidence, opposite verdicts, twice. The first pair says"
note "   the check everyone already runs is green on the case the row exists to"
note "   catch. The second says the SHA-256 half of the row is not ornamental:"
note "   drop it and the masquerade passes."

# =============================================================================
say "11/11  What was proven"
if [ "$PKGRUN_RC" -eq 0 ]; then
  APK_LINE="              package-database check (exit 1) and NOT by the runtime-maps
              check (exit 0): nothing is executing jq. Neither check subsumes
              the other, and this run says so rather than picking a winner."
else
  APK_LINE="              package-database check (exit ${PKGDB_RC}). The runtime-maps check also
              fails (exit ${PKGRUN_RC}) -- but for musl, not for jq: apk's dependency
              resolution replaced libc UNDER a live process, leaving PID 1
              executing an inode marked (deleted). jq itself appears in neither
              runtime report, because nothing runs it."
fi
cat <<TXT
  One image was built and inventoried by syft into a CycloneDX ${N_COMPONENTS}-component
  SBOM at BUILD time. Then five containers were started FROM THAT SAME IMAGE --
  same digest, same SBOM, same signature would verify on all five.

    CLEAN     ${CLEAN_ROWS} executing objects, ${CLEAN_DECLARED} declared by the SBOM with matching
              SHA-256, 0 drift. The detector answers clean on a clean process,
              which is what makes its other answers worth reading.

    SIDE-LOAD wget + dlopen() at start -> /tmp/srd-sideload.so is mapped
              executable and exists nowhere in the image.        exit 1

    MASQUERADE the same object written OVER ${MASQ_PATH} --
              a declared file component, same inode, same owning package, same
              package database. Only the SHA-256 moved, and a path-only checker
              says PASS on the identical inventory.             exit 1

    PRELOAD   LD_PRELOAD exported by the entrypoint -> the object's constructor
              ran BEFORE main(). docker inspect shows nothing.   exit 1

    APK ADD   a package installed into the live container -> caught by the
${APK_LINE}

  The check the industry ships -- SBOM vs the package database -- returned
  exit 0 PASS on the LD_PRELOADed container while attacker-controlled code was
  executing inside it.

  Three ways to be wrong, each executed, each exiting non-zero:

    SRD_CONTROL=drift-does-not-fire   the drift must actually fire, or the demo fails
    SRD_CONTROL=exec-shell-maps       enumerate the exec shell, get a clean worthless PASS
    SRD_CONTROL=package-db-only       a passing check about the wrong object

  And the gate: a reference dimension-9 row that PASSes a clean attestation,
  FAILs one containing an undeclared executing object, FAILs one where a
  DECLARED path holds undeclared bytes, FAILs a decayed citation, FAILs an
  inventory with zero rows, and renders NA for a ratified decline -- with both
  of its predicates proven load-bearing by mutation: the package-database check
  passes the drifted evidence, and the path-only check passes the masquerade.

  Tear down with: ./teardown.sh
TXT
