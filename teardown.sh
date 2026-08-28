#!/usr/bin/env bash
# Removes everything run-demo.sh creates. Safe to run more than once, and safe
# on a machine that never ran the demo.
#
# Every name it touches is `srd-`-prefixed, so it cannot reach another demo's
# containers, another project's images, or anything else on this machine. It
# deliberately does NOT delete the numbered evidence files, sbom/, or
# specs/fixtures/* captured from a real run.
#
# It reports what it ACTUALLY removed, checking first rather than trusting an
# exit code: `docker rm -f` exits 0 when there is nothing there, so a teardown
# built on that exit code prints a confident list of removals having removed
# nothing. The last lines are a COUNT of survivors, which is the evidence.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

CONTAINERS=(srd-fileserver srd-clean srd-drift-sideload srd-drift-masquerade srd-drift-preload srd-drift-pkg srd-extract srd-probe-dl srd-probe-preload srd-probe-apkfetch srd-probe-mapfiles srd-probe-mapfiles-cap)
NETWORKS=(srd-net)
IMAGES=(srd-app:1.0.0 srd-builder:1.0.0)

for c in "${CONTAINERS[@]}"; do
  if [ -n "$(docker ps -aq --filter "name=^${c}\$" 2>/dev/null)" ]; then
    docker rm -f "$c" >/dev/null 2>&1
    echo "container ${c}: removed"
  else
    echo "container ${c}: not present"
  fi
done

for n in "${NETWORKS[@]}"; do
  if [ -n "$(docker network ls -q --filter "name=^${n}\$" 2>/dev/null)" ]; then
    docker network rm "$n" >/dev/null 2>&1
    echo "network ${n}: removed"
  else
    echo "network ${n}: not present"
  fi
done

for i in "${IMAGES[@]}"; do
  if [ -n "$(docker images -q "$i" 2>/dev/null)" ]; then
    docker rmi -f "$i" >/dev/null 2>&1
    echo "image ${i}: removed"
  else
    echo "image ${i}: not present"
  fi
done

if [ -d "${HERE}/work" ]; then
  /bin/rm -r "${HERE}/work"
  echo "scratch work dir: removed"
else
  echo "scratch work dir: not present"
fi

# COUNT the survivors instead of trusting the exit codes above. The `|| true` is
# required and not cosmetic: `grep -c` exits 1 when it selects no lines, which
# here is the SUCCESS case, and under a stricter shell that would abort the
# teardown exactly when it had worked perfectly.
#
# This demo uses no docker volumes -- both drift objects live on a bind mount of
# work/ and inside ephemeral container filesystems -- but the count is taken
# anyway, because "there are none" and "we did not look" must not be the same
# output.
LEFT_C="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -c '^srd-' || true)"
LEFT_N="$(docker network ls --format '{{.Name}}' 2>/dev/null | grep -c '^srd-' || true)"
LEFT_I="$(docker images --format '{{.Repository}}' 2>/dev/null | grep -c '^srd-' || true)"
LEFT_V="$(docker volume ls --format '{{.Name}}' 2>/dev/null | grep -c '^srd-' || true)"
echo "remaining srd-* containers: ${LEFT_C}   networks: ${LEFT_N}   images: ${LEFT_I}   volumes: ${LEFT_V}"
if [ "${LEFT_C}" -ne 0 ] || [ "${LEFT_N}" -ne 0 ] || [ "${LEFT_I}" -ne 0 ] || [ "${LEFT_V}" -ne 0 ]; then
  echo "teardown INCOMPLETE" >&2
  exit 1
fi
echo "done"
