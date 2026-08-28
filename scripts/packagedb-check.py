#!/usr/bin/env python3
"""The check most SBOM tooling actually ships: SBOM vs the container's package DB.

    packagedb-check.py --sbom <cyclonedx.json> --installed <apk-info-v.txt> \
                       [--label "<what this run is>"]

It compares the set of PACKAGES the SBOM declares against the set of PACKAGES
installed in the container right now. That is a real check and it catches a real
thing -- someone running `apk add` inside a live container. It is also, and this
is the point of keeping it here, completely blind to code that never touched the
package database: an LD_PRELOADed shared object, a dlopen()ed download, a
rewritten binary. Those execute; `apk info -v` does not mention them; this check
returns 0.

Exit codes:
    0   the installed package set is a subset of what the SBOM declares
    1   a package is installed that the SBOM does not declare
    1   EMPTY input -- nothing was compared (preamble 4b: a check that checked
        nothing must fail)
    2   usage / unreadable input
"""
import argparse
import json
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sbom", required=True)
    ap.add_argument("--installed", required=True)
    ap.add_argument("--label", default="")
    args = ap.parse_args()

    try:
        with open(args.sbom, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        sbom_pkgs = {"%s-%s" % (c.get("name"), c.get("version"))
                     for c in (doc.get("components") or [])
                     if c.get("type") == "library"}
        with open(args.installed, "r", encoding="utf-8") as fh:
            installed = {ln.strip() for ln in fh if ln.strip()}
    except (OSError, ValueError) as exc:
        print("UNREADABLE INPUT: %s" % exc)
        return 2

    if args.label:
        print("subject                 : %s" % args.label)
    print("sbom packages           : %d" % len(sbom_pkgs))
    print("installed packages      : %d" % len(installed))

    if not installed or not sbom_pkgs:
        print()
        print("EMPTY: one of the two sets has no members, so nothing was compared.")
        return 1

    extra = sorted(installed - sbom_pkgs)
    missing = sorted(sbom_pkgs - installed)
    print("installed-not-in-sbom   : %d   %s" % (len(extra), ", ".join(extra)))
    print("in-sbom-not-installed   : %d   %s" % (len(missing), ", ".join(missing)))
    print()
    if extra:
        print("PACKAGE DRIFT DETECTED: %d package(s) present that the SBOM does not declare."
              % len(extra))
        return 1
    print("PASS: the package database agrees with the SBOM.")
    print("      Note what this sentence does NOT say: nothing here looked at a single")
    print("      running process. Any object loaded without apk's involvement is")
    print("      invisible to this check by construction.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
