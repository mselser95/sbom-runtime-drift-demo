#!/usr/bin/env python3
"""Diff what a process is EXECUTING against what the build-time SBOM declared.

    runtime-check.py --sbom <cyclonedx.json> \
                     --inventory <runtime.tsv> \
                     --pristine <pristine.tsv> \
                     [--label "<what this run is>"] [--mode full|path-only]

`--mode path-only` is the WEAKER check kept deliberately: it matches an
executing object to the SBOM by PATH and ignores the SHA-256. It exists because
mutation-testing this checker showed the hash comparison was doing no work --
every drift case in the demo was caught by "that path is not in the image at
all", which path-matching catches too. So a case was added that only the hash
can catch (a declared library overwritten in place, same inode, and loaded), and
this mode is what makes the contrast measurable instead of asserted.

Exit codes -- these are the gate, so they are the contract:

    0   every executing object is accounted for: declared by the SBOM with a
        matching SHA-256, or byte-identical to the artifact the SBOM describes
    1   DRIFT: at least one executing object is not in the artifact the SBOM
        describes, or its bytes differ, or the file it was mapped from is no
        longer the file at its path
    1   EMPTY: nothing was enumerated. A check that checked nothing must FAIL,
        never pass -- otherwise "no findings" and "no inputs" are the same
        green, and the gate reports its best result for the case where it did
        the least work. (_shared/preamble.md 4b.)
    2   usage / unreadable input

Inventory columns (produced by runtime-inventory.sh):

    path, ondisk_sha256, mapped_inode, ondisk_inode, mapped_is_still_at_path, apk_owner

Classification, per executing object:

    DECLARED     the mapping is still the file at that path, a CycloneDX `file`
                 component names that exact path, and its SHA-256 matches.
    IMAGE-ONLY   the mapping is still the file at that path, no SBOM component
                 names it, and the pristine image has that path with identical
                 bytes. The artifact contains it; the SBOM does not enumerate
                 it. An SBOM COMPLETENESS gap, not runtime drift, so it is
                 reported and not failed -- see the README. The application's
                 own binary lands here, because syft derives its file inventory
                 from the package database and no package owns
                 /usr/local/bin/srd-app.
    DRIFT        one of:
                   * the path is absent from the image entirely
                   * present with different bytes
                   * UNLINKED: the process is executing an inode that is no
                     longer the file at that path, so the on-disk bytes cannot
                     be compared to the executing ones at all. Refusing to
                     compare is the point: reporting the path's hash here would
                     be reporting bytes the process never mapped, which is how
                     this checker produced its first false positive.
"""
import argparse
import json
import sys


def load_sbom(path):
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    comps = doc.get("components") or []
    pkgs = {c.get("name") for c in comps if c.get("type") == "library"}
    files = {}
    for c in comps:
        if c.get("type") != "file":
            continue
        sha = None
        for h in c.get("hashes") or []:
            if h.get("alg") == "SHA-256":
                sha = (h.get("content") or "").lower()
        files[c.get("name")] = sha
    return pkgs, files, len(comps)


def load_tsv(path, cols):
    rows = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) < cols:
                parts += ["-"] * (cols - len(parts))
            rows.append(parts[:cols])
    return rows


def pkg_name(owner):
    """`zlib-1.3.1-r1` -> `zlib`. apk versions end in -<ver>-r<n>."""
    if owner in ("-", ""):
        return None
    parts = owner.rsplit("-", 2)
    return parts[0] if len(parts) == 3 else owner


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sbom", required=True)
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--pristine", required=True)
    ap.add_argument("--label", default="")
    ap.add_argument("--mode", default="full", choices=["full", "path-only"])
    args = ap.parse_args()
    path_only = args.mode == "path-only"

    try:
        sbom_pkgs, sbom_files, n_components = load_sbom(args.sbom)
    except (OSError, ValueError) as exc:
        print("UNREADABLE SBOM %s: %s" % (args.sbom, exc))
        return 2
    try:
        inv = load_tsv(args.inventory, 6)
        pristine = {p: h for p, h in load_tsv(args.pristine, 2)}
    except OSError as exc:
        print("UNREADABLE INPUT: %s" % exc)
        return 2

    if args.label:
        print("subject                 : %s" % args.label)
    print("sbom                    : %s  (%d components: %d apk packages, %d files with SHA-256)"
          % (args.sbom, n_components, len(sbom_pkgs), sum(1 for v in sbom_files.values() if v)))
    print("comparison mode         : %s%s" % (
        args.mode, "   <-- SHA-256 IGNORED" if path_only else ""))

    if not inv:
        print("executing objects       : 0")
        print()
        print("EMPTY: the runtime inventory has no rows, so nothing was compared.")
        print("A check that checked NOTHING must FAIL -- otherwise an enumeration that")
        print("silently produced no input is indistinguishable from a clean process.")
        return 1

    declared, image_only, drift = [], [], []
    print("executing objects       : %d" % len(inv))
    print()
    print("%-10s %-34s %-22s %s" % ("VERDICT", "MAPPED OBJECT", "APK PACKAGE", "WHY"))
    for path, sha, mino, dino, still, owner in inv:
        sha = (sha or "-").lower()
        pkg = pkg_name(owner)
        pkg_disp = owner if owner != "-" else "(no package)"

        if still != "yes":
            drift.append(path)
            verdict = "DRIFT"
            why = ("UNLINKED -- executing inode %s; the path now holds %s. The bytes "
                   "running cannot be compared to any file, so nothing that scans the "
                   "filesystem can see them" % (mino, dino if dino != "-" else "nothing"))
            print("%-10s %-34s %-22s %s" % (verdict, path, pkg_disp, why))
            continue

        if path in sbom_files:
            want = sbom_files[path]
            if path_only:
                declared.append(path)
                print("%-10s %-34s %-22s %s" % (
                    "DECLARED", path, pkg_disp,
                    "an SBOM file component has this PATH (mode=path-only, SHA-256 NOT compared)"))
                continue
            if want and want == sha:
                declared.append(path)
                verdict = "DECLARED"
                why = "SBOM file component, SHA-256 matches"
                if pkg and pkg in sbom_pkgs:
                    why = "SBOM declares %s; SHA-256 matches" % pkg
            else:
                drift.append(path)
                verdict = "DRIFT"
                why = "SBOM names it with SHA-256 %s..., mapped bytes are %s..." % (
                    (want or "none")[:12], sha[:12])
        else:
            pris = pristine.get(path, "MISSING")
            if pris == "MISSING":
                drift.append(path)
                verdict = "DRIFT"
                why = "NOT IN THE IMAGE -- it did not exist when the SBOM was taken"
            elif path_only:
                image_only.append(path)
                verdict = "IMAGE-ONLY"
                why = "the image has this PATH (mode=path-only, SHA-256 NOT compared)"
            elif pris.lower() != sha:
                drift.append(path)
                verdict = "DRIFT"
                why = "in the image with DIFFERENT bytes (%s... vs %s...)" % (pris[:12], sha[:12])
            else:
                image_only.append(path)
                verdict = "IMAGE-ONLY"
                why = "byte-identical to the image; no SBOM component names it"
        print("%-10s %-34s %-22s %s" % (verdict, path, pkg_disp, why))

    print()
    print("declared   : %d" % len(declared))
    print("image-only : %d   %s" % (len(image_only), ", ".join(image_only) if image_only else ""))
    print("drift      : %d   %s" % (len(drift), ", ".join(drift) if drift else ""))
    print()
    if drift:
        print("DRIFT DETECTED: %d executing object(s) are not what the SBOM inventoried."
              % len(drift))
        return 1
    print("NO DRIFT: every executing object is byte-identical to the artifact the SBOM")
    print("describes. (%d of them are not ENUMERATED by the SBOM -- see image-only.)"
          % len(image_only))
    return 0


if __name__ == "__main__":
    sys.exit(main())
