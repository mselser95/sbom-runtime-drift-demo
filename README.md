# SBOM/runtime drift — a demo you can run

This directory demonstrates a supply-chain property: **the SBOM produced at
BUILD time and the code actually loaded at RUNTIME can diverge, and something
executing that nobody declared is invisible to every build-time gate — including
a signature over the image. An SBOM is a claim about a filesystem at one instant.
It is not a claim about a process.**

Everything runs on a laptop, on throwaway containers built from one pinned
Alpine image. Nothing touches a cloud, a cluster, a registry, or a paid service.
Every name is `srd-`-prefixed and the only published port is 7800, so this cannot
collide with another demo on the same machine.

---

## Why it matters

Executive Order 14028 made an SBOM a procurement requirement, so essentially
every organisation now produces one. The pipeline that produces it is usually
honest: `syft` runs over the built image, emits CycloneDX, the SBOM is attached
as an attestation, the image is signed, and an admission controller verifies the
signature. Every step of that is real and every step of it is true.

And all of it is a statement about **a filesystem at one instant** — the instant
the scanner walked it. The thing that gets deployed is not a filesystem. It is a
**process**, and a process assembles its address space at run time from whatever
it can reach: a shared object downloaded by the entrypoint, an `LD_PRELOAD` set
three lines before `exec`, a library overwritten in place by an operator, a
package installed by someone debugging at 3am. None of that existed when the
scanner walked the filesystem, so none of it is in the SBOM, so the signature
over the SBOM verifies perfectly and says nothing about it.

This is not a flaw in CycloneDX or SPDX. Both specifications describe an
inventory of a *component*, and both are precise about it. The flaw is in the
inference everybody makes downstream: *we have a signed SBOM for this image,
therefore we know what is running.* The first half is true. The second does not
follow, and this demo executes the gap between them five ways.

The framework this demo feeds has already been burned by exactly this shape,
one level up. Its own `sbom` probe row is a **build-graph** check — does a job
use `sbom.yaml`, and is it ordered before the job that deletes the image
artifact? — while the spec described it as a supply-chain guarantee. The row is
correct about the graph. It was being read as a statement about the artifact.
`_shared/dimensions.md` §10 records the same dimension's other version of this:
an `sbom` job that had **never passed since the day it was introduced**, red in
every run in which it existed, on a lane nobody was gated by.

---

## The source

**There is no academic result here, and inventing one would be worse than the
honest gap.** This property is a consequence of two specifications and one
executive order, and it is cited as that:

> **CycloneDX**, OWASP Foundation. *CycloneDX Bill of Materials Specification*,
> v1.6 standardised as **ECMA-424** (1st edition, June 2024). The SBOM this
> demo emits reports `specVersion 1.7`, which is what the pinned syft produces;
> nothing here depends on the version, only on the fact that `file` components
> carry a SHA-256.
> https://cyclonedx.org/specification/overview/ · https://ecma-international.org/publications-and-standards/standards/ecma-424/
>
> **SPDX**, Linux Foundation / ISO. *Systems Package Data Exchange (SPDX)
> Specification*, v2.2.1 published as **ISO/IEC 5962:2021**; v3.0 (April 2024).
> https://spdx.dev/use/specifications/
>
> **Executive Order 14028**, *Improving the Nation's Cybersecurity*, 12 May 2021,
> §4(e)–(f) — the SBOM requirement, and NTIA's *Minimum Elements For a Software
> Bill of Materials*, 12 July 2021, which defines the required data fields.
> https://www.federalregister.gov/d/2021-10460 · https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom

Two things those documents say, described rather than quoted, are what this demo
makes executable:

1. **An SBOM is an inventory of a component, taken at a point in time.** NTIA's
   minimum elements are all *identity* fields — supplier, component name,
   version, dependency relationship, author, timestamp. There is no field that
   says "and this is what the process loaded", because that is not what the
   artifact is for. The timestamp is the tell: an inventory with a timestamp is
   an inventory that expects to become wrong.
2. **The scope of an SBOM is what the tool could see on the filesystem it
   scanned.** CycloneDX and SPDX both model files and their hashes; neither
   models an address space. A tool that derives its inventory from a package
   database — which is what syft does for an Alpine image, and is measured here
   in step 2 — cannot see a file no package owns, let alone a file that does not
   exist yet.

The gap between (1)+(2) and the sentence people actually use SBOMs for is the
whole subject.

---

## Which mechanism this uses, and what is not available here

One image, `srd-app:1.0.0`, built from `alpine:3.20.3` **pinned by digest**
(`sha256:1e42bbe2…`). Its builder stage compiles two things — the workload and
`srd-plugin.so` — and only the workload is copied into the final image. The
plugin exists nowhere in the shipped filesystem, so syft cannot catalog it; a
local file server publishes it, and the drift cases fetch it over HTTP at start.
`syft` produces a **CycloneDX 1.7 JSON** SBOM of the image: 92 components,
14 apk packages, and 77 file components each carrying a SHA-256.

Then five containers are started **from that same image**. Same digest, same
SBOM, same signature would verify on all five. The only difference is what each
process does after it starts.

**The mechanism this property actually wants is not available here, and the demo
measures that rather than quietly working around it.** The exact question is
"what bytes is this process executing", and the kernel answers it exactly:
`/proc/<pid>/map_files/<range>` is a link to the mapped inode. **Opening one
requires `CAP_SYS_ADMIN`.** Measured in both directions in step 3 of every run:

```
hash the MAPPED INODE, default capabilities  : OPEN_FAIL: Operation not permitted
hash the MAPPED INODE, --cap-add SYS_ADMIN   : OPEN_OK
```

The second line is what makes the first a diagnosis instead of a story — without
it, "the open failed" could be a kernel with no `map_files` at all. Granting a
workload `CAP_SYS_ADMIN` so a drift detector can read it is a worse posture than
the drift it would find, so this demo does not.

**The honest alternative it uses instead** needs no capability: the `map_files`
symlink *target* is readable and carries a `(deleted)` suffix when the inode has
been unlinked, and `/proc/<pid>/maps` field 5 is the mapped inode number, which
can be compared against `stat()` of the path. Together they answer *is the file
at this path still the file this process mapped?* When the answer is no, the
checker **refuses to compare hashes** rather than reporting the path's bytes as
the process's — which is a false positive it produced before those columns
existed. See *what this cost to learn*.

---

## Run it

```bash
./run-demo.sh        # ~90s on a warm machine; exits 0
./teardown.sh        # removes containers, network, images, scratch; counts survivors
```

The script is idempotent: it tears the previous run down before starting, and it
refuses to start if port 7800 is taken.

**And the directions that matter — a demo that cannot fail proves nothing:**

```bash
SRD_CONTROL=drift-does-not-fire ./run-demo.sh   # exits 1 at step 6
SRD_CONTROL=exec-shell-maps     ./run-demo.sh   # exits 1 at step 6
SRD_CONTROL=package-db-only     ./run-demo.sh   # exits 1 at step 8
```

Each runs the same setup, changes exactly one thing, and exits non-zero with a
message naming **what was not proven** — not "an assertion failed".

Requires `docker`, `syft`, `jq`, `python3`, `curl`. No Kubernetes, no cloud, no
paid services.

---

## What you should see, and what each line proves

Values below are from the real run captured in the numbered evidence files.

| Step | What it prints | What that proves |
|---|---|---|
| 2/11 | `components: 92`, `files: 77 (of which 77 carry a SHA-256)`, `components naming srd-plugin.so : 0`, `components naming /usr/local/bin/srd-app : 0` | The SBOM is real and byte-level comparison is possible. And the premise is **asserted, not assumed**: the plugin is not in it. The last line is the deeper finding — **syft derives its file inventory from the package database, so the application's own binary is not in the SBOM at all.** The image digest covers those bytes; the SBOM does not enumerate them. |
| 3/11 | `OPEN_FAIL: Operation not permitted` / `OPEN_OK` under `--cap-add SYS_ADMIN` | The intended mechanism is **measured unavailable, in both directions**, and the fallback is named in the demo's own output rather than substituted silently. |
| 4/11 | `PID 1 is /usr/local/bin/srd-app`, `enumerated pid=1 exe=/usr/local/bin/srd-app`, `3 executing objects`, `declared 2`, `drift 0` | The detector is **calibrated before it is asked to find anything**. A detector that has only ever reported "found something" has not been shown able to report anything else. `readlink /proc/1/exe` is checked because enumerating the wrong process is the easiest way to get a confident clean answer — there is a control for exactly that. |
| 5/11 (a) | `DRIFT /tmp/srd-sideload.so — NOT IN THE IMAGE` | Side-load: the entrypoint `wget`s the object and `dlopen`s it. It is mapped executable and **exists nowhere in the image the SBOM describes**. |
| 5/11 (a2) | `DRIFT /usr/lib/engines-3/capi.so — SBOM names it with SHA-256 d791c7b0…, mapped bytes are 774def2f…`, then `PATH-ONLY checker : exit 0` | Masquerade: the same object written **over a declared library**. `wget -O` truncates in place, so path, owning package, inode and package database are all still correct. **Only the SHA-256 moved** — and the path-only checker passes the identical inventory, which is what makes the hash predicate load-bearing rather than ornamental. |
| 6/11 (b) | `srd-plugin: constructor executed in pid 1`, `docker inspect Config.Env : PATH=…` (nothing else), `what a docker exec sees : LD_PRELOAD=[]`, `DRIFT /opt/srd-preload.so` | `LD_PRELOAD` exported **by the entrypoint**, not by `docker run -e`. The object's constructor ran **before `main()`**; `docker inspect` shows nothing; a `docker exec` shell does not inherit it. The only place the fact exists is PID 1's address space. |
| 7/11 (c) | `installed-not-in-sbom : 3 jq-1.7.1-r0, musl-1.2.5-r3, oniguruma-6.9.9-r0`; and `DRIFT /lib/ld-musl-aarch64.so.1 — UNLINKED: executing inode 402666; the path now holds 1038739` | A package installed into the live container. The package check catches it. The runtime check also fails — **for a different object**: resolving `jq`'s dependencies replaced **libc under a live process**, leaving PID 1 executing an inode marked `(deleted)`. `jq` itself appears in *neither* runtime report, because nothing runs it: installed and loaded are different sets. |
| 8/11 | `PASS: the package database agrees with the SBOM` on the LD_PRELOADed container, `exit 0` | **The finding.** The check nearly all "SBOM drift" tooling ships returns PASS while attacker-controlled code executes in the address space it just certified. It is not wrong about packages; it is being read as a statement about a process, and it never was one. |
| 9/11 | `0` / `1` / `1` / `1` / `1` / `2` over six spec fixtures | The reference row separates a clean attestation from an undeclared executing object, from a declared path holding undeclared bytes, from a decayed citation, from an **inventory with zero rows**, from a ratified decline. |
| 10/11 | `runtime 1 / package-DB 0` and `full 1 / path-only 0` | **Non-vacuity, by mutation, twice.** Same spec, same evidence, opposite verdicts: the check everyone already runs is green on the case the row exists to catch, and dropping the SHA-256 half lets the masquerade through. |

---

## The three ways to be wrong, each executed

### `SRD_CONTROL=drift-does-not-fire` — the self-check

The container still downloads `srd-plugin.so`; it is sitting on disk at
`/opt/srd-preload.so`, undeclared. It simply never loads it. The check reports
`NO DRIFT` — correctly — and the run **exits 1**, because a clean verdict from a
detector that was never shown to be able to report anything else is a
coincidence, not an assertion.

```
!! NOT PROVEN: that the clean verdict above means anything.
   [...] So this run demonstrated a detector reporting clean, and NOTHING
   about its ability to report drift. A demo whose success path cannot be made
   to fail proves nothing, which is why the assertion at step 6 is 'exit MUST be
   1' rather than 'exit is 0 or 1'.
   Second, sharper reading, free with the first: a file sitting undeclared on
   the filesystem is NOT what this demo detects. It detects EXECUTION.
```

That second paragraph is the control paying for itself twice. It states the
scope of the claim exactly, and it is the reason the repo does not overclaim:
an undeclared *file* is not what this detects.

### `SRD_CONTROL=exec-shell-maps` — the wrong process, promoted from a mutation

The container is drifted exactly as in the validated run. The only change is
that the inventory is taken from the `docker exec` shell instead of from PID 1 —
which is what an operator actually does: exec in, look at maps. Because
`LD_PRELOAD` was exported *inside the entrypoint*, the container's config does
not carry it and the exec'd shell never sees it. Every object that shell maps is
in the image and in the SBOM:

```
runtime-inventory: enumerated pid=15 exe=/bin/busybox in container
DECLARED   /bin/busybox                 busybox-1.36.1-r29     SBOM declares busybox; SHA-256 matches
DECLARED   /lib/ld-musl-aarch64.so.1    musl-1.2.5-r0          SBOM declares musl; SHA-256 matches
drift      : 0
```

A perfectly clean, perfectly worthless PASS, on a container whose real PID 1 is
running injected code — whose constructor printed two lines earlier in the same
output. This control is why the enumerator **prints which PID answered**, the
way a resolution demo prints which registry answered, and why step 4 asserts
`readlink /proc/1/exe` is the workload.

### `SRD_CONTROL=package-db-only` — a passing check about the wrong object

The run's only verdict becomes the package-database comparison, which is what
most SBOM drift tooling actually does. It returns `exit 0 PASS`.

```
!! NOT PROVEN: that srd-drift-preload is running only what its SBOM declares.
   [...] apk never saw it, so apk's database is a complete and accurate record
   of a question nobody asked.
   The verdict is not wrong about packages. It is being read as a statement
   about the PROCESS, and it never was one.
```

---

## What this demo does **not** prove

- **It does not prove that a signed SBOM is worthless.** It proves the signature
  covers a filesystem, not a process. Signing, attestation and admission
  verification all do exactly what they claim; the demo attacks the *inference*
  drawn from them, not the mechanisms.
- **It does not read the executing bytes.** Measured, and stated in the demo's
  own output: `/proc/<pid>/map_files` cannot be opened without `CAP_SYS_ADMIN`.
  The demo proves *the file at this path is no longer the file the process
  mapped* (inode + `(deleted)`), which is strictly weaker than *these are the
  bytes in the address space*. An attacker who replaced a mapping while keeping
  the inode and the size and the path — which requires already having the
  privileges to do far worse — is outside what is demonstrated.
- **It ignores anonymous executable mappings entirely.** JIT pages, a self-
  modifying loader, `memfd_create` + `fexecve`, anything mapped `PROT_EXEC` with
  no backing file: those are the *most* interesting runtime drift and this demo
  cannot enumerate them, because there is no file to inventory. A real detector
  has to treat "executable and anonymous" as its own finding class. Naming this
  rather than pretending the maps walk is complete.
- **It is a point-in-time snapshot, taken by hand.** The inventory is read once,
  after the container settles. A library `dlopen`ed and `dlclose`d between two
  snapshots leaves no trace in either. The production shape of this is a
  continuous watcher, not a one-shot enumeration, and this demo is a one-shot
  enumeration.
- **Only shared objects and the main executable are in scope.** Interpreted code
  — a Python module, a JAR on the classpath, a JS bundle — never appears in
  `maps` at all. For those the equivalent question is a runtime module inventory
  from inside the interpreter, which is a different mechanism with the same
  argument behind it.
- **One drift case is helped by an accident and the demo says so.** `apk add jq`
  replacing libc was not designed in; it fell out of an assertion firing during
  bring-up. The run branches on the measurement rather than hard-coding it, and
  the only assertions it makes about that container are the two that are
  deterministic: the package check catches it, and `jq` appears in no runtime
  report.
- **`IMAGE-ONLY` is reported, not failed.** The application's own binary is in
  the artifact and absent from the SBOM. The demo counts it, prints it, and does
  not fail on it, because it is a **build-time SBOM completeness** gap rather
  than runtime drift — a different (and also real) finding. A production policy
  might well choose to fail on it; this row deliberately does not, and says so.
- **It is single-architecture and single-distro as run.** `aarch64` Alpine/musl.
  The mechanisms are not architecture-specific, but the exact paths, inode
  numbers and hashes in the evidence files are.

---

## How this becomes a production-skills gate

**Dimension cashed: 9 (Security)**, `_shared/dimensions.md` §9 — whose inventory
line lists "secret scanning (on which triggers), dependency vulnerability
scanning, **SBOM**, artifact signing/provenance". The tier-policy key is
`supply_chain.sbom`, in `_shared/tier-policy.yaml`:

```yaml
  # Security
  supply_chain: { secret_scan: all_triggers, vuln_scan: required, sbom: required,
                  artifact_provenance: required, secretless_presubmit: required }
```

`sbom: required` is the key this demo cashes, and the demo's claim about it is
narrow and checkable: **the key as implemented today proves an SBOM EXISTS and
is produced over the artifact that ships. It says nothing about the artifact
once it is running.**

**The row DOES exist in the installed probe, and this repo does not claim to
copy it.** `verify-standard.sh` has an `sbom` row (the `PYSBOM` block). It is a
good row and a hard-won one — its own comments record that it replaced
`grep -rqi "sbom\|syft\|cyclonedx"`, which asked whether the *word* appeared and
passed for weeks in a repo whose `sbom` job had never once succeeded; and that
its first rewrite reached `PASS  SBOM ordered before the artifact deleter ()`
with an **empty** proven-set, certifying ordering on a lane with no sbom job at
all. What it checks is:

- some job in the workflow graph `uses:` `sbom.yaml`, and
- every job that downloads the image artifact is ordered (transitively) before
  the job that deletes it.

Both of those are properties of the **build graph**. Both are true of every
container in this demo, including the injected ones. So this repo supplies a
**REFERENCE row**, `scripts/sbom-runtime-row.sh`, that adds the predicate the
existing one cannot express, and six spec fixtures proving it distinguishes its
outcomes:

| Spec | Verdict | Exit | Why it matters |
|---|---|---|---|
| `specs/production.implemented.yaml` | `PASS` | 0 | Every executing object is byte-identical to the inventoried artifact. |
| `specs/production.drifted.yaml` | `FAIL` | 1 | An `LD_PRELOAD`ed object is executing and exists nowhere in the image. **`SRD_ROW_MODE=package-db-only` passes this file.** |
| `specs/production.masquerade.yaml` | `FAIL` | 1 | A **declared** path holds undeclared bytes; inode and package DB unchanged. **`SRD_ROW_MODE=path-only` passes this file.** |
| `specs/production.decayed.yaml` | `FAIL` | 1 | Names a runtime inventory that no longer exists. A gate that cannot tell a live citation from a dead one certifies whatever the spec says. |
| `specs/production.empty.yaml` | `FAIL` | 1 | An inventory with **zero rows**. Zero findings and zero inputs must be different exit codes (`preamble.md` §4b), or the gate returns its best result for the case where it did the least work. |
| `specs/production.declined.yaml` | `NA` | 2 | A ratified decline for a component that ships no container. `NA` is the verdict that gets abused; only the human who ratifies it can tell an honest decline from a convenient one. |

Step 10 then does what the probe cannot: it **mutates the check, twice.**

```
over the identical spec (specs/production.drifted.yaml):
  runtime check    (what is EXECUTING?)                : exit 1
  package-DB check (what is INSTALLED?)                : exit 0

over the identical spec (specs/production.masquerade.yaml):
  runtime check    (path AND SHA-256)                  : exit 1
  path-only check  (is the path in the SBOM at all?)   : exit 0
```

Same file, opposite verdicts, twice — and the second pair exists **because the
first was not enough**: mutating the checker showed that every drift case in the
original design was caught by "that path is not in the image", which a
path-matcher catches too. The hash comparison was decoration until the
masquerade case was added. That is the argument for both halves of the row, and
neither half is asserted.

**Travel: [A] per repo for the runtime enumeration, [B] once per org for the
admission-time policy.**

- **[A] — the enumeration and the attestation are per-repo facts a row reads.**
  Which process is the workload, what its address space contains, and which of
  those objects the repo's own SBOM declares are properties of *this* service's
  image and *this* service's entrypoint. The row reads that repo's captured
  inventory the way the coverage ratchet reads that repo's profile. What travels
  with the standard is the *shape*: enumerate the workload's executable
  file-backed mappings, assert the PID you read is the workload, compare against
  the SBOM by path **and** SHA-256, treat an unlinked mapping as
  "cannot compare" rather than as a hash mismatch, and fail an empty inventory.
- **[B] — the policy is an org decision, made once.** Whether an `IMAGE-ONLY`
  object is a finding or an accepted gap; whether anonymous executable mappings
  are a hard fail; how often the runtime attestation must be refreshed before it
  is stale; and — the part that actually changes outcomes — whether the
  **admission** decision consumes a runtime attestation at all, or keeps
  consuming a build-time one. That last is a single decision installed once into
  the deployment path, not re-derived per repo, and it is the same shape as
  `gate_tooling_pinned` being an org-wide rule.

**The waiver path.** A repo that genuinely cannot enumerate its workload yet —
a distroless image with no shell, a platform that forbids `exec` into running
containers — gets a waiver with an owner and an expiry, not a decline it has not
earned and not a redefinition of the key. `supply_chain.sbom` stays `required`;
what is waived is the *runtime* predicate, with a date on it.

---

## Files

**Run these**

| File | What it is |
|---|---|
| `run-demo.sh` | The whole demonstration, eleven steps, start to finish |
| `teardown.sh` | Removes containers, network, images and scratch, and **counts survivors** |

**The mechanism**

| File | What it is |
|---|---|
| `app/Dockerfile` | Base pinned **by digest**. Two stages; the load-bearing line is the one that is *not* there — `srd-plugin.so` is never copied into the shipped image |
| `app/srd-app.c` | The workload. Dynamically linked (musl + zlib) so there is a runtime surface to enumerate; `dlopen`s `$SRD_SIDELOAD` when set |
| `app/srd-plugin.c` | The undeclared object. A constructor that prints from inside the process, so "it executed" is evidence and not an inference |
| `scripts/runtime-inventory.sh` | Enumerates executable file-backed mappings of a given PID, with the on-disk SHA-256, the mapped inode, the on-disk inode, and whether they still agree. Prints **which PID answered** |
| `scripts/pristine-hashes.sh` | The same paths, hashed in a fresh container from the image — the ground truth for anything the SBOM does not name |
| `scripts/runtime-check.py` | The diff. `--mode path-only` is the weaker check kept for the mutation |
| `scripts/packagedb-check.py` | SBOM vs the container's package database — the shape most tooling ships, kept because it is a real check that misses the real case |

**The gate the row reads**

| File | What it is |
|---|---|
| `scripts/sbom-runtime-row.sh` | The reference dimension-9 row. `SRD_ROW_MODE=package-db-only` and `SRD_ROW_MODE=path-only` are the two weaker checks, kept for the two mutations |
| `specs/production.*.yaml` | The six fixtures above: PASS / drift / masquerade / decayed / empty / declined |
| `specs/fixtures/*.tsv`, `*.txt` | Inventories, pristine hashes and package lists captured from a real run |
| `sbom/build-time-cyclonedx.json` | The CycloneDX 1.7 SBOM syft produced from the image, cited by every spec |

**Real captured evidence** — written by actual runs. `01`–`10` come from the
validated run; `11`, `12`, `13` each come from the `SRD_CONTROL` run named in the
filename, since a run can only fail one way at a time.

| File | What it is |
|---|---|
| `01-build-time-sbom.txt` | The SBOM's counts, and the two things asserted absent from it |
| `02-mechanism-availability.txt` | Which drift mechanisms are available here, and the `map_files`/`CAP_SYS_ADMIN` measurement in both directions |
| `03-clean-match.txt` | The calibrated baseline: 3 executing objects, 0 drift. Every runtime evidence file leads with **which PID answered** |
| `04-drift-sideload.txt` | Downloaded + `dlopen`ed at start |
| `05-drift-masquerade.txt` | A declared library overwritten in place, then loaded |
| `06-drift-ld-preload.txt` | `LD_PRELOAD` from the entrypoint |
| `07-drift-runtime-package.txt` | `apk add` into the live container, both checks, and the UNLINKED libc |
| `08-weak-check-package-db.txt` | The package-DB check passing the injected container, and the matrix |
| `09-gate-sbom-runtime-row.txt` | The row's six verdicts with exit codes |
| `10-gate-non-vacuity.txt` | Both mutation pairs, exits measured **without a pipe** |
| `11-negative-drift-does-not-fire.txt` | The self-check: drift did not fire, so the demo fails |
| `12-negative-package-db-only.txt` | A passing check about the wrong object |
| `13-negative-exec-shell-maps.txt` | The wrong process enumerated, clean and worthless |

---

## What this cost to learn

Each of these is why a line in the code is the way it is, and every one failed
in the direction of a green demo that proves nothing.

- **The checker's first version hashed the PATH and called it the process's
  bytes.** `apk add jq` upgraded musl as a dependency, which unlinked
  `/lib/ld-musl-aarch64.so.1` while PID 1 kept executing the old inode. The
  checker hashed the *new* file at that path, compared it to the SBOM, and
  reported drift — **red, and for a reason that was false**: the running process
  had not changed at all. That was caught by an assertion in the demo firing, not
  by reading the code, and it forced the inode and `(deleted)` columns and the
  rule that an unlinked mapping means *cannot compare* rather than *mismatch*.
  The demo now asserts the word `UNLINKED` appears, so the reason has to be the
  true one and not merely the verdict red.
- **`/proc/<pid>/map_files` cannot be opened without `CAP_SYS_ADMIN`.** The
  intended mechanism — hash what the process actually mapped — is simply not
  available to a default-capability container. Measured with the exact errno,
  confirmed in the other direction with `--cap-add SYS_ADMIN`, and reported in
  the demo's own step 3 output rather than silently replaced.
- **`self` is not a process, it is a relative pronoun.** The `exec-shell-maps`
  control originally reported two bogus `UNLINKED` rows for files whose inodes
  matched exactly. `/proc/self/maps` was read by *awk*, and `/proc/self/map_files`
  was then read by the *loop's subshell* — two different processes, so nothing
  lined up. Resolving `self` to `$$` once, at the top, fixed it. A control found
  this, which is precisely what controls are for.
- **The SHA-256 comparison was decoration.** Mutation-testing the checker showed
  that every drift case in the original design was caught by "that path is not in
  the image at all" — which a checker that ignores hashes catches too. The
  masquerade case (`wget -O` over a declared library: same path, same inode, same
  package, same package database, different bytes) was added **because** of that,
  and `--mode path-only` was added so the contrast is measured rather than
  claimed. Two of this repo's five drift cases exist because a mutation showed an
  assertion doing no work.
- **`docker run IMAGE sh -c '…'` does not run a shell when the image has an
  `ENTRYPOINT`.** It passes `sh -c …` as *arguments* to the workload, which
  ignores them and sleeps forever. A bring-up probe hung for two minutes on
  exactly that, and left a container named `inspiring_knuth` — outside the
  `srd-` prefix, and therefore outside what `teardown.sh` can reach. Every
  container this repo starts now has an `srd-` name and an explicit
  `--entrypoint`.
- **`apk add zlib=1.3.1-r1` is a pin that BREAKS rather than one that holds.**
  Alpine's `v3.20` repository serves whatever is current for the branch, so an
  `=version` pin fails with `exit code 3` the moment the branch moves. The base
  image is pinned by digest instead, and nothing in this demo asserts a package
  *version* — it asserts the correspondence between declared and loaded, which
  is version-independent.
- **`A && B` as a bare statement aborts a `set -e` script when A is false** —
  and A being false is exactly what a *measurement* returning "no" looks like.
  Three availability flags in step 3 were written that way and would have killed
  the run at the moment it discovered something worth reporting. All of them are
  `if/fi` now, for the reason `_shared/preamble.md` §4b gives about `grep`'s
  no-match exit.
