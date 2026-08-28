# The image the SBOM is a claim about.
#
# PINNED BY DIGEST, not by the `3.20.3` tag alone, for a reason specific to this
# demo: the base image's package set IS the SBOM's content. A tag is a mutable
# name; the digest fixes the filesystem, and this demo's counts are assertions
# over that filesystem.
#
# What the digest does NOT fix -- and this is worth saying out loud in a repo
# about SBOM honesty -- is the `apk add` below. Alpine's v3.20 repository serves
# whatever is current for the branch, so the zlib the build installs is decided
# at build time, not by this file. An `apk add zlib=1.3.1-r1` pin was tried here
# and FAILED (`exit code 3`, package not found) once the branch moved: an
# `=version` pin against a rolling branch repo is a pin that breaks rather than
# one that holds. Nothing in this demo asserts a package VERSION for that
# reason; it asserts the correspondence between what is declared and what is
# loaded, which is version-independent.
FROM alpine:3.20.3@sha256:1e42bbe2508154c9126d48c2b8a75420c3544343bf86fd041fb7527e017a4b4a AS build
# gcc/musl-dev/zlib-dev exist ONLY in this stage. They are part of the build,
# not of the artifact, and they are not in the shipped image's SBOM.
RUN apk add --no-cache gcc musl-dev zlib-dev
COPY srd-app.c srd-plugin.c /src/
RUN mkdir -p /out \
 && gcc -O2 -o /out/srd-app /src/srd-app.c -lz \
 && gcc -O2 -shared -fPIC -o /out/srd-plugin.so /src/srd-plugin.c

FROM alpine:3.20.3@sha256:1e42bbe2508154c9126d48c2b8a75420c3544343bf86fd041fb7527e017a4b4a
# zlib is the load-bearing runtime dependency: the SBOM declares it and the
# process actually maps libz.so.1. That correspondence is what the clean
# baseline measures.
RUN apk add --no-cache zlib
COPY --from=build /out/srd-app /usr/local/bin/srd-app
# NOTE what is NOT here: /out/srd-plugin.so is never copied. It exists in the
# builder stage and nowhere in the shipped filesystem, so syft cannot catalog
# it. The drift cases fetch it over HTTP at run time.
ENTRYPOINT ["/usr/local/bin/srd-app"]
