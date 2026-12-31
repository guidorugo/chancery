# Base image pinned by digest (H2). python:3.14.11-alpine3.25 (Alpine 3.25.1).
# The tag names the Alpine release on purpose (3.9.2): `3.14-alpine` follows
# Alpine's newest release, so a digest refresh of it can be an Alpine minor
# upgrade (3.24 -> 3.25 happened that way in 3.9.1). `3.14-alpine3.25` stays on
# one release; moving to the next Alpine release is a deliberate edit of the tag
# in every FROM line (three on this branch, two on master).
# Alpine base (musl) replaces debian-slim: the Debian image carried ~200
# unfixable ("won't fix" in stable) CVEs in Essential packages the app never
# executes (perl, util-linux, glib2, ncurses, ...) — see IMAGE_VULN_SCAN_12-08-26.md.
# Update via Dependabot (docker ecosystem) or re-resolve the tag's digest.
# ---------------------------------------------------------------------------
# EXPERIMENTAL BRANCH `experimental/softhsm-ml-dsa` — not a Chancery release.
#
# This stage and everything marked "experimental branch" in the code were
# written with an AI coding assistant (Claude Code) at the maintainer's request.
# The branch exists to have ML-DSA CA keys in the HSM before SoftHSM ships a
# release with ML-DSA, and to compare with that release when it comes. See
# "ML-DSA keys in the HSM" in README.md.
#
# SoftHSM 2.7.0 (January 2026, the newest release and the Alpine package) has
# no post-quantum mechanism. Upstream's `main` branch has PKCS#11 3.2 ML-DSA,
# so the module is built here from ONE pinned upstream commit instead of being
# installed from Alpine:
#
#   repository  https://github.com/softhsm/SoftHSMv2
#   commit      76219bb65976ff9198e89a48fd008ef1afff9495  (main, 27 December 2026,
#               78 commits after tag 2.7.0; still the head of main on 31 December)
#
# A git commit id is a content hash, and the checkout is compared with it, so
# the source is pinned as firmly as the base image's digest. Nothing bumps this
# pin automatically (Dependabot does not know it). Unreleased code: upstream has
# not finished or reviewed it as a release, and no scanner sees it in the image
# (there is no package entry for it) — watch the upstream repository yourself.
#
# Feature set: upstream's own default for this OpenSSL (its configure switches
# ML-DSA, ML-KEM and SLH-DSA on when OpenSSL 3.5 has them), i.e. what upstream
# builds and tests. `--enable-mldsa` is spelled out so that the build fails
# instead of quietly producing a module without it. Chancery uses ML-DSA only.
# The crypto backend is the OpenSSL 3 one; the object-store option mirrors the
# Alpine package.
# ---------------------------------------------------------------------------
FROM python:3.14-alpine3.25@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193 AS softhsm-build

ARG SOFTHSM_REPO=https://github.com/softhsm/SoftHSMv2
ARG SOFTHSM_COMMIT=76219bb65976ff9198e89a48fd008ef1afff9495
RUN apk add --no-cache build-base autoconf automake libtool pkgconf openssl-dev sqlite-dev git
RUN git init -q /src \
 && git -C /src remote add origin "$SOFTHSM_REPO" \
 && git -C /src fetch -q --depth 1 origin "$SOFTHSM_COMMIT" \
 && git -C /src checkout -q FETCH_HEAD \
 && test "$(git -C /src rev-parse HEAD)" = "$SOFTHSM_COMMIT"
WORKDIR /src
RUN sh autogen.sh > /tmp/autogen.log 2>&1 || (tail -40 /tmp/autogen.log; exit 1)
RUN ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
      --with-crypto-backend=openssl-v3 --with-objectstore-backend-db \
      --enable-mldsa --disable-gost > /tmp/configure.log 2>&1 \
    || (tail -60 /tmp/configure.log; exit 1)
RUN make -j"$(nproc)" > /tmp/make.log 2>&1 || (tail -80 /tmp/make.log; exit 1)
RUN make install DESTDIR=/out > /tmp/install.log 2>&1 || (tail -40 /tmp/install.log; exit 1) \
 && strip --strip-unneeded /out/usr/lib/softhsm/libsofthsm2.so /out/usr/bin/softhsm2-util \
 && install -D -m 0644 LICENSE /out/usr/share/licenses/softhsm/LICENSE \
 && printf 'SoftHSMv2 %s (unreleased, main)\n' "$SOFTHSM_COMMIT" > /out/usr/share/licenses/softhsm/SOURCE

FROM python:3.14-alpine3.25@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193 AS builder

WORKDIR /build
# build-base + libffi-dev let C extensions compile from sdist when a musllinux
# wheel is unavailable (python-pkcs11 has no wheels); these stay in the builder
# stage and never reach the final image.
RUN apk add --no-cache build-base libffi-dev
COPY requirements.txt .
# --require-hashes enforces the hash-locked lockfile (I1): every artifact must
# match a pinned sha256, and every dependency (incl. transitive) must be pinned.
RUN pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.txt

FROM python:3.14-alpine3.25@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193

WORKDIR /app

# libsofthsm2.so + softhsm2-util (token init; same paths as the Alpine and
# Debian packages, only exercised when KEY_BACKEND=softhsm). EXPERIMENTAL
# BRANCH: they come from the softhsm-build stage above, not from Alpine's
# `softhsm` package (2.7.0, no ML-DSA); libstdc++ and sqlite-libs are what the
# module links against besides the base image's libcrypto. su-exec is the
# privilege-drop helper for entrypoint.sh (busybox setpriv lacks --reuid).
# opensc (pkcs11-tool, diagnostics-only on the old image) is intentionally
# dropped — it carried 6 CVEs and nothing in the app uses it.
RUN apk add --no-cache libstdc++ sqlite-libs su-exec
COPY --from=softhsm-build /out/usr/lib/softhsm/libsofthsm2.so /usr/lib/softhsm/libsofthsm2.so
COPY --from=softhsm-build /out/usr/bin/softhsm2-util /usr/bin/softhsm2-util
COPY --from=softhsm-build /out/etc/softhsm2.conf /etc/softhsm2.conf
COPY --from=softhsm-build /out/usr/share/licenses/softhsm/ /usr/share/licenses/softhsm/

# H1: non-root runtime user (uid 1000 to match the host secret/volume owner).
# The entrypoint starts as root only to fix volume ownership, then drops to it.
RUN addgroup -g 1000 -S app && adduser -S -u 1000 -G app -h /home/app app

COPY --from=builder /install /usr/local

# The runtime never installs packages: drop pip (and the ensurepip bundled
# wheel) from the final image. Clears the scanner findings against pip's
# vendored setuptools/msgpack and denies an attacker in the container the
# easiest tool-install path.
RUN pip uninstall -y pip && rm -rf /usr/local/lib/python3.*/ensurepip

COPY app/ app/
COPY entrypoint.sh entrypoint-app.sh ./
RUN chmod +x entrypoint.sh entrypoint-app.sh

# G14-2: the container runs with a read-only root filesystem, so bytecode
# cannot be cached at run time — compile it here (readable by everyone) and
# tell Python not to try at run time.
RUN python -m compileall -q app/
ENV PYTHONDONTWRITEBYTECODE=1

RUN mkdir -p /app/data

EXPOSE 5000

ENTRYPOINT ["./entrypoint.sh"]
