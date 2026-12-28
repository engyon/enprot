# Docker cross-compile image for x86_64-pc-windows-gnu (mingw).
# With vendored-rnp, the image only needs build tools. rnp-src
# handles librnp + deps. botan-src auto-detects the mingw toolchain.
#
# Base image: the modern cross-rs registry (ghcr.io), not the
# legacy rustembedded one. The legacy image is ubuntu 20.04 with
# mingw gcc 9, and botan-src 0.31200 (Botan 3.12) refuses to build
# with anything older than gcc 11. The current image is ubuntu
# 24.04 with mingw gcc 12+ (issue #368). The :main tag is required:
# the latest version tag (0.2.5) predates cross-rs's ubuntu-24.04
# rebase and still ships mingw gcc 9 — verified by a failed v0.5.52
# deploy on :0.2.5 with the same gcc-11 error. :main moves; the
# trade-off is accepted for the toolchain fix.

set -euxo pipefail

img="$PROJECT_NAME/cross-build:$TARGET"

ctx=$(mktemp -d)
cat > "$ctx/Dockerfile" <<EOF
FROM ghcr.io/cross-rs/$TARGET:main

RUN apt-get -y update && \
    apt-get -y install --no-install-recommends \
      python3 cmake git ca-certificates make gcc g++ \
      clang-18 libclang-common-18-dev && \
    rm -rf /var/lib/apt/lists/*

# clang-18 + libclang-common-18-dev: the base image ships only the
# libclang runtime (libclang1-18), whose parse sessions cannot resolve
# ANY system header natively — rnp-rs's bindgen died on the first
# <stdbool.h> even with the isystems exported via BINDGEN_EXTRA_CLANG_
# ARGS (delivered intact, per the debug-dump runs; builder-level
# .clang_arg isystems DID resolve — E2 — but that route needs a
# patched rnp-rs). Installing the full clang toolchain gives libclang
# its driver environment + resource dir, the same shape the mac/linux
# legs have on bare runners, where the same bindgen call works with
# no extra args at all (2026-08-29).

COPY tools/ /usr/local/bin/
COPY wrappers/ /usr/local/bin/

# cmakew: tolerate the cross-CLI install miss (rnpgp/rnp-rs#72) —
# librnp.a + headers install fine, then the CLI rule references an
# executable rnp's CMakeLists never builds when cross-compiling.
RUN chmod +x /usr/local/bin/cmakew && ln -sf /usr/local/bin/cmakew /usr/local/bin/cmake

COPY preflight.sh /usr/local/bin/preflight.sh
RUN chmod +x /usr/local/bin/preflight.sh
EOF

# mingw filter wrappers: cmake inside rnp-src assumes a Linux build
# (no CMAKE_SYSTEM_NAME is set) and feeds ELF-only flags to the
# compilers — `-rdynamic` on json-c's sample apps is fatal to mingw.
# Same pattern as the musl legs' zig filter: strip what mingw
# cannot parse, exec the real posix-variant toolchain.
mkdir -p "$ctx/tools"

# quoted heredoc: zero escaping; C verbatim
cat > "$ctx/tools/cmakew" <<'CW'
#!/bin/sh
if [ "$1" != "--install" ]; then exec /usr/bin/cmake "$@"; fi
out=$(/usr/bin/cmake "$@" 2>/tmp/cmakew.err); st=$?
[ $st -eq 0 ] && { printf "%s" "$out"; exit 0; }
if grep -q "CMakeRelink.dir/rnp" /tmp/cmakew.err && printf "%s" "$out" | grep -q "librnp.a"; then
  echo "cmakew: tolerating cross-CLI install miss (rnpgp/rnp-rs#72)"
  printf "%s" "$out"; exit 0
fi
printf "%s" "$out"; cat /tmp/cmakew.err >&2; exit $st
CW
chmod +x "$ctx/tools/cmakew"

for t in cc c++; do
  # Quoted heredoc: the body is pure static shell text (no $-escapes,
  # no generation-time expansion) — the only reliable form when the
  # enclosing script is sourced inside nested $( ) contexts.
  cat > "$ctx/tools/mingw-$t" <<'MW'
#!/bin/sh
case "$(basename "$0")" in
  mingw-c++) real=x86_64-w64-mingw32-g++-posix ;;
  *) real=x86_64-w64-mingw32-gcc-posix ;;
esac
args=
out=
prev=
for a in "$@"; do
  case "$a" in
    -rdynamic) ;;              # ELF-only; cmake injects it assuming Linux
    *) args="$args $a" ;;
  esac
  [ "$prev" = "-o" ] && out="$a"
  prev="$a"
done
# Link mode (an -o target and no -c/-S/-E): Botan's winsock and
# Windows cert-store code (OS-integrated, not a disableable module)
# imports ws2_32/crypt32 — unresolved in rnp's example links and in
# the final enprot.exe link alike. Import libs are inert when
# unused, so append them on every mingw link.
linking=
for a in "$@"; do
  case "$a" in
    -c|-S|-E) linking=; break ;;
    -o) linking=1 ;;
  esac
done
[ -n "$out" ] && [ -n "$linking" ] && args="$args -lws2_32 -lcrypt32"
eval "$real" "$args"
st=$?
# mingw appends .exe to -o targets; cmake (believing it builds for
# Linux) looks for the extensionless name — CheckTypeSize dies with
# "Cannot copy output executable". Emit both names.
if [ -n "$out" ] && [ $st -eq 0 ] && [ ! -e "$out" ] && [ -e "$out.exe" ]; then
  cp -f "$out.exe" "$out" 2>/dev/null || true
fi
exit $st
MW
  chmod +x "$ctx/tools/mingw-$t"
done

# Repo-relative: on Actions $0 is the runner temp wrapper.
. ci/build-static/pre/wrappers.sh
# OUT_DIR-branching dispatch: target build => mingw, host build =>
# native gcc. rnp-rs's vendored feature builds librnp BOTH ways
# (regular dep for the binary, build dep for bindgen) and both
# inherit the same env — a static mingw assignment poisons the
# host copy (issue #368).
make_wrappers "$ctx" "$TARGET" \
  mingw-cc mingw-c++ \
  x86_64-w64-mingw32-gcc-ar-posix mingw-c++

# Botan's --os=windows build archives as botan-3.lib, but both
# consumers want libbotan-3.a: rustc's -l static=botan-3 on
# pc-windows-gnu, and rnp-src (whose lib-name check is host-
# conditional — the script runs on Linux, so it looks for the
# unix name). Replace tool-ar with a version that also emits the
# unix name whenever it archives botan-3.lib.
cat > "$ctx/wrappers/tool-ar" <<'WAR'
#!/bin/sh
case "$OUT_DIR" in
  */x86_64-pc-windows-gnu/*)
    x86_64-w64-mingw32-gcc-ar-posix "$@"
    st=$?
    # ar crs puts the ARCHIVE first, objects after — the previous
    # last-arg match never fired (last = the .obj), so libbotan-3.a
    # was never produced and rnp-src's lib-name check panicked. Scan
    # every argument instead.
    for a in "$@"; do
      case $a in
        */botan-3.lib) cp -f "$a" "${a%botan-3.lib}libbotan-3.a" 2>/dev/null || true ;;
      esac
    done
    exit $st
    ;;
  *) exec /usr/bin/ar "$@" ;;
esac
WAR
chmod +x "$ctx/wrappers/tool-ar"

cp ci/build-static/preflight.sh "$ctx/preflight.sh"
docker build -t "$img" "$ctx"
rm -rf "$ctx"

# Preflight (arch review round 9): print the container's build
# reality into the job log — mount shape, libclang identity + resource
# headers, toolchain versions, critical header presence. A failing
# leg then carries its own diagnosis; the block is diffable across
# runs, so image drift (the base :main tag moves) surfaces before it
# bites the build.
docker run --rm \
  -e TARGET_CC -e TARGET_CXX -e TARGET_AR \
  -e CC -e CXX -e AR \
  -e HOST_CC -e HOST_CXX -e HOST_AR \
  -e BINDGEN_EXTRA_CLANG_ARGS \
  -e BOTAN_CONFIGURE_CC -e BOTAN_CONFIGURE_CC_BIN \
  -e BOTAN_CONFIGURE_AR_COMMAND -e BOTAN_CONFIGURE_DISABLE_MODULES \
  -e BOTAN_CONFIGURE_AMALGAMATION -e BOTAN_SRC_TARBALL \
  --entrypoint /bin/sh "$img" /usr/local/bin/preflight.sh || true

# botan-src's configure.py aborts for --os=windows when the host
# python is posix: the windows os-info file's install_root
# 'c:\\Botan' fails os.path.isabs ("The installation root must be
# an absolute path"), so the TARGET configure can never succeed
# inside a Linux cross container. botan-src honors BOTAN_SRC_TARBALL
# (checksum-free); repack the vendored tarball with a posix-absolute
# install root and hand that over instead. Version comes from
# Cargo.lock so it cannot drift from the resolved botan-src.
# rnp-src pins =0.31200; the lock also carries botan-sys's older
# optional botan-src — take the LAST entry (rnp-src's pin).
botan_src_ver=$(sed -n '/^name = "botan-src"$/{n;p;}' Cargo.lock | tail -n1 | cut -d'"' -f2)
# static.crates.io is the canonical CDN; the api/v1 download
# endpoint 403s intermittently (rate limiting).
curl -fsSL --retry 5 --retry-delay 3 \
  "https://static.crates.io/crates/botan-src/botan-src-$botan_src_ver.crate" \
  -o botan-src.crate
pt=$(mktemp -d)
tar -xzf botan-src.crate -C "$pt"
# Published crates extract to <name>-<version>/ (cargo package's
# local layout uses package/ instead).
inner=$(ls "$pt"/botan-src-*/vendor/Botan-*.tar.xz)
tar -xJf "$inner" -C "$pt"
botan_dir=$(basename "$inner" .tar.xz)
sed -i "s|^install_root .*|install_root /c/Botan|" \
  "$pt/$botan_dir/src/build-data/os/windows.txt"
tar -cJf botan-windows-posix-install-root.tar.xz -C "$pt" "$botan_dir"

# cross 0.2.5 mounts the project at /project (docker -v ...:/project
# -w /project) UNLESS the workspace carries path dependencies, in
# which case it mounts at the host-absolute path instead (observed
# with a [patch.crates-io] vendored crate on a debug branch — that is
# where the '/project tarball missing' panic actually came from; PR
# #458's $PWD re-spelling fixed the debug shape and broke this one,
# the no-path-deps production shape). Deploy builds have no path
# deps: /project it is.
export BOTAN_SRC_TARBALL=/project/botan-windows-posix-install-root.tar.xz

cat <<EOF > Cross.toml
[target.$TARGET]
image = "$img"

# Explicit env passthrough: cross only forwards a known set of
# variables to the container by default (issue #368). Plain
# CC/CXX/AR is needed for rnp-src's CMake deps; HOST_CC/HOST_CXX
# shield the cc-crate host builds (rustls->ring via rnp-src's ureq
# build-dep), and the tool-* wrappers branch on OUT_DIR for the
# host librnp copy.
[build.env]
passthrough = [
  "TARGET_CC",
  "TARGET_CXX",
  "TARGET_AR",
  "CC",
  "CXX",
  "AR",
  "HOST_CC",
  "HOST_CXX",
  "HOST_AR",
  "BINDGEN_EXTRA_CLANG_ARGS",
  "BOTAN_CONFIGURE_CC",
  "BOTAN_CONFIGURE_CC_BIN",
  "BOTAN_CONFIGURE_AR_COMMAND",
  "BOTAN_CONFIGURE_DISABLE_MODULES",
  "BOTAN_CONFIGURE_AMALGAMATION",
  "BOTAN_SRC_TARBALL",
  # rnp-src cmake assumes a Linux build (no CMAKE_SYSTEM_NAME=Windows),
  # so librnp's `if (WIN32)` HAVE_WIN_STAT probe never runs and mingw
  # then hits `redefinition of 'struct _stat64'` (file-utils.h). The
  # leg sets -DHAVE_WIN_STAT=1 to pre-seed the probe's result.
  "RNP_CMAKE_ARGS",
]
EOF

# cross-rs word-splits passthrough env values, so multi-flag
# BINDGEN_EXTRA_CLANG_ARGS never arrives intact. cargo's [env]
# table sets build-script env inside the container directly — no
# passthrough involved.
mkdir -p .cargo
if ! grep -qF "[env]" .cargo/config.toml 2>/dev/null; then
cat <<EOF >> .cargo/config.toml
[env]
# rnp-rs's bindgen parses rnp.h inside this container; it needs the
# mingw/clang header dirs. Debug dispatches (issue #368) proved:
# - env args carrying --target=x86_64-w64-mingw32 fail with
#   'stdbool.h file not found' inside the build script, while the
#   identical isystems passed WITHOUT --target generate bindings and
#   the whole leg links (host x86_64-linux-gnu parse; both triples
#   are LP64, rnp-rs sets layout_tests(false)). So: isystems only.
# NO CPATH here: gcc itself reads CPATH, so exporting it from the
# cargo [env] table poisons EVERY C/C++ compile in the container —
# mingw g++ then resolves <immintrin.h> to clang's resource-dir
# headers and dies on clang-only builtins
# (__builtin_ia32_pslldqi128_byteshift, 2026-08-29). BINDGEN_*
# vars reach only bindgen; gcc never sees them.
BINDGEN_EXTRA_CLANG_ARGS = "-isystem /usr/lib/llvm-18/lib/clang/18/include -isystem /usr/lib/gcc/x86_64-w64-mingw32/13-posix/include -isystem /usr/x86_64-w64-mingw32/include"
EOF
fi

# Guarded append: build-static.sh may already have added this
# target's block (TOML forbids duplicate tables — an unconditional
# second append makes every later cargo invocation fail to parse
# the config, killing the cross build).
mkdir -p .cargo
if ! grep -qF "[target.$TARGET]" .cargo/config.toml 2>/dev/null; then
cat <<EOF >> .cargo/config.toml
[target.$TARGET]
# ws2_32/crypt32: Botan's winsock + Windows cert-store imports; the
# final link goes through RUSTC_LINKER directly, bypassing the
# mingw wrappers.
rustflags = ["-C", "link-args=-s", "-C", "link-args=-lws2_32", "-C", "link-args=-lcrypt32"]
EOF
fi
