#!/bin/bash -eux
. ci/common.inc.sh
. ci/utils.inc.sh

# Build Botan FIRST — librnp depends on it. Skipped wholesale when
# a restored PREFIX cache (actions/cache, keyed on this script) is
# already in place — the deploy extras job pays ~20 min for this
# otherwise.
if [ $(get_os) == "linux" ]; then
if [ ! -e "$PREFIX/lib/libbotan-3.so" ]; then
  # Fail fast + retry: the runners' azure apt mirrors occasionally
  # stall silently (2026-08-19: a 30-minute hang ate every ubuntu
  # job's timeout). Default apt has no network timeout at all.
  # The runners' primary mirror (azure.archive.ubuntu.com) stalls
  # silently below apt's HTTP timeout (2026-08-19: three separate
  # 30-minute job timeouts); archive.ubuntu.com — already in the
  # same sources list — responds fine. Point the list at it.
  sudo sed -i 's|azure.archive.ubuntu.com|archive.ubuntu.com|' \
    /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true
  APT_NET="-o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Acquire::Retries=5"
  sudo apt $APT_NET update && sudo apt $APT_NET -y install git make g++
  git clone --depth 1 --branch "$BOTAN_VERSION" https://github.com/randombit/botan
  cd botan
  ./configure.py --prefix="$PREFIX" --without-documentation --build-targets=shared \
    --minimized-build --enable-modules=$BOTAN_MODULES --cxxflags=-std=c++20
  make -j2
  sudo make install
  cd ..
fi
else
  # macOS: build Botan from source like Linux. `brew install botan` on
  # the macos-15-intel runner has no bottle, so brew builds it and
  # pulls build-dep python@3.15 — whose link step collides with the
  # runner's framework Python symlinks (/usr/local/bin/idle3.15 ...)
  # and aborts the job (`brew install --overwrite` does not reach a
  # dependency's link step). The source build needs only the runner's
  # Xcode CLT python3/clang and a pkg-config for botan-sys's probe.
  if [ ! -e "$PREFIX/lib/libbotan-3.dylib" ]; then
    command -v pkg-config >/dev/null 2>&1 || brew install pkgconf
    git clone --depth 1 --branch "$BOTAN_VERSION" https://github.com/randombit/botan
    cd botan
    ./configure.py --prefix="$PREFIX" --without-documentation --build-targets=shared \
      --minimized-build --enable-modules=$BOTAN_MODULES --cxxflags=-std=c++20
    make -j"$(sysctl -n hw.ncpu)"
    sudo make install
    cd ..
  fi
fi

# librnp is required by rnp-rs (OpenPGP signature support). rnp-rs 0.1.6
# expects the latest librnp FFI which lags in distro packages, so build
# from source on every platform. Guarded the same way as Botan above.
if [ ! -e "$PREFIX/lib/librnp-0.so" ] && [ ! -e "$PREFIX/lib/librnp.so" ]; then
  ci/build-librnp.sh --prefix "$PREFIX"
fi

# Tell rnp-rs where the stack lives (its build.rs defaults to
# /usr/include, which only matched the old PREFIX=/usr). Mirrors
# ci/install.ps1's epilogue.
export RNP_INCLUDE_DIR="$PREFIX/include"
export RNP_LIB_DIR="$PREFIX/lib"
# /usr/local/lib is not on ubuntu's default loader path.
export LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "RNP_INCLUDE_DIR=$RNP_INCLUDE_DIR" >> "$GITHUB_ENV"
  echo "RNP_LIB_DIR=$RNP_LIB_DIR" >> "$GITHUB_ENV"
  echo "LD_LIBRARY_PATH=$LD_LIBRARY_PATH" >> "$GITHUB_ENV"
fi

