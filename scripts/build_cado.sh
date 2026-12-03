#!/usr/bin/env bash
# Build CADO-NFS from source (Linux or WSL). No root required.
#
#   bash scripts/build_cado.sh
#
# Installs m4, GMP and MPFR into ~/local, then builds CADO-NFS under
# ~/src/cado-nfs with a local.sh pointing at that prefix.
set -euo pipefail

PREFIX="${CADO_PREFIX:-$HOME/local}"
export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export CFLAGS="-I$PREFIX/include"
export CXXFLAGS="-I$PREFIX/include"
export CPPFLAGS="-I$PREFIX/include"
export LDFLAGS="-L$PREFIX/lib"

mkdir -p "$HOME/src" "$PREFIX"
cd "$HOME/src"

# 1. m4 -- GMP's configure needs it and minimal images often lack it.
if ! command -v m4 >/dev/null 2>&1; then
  echo "=== m4 ==="
  curl -fsSLO https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.xz
  tar xf m4-1.4.19.tar.xz
  cd m4-1.4.19
  ./configure --prefix="$PREFIX"
  make -j"$(nproc)"
  make install
  cd ..
fi

# 2. GMP.
if [ ! -f "$PREFIX/lib/libgmp.a" ]; then
  echo "=== GMP ==="
  curl -fsSLO https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz
  tar xf gmp-6.3.0.tar.xz
  cd gmp-6.3.0
  ./configure --prefix="$PREFIX" --enable-cxx
  make -j"$(nproc)"
  make install
  cd ..
fi

# 3. MPFR.
if [ ! -f "$PREFIX/lib/libmpfr.a" ]; then
  echo "=== MPFR ==="
  curl -fsSLO https://ftp.gnu.org/gnu/mpfr/mpfr-4.2.1.tar.xz
  tar xf mpfr-4.2.1.tar.xz
  cd mpfr-4.2.1
  ./configure --prefix="$PREFIX" --with-gmp="$PREFIX"
  make -j"$(nproc)"
  make install
  cd ..
fi

# 4. flask (CADO's Python API) into the user site.
if ! python3 -c "import flask" >/dev/null 2>&1; then
  echo "=== flask ==="
  curl -fsS https://bootstrap.pypa.io/get-pip.py -o /tmp/get-pip.py
  python3 /tmp/get-pip.py --user --break-system-packages
  python3 -m pip install --user --break-system-packages flask requests
fi

# 5. CADO-NFS, configured against the local prefix from scratch.
echo "=== CADO-NFS ==="
if [ ! -d cado-nfs ]; then
  git clone --depth 1 https://gitlab.inria.fr/cado-nfs/cado-nfs.git
fi
cd cado-nfs
cat > local.sh <<EOF
GMP_INCDIR=$PREFIX/include
GMP_LIBDIR=$PREFIX/lib
MPFR_INCDIR=$PREFIX/include
MPFR_LIBDIR=$PREFIX/lib
EOF
rm -rf build
make -j"$(nproc)"

echo "=== smoke test ==="
# CADO needs an explicit parameter file and a local client for small inputs.
./cado-nfs.py 1000000000039 \
  parameters/factor/params.c60 \
  slaves.hostnames=localhost slaves.nrclients=1
echo "BUILD_OK"
