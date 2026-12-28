#!/usr/bin/env bash
# Install the pinned rust-analyzer the Rust lane is validated against, and
# put a `rust-analyzer` that runs it in <outdir>.
#
#   ci/pin-rust-analyzer.sh <outdir>
#
# The pin is rustindex's PINNED_VERSION (crates/rustindex/src/ra.rs), read
# here so a pin bump moves CI with it. The rustup component of that
# toolchain is installed with rust-src, the standard library source it
# indexes against. <outdir>/rust-analyzer runs it under `rustup run`, so the
# cargo and rustc it calls come from the same toolchain, whatever the default
# toolchain is. Put <outdir> first on PATH: rustindex finds the engine there.
#
# A floating `stable` rust-analyzer changes symbol shapes between releases;
# the rustindex fixture tests fail on that by design, so CI must not float.
set -euo pipefail

die() { printf 'pin-rust-analyzer: %s\n' "$*" >&2; exit 1; }

[ "$#" -eq 1 ] || die "usage: $0 <outdir>"
outdir=$1

here=$(cd "$(dirname "$0")/.." && pwd)
ra_rs="$here/crates/rustindex/src/ra.rs"
pin=$(sed -n 's/^pub const PINNED_VERSION: &str = "\([0-9.]*\)";$/\1/p' "$ra_rs")
[ -n "$pin" ] || die "no PINNED_VERSION in $ra_rs"

rustup toolchain install "$pin" --profile minimal --component rust-analyzer,rust-src

mkdir -p "$outdir"
cat >"$outdir/rust-analyzer" <<EOF
#!/bin/sh
exec rustup run $pin rust-analyzer "\$@"
EOF
chmod +x "$outdir/rust-analyzer"

"$outdir/rust-analyzer" --version | grep -F "rust-analyzer $pin" >/dev/null \
  || die "$outdir/rust-analyzer is not rust-analyzer $pin"
