#!/usr/bin/env bash
# Checks the verified kernel: proof rules, functions that Verus does not see, Verus proofs, the proof
# count in TCB.md, and tests.
#
# Usage: scripts/verify-kernel.sh
# Set VERUS_BIN_DIR to the directory with `verus` and `cargo-verus`, or put it in PATH.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

readonly VERUS_VERSION=0.2026.12.13.c2ee748
readonly KERNEL=crates/oms-mesh-kernel
RUST_VERSION="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
readonly RUST_VERSION
# `verifier::external` also matches `external_body` and the other `external_*` attributes.
readonly ESCAPE_HATCHES='\baxiom\b|verus_verify\s*\(\s*external|\bassume\s*\(|\badmit\s*\(|\bunsafe\b|verifier\s*(::\s*|\(\s*)external|assume_specification|external_(body|fn_specification|type_specification|trait_specification)|cfg\s*\(\s*not\s*\(\s*verus_only'

# The functions outside `verus!` that TCB.md lists.
readonly UNVERIFIED_FUNCTIONS="$KERNEL/src/fence.rs: fn default() -> Self {
$KERNEL/src/mailbox.rs: fn default() -> Self {"

if [[ -n "${VERUS_BIN_DIR:-}" ]]; then
  PATH="$VERUS_BIN_DIR:$PATH"
fi

fail() {
  echo "error: $*" >&2
  exit 1
}

check_versions() {
  local rust verus
  rust="$(rustc --version)"
  verus="$(verus --version)"
  [[ "$rust" == "rustc $RUST_VERSION "* ]] || fail "expected Rust $RUST_VERSION, found: $rust"
  [[ "$verus" == *"$VERUS_VERSION"* ]] || fail "expected Verus $VERUS_VERSION, found: $verus"
}

check_proof_rules() {
  grep -q '^#!\[forbid(unsafe_code)\]' "$KERNEL/src/lib.rs" ||
    fail "$KERNEL/src/lib.rs must forbid unsafe code"
  if grep -rnE "$ESCAPE_HATCHES" "$KERNEL/src"; then
    fail "the kernel uses a proof escape hatch"
  fi
}

# Prints every function outside `verus!`, and every macro call without its usual last line.
find_unverified_functions() {
  find "$KERNEL/src" -name '*.rs' -print0 | LC_ALL=C sort -z | xargs -0 awk '
    FNR == 1 {
      if (inside) print file ": no line `} // verus!`"
      inside = 0
      file = FILENAME
    }
    /^verus! *[{(]/ { inside = 1 }
    /^} \/\/ verus!$/ { inside = 0; next }
    !inside {
      code = $0
      sub(/\/\/.*/, "", code)
      if (code ~ /(^|[^A-Za-z0-9_])fn([^A-Za-z0-9_]|$)/) {
        sub(/^ +/, "", code)
        print file ": " code
      }
    }
    END { if (inside) print file ": no line `} // verus!`" }
  '
}

check_unverified_functions() {
  local found
  found="$(find_unverified_functions)"
  if [[ "$found" != "$UNVERIFIED_FUNCTIONS" ]]; then
    diff <(echo "$UNVERIFIED_FUNCTIONS") <(echo "$found") >&2 || true
    fail "the functions outside \`verus!\` differ from those in TCB.md"
  fi
}

check_proofs() {
  local expected output verified started="$SECONDS"
  expected="$(sed -n "s@^| \`$KERNEL\` | \([0-9]*\) |.*@\1@p" TCB.md)"
  [[ -n "$expected" ]] || fail "TCB.md has no proof count for $KERNEL"
  # Verus does nothing for a crate that is already built.
  touch "$KERNEL/src/lib.rs"
  output="$(cargo-verus verify --manifest-path "$KERNEL/Cargo.toml" 2>&1)" || {
    echo "$output" >&2
    fail "the kernel does not verify"
  }
  verified="$(sed -n 's/^verification results:: \([0-9]*\) verified, 0 errors.*/\1/p' <<<"$output" | tail -1)"
  [[ "$verified" == "$expected" ]] ||
    fail "the kernel has ${verified:-no} verified proofs, TCB.md expects $expected"
  echo "$KERNEL: $verified proofs, $((SECONDS - started)) s"
}

check_versions
check_proof_rules
check_unverified_functions
check_proofs
RUSTFLAGS="--deny warnings" cargo test --quiet --manifest-path "$KERNEL/Cargo.toml"
