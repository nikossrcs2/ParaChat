#!/usr/bin/env bash
# Build the Rust FFI static libraries and assemble them (plus the C headers)
# into ParaChatMobileFFI.xcframework for the iOS app. Run on macOS with
# Xcode + Rust installed. CI (Build Apple workflow) calls this same script.
set -euo pipefail

cd "$(dirname "$0")/../.."
IOS_DIR="mobile/ios"
OUT_DIR="$IOS_DIR/rust"
WORK_DIR="${TMPDIR:-/tmp}/parachat-ffi-build"
HEADERS="$WORK_DIR/headers"
SIMLIB="$WORK_DIR/libparachat_mobile_ffi_sim.a"

rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios

cargo build --release -p parachat-mobile-ffi --target aarch64-apple-ios
cargo build --release -p parachat-mobile-ffi --target aarch64-apple-ios-sim
cargo build --release -p parachat-mobile-ffi --target x86_64-apple-ios

mkdir -p "$HEADERS" "$OUT_DIR"
lipo -create \
  "target/aarch64-apple-ios-sim/release/libparachat_mobile_ffi.a" \
  "target/x86_64-apple-ios/release/libparachat_mobile_ffi.a" \
  -output "$SIMLIB"

cp "$IOS_DIR/ParaChatMobileFFI/pm_ffi.h" "$HEADERS/pm_ffi.h"
cp "$IOS_DIR/ParaChatMobileFFI/module.modulemap" "$HEADERS/module.modulemap"

rm -rf "$OUT_DIR/ParaChatMobileFFI.xcframework"
xcodebuild -create-xcframework \
  -library "target/aarch64-apple-ios/release/libparachat_mobile_ffi.a" \
  -headers "$HEADERS" \
  -library "$SIMLIB" \
  -headers "$HEADERS" \
  -output "$OUT_DIR/ParaChatMobileFFI.xcframework"

echo "Built $OUT_DIR/ParaChatMobileFFI.xcframework"
