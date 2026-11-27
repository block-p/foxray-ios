#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
NATIVE="$ROOT/native"
BUILD="$ROOT/build"
SIMULATOR="$BUILD/simulator"
DEVICE="$BUILD/device"
FRAMEWORK="$BUILD/FoxholeCore.xcframework"

command -v xcrun >/dev/null || { echo "Install Xcode and its iOS SDKs first." >&2; exit 1; }
command -v xcodegen >/dev/null || { echo "Install XcodeGen to generate the Xcode project." >&2; exit 1; }

rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
cargo build --locked --release --manifest-path "$NATIVE/Cargo.toml" --target aarch64-apple-ios
cargo build --locked --release --manifest-path "$NATIVE/Cargo.toml" --target aarch64-apple-ios-sim
cargo build --locked --release --manifest-path "$NATIVE/Cargo.toml" --target x86_64-apple-ios

mkdir -p "$BUILD"
xcrun lipo -create \
  "$NATIVE/target/aarch64-apple-ios-sim/release/libfoxhole_ios_core.a" \
  "$NATIVE/target/x86_64-apple-ios/release/libfoxhole_ios_core.a" \
  -output "$SIMULATOR.a"
cp "$NATIVE/target/aarch64-apple-ios/release/libfoxhole_ios_core.a" "$DEVICE.a"
rm -rf "$FRAMEWORK"
xcodebuild -create-xcframework \
  -library "$SIMULATOR.a" -headers "$ROOT/ios/FoxholeTunnel" \
  -library "$DEVICE.a" -headers "$ROOT/ios/FoxholeTunnel" \
  -output "$FRAMEWORK"
rm -f "$SIMULATOR.a" "$DEVICE.a"
(cd "$ROOT" && xcodegen generate --spec project.yml)

echo "Generated $ROOT/Foxhole.xcodeproj"
