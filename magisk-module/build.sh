#!/bin/bash
# =============================================================================
# MapsGuard - Magisk Zygisk Module Build Script
#
# Prerequisites:
#   - Android NDK installed (set ANDROID_NDK_HOME or have ndk-build in PATH)
#   - zip command available
#
# Usage:
#   ./build.sh
#
# Or set NDK path explicitly:
#   ANDROID_NDK_HOME=/path/to/ndk ./build.sh
# =============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MODULE_DIR="$SCRIPT_DIR"
ZYGISK_DIR="$MODULE_DIR/zygisk"
JNI_DIR="$ZYGISK_DIR/src/main/jni"
OUTPUT_DIR="$MODULE_DIR/out"
ZIP_NAME="MapsGuard-v1.0.zip"

echo "=== MapsGuard Build Script ==="

# Find NDK
if [ -z "$ANDROID_NDK_HOME" ]; then
    # Try common locations
    if [ -n "$ANDROID_HOME" ]; then
        NDK_DIR=$(ls -d "$ANDROID_HOME/ndk/"* 2>/dev/null | sort -V | tail -1)
    fi
    if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
        # Try Android Studio default on Windows
        NDK_DIR=$(ls -d "$LOCALAPPDATA/Android/Sdk/ndk/"* 2>/dev/null | sort -V | tail -1)
    fi
    if [ -z "$NDK_DIR" ] || [ ! -d "$NDK_DIR" ]; then
        echo "ERROR: Cannot find Android NDK."
        echo "Set ANDROID_NDK_HOME=/path/to/ndk and try again."
        exit 1
    fi
    ANDROID_NDK_HOME="$NDK_DIR"
fi

NDK_BUILD="$ANDROID_NDK_HOME/ndk-build"
if [ ! -f "$NDK_BUILD" ] && [ ! -f "$NDK_BUILD.cmd" ]; then
    echo "ERROR: ndk-build not found at $NDK_BUILD"
    exit 1
fi

# Use .cmd on Windows
if [ -f "$NDK_BUILD.cmd" ]; then
    NDK_BUILD="$NDK_BUILD.cmd"
fi

echo "[1/4] Cleaning previous build..."
rm -rf "$OUTPUT_DIR"
rm -rf "$ZYGISK_DIR/src/main/libs"
rm -rf "$ZYGISK_DIR/src/main/obj"
mkdir -p "$OUTPUT_DIR/zygisk"

echo "[2/4] Building native libraries with NDK..."
echo "      NDK: $ANDROID_NDK_HOME"
cd "$JNI_DIR"
"$NDK_BUILD" NDK_PROJECT_PATH="$ZYGISK_DIR/src/main" APP_BUILD_SCRIPT="$JNI_DIR/Android.mk" NDK_APPLICATION_MK="$JNI_DIR/Application.mk" -j$(nproc 2>/dev/null || echo 4)

echo "[3/4] Packaging module..."

# Copy the .so files into zygisk/ with the correct names
# Magisk expects: zygisk/<abi>.so
for abi in armeabi-v7a arm64-v8a x86 x86_64; do
    SO_FILE="$ZYGISK_DIR/src/main/libs/$abi/libmapsguard.so"
    if [ -f "$SO_FILE" ]; then
        cp "$SO_FILE" "$OUTPUT_DIR/zygisk/$abi.so"
        echo "      Packed: zygisk/$abi.so"
    else
        echo "      WARNING: $abi not built"
    fi
done

# Copy module files
cp "$MODULE_DIR/module.prop" "$OUTPUT_DIR/"
cp -r "$MODULE_DIR/META-INF" "$OUTPUT_DIR/"

echo "[4/4] Creating flashable zip..."
cd "$OUTPUT_DIR"
zip -r "$MODULE_DIR/$ZIP_NAME" . -x "*.DS_Store"

echo ""
echo "=== Build Complete ==="
echo "Output: $MODULE_DIR/$ZIP_NAME"
echo ""
echo "Flash via Magisk app or:"
echo "  adb push $ZIP_NAME /sdcard/"
echo "  Then install through Magisk Manager"
echo ""
echo "IMPORTANT: Enable Zygisk in Magisk settings!"
