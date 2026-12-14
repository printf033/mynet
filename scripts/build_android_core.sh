#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

NDK_HOME="${ANDROID_NDK_HOME:-${NDK_HOME:-/home/aaa/Android/Sdk/ndk/27.2.12479018}}"
API_LEVEL="${ANDROID_API_LEVEL:-28}"
TARGET_ARCH="${TARGET_ARCH:-arm64-v8a}"
TOOLCHAIN="$NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
CLANG="$TOOLCHAIN/aarch64-linux-android${API_LEVEL}-clang++"
CC_BIN="$TOOLCHAIN/aarch64-linux-android${API_LEVEL}-clang"

OUTPUT_DIR="${OUTPUT_DIR:-$ROOT_DIR/build-android-core/$TARGET_ARCH}"
LLHTTP_OBJ_DIR="$OUTPUT_DIR/llhttp-objs"
mkdir -p "$OUTPUT_DIR" "$LLHTTP_OBJ_DIR"

echo "Building llhttp for $TARGET_ARCH..."
for f in thirdparty/llhttp/src/*.c; do
  "$CC_BIN" -O3 -fPIC -I thirdparty/llhttp/include -c "$f" -o "$LLHTTP_OBJ_DIR/$(basename "$f" .c).o"
done

if [ ! -f "thirdparty/luajit/src/libluajit.a" ]; then
  echo "Building LuaJIT for $TARGET_ARCH..."
  make -C thirdparty/luajit/src -j"$(nproc)" \
    HOST_CC="gcc -m64" \
    CROSS="$TOOLCHAIN/aarch64-linux-android-" \
    TARGET_SYS=Linux \
    BUILDMODE=static \
    STATIC_CC="$CC_BIN" \
    DYNAMIC_CC="$CC_BIN -fPIC" \
    TARGET_LD="$CC_BIN" \
    TARGET_AR="$TOOLCHAIN/llvm-ar rcus" \
    TARGET_STRIP="$TOOLCHAIN/llvm-strip" \
    libluajit.a
fi

OPENSSL_INC="thirdparty/openssl/include"
OPENSSL_LIBS=("thirdparty/android-libs/$TARGET_ARCH/libssl.a" "thirdparty/android-libs/$TARGET_ARCH/libcrypto.a")

echo "Building standalone mynetd binary for $TARGET_ARCH..."
"$CLANG" \
  -O3 -std=c++26 -fexperimental-library -fno-exceptions -fno-emulated-tls -static-libstdc++ \
  -Wl,-z,max-page-size=16384 \
  -I src -I thirdparty/mylog/src -I "$OPENSSL_INC" -I thirdparty/llhttp/include -I thirdparty/luajit/src \
  -DMYNET_DEBUG=0 -DMYNET_HAVE_LUA=1 -Wno-defaulted-function-deleted -Wno-inconsistent-missing-override \
  src/mynetd.cpp "$LLHTTP_OBJ_DIR"/*.o \
  thirdparty/luajit/src/libluajit.a "${OPENSSL_LIBS[@]}" -lz -llog -ldl -lm \
  -o "$OUTPUT_DIR/mynetd"

echo "Done! Built $OUTPUT_DIR/mynetd"
