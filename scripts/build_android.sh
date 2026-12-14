#!/usr/bin/env bash
set -euo pipefail

NDK_ROOT="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-/home/aaa/Android/Sdk/ndk/27.2.12479018}}"
TARGET_ARCH="arm64-v8a"
API_LEVEL="34"
TOOLCHAIN="$NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin"
CLANG="$TOOLCHAIN/aarch64-linux-android${API_LEVEL}-clang++"
CLANG_C="$TOOLCHAIN/aarch64-linux-android${API_LEVEL}-clang"

OUTPUT_DIR="thirdparty/ThroneForAndroid/app/src/main/jniLibs/$TARGET_ARCH"
mkdir -p "$OUTPUT_DIR"

echo "Building llhttp for $TARGET_ARCH..."
LLHTTP_OBJ_DIR="/tmp/mynet_llhttp_$TARGET_ARCH"
mkdir -p "$LLHTTP_OBJ_DIR"
for cfile in thirdparty/llhttp/src/*.c; do
  base="$(basename "$cfile" .c)"
  "$CLANG_C" -O3 -fPIC -I thirdparty/llhttp/include -c "$cfile" -o "$LLHTTP_OBJ_DIR/${base}.o"
done

OPENSSL_PREFIX="${OPENSSL_ANDROID_PREFIX:-thirdparty/android-libs/$TARGET_ARCH}"

echo "Building libmynetd.so with 16 KB page-size alignment..."

if [ -f "thirdparty/android-libs/$TARGET_ARCH/libssl.a" ] && [ -f "thirdparty/android-libs/$TARGET_ARCH/libcrypto.a" ]; then
  OPENSSL_INC="thirdparty/openssl/include"
  OPENSSL_LIBS=("thirdparty/android-libs/$TARGET_ARCH/libssl.a" "thirdparty/android-libs/$TARGET_ARCH/libcrypto.a")
  RPATH_FLAGS=()
elif [ -f "$OPENSSL_PREFIX/lib/libssl.a" ] && [ -f "$OPENSSL_PREFIX/lib/libcrypto.a" ]; then
  OPENSSL_INC="$OPENSSL_PREFIX/include"
  OPENSSL_LIBS=("$OPENSSL_PREFIX/lib/libssl.a" "$OPENSSL_PREFIX/lib/libcrypto.a")
  RPATH_FLAGS=()
else
  OPENSSL_INC="thirdparty/openssl/include"
  cp -f "thirdparty/android-libs/$TARGET_ARCH/libssl.so" "$OUTPUT_DIR/libssl.so"
  cp -f "thirdparty/android-libs/$TARGET_ARCH/libcrypto.so" "$OUTPUT_DIR/libcrypto.so"
  OPENSSL_LIBS=("$OUTPUT_DIR/libssl.so" "$OUTPUT_DIR/libcrypto.so")
  RPATH_FLAGS=("-Wl,-rpath,\$ORIGIN")
fi

echo "Building LuaJIT for $TARGET_ARCH..."
LUAJIT_CC="$TOOLCHAIN/aarch64-linux-android${API_LEVEL}-clang"
make -C thirdparty/luajit/src clean >/dev/null 2>&1 || true
make -C thirdparty/luajit/src -j"$(nproc)" \
  HOST_CC="gcc -m64" \
  CROSS="$TOOLCHAIN/aarch64-linux-android-" \
  TARGET_SYS=Linux \
  BUILDMODE=static \
  STATIC_CC="$LUAJIT_CC" \
  DYNAMIC_CC="$LUAJIT_CC -fPIC" \
  TARGET_LD="$LUAJIT_CC" \
  TARGET_AR="$TOOLCHAIN/llvm-ar rcus" \
  TARGET_STRIP="$TOOLCHAIN/llvm-strip" \
  libluajit.a

"$CLANG" \
  -shared -fPIC \
  -O3 -std=c++26 -fexperimental-library -fno-exceptions -fno-emulated-tls -static-libstdc++ \
  -Wl,-z,max-page-size=16384 "${RPATH_FLAGS[@]}" \
  -I src -I thirdparty/mylog/src -I "$OPENSSL_INC" -I thirdparty/llhttp/include -I thirdparty/luajit/src \
  -DMYNET_DEBUG=0 -DMYNET_HAVE_LUA=1 -Wno-defaulted-function-deleted -Wno-inconsistent-missing-override \
  src/mynetd.cpp src/throne/android_jni.cpp "$LLHTTP_OBJ_DIR"/*.o \
  thirdparty/luajit/src/libluajit.a "${OPENSSL_LIBS[@]}" -lz -llog \
  -o "$OUTPUT_DIR/libmynetd.so"

echo "Verifying ELF LOAD segment alignment:"
readelf -l "$OUTPUT_DIR/libmynetd.so" | grep -A 1 LOAD
echo "Done! Built $OUTPUT_DIR/libmynetd.so"
