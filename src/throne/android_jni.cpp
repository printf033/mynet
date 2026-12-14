#ifdef __ANDROID__

#include <jni.h>
#include <android/log.h>
#include <mutex>
#include <string>

namespace {

constexpr const char *kLogTag = "mynetd-jni";

struct AndroidRuntimeState {
    std::mutex mu;
    std::string workDir;
    std::string cacheDir;
};

AndroidRuntimeState &getState() {
    static AndroidRuntimeState state;
    return state;
}

std::string jstringToString(JNIEnv *env, jstring jstr) {
    if (jstr == nullptr) {
        return {};
    }
    const char *chars = env->GetStringUTFChars(jstr, nullptr);
    if (chars == nullptr) {
        return {};
    }
    std::string result(chars);
    env->ReleaseStringUTFChars(jstr, chars);
    return result;
}

} // namespace

extern "C" {

JNIEXPORT jstring JNICALL
Java_io_throneproj_mobile_NativeBridge_nativeVersion(JNIEnv *env, jclass) {
    return env->NewStringUTF("mynetd-1.0.0");
}

JNIEXPORT jint JNICALL
Java_io_throneproj_mobile_NativeBridge_nativeSetup(
    JNIEnv *env, jclass, jstring workDir, jstring cacheDir) {
    auto &state = getState();
    std::lock_guard<std::mutex> lock(state.mu);
    state.workDir = jstringToString(env, workDir);
    state.cacheDir = jstringToString(env, cacheDir);
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Setup workDir=%s cacheDir=%s",
                        state.workDir.c_str(), state.cacheDir.c_str());
    return 0;
}

JNIEXPORT jstring JNICALL
Java_io_throneproj_mobile_NativeBridge_nativeCheckConfig(
    JNIEnv *env, jclass, jstring) {
    return env->NewStringUTF("Sing-box JSON config is not supported in kernel; use Lua config");
}

JNIEXPORT jint JNICALL
Java_io_throneproj_mobile_NativeBridge_nativeStart(
    JNIEnv *, jclass, jstring, jint) {
    __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                        "Sing-box JSON config is not supported in kernel; use Lua config");
    return -1;
}

JNIEXPORT void JNICALL
Java_io_throneproj_mobile_NativeBridge_nativeStop(JNIEnv *, jclass) {
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Core stopped");
}

JNIEXPORT jlong JNICALL
Java_io_throneproj_mobile_NativeBridge_nativeQueryStats(
    JNIEnv *, jclass, jstring, jstring) {
    return 0;
}

} // extern "C"

#endif // __ANDROID__
