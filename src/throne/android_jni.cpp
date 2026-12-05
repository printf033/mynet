#ifdef __ANDROID__

#include <jni.h>
#include <android/log.h>
#include <memory>
#include <mutex>
#include <string>

#include "../core.hpp"
#include "../config/singbox.hpp"

namespace {

constexpr const char *kLogTag = "mynetd-jni";

struct AndroidRuntimeState {
    std::mutex mu;
    std::shared_ptr<mynet::Core<>> core;
    std::string workDir;
    std::string cacheDir;
    bool running{false};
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
    JNIEnv *env, jclass, jstring configJson) {
    std::string json = jstringToString(env, configJson);
    if (json.empty()) {
        return env->NewStringUTF("empty config");
    }
    auto parsed = mynet::config::singbox::parseSingBoxConfig(json);
    if (!parsed) {
        return env->NewStringUTF(parsed.error().c_str());
    }
    return env->NewStringUTF("");
}

JNIEXPORT jint JNICALL
Java_io_throneproj_mobile_NativeBridge_nativeStart(
    JNIEnv *env, jclass, jstring configJson, jint tunFd) {
    auto &state = getState();
    std::lock_guard<std::mutex> lock(state.mu);

    if (state.running && state.core != nullptr) {
        state.core->stop();
        state.core.reset();
        state.running = false;
    }

    std::string json = jstringToString(env, configJson);
    auto parsed = mynet::config::singbox::parseSingBoxConfig(json);
    if (!parsed) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Config parse failed: %s", parsed.error().c_str());
        return -1;
    }

    auto core = std::make_shared<mynet::Core<>>();
    core->applyConfig(*parsed);

    if (auto res = core->start(); !res) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Core start failed");
        return -3;
    }

    state.core = std::move(core);
    state.running = true;
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Core started (tunFd=%d)", tunFd);
    return 0;
}

JNIEXPORT void JNICALL
Java_io_throneproj_mobile_NativeBridge_nativeStop(JNIEnv *, jclass) {
    auto &state = getState();
    std::lock_guard<std::mutex> lock(state.mu);
    if (state.core != nullptr) {
        state.core->stop();
        state.core.reset();
    }
    state.running = false;
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Core stopped");
}

JNIEXPORT jlong JNICALL
Java_io_throneproj_mobile_NativeBridge_nativeQueryStats(
    JNIEnv *, jclass, jstring, jstring) {
    return 0;
}

} // extern "C"

#endif // __ANDROID__
