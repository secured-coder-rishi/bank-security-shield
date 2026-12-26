// jni/securityshield.c
// Native anti-debug and root detection via JNI
// Compile with Android NDK

#include <jni.h>
#include <android/log.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "SecurityShield", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "SecurityShield", __VA_ARGS__)

// Anti-debug: ptrace(PTRACE_TRACEME, 0, 1, 0) returns -1 if debugger already attached
static jboolean nativeIsDebuggerDetected(JNIEnv* env, jobject thiz) {
    if (ptrace(PTRACE_TRACEME, 0, 1, 0) == -1) {
        return JNI_TRUE;
    }
    ptrace(PTRACE_DETACH, 0, 1, 0);
    return JNI_FALSE;
}

// Native root check: scan /proc for root-related processes and check su binary
static jboolean nativeIsRooted(JNIEnv* env, jobject thiz) {
    const char* su_paths[] = {
        "/system/bin/su", "/system/xbin/su", "/sbin/su",
        "/data/local/su", "/data/local/bin/su",
        "/data/adb/magisk", "/sbin/.magisk",
        NULL
    };
    for (int i = 0; su_paths[i] != NULL; i++) {
        if (access(su_paths[i], F_OK) == 0) {
            return JNI_TRUE;
        }
    }
    return JNI_FALSE;
}

// Native Zygisk detection: check /proc/self/maps for injected libraries
static jboolean nativeIsZygisk(JNIEnv* env, jobject thiz) {
    FILE* maps = fopen("/proc/self/maps", "r");
    if (!maps) return JNI_FALSE;
    char line[512];
    while (fgets(line, sizeof(line), maps)) {
        if (strstr(line, "frida") || strstr(line, "zygisk") ||
            strstr(line, "substrate") || strstr(line, "xposed")) {
            fclose(maps);
            return JNI_TRUE;
        }
    }
    fclose(maps);
    return JNI_FALSE;
}

static JNINativeMethod methods[] = {
    {"isDebuggerDetectedNative", "()Z", (void*)nativeIsDebuggerDetected},
    {"isRootedNative", "()Z", (void*)nativeIsRooted},
    {"isZygiskNative", "()Z", (void*)nativeIsZygisk},
};

jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    JNIEnv* env;
    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass cls = (*env)->FindClass(env, "com/appsecurity/shield/NativeProtection");
    if (cls != NULL) {
        (*env)->RegisterNatives(env, cls, methods, sizeof(methods) / sizeof(methods[0]));
    }
    return JNI_VERSION_1_6;
}
