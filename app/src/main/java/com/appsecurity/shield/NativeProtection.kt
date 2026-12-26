package com.appsecurity.shield

/**
 * Native Protection - JNI / NDK Anti-Debug
 *
 * Per help.txt Section 1.7. Critical root checks written in C/C++ via JNI are
 * harder to hook from Frida/Xposed than Java/Kotlin hooks.
 *
 * This Kotlin class declares native methods. The corresponding C/C++ source
 * should be placed in app/src/main/jni/ and compiled with the NDK.
 *
 * Native implementation should include:
 *   - ptrace(PTRACE_TRACEME, 0, 1, 0) anti-debug trick
 *   - /proc/self/status TracerPid check
 *   - Direct /proc filesystem reads bypassing Java hooks
 *   - Kernel module detection via native syscalls
 */
object NativeProtection {

    // Load the native library at app startup
    init {
        try {
            System.loadLibrary("securityshield")
        } catch (_: UnsatisfiedLinkError) {
            // Native library not available - native protection disabled
            // This is expected if NDK build is not configured
        }
    }

    /**
     * Native anti-debug check. Returns true if a debugger is detected
     * via ptrace PTRACE_TRACEME or /proc/self/status TracerPid.
     */
    external fun isDebuggerDetectedNative(): Boolean

    /**
     * Native root binary check. Scans /proc and filesystem using raw syscalls
     * that bypass Java/Kotlin Frida hooks.
     */
    external fun isRootedNative(): Boolean

    /**
     * Native Zygisk / module detection. Checks for injected shared libraries
     * in the process memory maps using native code.
     */
    external fun isZygiskNative(): Boolean

    /**
     * Returns true if the native library is loaded and available.
     */
    fun isNativeAvailable(): Boolean {
        return try {
            isDebuggerDetectedNative()
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }
}
