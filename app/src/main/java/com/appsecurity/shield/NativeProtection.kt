package com.appsecurity.shield

object NativeProtection {

    init {
        try {
            System.loadLibrary("securityshield")
        } catch (_: UnsatisfiedLinkError) {

        }
    }

    external fun isDebuggerDetectedNative(): Boolean

    external fun isRootedNative(): Boolean

    external fun isZygiskNative(): Boolean

    fun isNativeAvailable(): Boolean {
        return try {
            isDebuggerDetectedNative()
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }
}
