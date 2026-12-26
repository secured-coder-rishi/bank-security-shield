package com.appsecurity.shield

import android.content.Context

object SecurityShieldManager {

    private var initialized = false

    fun init(context: Context) {
        if (initialized) return
        ImeiBlocklistManager.init(context)
        initialized = true
    }

    fun isCompromised(context: Context): Boolean {
        val rootResult = RootDetector.check(context)
        val hookResult = HookAndModuleDetector.check(context)
        val sysResult = SystemIntegrityChecker.check(context)
        val integrityResult = PackageIntegrityChecker.check(context)

        val apkIntegrityValid = ApkIntegrityChecker.verifyApkIntegrity(
            context,
            SecurityConfig.EXPECTED_SIGNATURE_SHA256
        )
        val isCloned = CloneDetector.isCloned(context)
        val nativeDebugger = NativeProtection.isNativeAvailable() && NativeProtection.isDebuggerDetectedNative()

        val kernelResult = KernelLevelDetector.check()

        return rootResult.isRooted ||
            rootResult.isZygiskDetected ||
            rootResult.isCustomKernel ||
            rootResult.isRootManagerDetected ||
            rootResult.isAntiAnalysisTriggered ||
            hookResult.isHooked ||
            !integrityResult.signatureValid ||
            !integrityResult.installSourceSafe ||
            sysResult.isEmulator ||
            sysResult.isDebuggable ||
            !apkIntegrityValid ||
            isCloned ||
            nativeDebugger ||
            kernelResult.isCompromised
    }

    fun blockIfCompromised(context: Context): Boolean {
        if (isCompromised(context)) {
            return true
        }
        return false
    }

    fun shutdown() {
        SuspiciousPaymentTracker.shutdown()
        initialized = false
    }
}
