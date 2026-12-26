package com.appsecurity.shield

import android.content.Context

/**
 * SecurityShieldManager — Main orchestrator for the Fully Strict Security Shield.
 *
 * Call init() in Application.onCreate() and blockIfCompromised() in launcher
 * Activities and before sensitive actions.
 */
object SecurityShieldManager {

    private var initialized = false

    fun init(context: Context) {
        if (initialized) return
        // Initialize all sub-modules
        ImeiBlocklistManager.init(context)
        initialized = true
    }

    /**
     * Runs a full device integrity check. Returns true if the device is compromised
     * and the app should block/terminate.
     */
    fun isCompromised(context: Context): Boolean {
        val rootResult = RootDetector.check(context)
        val hookResult = HookAndModuleDetector.check(context)
        val sysResult = SystemIntegrityChecker.check(context)
        val integrityResult = PackageIntegrityChecker.check(context)

        return rootResult.isRooted ||
            rootResult.isZygiskDetected ||
            rootResult.isCustomKernel ||
            rootResult.isRootManagerDetected ||
            rootResult.isAntiAnalysisTriggered ||
            hookResult.isHooked ||
            !integrityResult.signatureValid ||
            !integrityResult.installSourceSafe ||
            sysResult.isEmulator ||
            sysResult.isDebuggable
    }

    /**
     * Blocks the app if compromised. Shows nothing to the user (generic message
     * should be shown by the caller). Returns true if blocked.
     */
    fun blockIfCompromised(context: Context): Boolean {
        if (isCompromised(context)) {
            // The app should terminate or show a generic error here.
            // Caller is responsible for finishing the Activity / showing UI.
            return true
        }
        return false
    }

    fun shutdown() {
        SuspiciousPaymentTracker.shutdown()
        initialized = false
    }
}
