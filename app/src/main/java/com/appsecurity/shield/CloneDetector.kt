package com.appsecurity.shield

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager

/**
 * Clone Detector - App Cloning / Parallel Space Detection
 *
 * Per help.txt Section 1.6. Detects if the app is running inside a virtualized
 * environment (Parallel Space, VirtualApp, etc.) by checking for known package
 * names and ApplicationInfo.FLAG_VIRTUAL.
 */
object CloneDetector {

    private val CLONE_PACKAGES = listOf(
        "com.lbe.parallel.space",
        "com.lbe.parallel.space.intl",
        "com.virtualapp.virtualapp",
        "com.virtualapp.did",
        "com.tencent.wegame",
        "com.tencent.liteav",
        "com.miui.virtualapp",
        "com.oppo.virtualapp",
        "com.vivo.virtualapp",
        "com.samsung.android.knox",
        "com.sec.knox",
        "com.parallel.space",
        "com.parallel.space.intl",
        "com.xiaomi.virtualapp",
        "com.huawei.virtualapp"
    )

    /**
     * Checks if the app is running in a cloned / virtualized environment.
     * Returns true if cloning is detected.
     */
    fun isCloned(context: Context): Boolean {
        return checkInstalledClonePackages(context) || checkVirtualFlag(context)
    }

    private fun checkInstalledClonePackages(context: Context): Boolean {
        try {
            val pm: PackageManager = context.packageManager
            val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .map { it.packageName.lowercase() }
            return CLONE_PACKAGES.any { pkg ->
                installed.any { it.contains(pkg.lowercase()) }
            }
        } catch (_: Exception) {
            return false
        }
    }

    private fun checkVirtualFlag(context: Context): Boolean {
        return try {
            val flags = context.packageManager
                .getApplicationInfo(context.packageName, PackageManager.GET_META_DATA)
                .flags
            val isVirtual = flags and ApplicationInfo.FLAG_VIRTUAL != 0
            isVirtual
        } catch (_: Exception) {
            false
        }
    }
}
