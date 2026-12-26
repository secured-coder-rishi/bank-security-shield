package com.appsecurity.shield

import android.content.Context
import android.content.pm.PackageManager
import java.io.File
import java.io.InputStreamReader
import java.io.BufferedReader

/**
 * Layer 2: HOOK / MODULE DETECTION.
 *
 * Detects LSPosed, Xposed, Frida, Substrate, Cydia, dynamic class-loading,
 * and system-level instrumentation that attackers use to bypass banking checks.
 */
data class HookCheckResult(
    val isHooked: Boolean = false,
    val reasons: MutableList<String> = mutableListOf(),
    val details: MutableMap<String, String> = mutableMapOf()
)

object HookAndModuleDetector {

    fun check(context: Context): HookCheckResult {
        val result = HookCheckResult()

        // 1. Check for Xposed / LSPosed installed packages.
        checkXposedPackages(context, result)

        // 2. Check for Frida / Gadget packages & processes.
        checkFridaPackages(context, result)

        // 3. Check for XposedBridge / substrate classes loaded in this process.
        checkLoadedClassesForHooks(result)

        // 4. Check native libraries in the app's process maps for frida-gadget.
        checkProcessMapsForFrida(result)

        // 5. Check for Substrate / Cydia mobile substrate files.
        checkSubstrateFiles(result)

        // 6. Check for LSPosed module XML / config files.
        checkLsposedConfigs(result)

        return result
    }

    private fun checkXposedPackages(context: Context, result: HookCheckResult) {
        val pm: PackageManager = context.packageManager
        try {
            val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .map { it.packageName.lowercase() }
            for (pkg in SecurityConfig.XPosed_LSPosed_PACKAGES) {
                if (installed.any { it.contains(pkg.lowercase()) }) {
                    result.isHooked = true
                    result.reasons.add("XPOSED_LSPosed_PACKAGE:$pkg")
                    result.details["xposed_pkg"] = pkg
                }
            }
        } catch (_: Exception) {
            // ignore
        }
    }

    private fun checkFridaPackages(context: Context, result: HookCheckResult) {
        val pm: PackageManager = context.packageManager
        try {
            val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .map { it.packageName.lowercase() }
            for (pkg in SecurityConfig.FRIDA_PACKAGES) {
                if (installed.any { it.contains(pkg.lowercase()) }) {
                    result.isHooked = true
                    result.reasons.add("FRIDA_PACKAGE:$pkg")
                    result.details["frida_pkg"] = pkg
                }
            }
        } catch (_: Exception) {
            // ignore
        }
    }

    private fun checkLoadedClassesForHooks(result: HookCheckResult) {
        // Attempt to load known Xposed/LSPosed/Frida classes. If they resolve,
        // the framework is present in the classloader / bootclasspath.
        val classesToTry = listOf(
            "de.robv.android.xposed.XposedBridge",
            "org.lsposed.lsposed.XposedBridge",
            "me.weisho.exp.XposedBridge",
            "com.saurik.substrate.MS",
            "re.frida.Frida",
            "frida.Server"
        )
        for (className in classesToTry) {
            try {
                Class.forName(className, false, null)
                result.isHooked = true
                result.reasons.add("HOOK_CLASS_LOADED:$className")
                result.details["hooked_class"] = className
            } catch (_: ClassNotFoundException) {
                // Expected on clean devices.
            } catch (_: Exception) {
                // Other classload errors still suggest tampering.
                result.reasons.add("HOOK_CLASS_ERROR:$className")
            }
        }
    }

    private fun checkProcessMapsForFrida(result: HookCheckResult) {
        // Read /proc/self/maps and look for frida-gadget / frida-server shared libs.
        try {
            val mapsFile = File("/proc/self/maps")
            if (mapsFile.exists()) {
                val content = mapsFile.bufferedReader().readText()
                val lower = content.lowercase()
                for (lib in SecurityConfig.FRIDA_LIBRARIES) {
                    if (lower.contains(lib.lowercase())) {
                        result.isHooked = true
                        result.reasons.add("FRIDA_LIBRARY_IN_MAPS:$lib")
                        result.details["frida_lib"] = lib
                        return
                    }
                }
            }
        } catch (_: Exception) {
            // /proc/self/maps may be restricted.
        }
    }

    private fun checkSubstrateFiles(result: HookCheckResult) {
        val substratePaths = listOf(
            "/system/lib/libsubstrate.so",
            "/system/lib/libsubstrate-dvm.so",
            "/vendor/lib/libsubstrate.so",
            "/data/data/com.saurik.substrate",
            "/data/local/tmp/substrate",
            "/system/bin/substrate"
        )
        for (p in substratePaths) {
            if (File(p).exists()) {
                result.isHooked = true
                result.reasons.add("SUBSTRATE_FILE:$p")
                result.details["substrate_path"] = p
                return
            }
        }
    }

    private fun checkLsposedConfigs(result: HookCheckResult) {
        val lsposedPaths = listOf(
            "/data/adb/modules/lsposed",
            "/data/adb/modules/lsposed",
            "/data/data/org.lsposed.lsposed",
            "/data/data/org.lsposed.manager",
            "/system/etc/init/lsposed.rc"
        )
        for (p in lsposedPaths) {
            if (File(p).exists()) {
                result.isHooked = true
                result.reasons.add("LSPOSED_CONFIG:$p")
                result.details["lsposed_path"] = p
                return
            }
        }
    }
}
