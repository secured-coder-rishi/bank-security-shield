package com.appsecurity.shield

import android.content.Context
import android.content.pm.PackageManager
import java.io.File
import java.io.InputStreamReader
import java.io.BufferedReader

data class HookCheckResult(
    val isHooked: Boolean = false,
    val reasons: MutableList<String> = mutableListOf(),
    val details: MutableMap<String, String> = mutableMapOf()
)

object HookAndModuleDetector {

    fun check(context: Context): HookCheckResult {
        val result = HookCheckResult()

        checkXposedPackages(context, result)

        checkFridaPackages(context, result)

        checkLoadedClassesForHooks(result)

        checkProcessMapsForFrida(result)

        checkSubstrateFiles(result)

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

        }
    }

    private fun checkLoadedClassesForHooks(result: HookCheckResult) {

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

            } catch (_: Exception) {

                result.reasons.add("HOOK_CLASS_ERROR:$className")
            }
        }
    }

    private fun checkProcessMapsForFrida(result: HookCheckResult) {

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
