package com.appsecurity.shield

import android.content.Context
import android.content.pm.PackageManager
import java.io.File
import java.io.BufferedReader
import java.io.InputStreamReader

/**
 * Layer 2.6: ROOT MANAGER FORK DETECTION (Universal).
 *
 * Detects every known root manager and fork:
 *   Magisk (Stable/Canary/Alpha/Delta/Kitsune/Tanuki),
 *   KernelSU (Next/SukiSU Ultra/RKSU),
 *   APatch,
 *   DirtyFrag / GhostLock (bootloader-unlock root),
 *   SUSFS / susfs4ksu kernel-level hiding patches,
 *   Plus legacy: SuperSU, Magisk Manager, etc.
 *
 * Detection vectors: installed packages, processes, filesystem paths,
 * kernel module names, and manager-specific config files.
 */
data class RootManagerCheckResult(
    val isRootManagerDetected: Boolean = false,
    val managerName: String = "",
    val reasons: MutableList<String> = mutableListOf(),
    val details: MutableMap<String, String> = mutableMapOf()
)

object RootManagerDetector {

    fun check(context: Context): RootManagerCheckResult {
        val result = RootManagerCheckResult()

        checkInstalledPackages(context, result)
        checkProcessList(result)
        checkRootManagerPaths(result)
        checkSusfsFiles(result)
        checkKernelSUPaths(result)
        checkAPatchPaths(result)

        return result
    }

    // -----------------------------------------------------------------------
    // 1. Installed packages (root manager APKs)
    // -----------------------------------------------------------------------
    private fun checkInstalledPackages(context: Context, result: RootManagerCheckResult) {
        val pm: PackageManager = context.packageManager
        try {
            val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .map { it.packageName.lowercase() }

            for (pkg in SecurityConfig.ROOT_MANAGER_PACKAGES) {
                if (installed.any { it.contains(pkg.lowercase()) }) {
                    result.isRootManagerDetected = true
                    result.managerName = "ROOT_MANAGER_PACKAGE:$pkg"
                    result.reasons.add("ROOT_MANAGER_PACKAGE:$pkg")
                    result.details["root_manager_pkg"] = pkg
                    return
                }
            }
        } catch (_: Exception) {
            // ignore
        }
    }

    // -----------------------------------------------------------------------
    // 2. Process list via /proc
    // -----------------------------------------------------------------------
    private fun checkProcessList(result: RootManagerCheckResult) {
        try {
            val procDir = File("/proc")
            val pids = procDir.listFiles()?.filter { it.name.matches(Regex("\\d+")) } ?: emptyList()
            for (pidDir in pids) {
                val cmdlineFile = File(pidDir, "cmdline")
                val cmdline = cmdlineFile.readText().replace('\0', " ").trim().lowercase()
                if (cmdline.isEmpty()) continue

                for (name in SecurityConfig.ROOT_MANAGER_PROCESS_NAMES) {
                    if (cmdline.contains(name.lowercase())) {
                        result.isRootManagerDetected = true
                        if (result.managerName.isEmpty()) result.managerName = "ROOT_MANAGER_PROCESS"
                        result.reasons.add("ROOT_MANAGER_PROCESS:$name (pid=${pidDir.name})")
                        result.details["root_manager_pid"] = pidDir.name
                        result.details["root_manager_process"] = cmdline.take(300)
                        return
                    }
                }
            }
        } catch (_: Exception) {
            // /proc may be restricted.
        }
    }

    // -----------------------------------------------------------------------
    // 3. Generic root manager filesystem paths
    // -----------------------------------------------------------------------
    private fun checkRootManagerPaths(result: RootManagerCheckResult) {
        for (p in SecurityConfig.ROOT_MANAGER_PATHS) {
            // Handle glob-style paths.
            val matches = globMatch(p)
            for (m in matches) {
                result.isRootManagerDetected = true
                if (result.managerName.isEmpty()) result.managerName = "ROOT_MANAGER_PATH"
                result.reasons.add("ROOT_MANAGER_PATH:$m")
                result.details["root_manager_path"] = m
                return
            }
        }
    }

    // -----------------------------------------------------------------------
    // 4. SUSFS / susfs4ksu kernel-level hiding patch files
    // -----------------------------------------------------------------------
    private fun checkSusfsFiles(result: RootManagerCheckResult) {
        for (p in SecurityConfig.SUSFS_PATHS) {
            if (File(p).exists()) {
                result.isRootManagerDetected = true
                result.managerName = "SUSFS_HIDING_PATCH"
                result.reasons.add("SUSFS_FILE:$p")
                result.details["susfs_path"] = p
                result.details["susfs_note"] = "kernel-level root hiding patch detected"
                return
            }
        }
    }

    // -----------------------------------------------------------------------
    // 5. KernelSU specific paths & modules
    // -----------------------------------------------------------------------
    private fun checkKernelSUPaths(result: RootManagerCheckResult) {
        val ksuPaths = listOf(
            "/data/adb/ksu",
            "/data/adb/modules/kernelsu",
            "/data/adb/modules/kernelsunext",
            "/data/adb/modules/sukisu",
            "/data/adb/modules/rksu",
            "/data/adb/modules/susfs4ksu",
            "/data/adb/modules/susfs",
            "/system/lib/modules/kernelsu.ko",
            "/vendor/lib/modules/kernelsu.ko",
            "/data/adb/modules/kernelsu_metamodule",
            "/data/adb/modules/ksu_susfs",
            "/data/adb/ksud"
        )
        for (p in ksuPaths) {
            if (File(p).exists()) {
                result.isRootManagerDetected = true
                result.managerName = "KERNEL_SU"
                result.reasons.add("KERNEL_SU_PATH:$p")
                result.details["kernelsu_path"] = p
                return
            }
        }
    }

    // -----------------------------------------------------------------------
    // 6. APatch specific paths & modules
    // -----------------------------------------------------------------------
    private fun checkAPatchPaths(result: RootManagerCheckResult) {
        val apatchPaths = listOf(
            "/data/adb/apatch",
            "/data/adb/apatch_modules",
            "/data/adb/modules/apkpatch",
            "/data/adb/modules/apatch",
            "/data/adb/modules/kpm",
            "/data/adb/modules/kernelpatch",
            "/system/lib/modules/kernelpatch.ko",
            "/vendor/lib/modules/kernelpatch.ko",
            "/data/adb/modules/apm"
        )
        for (p in apatchPaths) {
            if (File(p).exists()) {
                result.isRootManagerDetected = true
                result.managerName = "APATCH"
                result.reasons.add("APATCH_PATH:$p")
                result.details["apatch_path"] = p
                return
            }
        }
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /** Simple glob match: supports a single trailing * on the last path segment. */
    private fun globMatch(pattern: String): List<String> {
        val results = mutableListOf<String>()
        if (!pattern.contains("*")) {
            if (File(pattern).exists()) results.add(pattern)
            return results
        }
        val prefix = pattern.substringBeforeLast("*")
        val suffix = pattern.substringAfterLast("*")
        val parentDir = File(prefix).parentFile
        if (parentDir == null || !parentDir.exists() || !parentDir.isDirectory) return results
        val start = prefix.substringAfterLast("/")
        val end = suffix.substringBeforeLast("/")
        for (f in parentDir.listFiles() ?: emptyArray()) {
            val name = f.name
            if (name.startsWith(start) && name.endsWith(end)) {
                results.add(f.absolutePath)
            }
        }
        return results
    }
}
