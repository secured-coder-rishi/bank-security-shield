package com.appsecurity.shield

import android.content.Context
import android.content.pm.PackageManager
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

data class RootCheckResult(
    val isRooted: Boolean = false,
    val isZygiskDetected: Boolean = false,
    val zygiskFork: String = "",
    val isCustomKernel: Boolean = false,
    val kernelType: String = "",
    val isRootManagerDetected: Boolean = false,
    val rootManagerName: String = "",
    val isAntiAnalysisTriggered: Boolean = false,
    val antiAnalysisReasons: MutableList<String> = mutableListOf(),
    val reasons: MutableList<String> = mutableListOf(),
    val details: MutableMap<String, String> = mutableMapOf()
)

object RootDetector {

    fun check(context: Context): RootCheckResult {
        val result = RootCheckResult()

        checkSuBinary(result)

        checkBuildProps(result)

        checkInstalledPackages(context, result)

        checkMagiskZygisk(result)

        checkZygiskForks(result)

        checkCustomKernel(result)

        checkRootManagerForks(context, result)

        checkLatestRootTricks(result)

        checkAntiAnalysis(context, result)

        checkRuntimeCommands(result)

        return result
    }

    private fun checkSuBinary(result: RootCheckResult) {
        for (path in SecurityConfig.SU_PATHS) {
            val file = File(path)
            if (file.exists() || file.canRead() || file.canExecute()) {
                result.isRooted = true
                result.reasons.add("ROOT_BINARY_FOUND:$path")
                result.details["su_path"] = path
                return
            }
        }

        try {
            val process = Runtime.getRuntime().exec("su -c id")
            val output = readStream(process.inputStream)
            process.waitFor()
            if (output.contains("uid=0") || output.contains("root")) {
                result.isRooted = true
                result.reasons.add("SU_EXEC_ROOT_CONFIRMED")
                result.details["su_output"] = output.take(200)
            }
            process.destroy()
        } catch (_: Exception) {

        }
    }

    private fun checkBuildProps(result: RootCheckResult) {
        val tags = android.os.Build.TAGS
        if (tags.contains("test-keys", ignoreCase = true)) {
            result.isRooted = true
            result.reasons.add("BUILD_TAGS_TEST_KEYS")
            result.details["build_tags"] = tags
        }

        val fingerprint = android.os.Build.FINGERPRINT
        if (fingerprint.contains("test-keys", ignoreCase = true)) {
            result.isRooted = true
            result.reasons.add("FINGERPRINT_TEST_KEYS")
            result.details["fingerprint"] = fingerprint
        }

        if (android.os.Build.DEBUGGABLE) {
            result.isRooted = true
            result.reasons.add("BUILD_DEBUGGABLE_TRUE")
        }

        if (android.os.Build.SECURITY_PATCH.isEmpty() ||
            android.os.Build.SECURITY_PATCH.contains("2016", ignoreCase = true)) {
            result.reasons.add("STALE_OR_MISSING_SECURITY_PATCH")
            result.details["security_patch"] = android.os.Build.SECURITY_PATCH
        }
    }

    private fun checkInstalledPackages(context: Context, result: RootCheckResult) {
        val pm: PackageManager = context.packageManager
        val installed = pm.getInstalledApplications(PackageManager.GET_META_DATA)
            .map { it.packageName }

        for (pkg in SecurityConfig.ROOT_PACKAGE_NAMES) {
            if (installed.any { it.contains(pkg, ignoreCase = true) }) {
                result.isRooted = true
                result.reasons.add("ROOT_PACKAGE_INSTALLED:$pkg")
                result.details["root_pkg"] = pkg
            }
        }

        for (pkg in SecurityConfig.ROOT_CLOAKING_PACKAGES) {
            if (installed.any { it.contains(pkg, ignoreCase = true) }) {
                result.isRooted = true
                result.reasons.add("ROOT_CLOAKING_PACKAGE:$pkg")
                result.details["cloaking_pkg"] = pkg
            }
        }
    }

    private fun checkMagiskZygisk(result: RootCheckResult) {

        val modulesDir = File("/data/adb/modules")
        if (modulesDir.exists() && modulesDir.isDirectory) {
            result.isRooted = true
            result.reasons.add("INSTANT_ROOT:/data/adb/modules (Magisk module folder present)")
            result.details["root_path"] = "/data/adb/modules"
            return
        }

        val ksudFile = File("/data/adb/ksud")
        if (ksudFile.exists()) {
            result.isRooted = true
            result.reasons.add("ROOT_FILE_FOUND:/data/adb/ksud")
            result.details["root_path"] = "/data/adb/ksud"
            return
        }

        val trickyFile = File("/data/adb/tricky_stpre")
        if (trickyFile.exists()) {
            result.isRooted = true
            result.reasons.add("ROOT_INTEGRITY_CUSTOMISED:/data/adb/tricky_stpre")
            result.details["root_path"] = "/data/adb/tricky_stpre"
            result.details["root_note"] = "integrity customised by root"
            return
        }

        val magiskPaths = listOf(
            "/data/adb/magisk",
            "/data/adb/zygisk",
            "/data/adb/aplist",
            "/data/adb/deny.list",
            "/sbin/.magisk",
            "/cache/magisk",
            "/data/adb/magisk.apk",
            "/data/adb/magisk_merge",
            "/data/adb/magisk_debug",
            "/data/adb/ksud",
            "/data/adb/tricky_stpre"
        )
        for (p in magiskPaths) {
            if (File(p).exists()) {
                result.isRooted = true
                result.reasons.add("MAGISK_ZYGISK_PATH:$p")
                result.details["magisk_path"] = p
                return
            }
        }

        checkProcessesForRoot(result)
    }

    private fun checkZygiskForks(result: RootCheckResult) {
        val zygiskResult = ZygiskDetector.check()
        if (zygiskResult.isZygiskDetected) {
            result.isRooted = true
            result.isZygiskDetected = true
            result.zygiskFork = zygiskResult.forkName
            result.reasons.addAll(zygiskResult.reasons)
            result.details.putAll(zygiskResult.details)
        }
    }

    private fun checkCustomKernel(result: RootCheckResult) {
        val kernelResult = KernelDetector.check()
        if (kernelResult.isCustomKernel) {
            result.isRooted = true
            result.isCustomKernel = true
            result.kernelType = kernelResult.kernelType
            result.reasons.addAll(kernelResult.reasons)
            result.details.putAll(kernelResult.details)
        }
    }

    private fun checkRootManagerForks(context: Context, result: RootCheckResult) {
        val rmResult = RootManagerDetector.check(context)
        if (rmResult.isRootManagerDetected) {
            result.isRooted = true
            result.isRootManagerDetected = true
            result.rootManagerName = rmResult.managerName
            result.reasons.addAll(rmResult.reasons)
            result.details.putAll(rmResult.details)
        }
    }

    private fun checkLatestRootTricks(result: RootCheckResult) {

        val dirtyFragPaths = listOf(
            "/data/local/tmp/dirtyfrag",
            "/data/local/tmp/ghostlock",
            "/data/adb/modules/dirtyfrag",
            "/data/adb/modules/ghostlock",
            "/system/bin/dirtyfrag",
            "/system/bin/ghostlock"
        )
        for (p in dirtyFragPaths) {
            if (File(p).exists()) {
                result.isRooted = true
                result.reasons.add("LATEST_ROOT_TRICK:$p")
                result.details["latest_root_path"] = p
                return
            }
        }

        val riruPaths = listOf(
            "/data/adb/modules/riru",
            "/data/adb/riru",
            "/system/lib/libriru.so",
            "/system/lib64/libriru.so",
            "/data/misc/riru"
        )
        for (p in riruPaths) {
            if (File(p).exists()) {
                result.isRooted = true
                result.reasons.add("RIRU_FOUND:$p")
                result.details["riru_path"] = p
                return
            }
        }

        val susfsPaths = listOf(
            "/data/adb/modules/susfs4ksu",
            "/data/adb/modules/susfs",
            "/data/adb/modules/ksu_susfs",
            "/system/lib/modules/susfs.ko",
            "/vendor/lib/modules/susfs.ko",
            "/data/adb/modules/susfs_metamodule"
        )
        for (p in susfsPaths) {
            if (File(p).exists()) {
                result.isRooted = true
                result.reasons.add("SUSFS_PATCH:$p")
                result.details["susfs_path"] = p
                result.details["susfs_note"] = "kernel-level root hiding patch"
                return
            }
        }

        val ksuNextPaths = listOf(
            "/data/adb/modules/kernelsunext",
            "/data/adb/modules/sukisu_ultra",
            "/data/adb/modules/rksu",
            "/data/adb/modules/sukisu"
        )
        for (p in ksuNextPaths) {
            if (File(p).exists()) {
                result.isRooted = true
                result.reasons.add("KERNELSU_FORK:$p")
                result.details["ksu_fork_path"] = p
                return
            }
        }
    }

    private fun checkAntiAnalysis(context: Context, result: RootCheckResult) {
        val aaResult = AntiAnalysisDetector.check(context)
        if (aaResult.isDebuggerAttached ||
            aaResult.isFridaDetected ||
            aaResult.isXposedDetected ||
            aaResult.isEmulator ||
            aaResult.isDebugBuild) {
            result.isAntiAnalysisTriggered = true
            result.isRooted = true
            result.antiAnalysisReasons.addAll(aaResult.reasons)
            result.reasons.addAll(aaResult.reasons.map { "ANTI_ANALYSIS:$it" })
            result.details.putAll(aaResult.details)
        }
    }

    private fun checkRuntimeCommands(result: RootCheckResult) {
        val commands = listOf(
            arrayOf("which", "su"),
            arrayOf("mount"),
            arrayOf("getprop", "ro.build.tags"),
            arrayOf("id")
        )
        for (cmd in commands) {
            try {
                val process = Runtime.getRuntime().exec(cmd)
                val output = readStream(process.inputStream)
                process.waitFor()
                if (output.contains("su") || output.contains("test-keys") ||
                    output.contains("uid=0") || output.contains("root")) {
                    result.isRooted = true
                    result.reasons.add("RUNTIME_CMD_ROOT:${cmd.joinToString(" ")}")
                    result.details["cmd_output"] = output.take(200)
                }
                process.destroy()
            } catch (_: Exception) {

            }
        }
    }

    private fun checkProcessesForRoot(result: RootCheckResult) {
        try {
            val procDir = File("/proc")
            val pids = procDir.listFiles()?.filter { it.name.matches(Regex("\\d+")) } ?: emptyList()
            for (pidDir in pids) {
                val cmdlineFile = File(pidDir, "cmdline")
                val cmdline = cmdlineFile.readText().replace('\0', " ").trim()
                val lower = cmdline.lowercase()
                for (pkg in SecurityConfig.ROOT_PACKAGE_NAMES +
                        SecurityConfig.FRIDA_PACKAGES +
                        SecurityConfig.XPosed_LSPosed_PACKAGES +
                        SecurityConfig.ROOT_MANAGER_PROCESS_NAMES +
                        SecurityConfig.ANALYSIS_TOOL_PROCESSES) {
                    if (lower.contains(pkg.lowercase())) {
                        result.isRooted = true
                        result.reasons.add("ROOT_PROCESS_RUNNING:$pkg (pid=${pidDir.name})")
                        result.details["root_pid"] = pidDir.name
                        result.details["root_process"] = cmdline.take(200)
                        return
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

    private fun readStream(input: java.io.InputStream): String {
        return BufferedReader(InputStreamReader(input)).use { it.readText() }
    }
}
