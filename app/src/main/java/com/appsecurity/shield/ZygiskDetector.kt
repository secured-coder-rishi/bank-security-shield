package com.appsecurity.shield

import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

data class ZygiskCheckResult(
    val isZygiskDetected: Boolean = false,
    val forkName: String = "",
    val reasons: MutableList<String> = mutableListOf(),
    val details: MutableMap<String, String> = mutableMapOf()
)

object ZygiskDetector {

    fun check(): ZygiskCheckResult {
        val result = ZygiskCheckResult()

        checkSystemProperties(result)
        checkProcessList(result)
        checkZygiskFiles(result)
        checkAnonymousExecutableMemory(result)
        checkLdPreload(result)
        checkMountNamespace(result)
        checkMagiskDaemon(result)

        return result
    }

    private fun checkSystemProperties(result: ZygiskCheckResult) {
        val zygiskProps = listOf(
            "ro.dalvik.vm.native.bridge",
            "magisk.version",
            "magisk.debug",
            "init.magisk.version",
            "init.magisk.versioncode",
            "persist.sys.magisk",
            "ro.rooted",
            "ro.build.rooted"
        )
        for (prop in zygiskProps) {
            val v = getSystemProp(prop)
            if (v.isNotEmpty()) {
                result.isZygiskDetected = true
                if (result.forkName.isEmpty()) result.forkName = "MAGISK_ZYGISK_PROP"
                result.reasons.add("ZYGISK_PROP:$prop=$v")
                result.details["prop_$prop"] = v
            }
        }

        val nativeBridge = getSystemProp("ro.dalvik.vm.native.bridge")
        if (nativeBridge.isNotEmpty()) {
            result.isZygiskDetected = true
            result.forkName = "ZYGISK_NATIVE_BRIDGE"
            result.reasons.add("ZYGISK_NATIVE_BRIDGE:$nativeBridge")
            result.details["native_bridge"] = nativeBridge
        }
    }

    private fun checkProcessList(result: ZygiskCheckResult) {
        try {
            val procDir = File("/proc")
            val pids = procDir.listFiles()?.filter { it.name.matches(Regex("\\d+")) } ?: emptyList()
            for (pidDir in pids) {
                val cmdlineFile = File(pidDir, "cmdline")
                val cmdline = cmdlineFile.readText().replace('\0', " ").trim().lowercase()
                if (cmdline.isEmpty()) continue

                for (name in SecurityConfig.SUSPICIOUS_PROCESS_NAMES) {
                    if (cmdline.contains(name.lowercase())) {
                        result.isZygiskDetected = true
                        if (result.forkName.isEmpty()) result.forkName = "ZYGISK_PROCESS"
                        result.reasons.add("ZYGISK_PROCESS:$name (pid=${pidDir.name})")
                        result.details["zygisk_pid"] = pidDir.name
                        result.details["zygisk_process"] = cmdline.take(300)
                        return
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

    private fun checkZygiskFiles(result: ZygiskCheckResult) {

        for (p in SecurityConfig.ZYGISK_PATHS) {

            val matches = globMatch(p)
            for (m in matches) {
                result.isZygiskDetected = true
                if (result.forkName.isEmpty()) result.forkName = "ZYGISK_FILE"
                result.reasons.add("ZYGISK_FILE:$m")
                result.details["zygisk_file"] = m
            }
        }

        try {
            val modulesDir = File("/data/adb/modules")
            if (modulesDir.exists() && modulesDir.isDirectory) {
                val moduleDirs = modulesDir.listFiles() ?: emptyArray()
                for (modDir in moduleDirs) {
                    val moduleProp = File(modDir, "module.prop")
                    if (moduleProp.exists()) {
                        val content = moduleProp.readText().lowercase()
                        for (modId in SecurityConfig.ZYGISK_MODULE_IDS) {
                            if (content.contains(modId.lowercase())) {
                                result.isZygiskDetected = true
                                result.forkName = "ZYGISK_MODULE:$modId"
                                result.reasons.add("ZYGISK_MODULE_ID:$modId in ${modDir.name}")
                                result.details["zygisk_module_id"] = modId
                                result.details["zygisk_module_dir"] = modDir.name
                                return
                            }
                        }

                        if (content.contains("zygisk")) {
                            result.isZygiskDetected = true
                            if (result.forkName.isEmpty()) result.forkName = "ZYGISK_MODULE_GENERIC"
                            result.reasons.add("ZYGISK_MODULE_GENERIC:${modDir.name}")
                            result.details["zygisk_module_dir"] = modDir.name
                        }
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

    private fun checkAnonymousExecutableMemory(result: ZygiskCheckResult) {
        try {
            val mapsFile = File("/proc/self/maps")
            if (!mapsFile.exists()) return

            val reader = BufferedReader(InputStreamReader(mapsFile.inputStream))
            reader.use { br ->
                var line: String?
                while (br.readLine().also { line = it } != null) {
                    val l = line ?: continue
                    val parts = l.split(" ")
                    if (parts.size < 6) continue

                    val perms = parts[1]
                    val path = parts[5]

                    val isExecutable = perms.contains("x")

                    val isAnonymous = path.isEmpty() ||
                        path == "/dev/zero (deleted)" ||
                        path.startsWith("[anon:")

                    if (isExecutable && isAnonymous) {
                        result.isZygiskDetected = true
                        result.forkName = "ZYGISK_ANON_EXEC_MEM"
                        result.reasons.add("ANON_EXECUTABLE_MEMORY:$path perms=$perms addr=${parts[0]}")
                        result.details["anon_exec_mem"] = l.take(300)
                        return
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

    private fun checkLdPreload(result: ZygiskCheckResult) {

        try {
            val environFile = File("/proc/self/environ")
            if (environFile.exists()) {
                val content = environFile.readText().replace('\0', "\n").lowercase()
                for (line in content.lines()) {
                    if (line.startsWith("ld_preload=")) {
                        val value = line.substringAfter("ld_preload=")
                        result.isZygiskDetected = true
                        result.forkName = "ZYGISK_LD_PRELOAD"
                        result.reasons.add("LD_PRELOAD:$value")
                        result.details["ld_preload"] = value
                        return
                    }
                }
            }
        } catch (_: Exception) {

        }

        val preload = System.getenv("LD_PRELOAD")
        if (preload.isNotEmpty()) {
            result.isZygiskDetected = true
            result.forkName = "ZYGISK_LD_PRELOAD_ENV"
            result.reasons.add("LD_PRELOAD_ENV:$preload")
            result.details["ld_preload_env"] = preload
        }
    }

    private fun checkMountNamespace(result: ZygiskCheckResult) {

        try {
            val mountInfo = File("/proc/self/mountinfo")
            if (mountInfo.exists()) {
                val content = mountInfo.bufferedReader().readText()
                val lower = content.lowercase()
                for (pattern in SecurityConfig.SUSPICIOUS_MOUNT_PATTERNS) {
                    if (lower.contains(pattern.lowercase())) {
                        result.isZygiskDetected = true
                        result.forkName = "ZYGISK_MOUNT_NS"
                        result.reasons.add("SUSPICIOUS_MOUNT:$pattern")
                        result.details["suspicious_mount"] = pattern
                        return
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

    private fun checkMagiskDaemon(result: ZygiskCheckResult) {

        val daemonPaths = listOf(
            "/sbin/.magisk/magisk",
            "/sbin/.magisk/mirror",
            "/data/adb/magisk/magisk",
            "/data/adb/magisk/magiskd",
            "/data/adb/magisk/magiskinit"
        )
        for (p in daemonPaths) {
            if (File(p).exists()) {
                result.isZygiskDetected = true
                result.forkName = "MAGISK_DAEMON"
                result.reasons.add("MAGISK_DAEMON_PATH:$p")
                result.details["magisk_daemon_path"] = p
                return
            }
        }

        try {
            val sockDirs = listOf(File("/dev/socket"), File("/data/adb"))
            for (d in sockDirs) {
                if (d.exists() && d.isDirectory) {
                    for (f in d.listFiles() ?: emptyArray()) {
                        val name = f.name.lowercase()
                        if (name.contains("magisk") || name.contains("zygisk")) {
                            result.isZygiskDetected = true
                            result.forkName = "MAGISK_SOCKET"
                            result.reasons.add("MAGISK_SOCKET:${f.absolutePath}")
                            result.details["magisk_socket"] = f.absolutePath
                            return
                        }
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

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

    private fun getSystemProp(name: String): String {
        return try {
            val process = Runtime.getRuntime().exec(arrayOf("getprop", name))
            val output = BufferedReader(InputStreamReader(process.inputStream)).readText()
            process.waitFor()
            output.trim()
        } catch (_: Exception) {
            ""
        }
    }
}
