package com.appsecurity.shield

import android.content.Context
import android.os.Build
import android.os.Debug
import java.io.File
import java.io.BufferedReader
import java.io.InputStreamReader

data class AntiAnalysisResult(
    val isDebuggerAttached: Boolean = false,
    val isEmulator: Boolean = false,
    val isRooted: Boolean = false,
    val isFridaDetected: Boolean = false,
    val isXposedDetected: Boolean = false,
    val isDebugBuild: Boolean = false,
    val suspiciousProps: MutableList<String> = mutableListOf(),
    val reasons: MutableList<String> = mutableListOf()
)

object AntiAnalysisDetector {

    fun check(context: Context): AntiAnalysisResult {
        val result = AntiAnalysisResult()

        checkDebugger(result)
        checkDebugBuild(context, result)
        checkEmulator(result)
        checkFrida(result)
        checkXposed(result)
        checkRootProps(result)
        checkAnalysisTools(context, result)

        return result
    }

    private fun checkDebugger(result: AntiAnalysisResult) {

        if (Debug.isDebuggerConnected()) {
            result.isDebuggerAttached = true
            result.reasons.add("DEBUGGER_CONNECTED")
        }

        try {
            val statusFile = File("/proc/self/status")
            if (statusFile.exists()) {
                val content = statusFile.bufferedReader().readText()
                for (line in content.lines()) {
                    if (line.startsWith("TracerPid:")) {
                        val pid = line.substringAfter("TracerPid:").trim().toIntOrNull() ?: 0
                        if (pid != 0) {
                            result.isDebuggerAttached = true
                            result.reasons.add("TRACER_PID:$pid")
                        }
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

    private fun checkDebugBuild(context: Context, result: AntiAnalysisResult) {
        try {
            val flags = context.packageManager
                .getApplicationInfo(context.packageName, 0)
                .flags
            val debuggable = flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0
            if (debuggable || Build.DEBUGGABLE) {
                result.isDebugBuild = true
                result.reasons.add("DEBUG_BUILD")
            }
        } catch (_: Exception) {
            result.isDebugBuild = Build.DEBUGGABLE
        }
    }

    private fun checkEmulator(result: AntiAnalysisResult) {
        val hardware = Build.HARDWARE.lowercase()
        val brand = Build.BRAND.lowercase()
        val model = Build.MODEL.lowercase()
        val product = Build.PRODUCT.lowercase()
        val fingerprint = Build.FINGERPRINT.lowercase()
        val device = Build.DEVICE.lowercase()

        val emulatorIndicators = listOf(
            "goldfish", "ranchu", "vbox86", "vbox86f", "sdk", "google_sdk",
            "emulator", "android sdk built for x86", "vbox", "qemu",
            "generic", "x86", "amd64", "vmware", "virtualbox"
        )

        val textToScan = listOf(hardware, brand, model, product, fingerprint, device)
        for (text in textToScan) {
            val lower = text
            for (ind in emulatorIndicators) {
                if (lower.contains(ind)) {
                    result.isEmulator = true
                    result.reasons.add("EMULATOR:$ind")
                    result.suspiciousProps.add("hardware=$text")
                    return
                }
            }
        }

        try {
            val qemu = getSystemProp("ro.kernel.qemu")
            if (qemu == "1") {
                result.isEmulator = true
                result.reasons.add("RO_KERNEL_QEMU_1")
            }
        } catch (_: Exception) {

        }
    }

    private fun checkFrida(result: AntiAnalysisResult) {

        try {
            val procDir = File("/proc")
            val pids = procDir.listFiles()?.filter { it.name.matches(Regex("\\d+")) } ?: emptyList()
            for (pidDir in pids) {
                val cmdlineFile = File(pidDir, "cmdline")
                val cmdline = cmdlineFile.readText().replace('\0', " ").trim().lowercase()
                if (cmdline.contains("frida") || cmdline.contains("gadget")) {
                    result.isFridaDetected = true
                    result.reasons.add("FRIDA_PROCESS:$cmdline (pid=${pidDir.name})")
                    return
                }
            }
        } catch (_: Exception) {

        }

        try {
            val mapsFile = File("/proc/self/maps")
            if (mapsFile.exists()) {
                val content = mapsFile.bufferedReader().readText().lowercase()
                for (lib in listOf("frida", "gadget", "frida-gadget", "frida-server")) {
                    if (content.contains(lib)) {
                        result.isFridaDetected = true
                        result.reasons.add("FRIDA_LIBRARY:$lib")
                        return
                    }
                }
            }
        } catch (_: Exception) {

        }

        for (prop in listOf("frida", "frida-server", "frida-gadget")) {
            val v = getSystemProp(prop)
            if (v.isNotEmpty()) {
                result.isFridaDetected = true
                result.reasons.add("FRIDA_PROP:$prop=$v")
            }
        }
    }

    private fun checkXposed(result: AntiAnalysisResult) {

        val xposedClasses = listOf(
            "de.robv.android.xposed.XposedBridge",
            "org.lsposed.lsposed.XposedBridge",
            "me.weisho.exp.XposedBridge",
            "com.saurik.substrate.MS"
        )
        for (className in xposedClasses) {
            try {
                Class.forName(className, false, null)
                result.isXposedDetected = true
                result.reasons.add("XPOSED_CLASS:$className")
                return
            } catch (_: ClassNotFoundException) {

            } catch (_: Exception) {

                result.reasons.add("XPOSED_CLASS_ERROR:$className")
            }
        }
    }

    private fun checkRootProps(result: AntiAnalysisResult) {
        val rootProps = listOf(
            "ro.debuggable", "ro.secure", "ro.build.tags", "ro.build.type",
            "ro.rooted", "ro.build.rooted", "persist.sys.root_access",
            "init.svc.adbd", "service.adb.root"
        )
        for (prop in rootProps) {
            val v = getSystemProp(prop)
            if (v.isNotEmpty()) {
                result.suspiciousProps.add("$prop=$v")
                if (prop == "ro.build.tags" && v.contains("test-keys", ignoreCase = true)) {
                    result.isRooted = true
                    result.reasons.add("ROOT_PROP:$prop=$v")
                }
                if (prop == "ro.secure" && v == "0") {
                    result.isRooted = true
                    result.reasons.add("ROOT_PROP:$prop=$v")
                }
            }
        }
    }

    private fun checkAnalysisTools(context: Context, result: AntiAnalysisResult) {

        val analysisPackages = listOf(
            "com.frida.server", "re.frida",
            "com.android.tools",
            "com.saurik.substrate",
            "de.robv.android.xposed.installer",
            "org.lsposed.manager",
            "com.koushikdutta.rommanager",
            "com.chelpus.luckypatcher",
            "com.android.lucky.patchers",
            "com.dimonvideo.luckypatcher",
            "com.zzzzz.zzz",
            "com.joesappz",
            "com.android.settings.development"
        )
        try {
            val pm = context.packageManager
            val installed = pm.getInstalledApplications(0).map { it.packageName.lowercase() }
            for (pkg in analysisPackages) {
                if (installed.any { it.contains(pkg.lowercase()) }) {
                    result.reasons.add("ANALYSIS_APP:$pkg")
                }
            }
        } catch (_: Exception) {

        }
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
