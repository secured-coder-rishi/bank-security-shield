package com.appsecurity.shield

import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

data class KernelCheckResult(
    val isCustomKernel: Boolean = false,
    val kernelType: String = "",
    val reasons: MutableList<String> = mutableListOf(),
    val details: MutableMap<String, String> = mutableMapOf()
)

object KernelDetector {

    fun check(): KernelCheckResult {
        val result = KernelCheckResult()

        checkKernelString(result)
        checkProcVersion(result)
        checkProcCmdline(result)
        checkBootloaderState(result)
        checkKptrRestrict(result)
        checkSuspiciousKernelModules(result)
        checkKernelBuildText(result)

        return result
    }

    private fun checkKernelString(result: KernelCheckResult) {
        val osRelease = readFile("/proc/sys/kernel/osrelease")
        if (osRelease.isNotEmpty()) {
            result.details["kernel_osrelease"] = osRelease.take(200)
            val lower = osRelease.lowercase()
            for (sig in SecurityConfig.CUSTOM_KERNEL_STRINGS) {
                if (lower.contains(sig.lowercase())) {
                    result.isCustomKernel = true
                    result.kernelType = "CUSTOM_KERNEL_OSRELEASE:$sig"
                    result.reasons.add("CUSTOM_KERNEL_OSRELEASE:$sig")
                    result.details["kernel_match"] = sig
                    return
                }
            }
        }

        for (prop in listOf("ro.kernel.kernelsu", "ro.kernel.apatch", "ro.kernel.sukisu", "ro.kernel.rksu")) {
            val v = getSystemProp(prop)
            if (v.isNotEmpty()) {
                result.isCustomKernel = true
                result.kernelType = "KERNEL_PROP:$prop"
                result.reasons.add("KERNEL_PROP:$prop=$v")
                result.details["kernel_prop_$prop"] = v
            }
        }
    }

    private fun checkProcVersion(result: KernelCheckResult) {
        val version = readFile("/proc/version")
        if (version.isNotEmpty()) {
            result.details["proc_version"] = version.take(300)
            val lower = version.lowercase()
            for (sig in SecurityConfig.CUSTOM_KERNEL_STRINGS) {
                if (lower.contains(sig.lowercase())) {
                    result.isCustomKernel = true
                    if (result.kernelType.isEmpty()) result.kernelType = "CUSTOM_KERNEL_VERSION:$sig"
                    result.reasons.add("CUSTOM_KERNEL_VERSION:$sig")
                    result.details["kernel_version_match"] = sig
                    return
                }
            }

            if (lower.contains("-dirty")) {
                result.isCustomKernel = true
                if (result.kernelType.isEmpty()) result.kernelType = "CUSTOM_KERNEL_DIRTY"
                result.reasons.add("CUSTOM_KERNEL_DIRTY_SUFFIX")
                result.details["kernel_dirty"] = "true"
            }
        }
    }

    private fun checkProcCmdline(result: KernelCheckResult) {
        val cmdline = readFile("/proc/cmdline")
        if (cmdline.isNotEmpty()) {
            result.details["proc_cmdline"] = cmdline.take(300)
            val lower = cmdline.lowercase()
            for (sig in SecurityConfig.CUSTOM_KERNEL_CMDLINE) {
                if (lower.contains(sig.lowercase())) {
                    result.isCustomKernel = true
                    if (result.kernelType.isEmpty()) result.kernelType = "CUSTOM_KERNEL_CMDLINE:$sig"
                    result.reasons.add("CUSTOM_KERNEL_CMDLINE:$sig")
                    result.details["kernel_cmdline_match"] = sig
                }
            }

            if (lower.contains("androidboot.veritymode=eio") ||
                lower.contains("androidboot.veritymode=restart") ||
                lower.contains("androidboot.verity=none")) {
                result.isCustomKernel = true
                result.reasons.add("DM_VERITY_DISABLED")
                result.details["dm_verity"] = "disabled"
            }
        }
    }

    private fun checkBootloaderState(result: KernelCheckResult) {

        val flashLocked = getSystemProp("ro.boot.flash.locked")
        if (flashLocked == "0") {
            result.isCustomKernel = true
            result.kernelType = "BOOTLOADER_UNLOCKED"
            result.reasons.add("BOOTLOADER_UNLOCKED:ro.boot.flash.locked=0")
            result.details["bootloader"] = "unlocked"
        }

        val vbmeta = getSystemProp("ro.boot.vbmeta.device_state")
        if (vbmeta.isNotEmpty() && vbmeta != "locked") {
            result.isCustomKernel = true
            result.kernelType = "VBETA_DEVICE_STATE:$vbmeta"
            result.reasons.add("VBETA_DEVICE_STATE:$vbmeta")
            result.details["vbmeta_state"] = vbmeta
        }

        val vbs = getSystemProp("ro.boot.verifiedbootstate")
        if (vbs.isNotEmpty() && vbs != "green") {
            result.isCustomKernel = true
            result.kernelType = "VERIFIED_BOOT:$vbs"
            result.reasons.add("VERIFIED_BOOT_STATE:$vbs")
            result.details["verified_boot_state"] = vbs
        }

        val oemUnlock = getSystemProp("ro.oem_unlock_supported")
        if (oemUnlock == "1") {
            result.reasons.add("OEM_UNLOCK_SUPPORTED")
            result.details["oem_unlock"] = "supported"
        }
    }

    private fun checkKptrRestrict(result: KernelCheckResult) {

        val kptr = readFile("/proc/sys/kernel/kptr_restrict")
        if (kptr.trim() == "0") {
            result.isCustomKernel = true
            if (result.kernelType.isEmpty()) result.kernelType = "KPTR_RESTRICT_DISABLED"
            result.reasons.add("KPTR_RESTRICT_DISABLED")
            result.details["kptr_restrict"] = "0"
        }
    }

    private fun checkSuspiciousKernelModules(result: KernelCheckResult) {
        try {
            val modulesFile = File("/proc/modules")
            if (modulesFile.exists()) {
                val content = modulesFile.bufferedReader().readText().lowercase()
                for (mod in SecurityConfig.SUSPICIOUS_KERNEL_MODULES) {
                    if (content.contains(mod.lowercase())) {
                        result.isCustomKernel = true
                        if (result.kernelType.isEmpty()) result.kernelType = "KERNEL_MODULE:$mod"
                        result.reasons.add("SUSPICIOUS_KERNEL_MODULE:$mod")
                        result.details["kernel_module"] = mod
                        return
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

    private fun checkKernelBuildText(result: KernelCheckResult) {

        val kver = readFile("/proc/sys/kernel/version")
        if (kver.isNotEmpty()) {
            result.details["kernel_version_prop"] = kver.take(200)
            val lower = kver.lowercase()
            for (sig in SecurityConfig.CUSTOM_KERNEL_STRINGS) {
                if (lower.contains(sig.lowercase())) {
                    result.isCustomKernel = true
                    if (result.kernelType.isEmpty()) result.kernelType = "CUSTOM_KERNEL_BUILD:$sig"
                    result.reasons.add("CUSTOM_KERNEL_BUILD:$sig")
                    result.details["kernel_build_match"] = sig
                    return
                }
            }
        }
    }

    private fun readFile(path: String): String {
        return try {
            File(path).bufferedReader().use { it.readText() }
        } catch (_: Exception) {
            ""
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
