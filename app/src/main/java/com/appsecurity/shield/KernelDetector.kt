package com.appsecurity.shield

import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

/**
 * Layer 2.5: CUSTOM KERNEL DETECTION.
 *
 * Detects custom kernels used by root managers (KernelSU, APatch, SukiSU, RKSU,
 * Magisk Delta/Kitsune/Tanuki, DirtyFrag, GhostLock) via kernel strings,
 * /proc/version, /proc/cmdline, build text, kptr_restrict, and bootloader state.
 *
 * References: SUSFS/susfs4ksu, KernelSU Next, APatch, Kernel strings leak custom kernels.
 */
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

    // -----------------------------------------------------------------------
    // 1. Kernel identity string (uname -r style via /proc/sys/kernel/osrelease)
    // -----------------------------------------------------------------------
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

        // Also try uname via getprop-like ro.kernel.* properties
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

    // -----------------------------------------------------------------------
    // 2. /proc/version — custom kernel build text leaks
    // -----------------------------------------------------------------------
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
            // "-dirty" suffix is a classic custom-kernel giveaway
            if (lower.contains("-dirty")) {
                result.isCustomKernel = true
                if (result.kernelType.isEmpty()) result.kernelType = "CUSTOM_KERNEL_DIRTY"
                result.reasons.add("CUSTOM_KERNEL_DIRTY_SUFFIX")
                result.details["kernel_dirty"] = "true"
            }
        }
    }

    // -----------------------------------------------------------------------
    // 3. /proc/cmdline — boot args revealing custom kernel / root
    // -----------------------------------------------------------------------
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
            // androidboot.verity disabled / verity mode eio/restart
            if (lower.contains("androidboot.veritymode=eio") ||
                lower.contains("androidboot.veritymode=restart") ||
                lower.contains("androidboot.verity=none")) {
                result.isCustomKernel = true
                result.reasons.add("DM_VERITY_DISABLED")
                result.details["dm_verity"] = "disabled"
            }
        }
    }

    // -----------------------------------------------------------------------
    // 4. Bootloader state — LOCKED vs UNLOCKED
    // -----------------------------------------------------------------------
    private fun checkBootloaderState(result: KernelCheckResult) {
        // ro.boot.flash.locked: 1 = locked, 0 = unlocked (Android 12+ bootconfig)
        val flashLocked = getSystemProp("ro.boot.flash.locked")
        if (flashLocked == "0") {
            result.isCustomKernel = true
            result.kernelType = "BOOTLOADER_UNLOCKED"
            result.reasons.add("BOOTLOADER_UNLOCKED:ro.boot.flash.locked=0")
            result.details["bootloader"] = "unlocked"
        }

        // ro.boot.vbmeta.device_state: locked / unlocked / custom
        val vbmeta = getSystemProp("ro.boot.vbmeta.device_state")
        if (vbmeta.isNotEmpty() && vbmeta != "locked") {
            result.isCustomKernel = true
            result.kernelType = "VBETA_DEVICE_STATE:$vbmeta"
            result.reasons.add("VBETA_DEVICE_STATE:$vbmeta")
            result.details["vbmeta_state"] = vbmeta
        }

        // ro.boot.verifiedbootstate: orange/red on custom/unlocked
        val vbs = getSystemProp("ro.boot.verifiedbootstate")
        if (vbs.isNotEmpty() && vbs != "green") {
            result.isCustomKernel = true
            result.kernelType = "VERIFIED_BOOT:$vbs"
            result.reasons.add("VERIFIED_BOOT_STATE:$vbs")
            result.details["verified_boot_state"] = vbs
        }

        // ro.oem_unlock_supported=1 means unlocking is possible (risk hint)
        val oemUnlock = getSystemProp("ro.oem_unlock_supported")
        if (oemUnlock == "1") {
            result.reasons.add("OEM_UNLOCK_SUPPORTED")
            result.details["oem_unlock"] = "supported"
        }
    }

    // -----------------------------------------------------------------------
    // 5. kptr_restrict — kernel pointer leak restriction
    // -----------------------------------------------------------------------
    private fun checkKptrRestrict(result: KernelCheckResult) {
        // kptr_restrict=0 exposes kernel pointers (weakens ASLR, common on custom kernels)
        val kptr = readFile("/proc/sys/kernel/kptr_restrict")
        if (kptr.trim() == "0") {
            result.isCustomKernel = true
            if (result.kernelType.isEmpty()) result.kernelType = "KPTR_RESTRICT_DISABLED"
            result.reasons.add("KPTR_RESTRICT_DISABLED")
            result.details["kptr_restrict"] = "0"
        }
    }

    // -----------------------------------------------------------------------
    // 6. Suspicious kernel modules loaded
    // -----------------------------------------------------------------------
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
            // /proc/modules may be restricted.
        }
    }

    // -----------------------------------------------------------------------
    // 7. Kernel build text / release extra version
    // -----------------------------------------------------------------------
    private fun checkKernelBuildText(result: KernelCheckResult) {
        // /proc/sys/kernel/version sometimes contains builder hostname / date / custom tags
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

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------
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
