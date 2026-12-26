package com.appsecurity.shield

import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader

object KernelLevelDetector {

    data class KernelResult(
        val isCompromised: Boolean = false,
        val reasons: MutableList<String> = mutableListOf(),
        val details: MutableMap<String, String> = mutableMapOf()
    )

    fun check(): KernelResult {
        val result = KernelResult()

        checkLoadedModules(result)
        checkKallsyms(result)
        checkKernelSecurityProps(result)
        checkOsRelease(result)
        checkKernelProps(result)
        checkSelinux(result)
        checkBootloader(result)

        return result
    }

    private fun checkLoadedModules(result: KernelResult) {
        try {
            val modulesFile = File("/proc/modules")
            if (modulesFile.exists()) {
                val content = modulesFile.bufferedReader().readText().lowercase()
                val suspicious = listOf(
                    "kernelsu", "ksu", "apatch", "kernelpatch", "kpm", "susfs",
                    "sukisu", "rksu", "magisk", "zygisk", "hide", "rootkit",
                    "cloak", "lkm", "root"
                )
                for (mod in suspicious) {
                    if (content.contains(mod)) {
                        result.isCompromised = true
                        result.reasons.add("KERNEL_MODULE:$mod")
                        result.details["kernel_module"] = mod
                        return
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

    private fun checkKallsyms(result: KernelResult) {
        try {
            val kallsymsFile = File("/proc/kallsyms")
            if (kallsymsFilesReadable(kallsymsFile)) {
                val content = kallsymsFile.bufferedReader().readText().lowercase()
                val suspicious = listOf(
                    "sys_call_table", "prepare_kernel_cred", "commit_creds",
                    "kernelsu", "ksud", "apatch", "susfs"
                )
                for (sym in suspicious) {
                    if (content.contains(sym)) {
                        result.isCompromised = true
                        result.reasons.add("KALLSYMS:$sym")
                        result.details["kallsyms_symbol"] = sym
                    }
                }
            }
        } catch (_: Exception) {

        }
    }

    private fun kallsymsFilesReadable(file: File): Boolean {
        return try {
            file.canRead()
        } catch (_: Exception) {
            false
        }
    }

    private fun checkKernelSecurityProps(result: KernelResult) {
        val props = mapOf(
            "kptr_restrict" to listOf("0"),
            "dmesg_restrict" to listOf("0"),
            "sysrq" to listOf("1"),
            "yama/ptrace_scope" to listOf("0")
        )
        for ((prop, badValues) in props) {
            val path = "/proc/sys/kernel/$prop"
            val v = readFile(path)
            if (v.isNotEmpty()) {
                val trimmed = v.trim()
                if (badValues.contains(trimmed)) {
                    result.isCompromised = true
                    result.reasons.add("KERNEL_PROP:$prop=$trimmed")
                    result.details["kernel_prop_$prop"] = trimmed
                }
            }
        }
    }

    private fun checkOsRelease(result: KernelResult) {
        val paths = listOf(
            "/proc/sys/kernel/osrelease",
            "/proc/sys/kernel/version"
        )
        val suspicious = listOf(
            "kernelsu", "ksu", "apatch", "sukisu", "rksu", "susfs",
            "magisk", "zygisk", "kitsune", "tanuki", "dirty", "test",
            "debug", "unsigned", "custom", "lineage", "crdroid",
            "graphene", "calyx"
        )
        for (path in paths) {
            val v = readFile(path).lowercase()
            if (v.isNotEmpty()) {
                for (s in suspicious) {
                    if (v.contains(s)) {
                        result.isCompromised = true
                        result.reasons.add("KERNEL_OSRELEASE:$s ($path)")
                        result.details["kernel_os_match"] = s
                        return
                    }
                }
            }
        }
    }

    private fun checkKernelProps(result: KernelResult) {
        val props = listOf(
            "ro.kernel.kernelsu",
            "ro.kernel.apatch",
            "ro.kernel.sukisu",
            "ro.kernel.rksu"
        )
        for (prop in props) {
            val v = getSystemProp(prop)
            if (v.isNotEmpty()) {
                result.isCompromised = true
                result.reasons.add("KERNEL_PROP_GETPROP:$prop=$v")
                result.details["kernel_prop_$prop"] = v
            }
        }
    }

    private fun checkSelinux(result: KernelResult) {
        val selinuxFile = File("/sys/fs/selinux/enforce")
        if (selinuxFile.exists()) {
            val v = readFile("/sys/fs/selinux/enforce").trim()
            if (v == "0") {
                result.isCompromised = true
                result.reasons.add("SELINUX_PERMISSIVE_OR_DISABLED")
                result.details["selinux"] = v
            }
        }
    }

    private fun checkBootloader(result: KernelResult) {
        val flashLocked = getSystemProp("ro.boot.flash.locked")
        if (flashLocked == "0") {
            result.isCompromised = true
            result.reasons.add("BOOTLOADER_UNLOCKED")
            result.details["bootloader"] = "unlocked"
        }
        val vbs = getSystemProp("ro.boot.verifiedbootstate")
        if (vbs.isNotEmpty() && vbs != "green") {
            result.isCompromised = true
            result.reasons.add("VERIFIED_BOOT:$vbs")
            result.details["verified_boot_state"] = vbs
        }
        val vbmeta = getSystemProp("ro.boot.vbmeta.device_state")
        if (vbmeta.isNotEmpty() && vbmeta != "locked") {
            result.isCompromised = true
            result.reasons.add("VBETA_DEVICE_STATE:$vbmeta")
            result.details["vbmeta_state"] = vbmeta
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
            val process = java.lang.Runtime.getRuntime().exec(arrayOf("getprop", name))
            val output = BufferedReader(java.io.InputStreamReader(process.inputStream)).readText()
            process.waitFor()
            output.trim()
        } catch (_: Exception) {
            ""
        }
    }
}
