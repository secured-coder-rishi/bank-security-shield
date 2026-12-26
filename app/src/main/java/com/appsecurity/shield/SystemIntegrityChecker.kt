package com.appsecurity.shield

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.provider.Settings
import android.telephony.TelephonyManager
import java.io.File
import java.io.BufferedReader
import java.io.InputStreamReader

/**
 * Layer 3: SYSTEM INTEGRITY CHECKS.
 *
 * Detects debuggable builds, ADB enabled, emulators, suspicious system
 * properties (setprop / resetprop abuse), unlocked bootloader hints, and
 * telephony/SIM hooking attempts.
 */
data class SystemIntegrityResult(
    val isDebuggable: Boolean = false,
    val isAdbEnabled: Boolean = false,
    val isEmulator: Boolean = false,
    val suspiciousProps: MutableList<String> = mutableListOf(),
    val reasons: MutableList<String> = mutableListOf(),
    val details: MutableMap<String, String> = mutableMapOf()
)

object SystemIntegrityChecker {

    fun check(context: Context): SystemIntegrityResult {
        val result = SystemIntegrityResult()

        checkDebuggable(context, result)
        checkAdbEnabled(context, result)
        checkEmulator(result)
        checkSystemProperties(result)
        checkBootloaderHints(result)
        checkTelephonyHooks(context, result)
        checkSetpropAbuse(result)

        return result
    }

    private fun checkDebuggable(context: Context, result: SystemIntegrityResult) {
        try {
            val flags = context.packageManager
                .getApplicationInfo(context.packageName, PackageManager.GET_META_DATA)
                .flags
            val debuggable = flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0
            result.isDebuggable = debuggable || Build.DEBUGGABLE
            if (result.isDebuggable) {
                result.reasons.add("APP_OR_BUILD_DEBUGGABLE")
                result.details["debuggable"] = "true"
            }
        } catch (_: Exception) {
            result.isDebuggable = Build.DEBUGGABLE
        }
    }

    private fun checkAdbEnabled(context: Context, result: SystemIntegrityResult) {
        try {
            val adbOn = Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.ADB_ENABLED,
                0
            ) == 1
            result.isAdbEnabled = adbOn
            if (adbOn) {
                result.reasons.add("ADB_ENABLED")
                result.details["adb"] = "enabled"
            }
        } catch (_: Exception) {
            // Settings may be restricted on some device admin profiles.
        }
    }

    private fun checkEmulator(result: SystemIntegrityResult) {
        val hardware = Build.HARDWARE.lowercase()
        val brand = Build.BRAND.lowercase()
        val model = Build.MODEL.lowercase()
        val product = Build.PRODUCT.lowercase()
        val fingerprint = Build.FINGERPRINT.lowercase()
        val radio = Build.getRadioVersion().lowercase()
        val device = Build.DEVICE.lowercase()

        val emulatorIndicators = listOf(
            "goldfish", "ranchu", "vbox86", "vbox86f", "sdk", "google_sdk",
            "emulator", "android sdk built for x86", "vbox", "qemu",
            "generic", "x86", "amd64"
        )

        val textToScan = listOf(hardware, brand, model, product, fingerprint, radio, device)
        for (text in textToScan) {
            val lower = text
            for (ind in emulatorIndicators) {
                if (lower.contains(ind)) {
                    result.isEmulator = true
                    result.reasons.add("EMULATOR_DETECTED:$ind ($text)")
                    result.details["emulator_hint"] = text
                    return
                }
            }
        }

        // ro.kernel.qemu = 1 is a definitive emulator flag.
        try {
            val qemu = getSystemProp("ro.kernel.qemu")
            if (qemu == "1") {
                result.isEmulator = true
                result.reasons.add("RO_KERNEL_QEMU_1")
                result.details["ro_kernel_qemu"] = "1"
            }
        } catch (_: Exception) {
            // ignore
        }
    }

    private fun checkSystemProperties(result: SystemIntegrityResult) {
        for ((key, expectedBadValue) in SecurityConfig.SUSPICIOUS_SYSTEM_PROPERTIES) {
            try {
                val actual = getSystemProp(key)
                if (actual.isNotEmpty()) {
                    // Flag if it matches a known-bad value OR if it's a debug/security property set at all.
                    if (actual == expectedBadValue ||
                        key.contains("debug", ignoreCase = true) ||
                        key.contains("secure", ignoreCase = true) ||
                        key.contains("tags", ignoreCase = true)) {
                        result.suspiciousProps.add("$key=$actual")
                        result.reasons.add("SUSPICIOUS_SYSTEM_PROP:$key=$actual")
                        result.details["prop_$key"] = actual
                    }
                }
            } catch (_: Exception) {
                // Property may not exist.
            }
        }
    }

    private fun checkBootloaderHints(result: SystemIntegrityResult) {
        // unlocked bootloader often leaves traces in properties or build tags.
        try {
            val bootloader = getSystemProp("ro.bootloader")
            val secure = getSystemProp("ro.secure")
            if (secure == "0") {
                result.reasons.add("BOOTLOADER_UNSECURE_RO_SECURE_0")
                result.details["ro_secure"] = "0"
            }
            if (bootloader.contains("unlock", ignoreCase = true)) {
                result.reasons.add("BOOTLOADER_UNLOCKED:$bootloader")
                result.details["bootloader"] = bootloader
            }
        } catch (_: Exception) {
            // ignore
        }
    }

    private fun checkTelephonyHooks(context: Context, result: SystemIntegrityResult) {
        // Detect if TelephonyManager or SIM state has been hooked/spoofed.
        try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            val simState = tm.simState
            val deviceId = tm.deviceId  // IMEI (requires READ_PHONE_STATE; may return null)
            val simSerial = tm.simSerialNumber // may require permission

            // If SIM state is unknown/absent on a device that should have one, could be a SIM setter hook.
            if (simState == TelephonyManager.SIM_STATE_UNKNOWN ||
                simState == TelephonyManager.SIM_STATE_ABSENT) {
                result.reasons.add("SIM_STATE_ANOMALY")
                result.details["sim_state"] = simState.toString()
            }

            // Null deviceId on a physical phone may indicate a hook stripping identifiers.
            if (deviceId.isNullOrEmpty()) {
                result.reasons.add("TELEPHONY_IDENTIFIER_MISSING")
                result.details["device_id"] = "null"
            }
        } catch (_: Exception) {
            // Telephony not available or permission denied.
        }
    }

    private fun checkSetpropAbuse(result: SystemIntegrityResult) {
        // Attackers use setprop / resetprop to hide root from detection routines.
        // We check for the presence of resetprop binaries and common hide props.
        val resetpropPaths = listOf(
            "/data/adb/aplist",
            "/data/adb/deny.list",
            "/sbin/resetprop",
            "/system/bin/resetprop",
            "/system/xbin/resetprop"
        )
        for (p in resetpropPaths) {
            if (File(p).exists()) {
                result.reasons.add("RESETPROP_FOUND:$p")
                result.details["resetprop_path"] = p
            }
        }

        // Check for props commonly overridden by root-hiders.
        val hiddenProps = listOf(
            "ro.build.tags", "ro.debuggable", "ro.secure",
            "init.svc.adbd", "service.adb.root", "ro.rooted",
            "persist.sys.root_access"
        )
        for (prop in hiddenProps) {
            try {
                val v = getSystemProp(prop)
                if (v.isNotEmpty()) {
                    result.reasons.add("HIDDEN_PROP_OVERRIDE:$prop=$v")
                    result.details["hidden_prop_$prop"] = v
                }
            } catch (_: Exception) {
                // ignore
            }
        }
    }

    /** Read a system property via getprop (falls back to empty string on failure). */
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
