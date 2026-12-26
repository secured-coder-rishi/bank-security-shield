package com.appsecurity.shield

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.net.Uri
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Layer 4: PACKAGE INTEGRITY CHECKS.
 *
 * Verifies the app's signing certificate matches YOUR_APP's release cert,
 * checks install source (Play Store vs sideloaded/unknown), and detects
 * modified APK/dex or re-packaged apps.
 */
data class IntegrityCheckResult(
    val signatureValid: Boolean = false,
    val installSourceSafe: Boolean = false,
    val apkModified: Boolean = false,
    val reasons: MutableList<String> = mutableListOf(),
    val details: MutableMap<String, String> = mutableMapOf()
)

object PackageIntegrityChecker {

    fun check(context: Context): IntegrityCheckResult {
        val result = IntegrityCheckResult()

        checkSignature(context, result)
        checkInstallSource(context, result)
        checkApkIntegrity(context, result)
        checkForUnknownSourcesEnabled(context, result)

        return result
    }

    private fun checkSignature(context: Context, result: IntegrityCheckResult) {
        try {
            val packageInfo: PackageInfo = context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_SIGNING_CERTIFICATES
            )
            val signatures = packageInfo.signingCertificateChain
            if (signatures.isEmpty()) {
                // Fallback for older APIs.
                val sigs = packageInfo.signatures
                if (sigs.isNotEmpty()) {
                    validateSignature(sigs[0].toByteArray(), result)
                } else {
                    result.reasons.add("NO_SIGNATURE_FOUND")
                    result.details["signature"] = "missing"
                }
            } else {
                for (cert in signatures) {
                    validateSignature(cert.toByteArray(), result)
                }
            }
        } catch (e: Exception) {
            result.reasons.add("SIGNATURE_CHECK_ERROR:${e.message}")
            result.details["signature_error"] = e.message ?: "unknown"
        }
    }

    private fun validateSignature(certBytes: ByteArray, result: IntegrityCheckResult) {
        try {
            val cf = CertificateFactory.getInstance("X.509")
            val cert = cf.generateCertificate(java.io.ByteArrayInputStream(certBytes)) as X509Certificate
            val md = MessageDigest.getInstance("SHA-256")
            val hash = md.digest(cert.encoded)
            val sha256 = hash.joinToString("") { "%02x".format(it) }

            result.details["cert_sha256"] = sha256
            result.details["cert_subject"] = cert.subjectDN?.name ?: "unknown"

            if (sha256 == SecurityConfig.EXPECTED_SIGNATURE_SHA256.lowercase()) {
                result.signatureValid = true
            } else {
                result.signatureValid = false
                result.reasons.add("SIGNATURE_MISMATCH")
                result.details["expected_sha256"] = SecurityConfig.EXPECTED_SIGNATURE_SHA256
                result.details["actual_sha256"] = sha256
            }
        } catch (e: Exception) {
            result.reasons.add("CERT_PARSE_ERROR:${e.message}")
        }
    }

    private fun checkInstallSource(context: Context, result: IntegrityCheckResult) {
        val installer = context.packageManager.getInstallerPackageName(context.packageName)
        val safeInstallers = listOf(
            "com.android.vending",        // Google Play Store
            "com.google.android.wearable" // Play Store on Wear
        )
        if (installer == null || installer.isEmpty()) {
            // No installer = sideloaded / unknown source -> suspicious for banking app.
            result.installSourceSafe = false
            result.reasons.add("INSTALL_SOURCE_UNKNOWN_OR_SIDELOADED")
            result.details["installer"] = "null"
        } else if (safeInstallers.any { installer.contains(it, ignoreCase = true) }) {
            result.installSourceSafe = true
            result.details["installer"] = installer
        } else {
            result.installSourceSafe = false
            result.reasons.add("INSTALL_SOURCE_UNTRUSTED:$installer")
            result.details["installer"] = installer
        }
    }

    private fun checkApkIntegrity(context: Context, result: IntegrityCheckResult) {
        // Check the APK source path exists and isn't from a weird location.
        val sourceDir = context.packageManager.getApplicationInfo(
            context.packageName, 0
        ).sourceDir
        val apkFile = File(sourceDir)
        if (!apkFile.exists()) {
            result.apkModified = true
            result.reasons.add("APK_SOURCE_MISSING:$sourceDir")
            result.details["apk_source"] = sourceDir
            return
        }

        // Heuristic: if app is installed to /data/app but package name differs from
        // the containing folder name, it may be a cloned / repackaged app.
        val appDir = apkFile.parentFile?.name ?: ""
        val pkgName = context.packageName
        if (!appDir.contains(pkgName) && !appDir.contains("your_app", ignoreCase = true)) {
            result.reasons.add("APK_DIRECTORY_NAME_MISMATCH:$appDir")
            result.details["apk_dir"] = appDir
        }

        // Check for secondary dex files outside normal location (possible injected code).
        val codeCache = context.codeCacheDir
        if (codeCache.exists()) {
            val files = codeCache.listFiles() ?: emptyArray()
            for (f in files) {
                if (f.name.contains("secondary", ignoreCase = true) ||
                    f.name.contains("multi", ignoreCase = true)) {
                    // Not inherently bad, but note it for review.
                    result.details["secondary_dex"] = f.name
                }
            }
        }
    }

    private fun checkForUnknownSourcesEnabled(context: Context, result: IntegrityCheckResult) {
        // If "Install unknown apps" is enabled for this package, user may sideload mods.
        try {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                val canInstall = context.packageManager.canRequestPackageInstalls()
                if (canInstall) {
                    result.reasons.add("UNKNOWN_SOURCES_ALLOWED")
                    result.details["unknown_sources"] = "allowed"
                }
            }
        } catch (_: Exception) {
            // ignore
        }
    }

    /** Returns the SHA-256 of the APK file (useful for server-side blocklisting). */
    fun apkSha256(context: Context): String? {
        return try {
            val sourceDir = context.packageManager.getApplicationInfo(
                context.packageName, 0
            ).sourceDir
            val md = MessageDigest.getInstance("SHA-256")
            val fis = java.io.FileInputStream(File(sourceDir))
            val buffer = ByteArray(8192)
            var read: Int
            while (fis.read(buffer).also { read = it } != -1) {
                md.update(buffer, 0, read)
            }
            fis.close()
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }
}
