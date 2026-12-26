package com.appsecurity.shield

import android.content.Context
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

/**
 * APK Integrity Checker - Runtime Repack Detection
 *
 * Per help.txt Section 1.5. Computes SHA-256 of the APK sourceDir at launch
 * and compares it against a known-good hash embedded in the app (obfuscated).
 * If it differs, the APK has been repacked — block immediately.
 */
object ApkIntegrityChecker {

    /**
     * Computes SHA-256 of the installed APK file at runtime.
     * Returns null on failure.
     */
    fun computeApkSha256(context: Context): String? {
        return try {
            val sourceDir = context.packageManager.getApplicationInfo(
                context.packageName, 0
            ).sourceDir
            val apkFile = File(sourceDir)
            if (!apkFile.exists()) return null

            val md = MessageDigest.getInstance("SHA-256")
            val fis = FileInputStream(apkFile)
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

    /**
     * Verifies that the current APK hash matches the expected known-good hash.
     * The expected hash should be obfuscated in your code (not plaintext).
     * Returns true if the APK is intact, false if repacked or tampered.
     */
    fun verifyApkIntegrity(context: Context, expectedSha256: String): Boolean {
        val actual = computeApkSha256(context)
        if (actual == null) return false
        return actual.equals(expectedSha256, ignoreCase = true)
    }

    /**
     * Returns the APK source directory path.
     */
    fun getApkSourceDir(context: Context): String? {
        return try {
            context.packageManager.getApplicationInfo(
                context.packageName, 0
            ).sourceDir
        } catch (_: Exception) {
            null
        }
    }
}
