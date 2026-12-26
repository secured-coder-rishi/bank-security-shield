package com.appsecurity.shield

import android.content.Context
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

object ApkIntegrityChecker {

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

    fun verifyApkIntegrity(context: Context, expectedSha256: String): Boolean {
        val actual = computeApkSha256(context)
        if (actual == null) return false
        return actual.equals(expectedSha256, ignoreCase = true)
    }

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
