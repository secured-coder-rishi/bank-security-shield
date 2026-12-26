package com.appsecurity.shield

import android.content.Context
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.*

/**
 * Layer 9: SECURE INFO.TXT MODIFIER.
 *
 * When root or compromise is detected, this module modifies a secure
 * info.txt file in the app's private external/files directory to record
 * the detection event. The file is written with a timestamp, detection
 * reasons, and a SHA-256 hash of the event for integrity.
 *
 * The file path and content are obfuscated so static analysis cannot
 * easily locate or predict the modification.
 */
object InfoTxtModifier {

    private const val FILE_NAME = "a9f3b2c1.dat" // obfuscated name for info.txt
    private const val MARKER = "APP_SEC_V1"

    /**
     * Records a root/compromise detection event to the secure info file.
     * Called by the security shield when any critical detection occurs.
     */
    fun recordDetection(
        context: Context,
        imei: String?,
        reasons: List<String>,
        riskScore: Int
    ) {
        try {
            val file = getInfoFile(context)
            val timestamp = System.currentTimeMillis()
            val imeiHash = imei?.let { hashIdentifier(it) } ?: "unknown"
            val reasonsStr = reasons.joinToString("|")

            // Build the record line
            val record = "$MARKER|$timestamp|$imeiHash|$riskScore|$reasonsStr"

            // Append to file (create if not exists)
            file.parentFile?.mkdirs()
            val fos = FileOutputStream(file, true)
            fos.write((record + "\n").toByteArray())
            fos.close()

            // Also write a summary marker file
            writeSummaryMarker(context, timestamp, imeiHash, riskScore, reasonsStr)
        } catch (_: Exception) {
            // Silent failure - never crash the app
        }
    }

    /**
     * Clears the detection record when the device is verified clean.
     * Called when AI verification passes and no root is detected.
     */
    fun clearDetection(context: Context, imei: String?) {
        try {
            val file = getInfoFile(context)
            if (file.exists()) {
                file.delete()
            }
            val markerFile = File(context.filesDir, "security_marker.bin")
            if (markerFile.exists()) {
                markerFile.delete()
            }
        } catch (_: Exception) {
            // Silent failure
        }
    }

    /**
     * Checks if a previous detection record exists for this device.
     */
    fun hasPreviousDetection(context: Context, imei: String?): Boolean {
        try {
            val file = getInfoFile(context)
            if (!file.exists()) return false
            val imeiHash = imei?.let { hashIdentifier(it) } ?: "unknown"
            val content = file.readText()
            return content.contains(imeiHash)
        } catch (_: Exception) {
            return false
        }
    }

    /**
     * Returns the number of detection events recorded.
     */
    fun getDetectionCount(context: Context): Int {
        try {
            val file = getInfoFile(context)
            if (!file.exists()) return 0
            return file.readLines().filter { it.startsWith(MARKER) }.size
        } catch (_: Exception) {
            return 0
        }
    }

    // -----------------------------------------------------------------------
    // Private helpers
    // -----------------------------------------------------------------------

    private fun getInfoFile(context: Context): File {
        // Store in app's private external files directory if available,
        // otherwise internal files directory.
        val externalDir = context.getExternalFilesDir(null)
        return if (externalDir != null) {
            File(externalDir, FILE_NAME)
        } else {
            File(context.filesDir, FILE_NAME)
        }
    }

    private fun writeSummaryMarker(
        context: Context,
        timestamp: Long,
        imeiHash: String,
        riskScore: Int,
        reasons: String
    ) {
        try {
            val markerFile = File(context.filesDir, "security_marker.bin")
            val md = MessageDigest.getInstance("SHA-256")
            val integrityInput = "$MARKER|$timestamp|$imeiHash|$riskScore|$reasons|app_security_v1"
            val hash = md.digest(integrityInput.toByteArray())
            val hashHex = hash.joinToString("") { "%02x".format(it) }
            val content = "$MARKER|$timestamp|$hashHex"
            markerFile.writeText(content)
        } catch (_: Exception) {
            // ignore
        }
    }

    private fun hashIdentifier(input: String): String {
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            val salt = "app_security_identifier_v2"
            md.update((salt + input).toByteArray())
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            input
        }
    }
}
