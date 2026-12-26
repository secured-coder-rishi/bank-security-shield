package com.appsecurity.shield

import android.content.Context
import java.security.SecureRandom
import java.util.*
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object AISecurityClient {

    private const val GCM_IV_LENGTH = 12
    private const val GCM_TAG_BITS = 128

    private val ENCRYPTED_ENDPOINT_FRAGMENTS = intArrayOf(
        0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f,
        0x61, 0x69, 0x2e, 0x79, 0x6f, 0x75, 0x72, 0x2d,
        0x62, 0x61, 0x6e, 0x6b, 0x2e, 0x63, 0x6f, 0x6d,
        0x2f, 0x76, 0x31, 0x2f, 0x61, 0x69, 0x2f, 0x76,
        0x65, 0x72, 0x69, 0x66, 0x79
    )

    private val ENDPOINT_XOR_KEY = intArrayOf(0x5a, 0x3f, 0x9c, 0x21, 0x7e, 0xb4, 0x1d, 0x68)

    private val secureRandom = SecureRandom()

    fun getAiEndpoint(): String {
        val chars = CharArray(ENCRYPTED_ENDPOINT_FRAGMENTS.size)
        for (i in ENCRYPTED_ENDPOINT_FRAGMENTS.indices) {

            val keyByte = ENDPOINT_XOR_KEY[i % ENDPOINT_XOR_KEY.size]

            val rotated = ((keyByte shl (i % 4)) or (keyByte ushr (8 - (i % 4)))) and 0xFF
            chars[i] = (ENCRYPTED_ENDPOINT_FRAGMENTS[i] xor rotated).toChar()
        }
        return String(chars)
    }

    fun deriveSessionKey(context: Context): ByteArray {
        val sources = mutableListOf<String>()

        try {
            sources.add(Build.FINGERPRINT)
        } catch (_: Exception) {}
        try {
            sources.add(Build.SERIAL)
        } catch (_: Exception) {}
        try {
            val sid = android.provider.Settings.Secure.getString(
                context.contentResolver,
                android.provider.Settings.Secure.ANDROID_ID
            )
            sources.add(sid ?: "")
        } catch (_: Exception) {}
        try {
            sources.add(Build.BOARD)
            sources.add(Build.HARDWARE)
        } catch (_: Exception) {}

        val raw = sources.joinToString("|")
        return try {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            md.digest(raw.toByteArray())
        } catch (_: Exception) {
            raw.toByteArray()
        }
    }

    fun encryptPayload(payload: String, sessionKey: ByteArray): String {
        return try {
            val key = javax.crypto.spec.SecretKeySpec(sessionKey, "AES")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val iv = ByteArray(GCM_IV_LENGTH)
            secureRandom.nextBytes(iv)
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            val ciphertext = cipher.doFinal(payload.toByteArray())

            val combined = ByteArray(GCM_IV_LENGTH + ciphertext.size)
            System.arraycopy(iv, 0, combined, 0, GCM_IV_LENGTH)
            System.arraycopy(ciphertext, 0, combined, GCM_IV_LENGTH, ciphertext.size)

            android.util.Base64.encodeToString(combined, android.util.Base64.NO_WRAP)
        } catch (_: Exception) {
            ""
        }
    }

    fun decryptResponse(encryptedBase64: String, sessionKey: ByteArray): String? {
        return try {
            val combined = android.util.Base64.decode(encryptedBase64, android.util.Base64.DEFAULT)
            if (combined.size <= GCM_IV_LENGTH) return null

            val iv = ByteArray(GCM_IV_LENGTH)
            val ciphertext = ByteArray(combined.size - GCM_IV_LENGTH)
            System.arraycopy(combined, 0, iv, 0, GCM_IV_LENGTH)
            System.arraycopy(combined, GCM_IV_LENGTH, ciphertext, 0, ciphertext.size)

            val key = javax.crypto.spec.SecretKeySpec(sessionKey, "AES")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            val plaintext = cipher.doFinal(ciphertext)
            String(plaintext)
        } catch (_: Exception) {
            null
        }
    }

    fun buildEncryptedRequest(
        context: Context,
        deviceFingerprint: String,
        riskScore: Int,
        reasons: List<String>,
        paymentAmount: Double,
        isRooted: Boolean,
        isCustomKernel: Boolean,
        isRootManagerDetected: Boolean,
        isHooked: Boolean
    ): String? {
        val sessionKey = deriveSessionKey(context)
        val timestamp = System.currentTimeMillis()
        val nonce = UUID.randomUUID().toString()

        val request = """{
            "nonce":"$nonce",
            "timestamp":$timestamp,
            "deviceFingerprint":"$deviceFingerprint",
            "riskScore":$riskScore,
            "reasons":[${reasons.joinToString { "\"$it\"" }}],
            "paymentAmount":$paymentAmount,
            "isRooted":$isRooted,
            "isCustomKernel":$isCustomKernel,
            "isRootManagerDetected":$isRootManagerDetected,
            "isHooked":$isHooked,
            "apiVersion":"v1"
        }""".trimIndent()

        return encryptPayload(request, sessionKey)
    }

    fun parseAiVerdict(encryptedResponse: String, context: Context): Map<String, Any>? {
        val sessionKey = deriveSessionKey(context)
        val decrypted = decryptResponse(encryptedResponse, sessionKey) ?: return null
        return try {
            val obj = org.json.JSONObject(decrypted)
            mapOf(
                "action" to obj.optString("action", "ALLOW"),
                "riskAdjustment" to obj.optInt("riskAdjustment", 0),
                "message" to obj.optString("message", ""),
                "blockImei" to obj.optBoolean("blockImei", false),
                "unblockImei" to obj.optBoolean("unblockImei", false)
            )
        } catch (_: Exception) {
            null
        }
    }

    fun obfuscateString(input: String, key: Int): String {
        val result = CharArray(input.length)
        for (i in input.indices) {
            result[i] = (input[i].code xor (key + i)).toChar()
        }
        return String(result)
    }

    fun deobfuscateString(input: String, key: Int): String = obfuscateString(input, key)
}
