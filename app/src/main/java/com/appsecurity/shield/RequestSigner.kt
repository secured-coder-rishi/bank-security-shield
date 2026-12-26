package com.appsecurity.shield

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object RequestSigner {

    private const val HMAC_ALGORITHM = "HmacSHA256"

    fun signPayload(payload: String, deviceFingerprint: String): String {
        return try {
            val key = deriveHmacKey(deviceFingerprint)
            val mac = Mac.getInstance(HMAC_ALGORITHM)
            mac.init(SecretKeySpec(key, HMAC_ALGORITHM))
            val hmacBytes = mac.doFinal(payload.toByteArray())
            android.util.Base64.encodeToString(hmacBytes, android.util.Base64.NO_WRAP)
        } catch (_: Exception) {
            ""
        }
    }

    fun verifySignature(payload: String, signature: String, deviceFingerprint: String): Boolean {
        val expected = signPayload(payload, deviceFingerprint)
        return expected.equals(signature)
    }

    private fun deriveHmacKey(deviceFingerprint: String): ByteArray {
        return try {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            val salt = "app_security_hmac_salt_v1"
            md.update((salt + deviceFingerprint).toByteArray())
            md.digest()
        } catch (_: Exception) {
            deviceFingerprint.toByteArray()
        }
    }
}
