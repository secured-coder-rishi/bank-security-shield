package com.appsecurity.shield

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Request Signer - HMAC Signing for API Requests
 *
 * Per help.txt Section 3.5. Sign each JSON payload with an HMAC key derived
 * from the device fingerprint, so replay attacks are detectable on the server.
 */
object RequestSigner {

    private const val HMAC_ALGORITHM = "HmacSHA256"

    /**
     * Signs a payload string using an HMAC key derived from the device fingerprint.
     * Returns Base64-encoded HMAC signature.
     */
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

    /**
     * Verifies an HMAC signature against a payload and device fingerprint.
     * Returns true if the signature is valid.
     */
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
