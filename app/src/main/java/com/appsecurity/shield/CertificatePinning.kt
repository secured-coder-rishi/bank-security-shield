package com.appsecurity.shield

import android.content.Context
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.io.InputStream

/**
 * Certificate Pinning - Prevents API interception on rooted devices
 *
 * Per help.txt Section 1.2. A rooted attacker can deobfuscate endpoints and
 * intercept TLS traffic. Certificate pinning rejects any connection that does
 * not present the expected pinned certificate/public key.
 *
 * This class provides the pin verification logic. The actual OkHttp
 * CertificatePinner or Network Security Config should be wired in your
 * networking layer using these pin values.
 */
object CertificatePinning {

    /**
     * Verifies that a server certificate's SHA-256 matches the expected pin.
     * Returns true if the certificate matches the expected pin.
     */
    fun verifyPin(certDerBytes: ByteArray, expectedPinSha256: String): Boolean {
        return try {
            val cf = CertificateFactory.getInstance("X.509")
            val is = java.io.ByteArrayInputStream(certDerBytes)
            val cert = cf.generateCertificate(is) as X509Certificate
            val md = MessageDigest.getInstance("SHA-256")
            val hash = md.digest(cert.encoded).joinToString("") { "%02x".format(it) }
            hash.equals(expectedPinSha256, ignoreCase = true)
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Extracts the SHA-256 fingerprint of a certificate from DER bytes.
     */
    fun getCertSha256(certDerBytes: ByteArray): String? {
        return try {
            val cf = CertificateFactory.getInstance("X.509")
            val is = java.io.ByteArrayInputStream(certDerBytes)
            val cert = cf.generateCertificate(is) as X509Certificate
            val md = MessageDigest.getInstance("SHA-256")
            md.digest(cert.encoded).joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * OkHttp CertificatePinner configuration string.
     * Format: "host=sha256/base64hash"
     * Use this in your OkHttpClient builder:
     *   clientBuilder.certificatePinner(new CertificatePinner.Builder()
     *       .add("soc.your-app.example.com", "sha256/BASE64HASH")
     *       .add("ai.your-bank.com", "sha256/BASE64HASH")
     *       .build())
     */
    fun getOkHttpPinnerConfig(socHost: String, socPin: String, aiHost: String, aiPin: String): String {
        return "socHost=$socHost,socPin=$socPin,aiHost=$aiHost,aiPin=$aiPin"
    }
}
