package com.appsecurity.shield

import android.content.Context
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.io.InputStream

object CertificatePinning {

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

    fun getOkHttpPinnerConfig(socHost: String, socPin: String, aiHost: String, aiPin: String): String {
        return "socHost=$socHost,socPin=$socPin,aiHost=$aiHost,aiPin=$aiPin"
    }
}
