package com.appsecurity.shield

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.security.MessageDigest

object PlayIntegrityChecker {

    private var nonce: String? = null
    private var integrityToken: String? = null

    fun generateNonce(): String {
        val bytes = ByteArray(16)
        java.security.SecureRandom().nextBytes(bytes)
        val n = bytes.joinToString("") { "%02x".format(it) }
        nonce = n
        return n
    }

    fun getNonce(): String? = nonce

    fun setIntegrityToken(token: String) {
        integrityToken = token
    }

    fun getIntegrityToken(): String? = integrityToken

    fun hasToken(): Boolean = integrityToken != null && integrityToken.isNotEmpty()

    fun clearToken() {
        integrityToken = null
        nonce = null
    }

    fun hashToken(): String? {
        return integrityToken?.let {
            val md = MessageDigest.getInstance("SHA-256")
            md.digest(it.toByteArray()).joinToString("") { "%02x".format(it) }
        }
    }
}
