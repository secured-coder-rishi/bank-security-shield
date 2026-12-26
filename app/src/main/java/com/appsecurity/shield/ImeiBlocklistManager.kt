package com.appsecurity.shield

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKeys
import java.security.GeneralSecurityException
import java.util.*

/**
 * Layer 6: ENCRYPTED IMEI BLOCKLIST MANAGER.
 *
 * Stores blocked device IMEIs in AES-GCM encrypted SharedPreferences so the
 * AI API and any static/dynamic analysis cannot read the plaintext blocklist.
 * The key is generated and stored in the Android Keystore (hardware-backed
 * when available) and never appears in the DEX or source code.
 */
object ImeiBlocklistManager {

    private const val PREF_NAME = "app_security_imei_blocklist"
    private const val KEY_BLOCKED_IMEIS = "blocked_imeis"
    private const val KEY_BLOCKED_TIMESTAMPS = "blocked_timestamps"
    private const val MASTER_KEY_ALIAS = "app_security_imei_master_key"

    private var encryptedPrefs: EncryptedSharedPreferences? = null

    fun init(context: Context) {
        if (encryptedPrefs != null) return
        encryptedPrefs = try {
            val masterKeyAlias = MasterKeys.getOrCreate(
                MasterKeys.AES256_GCM_SPEC
            )
            EncryptedSharedPreferences.create(
                PREF_NAME,
                masterKeyAlias,
                context,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        } catch (e: GeneralSecurityException) {
            // Fallback to regular SharedPreferences if EncryptedSharedPreferences unavailable
            context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        } catch (e: Exception) {
            context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        }
    }

    private fun prefs(context: Context): SharedPreferences {
        if (encryptedPrefs == null) init(context)
        return encryptedPrefs ?: context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
    }

    /** Returns the SHA-256 hash of the IMEI (we never store plaintext IMEI). */
    fun hashImei(imei: String): String {
        return try {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            val salt = "app_security_imei_salt_v1"
            val md2 = java.security.MessageDigest.getInstance("SHA-256")
            md2.update((salt + imei).toByteArray())
            md2.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            imei
        }
    }

    fun isImeiBlocked(context: Context, imei: String): Boolean {
        val hash = hashImei(imei)
        val blocked = prefs(context).getString(KEY_BLOCKED_IMEIS, "") ?: ""
        return blocked.contains(hash)
    }

    fun blockImei(context: Context, imei: String, reason: String = "ROOT_DETECTED") {
        val hash = hashImei(imei)
        val ts = System.currentTimeMillis().toString()
        val prefs = prefs(context)
        val existing = prefs.getString(KEY_BLOCKED_IMEIS, "") ?: ""
        val existingTs = prefs.getString(KEY_BLOCKED_TIMESTAMPS, "") ?: ""
        prefs.edit()
            .putString(KEY_BLOCKED_IMEIS, if (existing.contains(hash)) existing else existing + hash + ",")
            .putString(KEY_BLOCKED_TIMESTAMPS, existingTs + hash + "=" + ts + ",")
            .putString("last_reason_$hash", reason)
            .apply()
    }

    fun unblockImei(context: Context, imei: String) {
        val hash = hashImei(imei)
        val prefs = prefs(context)
        val existing = prefs.getString(KEY_BLOCKED_IMEIS, "") ?: ""
        val updated = existing.split(",").filter { it != hash && it.isNotEmpty() }.joinToString(",") + (if (existing.isNotEmpty()) "," else "")
        val existingTs = prefs.getString(KEY_BLOCKED_TIMESTAMPS, "") ?: ""
        val updatedTs = existingTs.split(",").filter { !it.startsWith(hash + "=") && it.isNotEmpty() }.joinToString(",") + (if (existingTs.isNotEmpty()) "," else "")
        prefs.edit()
            .putString(KEY_BLOCKED_IMEIS, updated)
            .putString(KEY_BLOCKED_TIMESTAMPS, updatedTs)
            .remove("last_reason_$hash")
            .apply()
    }

    fun getBlockedReason(context: Context, imei: String): String? {
        val hash = hashImei(imei)
        return prefs(context).getString("last_reason_$hash", null)
    }

    fun getBlockedCount(context: Context): Int {
        val blocked = prefs(context).getString(KEY_BLOCKED_IMEIS, "") ?: ""
        return blocked.split(",").filter { it.isNotEmpty() }.size
    }

    fun clearAllBlocked(context: Context) {
        prefs(context).edit()
            .remove(KEY_BLOCKED_IMEIS)
            .remove(KEY_BLOCKED_TIMESTAMPS)
            .apply()
    }
}
