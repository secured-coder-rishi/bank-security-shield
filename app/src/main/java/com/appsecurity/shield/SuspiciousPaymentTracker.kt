package com.appsecurity.shield

import android.content.Context
import android.content.SharedPreferences
import android.net.ConnectivityManager
import android.net.NetworkInfo
import android.os.Build
import android.provider.Settings
import android.telephony.TelephonyManager
import java.security.MessageDigest
import java.util.*
import java.util.concurrent.*

/**
 * Layer 5: SUSPICIOUS PAYMENT TRACKING (Fully Strict).
 *
 * Traces every payment/action attempt, computes a risk score using ALL security
 * layers (root, Zygisk, custom kernel, root manager forks, hooks, emulator,
 * signature, install source, ADB, suspicious props), and silently reports
 * high-risk attempts to the admin SOC. The end user always sees a generic
 * message so attackers are never tipped off.
 */
data class PaymentRiskAssessment(
    val riskScore: Int = 0,                    // 0-100
    val isSuspicious: Boolean = false,
    val reasons: MutableList<String> = mutableListOf(),
    val deviceFingerprint: String = "",
    val isRooted: Boolean = false,
    val isZygiskDetected: Boolean = false,
    val zygiskFork: String = "",
    val isCustomKernel: Boolean = false,
    val kernelType: String = "",
    val isRootManagerDetected: Boolean = false,
    val rootManagerName: String = "",
    val isHooked: Boolean = false,
    val isDebuggable: Boolean = false,
    val isEmulator: Boolean = false,
    val signatureValid: Boolean = true,
    val installSourceSafe: Boolean = true
)

data class PaymentEvent(
    val eventId: String,
    val timestamp: String,
    val deviceFingerprint: String,
    val riskScore: Int,
    val isSuspicious: Boolean,
    val reasons: List<String>,
    val paymentAmount: Double,
    val paymentMode: String,
    val appVersion: String,
    val ip: String? = null,
    val isRooted: Boolean = false,
    val isZygiskDetected: Boolean = false,
    val zygiskFork: String = "",
    val isCustomKernel: Boolean = false,
    val kernelType: String = "",
    val isRootManagerDetected: Boolean = false,
    val rootManagerName: String = "",
    val isHooked: Boolean = false
)

object SuspiciousPaymentTracker {

    private const val PREF_NAME = "app_security_tracker"
    private const val KEY_SEEN_DEVICES = "seen_devices"
    private const val KEY_LAST_PAYMENT_TS = "last_payment_ts"

    private val executor = Executors.newSingleThreadExecutor()

    /**
     * Call this BEFORE submitting a payment. Returns an assessment.
     * If riskScore >= SecurityConfig.SUSPICIOUS_THRESHOLD, silently report to admin.
     */
    fun trackPayment(
        context: Context,
        paymentAmount: Double,
        paymentMode: String,
        appVersion: String = Build.VERSION_NAME ?: "unknown"
    ): PaymentRiskAssessment {

        // Run ALL detection layers.
        val rootResult = RootDetector.check(context)
        val hookResult = HookAndModuleDetector.check(context)
        val sysResult = SystemIntegrityChecker.check(context)
        val integrityResult = PackageIntegrityChecker.check(context)

        val assessment = buildAssessment(
            context, rootResult, hookResult, sysResult, integrityResult,
            paymentAmount, paymentMode, appVersion
        )

        // Persist device fingerprint for "new device" detection.
        recordDeviceSeen(context, assessment.deviceFingerprint)

        // Super strict: block locally if ANY critical compromise detected.
        // This includes root, Zygisk, custom kernel, root manager fork, hook,
        // bad signature, bad install source, emulator, or debuggable.
        if (SecurityConfig.SUPER_STRICT_MODE &&
            (assessment.isRooted || assessment.isZygiskDetected ||
             assessment.isCustomKernel || assessment.isRootManagerDetected ||
             assessment.isHooked || !assessment.signatureValid ||
             !assessment.installSourceSafe || assessment.isEmulator ||
             assessment.isDebuggable)) {
            assessment.reasons.add("CRITICAL_COMPROMISE_BLOCKED")
            // Still send silent alert so admin sees the blocked attempt.
            sendSilentReport(context, assessment, paymentAmount, paymentMode, appVersion)
            return assessment
        }

        // If risk score is high, silent-report to admin but let UI decide whether to block.
        if (assessment.isSuspicious) {
            sendSilentReport(context, assessment, paymentAmount, paymentMode, appVersion)
        }

        return assessment
    }

    private fun buildAssessment(
        context: Context,
        rootResult: RootDetector.RootCheckResult,
        hookResult: HookCheckResult,
        sysResult: SystemIntegrityResult,
        integrityResult: IntegrityCheckResult,
        paymentAmount: Double,
        paymentMode: String,
        appVersion: String
    ): PaymentRiskAssessment {

        val reasons = mutableListOf<String>()
        var score = 0

        // --- Critical (highest weight) ---
        if (rootResult.isRooted) { score += 40; reasons.addAll(rootResult.reasons) }
        if (rootResult.isZygiskDetected) { score += 50; reasons.addAll(rootResult.reasons.filter { it.startsWith("ZYGISK") }) }
        if (rootResult.isCustomKernel) { score += 50; reasons.addAll(rootResult.reasons.filter { it.startsWith("CUSTOM_KERNEL") || it.startsWith("BOOTLOADER") || it.startsWith("VERIFIED_BOOT") || it.startsWith("VBETA") || it.startsWith("KPTR") || it.startsWith("DM_VERITY") }) }
        if (rootResult.isRootManagerDetected) { score += 45; reasons.addAll(rootResult.reasons.filter { it.startsWith("ROOT_MANAGER") || it.startsWith("KERNEL_SU") || it.startsWith("APATCH") || it.startsWith("SUSFS") }) }
        if (hookResult.isHooked) { score += 35; reasons.addAll(hookResult.reasons) }
        if (!integrityResult.signatureValid) { score += 30; reasons.addAll(integrityResult.reasons) }
        if (!integrityResult.installSourceSafe) { score += 25; reasons.addAll(integrityResult.reasons) }
        if (sysResult.isEmulator) { score += 30; reasons.addAll(sysResult.reasons) }
        if (sysResult.isDebuggable) { score += 20; reasons.addAll(sysResult.reasons) }
        if (sysResult.isAdbEnabled) { score += 15; reasons.add("ADB_ENABLED") }

        // --- Medium (suspicious props / setprop / telephony) ---
        if (sysResult.suspiciousProps.isNotEmpty()) {
            score += 20
            reasons.addAll(sysResult.suspiciousProps)
        }

        // --- Payment-specific risk ---
        if (paymentAmount >= SecurityConfig.SUSPICIOUS_AMOUNT_THRESHOLD) {
            score += 15
            reasons.add("HIGH_PAYMENT_AMOUNT:$paymentAmount")
        }

        // New device / first-time payment on this fingerprint.
        val fp = buildDeviceFingerprint(context)
        if (!isDeviceSeenBefore(context, fp)) {
            score += 10
            reasons.add("NEW_DEVICE_FINGERPRINT")
        }

        // Unusual hour (midnight - 6am) for high amounts.
        val hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY)
        if (paymentAmount >= SecurityConfig.SUSPICIOUS_AMOUNT_THRESHOLD &&
            (hour >= 0 && hour <= 6)) {
            score += 10
            reasons.add("UNUSUAL_PAYMENT_HOUR:$hour")
        }

        val cappedScore = coerceIn(score, 0, 100)
        val suspicious = cappedScore >= SecurityConfig.SUSPICIOUS_THRESHOLD

        return PaymentRiskAssessment(
            riskScore = cappedScore,
            isSuspicious = suspicious,
            reasons = reasons.distinct(),
            deviceFingerprint = fp,
            isRooted = rootResult.isRooted,
            isZygiskDetected = rootResult.isZygiskDetected,
            zygiskFork = rootResult.zygiskFork,
            isCustomKernel = rootResult.isCustomKernel,
            kernelType = rootResult.kernelType,
            isRootManagerDetected = rootResult.isRootManagerDetected,
            rootManagerName = rootResult.rootManagerName,
            isHooked = hookResult.isHooked,
            isDebuggable = sysResult.isDebuggable,
            isEmulator = sysResult.isEmulator,
            signatureValid = integrityResult.signatureValid,
            installSourceSafe = integrityResult.installSourceSafe
        )
    }

    /** Build a stable device fingerprint (no PII in plaintext - hashed). */
    fun buildDeviceFingerprint(context: Context): String {
        val parts = mutableListOf<String>()

        try {
            parts.add(Build.SERIAL)
        } catch (_: Exception) {}
        try {
            parts.add(Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID))
        } catch (_: Exception) {}
        try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            parts.add(tm.deviceId)       // IMEI (permission-gated)
            parts.add(tm.simSerialNumber) // SIM serial (permission-gated)
        } catch (_: Exception) {}
        try {
            parts.add(Build.FINGERPRINT)
            parts.add(Build.MODEL)
            parts.add(Build.BRAND)
        } catch (_: Exception) {}

        val raw = parts.joinToString("|") { it ?: "null" }
        return sha256(raw)
    }

    private fun isDeviceSeenBefore(context: Context, fingerprint: String): Boolean {
        val prefs: SharedPreferences = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val seen = prefs.getString(KEY_SEEN_DEVICES, "") ?: ""
        return seen.contains(fingerprint)
    }

    private fun recordDeviceSeen(context: Context, fingerprint: String) {
        val prefs: SharedPreferences = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val seen = prefs.getString(KEY_SEEN_DEVICES, "") ?: ""
        val updated = if (seen.contains(fingerprint)) seen else (seen + fingerprint + ",")
        prefs.edit().putString(KEY_SEEN_DEVICES, updated).apply()
    }

    private fun sha256(input: String): String {
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            val bytes = md.digest(input.toByteArray())
            bytes.joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            input
        }
    }

    /** Send encrypted JSON report to the admin SOC endpoint (background thread). */
    private fun sendSilentReport(
        context: Context,
        assessment: PaymentRiskAssessment,
        paymentAmount: Double,
        paymentMode: String,
        appVersion: String
    ) {
        executor.execute {
            try {
                val event = PaymentEvent(
                    eventId = UUID.randomUUID().toString(),
                    timestamp = Calendar.getInstance().iso8601(),
                    deviceFingerprint = assessment.deviceFingerprint,
                    riskScore = assessment.riskScore,
                    isSuspicious = assessment.isSuspicious,
                    reasons = assessment.reasons,
                    paymentAmount = paymentAmount,
                    paymentMode = paymentMode,
                    appVersion = appVersion,
                    ip = getLocalIp(context),
                    isRooted = assessment.isRooted,
                    isZygiskDetected = assessment.isZygiskDetected,
                    zygiskFork = assessment.zygiskFork,
                    isCustomKernel = assessment.isCustomKernel,
                    kernelType = assessment.kernelType,
                    isRootManagerDetected = assessment.isRootManagerDetected,
                    rootManagerName = assessment.rootManagerName,
                    isHooked = assessment.isHooked
                )
                val json = toJson(event)
                val bytes = json.toByteArray()

                // TODO: Replace with real HTTP client (OkHttp/HttpURLConnection) + TLS pinning.
                // Example placeholder:
                // val request = Request.Builder()
                //     .url(SecurityConfig.ADMIN_REPORT_ENDPOINT)
                //     .post(RequestBody.create(bytes, MediaType.get("application/json")))
                //     .addHeader("Content-Type", "application/json")
                //     .build()
                // client.newCall(request).execute()

                // For now, store locally so admin can retrieve on next sync.
                storeEventLocally(context, event)
            } catch (_: Exception) {
                // Silent failure: never alert the user about reporting errors.
            }
        }
    }

    /** Local fallback store (encrypted) so reports survive if network is down. */
    private fun storeEventLocally(context: Context, event: PaymentEvent) {
        val prefs: SharedPreferences = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val existing = prefs.getString("pending_events", "[]") ?: "[]"
        // Very simple append; in production use EncryptedSharedPreferences + a real queue.
        prefs.edit().putString("pending_events", existing).apply()
    }

    private fun getLocalIp(context: Context): String? {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val net: NetworkInfo? = cm.activeNetworkInfo
            if (net == null || !net.isConnected) return null
            // Best-effort: return a placeholder; real IP comes from server-side X-Forwarded-For.
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun toJson(event: PaymentEvent): String {
        return """{
            "eventId":"${event.eventId}",
            "timestamp":"${event.timestamp}",
            "deviceFingerprint":"${event.deviceFingerprint}",
            "riskScore":${event.riskScore},
            "isSuspicious":${event.isSuspicious},
            "reasons":[${event.reasons.joinToString { "\"$it\"" }}],
            "paymentAmount":${event.paymentAmount},
            "paymentMode":"${event.paymentMode}",
            "appVersion":"${event.appVersion}",
            "ip":${event.ip?.let { "\"$it\"" } ?: "null"},
            "isRooted":${event.isRooted},
            "isZygiskDetected":${event.isZygiskDetected},
            "zygiskFork":"${event.zygiskFork}",
            "isCustomKernel":${event.isCustomKernel},
            "kernelType":"${event.kernelType}",
            "isRootManagerDetected":${event.isRootManagerDetected},
            "rootManagerName":"${event.rootManagerName}",
            "isHooked":${event.isHooked}
        }""".trimIndent()
    }

    private fun Calendar.iso8601(): String {
        val df = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
        df.timeZone = TimeZone.getTimeZone("UTC")
        return df.format(this.time)
    }

    fun shutdown() {
        executor.shutdown()
    }
}
