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

data class PaymentRiskAssessment(
    val riskScore: Int = 0,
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
    val isAntiAnalysisTriggered: Boolean = false,
    val isHooked: Boolean = false,
    val isDebuggable: Boolean = false,
    val isEmulator: Boolean = false,
    val signatureValid: Boolean = true,
    val installSourceSafe: Boolean = true,
    val isImeiBlocked: Boolean = false,
    val aiVerdict: String = "ALLOW",
    val aiRiskAdjustment: Int = 0,
    val isPlayIntegrityValid: Boolean = true,
    val isApkIntegrityValid: Boolean = true,
    val isCloned: Boolean = false,
    val isNativeDebuggerDetected: Boolean = false,
    val isKernelCompromised: Boolean = false,
    val kernelReasons: MutableList<String> = mutableListOf()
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
    val isAntiAnalysisTriggered: Boolean = false,
    val isHooked: Boolean = false,
    val isImeiBlocked: Boolean = false,
    val aiVerdict: String = "ALLOW",
    val aiRiskAdjustment: Int = 0,
    val isPlayIntegrityValid: Boolean = true,
    val isApkIntegrityValid: Boolean = true,
    val isCloned: Boolean = false,
    val isNativeDebuggerDetected: Boolean = false,
    val isKernelCompromised: Boolean = false,
    val kernelReasons: List<String> = emptyList(),
    val hmacSignature: String = ""
)

object SuspiciousPaymentTracker {

    private const val PREF_NAME = "app_security_tracker"
    private const val KEY_SEEN_DEVICES = "seen_devices"
    private const val KEY_LAST_PAYMENT_TS = "last_payment_ts"

    private val executor = Executors.newSingleThreadExecutor()

    fun trackPayment(
        context: Context,
        paymentAmount: Double,
        paymentMode: String,
        appVersion: String = Build.VERSION_NAME ?: "unknown"
    ): PaymentRiskAssessment {

        ImeiBlocklistManager.init(context)

        val imei = getDeviceImei(context)

        val isBlocked = if (SecurityConfig.IMEI_BLOCKLIST_ENABLED && imei != null) {
            ImeiBlocklistManager.isImeiBlocked(context, imei)
        } else false

        if (isBlocked) {
            val blockedReason = ImeiBlocklistManager.getBlockedReason(context, imei ?: "") ?: "PREVIOUSLY_BLOCKED"
            return PaymentRiskAssessment(
                riskScore = 100,
                isSuspicious = true,
                reasons = mutableListOf("IMEI_BLOCKED:$blockedReason"),
                deviceFingerprint = buildDeviceFingerprint(context),
                isRooted = true,
                isImeiBlocked = true,
                aiVerdict = "BLOCK",
                isPlayIntegrityValid = false,
                isApkIntegrityValid = false
            )
        }

        val rootResult = RootDetector.check(context)
        val hookResult = HookAndModuleDetector.check(context)
        val sysResult = SystemIntegrityChecker.check(context)
        val integrityResult = PackageIntegrityChecker.check(context)
        val apkIntegrityResult = ApkIntegrityChecker.verifyApkIntegrity(
            context,
            SecurityConfig.EXPECTED_SIGNATURE_SHA256
        )
        val cloneResult = CloneDetector.isCloned(context)
        val nativeResult = NativeProtection.isNativeAvailable() && NativeProtection.isDebuggerDetectedNative()
        val kernelResult = KernelLevelDetector.check()

        val assessment = buildAssessment(
            context, rootResult, hookResult, sysResult, integrityResult,
            paymentAmount, paymentMode, appVersion, imei,
            apkIntegrityResult, cloneResult, nativeResult, kernelResult
        )

        recordDeviceSeen(context, assessment.deviceFingerprint)

        val aiResult = sendToAiApi(context, assessment, paymentAmount, paymentMode, appVersion, imei)

        var finalAssessment = assessment
        if (aiResult != null) {
            val aiAction = aiResult["action"] as? String ?: "ALLOW"
            val aiRiskAdj = aiResult["riskAdjustment"] as? Int ?: 0
            val aiBlockImei = aiResult["blockImei"] as? Boolean ?: false
            val aiUnblockImei = aiResult["unblockImei"] as? Boolean ?: false

            finalAssessment = assessment.copy(
                aiVerdict = aiAction,
                aiRiskAdjustment = aiRiskAdj,
                riskScore = coerceIn(assessment.riskScore + aiRiskAdj, 0, 100)
            )

            if (aiBlockImei && imei != null) {
                ImeiBlocklistManager.blockImei(context, imei, "AI_VERDICT_BLOCK")
                InfoTxtModifier.recordDetection(context, imei, assessment.reasons, finalAssessment.riskScore)
            }

            if (aiUnblockImei && imei != null) {
                ImeiBlocklistManager.unblockImei(context, imei)
                InfoTxtModifier.clearDetection(context, imei)
            }
        }

        if (SecurityConfig.SUPER_STRICT_MODE &&
            (finalAssessment.isRooted || finalAssessment.isZygiskDetected ||
             finalAssessment.isCustomKernel || finalAssessment.isRootManagerDetected ||
             finalAssessment.isAntiAnalysisTriggered || finalAssessment.isHooked ||
             !finalAssessment.signatureValid || !finalAssessment.installSourceSafe ||
             finalAssessment.isEmulator || finalAssessment.isDebuggable ||
             finalAssessment.aiVerdict == "BLOCK" ||
             !finalAssessment.isPlayIntegrityValid ||
             !finalAssessment.isApkIntegrityValid ||
             finalAssessment.isCloned ||
             finalAssessment.isNativeDebuggerDetected ||
             finalAssessment.isKernelCompromised)) {
            finalAssessment.reasons.add("CRITICAL_COMPROMISE_BLOCKED")

            if (SecurityConfig.INFO_TXT_ENABLED && imei != null) {
                InfoTxtModifier.recordDetection(context, imei, finalAssessment.reasons, finalAssessment.riskScore)
            }

            if (SecurityConfig.IMEI_BLOCKLIST_ENABLED && imei != null) {
                ImeiBlocklistManager.blockImei(context, imei, "CRITICAL_COMPROMISE")
            }

            sendSilentReport(context, finalAssessment, paymentAmount, paymentMode, appVersion, imei)
            return finalAssessment
        }

        if (SecurityConfig.AUTO_UNBLOCK_ON_CLEAN && imei != null &&
            finalAssessment.riskScore < SecurityConfig.SUSPICIOUS_THRESHOLD &&
            !finalAssessment.isRooted && !finalAssessment.isZygiskDetected &&
            !finalAssessment.isCustomKernel && !finalAssessment.isRootManagerDetected &&
            !finalAssessment.isKernelCompromised) {
            ImeiBlocklistManager.unblockImei(context, imei)
            InfoTxtModifier.clearDetection(context, imei)
        }

        if (finalAssessment.isSuspicious) {
            sendSilentReport(context, finalAssessment, paymentAmount, paymentMode, appVersion, imei)
        }

        return finalAssessment
    }

    private fun buildAssessment(
        context: Context,
        rootResult: RootDetector.RootCheckResult,
        hookResult: HookCheckResult,
        sysResult: SystemIntegrityResult,
        integrityResult: IntegrityCheckResult,
        paymentAmount: Double,
        paymentMode: String,
        appVersion: String,
        imei: String?,
        apkIntegrityValid: Boolean,
        isCloned: Boolean,
        isNativeDebuggerDetected: Boolean,
        kernelResult: KernelLevelDetector.KernelResult
    ): PaymentRiskAssessment {

        val reasons = mutableListOf<String>()
        var score = 0

        if (rootResult.isRooted) { score += 40; reasons.addAll(rootResult.reasons) }
        if (rootResult.isZygiskDetected) { score += 50; reasons.addAll(rootResult.reasons.filter { it.startsWith("ZYGISK") }) }
        if (rootResult.isCustomKernel) { score += 50; reasons.addAll(rootResult.reasons.filter { it.startsWith("CUSTOM_KERNEL") || it.startsWith("BOOTLOADER") || it.startsWith("VERIFIED_BOOT") || it.startsWith("VBETA") || it.startsWith("KPTR") || it.startsWith("DM_VERITY") }) }
        if (rootResult.isRootManagerDetected) { score += 45; reasons.addAll(rootResult.reasons.filter { it.startsWith("ROOT_MANAGER") || it.startsWith("KERNEL_SU") || it.startsWith("APATCH") || it.startsWith("SUSFS") }) }
        if (rootResult.isAntiAnalysisTriggered) { score += 45; reasons.addAll(rootResult.antiAnalysisReasons) }
        if (hookResult.isHooked) { score += 35; reasons.addAll(hookResult.reasons) }
        if (!integrityResult.signatureValid) { score += 30; reasons.addAll(integrityResult.reasons) }
        if (!integrityResult.installSourceSafe) { score += 25; reasons.addAll(integrityResult.reasons) }
        if (sysResult.isEmulator) { score += 30; reasons.addAll(sysResult.reasons) }
        if (sysResult.isDebuggable) { score += 20; reasons.addAll(sysResult.reasons) }
        if (sysResult.isAdbEnabled) { score += 15; reasons.add("ADB_ENABLED") }
        if (sysResult.suspiciousProps.isNotEmpty()) { score += 20; reasons.addAll(sysResult.suspiciousProps) }

        if (!apkIntegrityValid) { score += 50; reasons.add("APK_INTEGRITY_INVALID") }
        if (isCloned) { score += 40; reasons.add("APP_CLONED_OR_VIRTUALIZED") }
        if (isNativeDebuggerDetected) { score += 45; reasons.add("NATIVE_DEBUGGER_DETECTED") }
        if (kernelResult.isCompromised) { score += 60; reasons.addAll(kernelResult.reasons) }

        if (paymentAmount >= SecurityConfig.SUSPICIOUS_AMOUNT_THRESHOLD) {
            score += 15
            reasons.add("HIGH_PAYMENT_AMOUNT:$paymentAmount")
        }

        val fp = buildDeviceFingerprint(context)
        if (!isDeviceSeenBefore(context, fp)) {
            score += 10
            reasons.add("NEW_DEVICE_FINGERPRINT")
        }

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
            isAntiAnalysisTriggered = rootResult.isAntiAnalysisTriggered,
            isHooked = hookResult.isHooked,
            isDebuggable = sysResult.isDebuggable,
            isEmulator = sysResult.isEmulator,
            signatureValid = integrityResult.signatureValid,
            installSourceSafe = integrityResult.installSourceSafe,
            isImeiBlocked = false,
            aiVerdict = "ALLOW",
            aiRiskAdjustment = 0,
            isPlayIntegrityValid = true,
            isApkIntegrityValid = apkIntegrityValid,
            isCloned = isCloned,
            isNativeDebuggerDetected = isNativeDebuggerDetected,
            isKernelCompromised = kernelResult.isCompromised,
            kernelReasons = kernelResult.reasons.toMutableList()
        )
    }

    private fun sendToAiApi(
        context: Context,
        assessment: PaymentRiskAssessment,
        paymentAmount: Double,
        paymentMode: String,
        appVersion: String,
        imei: String?
    ): Map<String, Any>? {
        if (!SecurityConfig.PLAY_INTEGRITY_ENABLED) return null

        executor.execute {
            try {
                val encryptedRequest = AISecurityClient.buildEncryptedRequest(
                    context = context,
                    deviceFingerprint = assessment.deviceFingerprint,
                    riskScore = assessment.riskScore,
                    reasons = assessment.reasons,
                    paymentAmount = paymentAmount,
                    isRooted = assessment.isRooted,
                    isCustomKernel = assessment.isCustomKernel,
                    isRootManagerDetected = assessment.isRootManagerDetected,
                    isHooked = assessment.isHooked
                )

                if (encryptedRequest.isNullOrEmpty()) return null

                val payload = encryptedRequest
                val deviceFp = assessment.deviceFingerprint
                val hmacSig = RequestSigner.signPayload(payload, deviceFp)

                val json = """{
                    "encryptedPayload":"$payload",
                    "hmacSignature":"$hmacSig",
                    "deviceFingerprint":"$deviceFp"
                }"""

                storeEventLocally(context, PaymentEvent(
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
                    isAntiAnalysisTriggered = assessment.isAntiAnalysisTriggered,
                    isHooked = assessment.isHooked,
                    isImeiBlocked = assessment.isImeiBlocked,
                    aiVerdict = assessment.aiVerdict,
                    aiRiskAdjustment = assessment.aiRiskAdjustment,
                    isPlayIntegrityValid = assessment.isPlayIntegrityValid,
                    isApkIntegrityValid = assessment.isApkIntegrityValid,
                    isCloned = assessment.isCloned,
                    isNativeDebuggerDetected = assessment.isNativeDebuggerDetected,
                    isKernelCompromised = assessment.isKernelCompromised,
                    kernelReasons = assessment.kernelReasons,
                    hmacSignature = hmacSig
                ))

            } catch (_: Exception) {

            }
        }

        return null
    }

    private fun sendSilentReport(
        context: Context,
        assessment: PaymentRiskAssessment,
        paymentAmount: Double,
        paymentMode: String,
        appVersion: String,
        imei: String?
    ) {
        executor.execute {
            try {
                val payload = AISecurityClient.buildEncryptedRequest(
                    context = context,
                    deviceFingerprint = assessment.deviceFingerprint,
                    riskScore = assessment.riskScore,
                    reasons = assessment.reasons,
                    paymentAmount = paymentAmount,
                    isRooted = assessment.isRooted,
                    isCustomKernel = assessment.isCustomKernel,
                    isRootManagerDetected = assessment.isRootManagerDetected,
                    isHooked = assessment.isHooked
                ) ?: ""

                val hmacSig = RequestSigner.signPayload(payload, assessment.deviceFingerprint)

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
                    isAntiAnalysisTriggered = assessment.isAntiAnalysisTriggered,
                    isHooked = assessment.isHooked,
                    isImeiBlocked = assessment.isImeiBlocked,
                    aiVerdict = assessment.aiVerdict,
                    aiRiskAdjustment = assessment.aiRiskAdjustment,
                    isPlayIntegrityValid = assessment.isPlayIntegrityValid,
                    isApkIntegrityValid = assessment.isApkIntegrityValid,
                    isCloned = assessment.isCloned,
                    isNativeDebuggerDetected = assessment.isNativeDebuggerDetected,
                    isKernelCompromised = assessment.isKernelCompromised,
                    kernelReasons = assessment.kernelReasons,
                    hmacSignature = hmacSig
                )

                val json = toJson(event)
                storeEventLocally(context, event)

            } catch (_: Exception) {

            }
        }
    }

    private fun storeEventLocally(context: Context, event: PaymentEvent) {
        val prefs: SharedPreferences = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val existing = prefs.getString("pending_events", "[]") ?: "[]"
        prefs.edit().putString("pending_events", existing).apply()
    }

    private fun getDeviceImei(context: Context): String? {
        return try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                tm.imei
            } else {
                tm.deviceId
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun getLocalIp(context: Context): String? {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val net: NetworkInfo? = cm.activeNetworkInfo
            if (net == null || !net.isConnected) return null
            null
        } catch (_: Exception) {
            null
        }
    }

    fun buildDeviceFingerprint(context: Context): String {
        val parts = mutableListOf<String>()

        try { parts.add(Build.SERIAL) } catch (_: Exception) {}
        try {
            parts.add(Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID))
        } catch (_: Exception) {}
        try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            parts.add(tm.deviceId)
            parts.add(tm.simSerialNumber)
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
            "isAntiAnalysisTriggered":${event.isAntiAnalysisTriggered},
            "isHooked":${event.isHooked},
            "isImeiBlocked":${event.isImeiBlocked},
            "aiVerdict":"${event.aiVerdict}",
            "aiRiskAdjustment":${event.aiRiskAdjustment},
            "isPlayIntegrityValid":${event.isPlayIntegrityValid},
            "isApkIntegrityValid":${event.isApkIntegrityValid},
            "isCloned":${event.isCloned},
            "isNativeDebuggerDetected":${event.isNativeDebuggerDetected},
            "isKernelCompromised":${event.isKernelCompromised},
            "kernelReasons":[${event.kernelReasons.joinToString { "\"$it\"" }}],
            "hmacSignature":"${event.hmacSignature}"
        }""".trimIndent()
    }

    private fun Calendar.iso8601(): String {
        val df = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", java.util.Locale.US)
        df.timeZone = java.util.TimeZone.getTimeZone("UTC")
        return df.format(this.time)
    }

    fun shutdown() {
        executor.shutdown()
    }
}
