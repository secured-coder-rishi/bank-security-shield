# Bank Security Shield — Fully Strict Universal Android Protection

A fully strict, drop-in security shield for any Android **APK / APKS / XAPK**.
Detects root, all root-manager forks, custom kernels, Zygisk, LSPosed, Frida,
emulators, debuggable builds, repackaged APKs, app cloning, and anti-analysis
evasion — then silently reports suspicious payments/actions to your admin SOC
via an encrypted AI API. Includes encrypted IMEI blocklisting with auto-block
and secure info.txt recording.

---

## ⚠️ CRITICAL REALITY

**There is no such thing as "impossible to bypass" on a rooted client.**
If a device is rooted, the attacker controls the kernel. Client-side checks
alone can NEVER guarantee 100% protection. The ONLY trustworthy root of trust
is hardware-backed server-side attestation:

- **Android:** Google Play Integrity API (server-side verification)
- **iOS/macOS:** Apple DeviceCheck or App Attest (server-side verification)

This shield raises the cost of bypass as high as possible. **Always combine
with server-side attestation.**

---

## 🚨 Detection Layers (Fully Strict)

| Layer | What it catches | Action |
|-------|----------------|--------|
| **Root binaries** | `su`, Magisk, Zygisk, `busybox`, root daemons | BLOCK |
| **Root manager packages** | Magisk (all forks), KernelSU (all forks), APatch, DirtyFrag/GhostLock, SuperSU, LuckPatcher, RootCloak, HMA-OSS | BLOCK |
| **Root manager processes** | `/proc/*/cmdline` scan for `magiskd`, `ksud`, `apatch`, `kernelsu`, `dirtyfrag`, `ghostlock`, etc. | BLOCK |
| **Root manager paths** | `/data/adb/ksu`, `/data/adb/apatch`, `/sbin/.magisk`, `/data/adb/modules/*` | BLOCK |
| **Build properties** | `ro.build.tags=test-keys`, `ro.debuggable=1`, `ro.secure=0` | BLOCK |
| **LSPosed / Xposed** | XposedBridge, LSPosed core, module packages | BLOCK |
| **Frida / Gadget** | `frida-server`, `frida-gadget`, Frida libraries, Frida processes | BLOCK |
| **Substrate** | Cydia Substrate, `libsubstrate.so` | BLOCK |
| **Debug / ADB** | `android:debuggable`, `adb` enabled | BLOCK |
| **Emulator** | Goldfish, ranchu, QEMU, `ro.kernel.qemu=1` | BLOCK |
| **SIM / telephony hook** | `TelephonyManager` hooks, SIM setter/spoofing, `setprop` abuse | FLAG + BLOCK |
| **Package integrity** | Wrong signing signature, unknown install source, modified APK/dex | BLOCK |
| **System hooks** | `setprop`, `resetprop`, `ptrace` evasion | FLAG + BLOCK |
| **Zygisk forks (all)** | Magisk built-in, Zygisk Next, ReZygisk, NeoZygisk, NyaZygisk, OnyxZygisk, VexZygisk, YukiZygisk, ZNNext | BLOCK |
| **Zygisk modules** | Shamiko, Zygisk-Assistant, NoHello, Treat Wheel, HMA-OSS, PlayIntegrityFix/Fork, Tricky Store | BLOCK |
| **Custom kernel** | Kernel strings, `/proc/version`, bootloader unlocked, verified boot, dm-verity disabled, `kptr_restrict=0` | BLOCK |
| **SUSFS / susfs4ksu** | Kernel-level root hiding patches | BLOCK |
| **Latest root tricks** | DirtyFrag, GhostLock, Riru, KernelSU Next, SukiSU Ultra, RKSU | BLOCK |
| **Native injection** | `LD_PRELOAD`, anonymous executable memory, mount namespaces | BLOCK |
| **Magisk daemon** | `magiskd`, `/sbin/.magisk`, sockets | BLOCK |
| **Anti-analysis** | Debugger attached, Frida, Xposed, emulator, debug build | BLOCK |
| **APK integrity** | Runtime SHA-256 of APK sourceDir vs known-good hash | BLOCK |
| **App cloning** | Parallel Space, VirtualApp, FLAG_VIRTUAL | BLOCK |
| **Native debugger** | `ptrace(PTRACE_TRACEME)`, `/proc/self/status` TracerPid | BLOCK |

---

## 🧠 AI API Integration (Encrypted, Never Exposed)

- **AES-256-GCM encryption** for all API payloads
- **Endpoint and key derived at runtime** via XOR obfuscation (never plaintext in DEX)
- **Session keys derived from device fingerprint** — never stored persistently
- **HMAC-SHA256 request signing** using device fingerprint as key (prevents replay attacks)
- **AI verdict can block/unblock IMEI** and adjust risk scores remotely

---

## 🔒 Encrypted IMEI Blocklist

- Blocked IMEIs stored as **SHA-256 hashes** (never plaintext)
- Stored in **AES-GCM encrypted SharedPreferences** with Android Keystore master key
- **Auto-block** on critical compromise detection
- **Auto-unblock disabled** (`AUTO_UNBLOCK_ON_CLEAN = false`) — requires manual admin review
- Blocklist retention: 90 days

---

## 📝 Secure info.txt Recording

- Writes to obfuscated `a9f3b2c1.dat` in app's private directory
- Records timestamp, IMEI hash, risk score, detection reasons
- SHA-256 integrity hash for tamper detection
- AI API can trigger modification via `blockImei` verdict

---

## ⚖️ Risk Scoring (0–100)

| Condition | Weight |
|-----------|--------|
| Custom kernel detected | +50 |
| Zygisk fork detected | +50 |
| Root manager fork detected | +45 |
| Anti-analysis triggered | +45 |
| Native debugger detected | +45 |
| APK integrity invalid | +50 |
| App cloned / virtualized | +40 |
| Root detected | +40 |
| Hook / Frida / LSPosed / Substrate | +35 |
| Signature invalid | +30 |
| Emulator detected | +30 |
| Unknown install source | +25 |
| Debuggable build | +20 |
| Suspicious system props | +20 |
| ADB enabled | +15 |
| High payment amount | +15 |
| New device fingerprint | +10 |
| Unusual hour + high amount | +10 |

**Threshold: 30** (lower = more aggressive blocking)

---

## 📱 Supported platforms

- ✅ **Android APK / APKS / XAPK**
- ❌ **iOS** — see `ios-macos-security-shield` repository

---

## 🔧 Integration (5 minutes)

### 1. Add dependency (app/build.gradle)

```gradle
android {
    buildTypes {
        release {
            minifyEnabled true
            shrinkResources true
            proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
        }
    }
    externalNativeBuild {
        ndkBuild {
            path "jni/Android.mk"
        }
    }
}

dependencies {
    implementation "com.google.android.play:integrity:1.2.0"
    implementation "androidx.security:security-crypto:1.1.0-alpha06"
}
```

### 2. Add network security config
Place `network_security_config.xml` in `app/src/main/res/xml/` and reference it in `AndroidManifest.xml`:
```xml
<application
    android:networkSecurityConfig="@xml/network_security_config"
    ...>
```

### 3. Copy the package
Copy `app/src/main/java/com/appsecurity/shield/` and `app/src/main/jni/` into your app.

### 4. Configure `SecurityConfig.kt`
```kotlin
const val EXPECTED_SIGNATURE_SHA256 = "YOUR_REAL_RELEASE_CERT_SHA256"
const val SOC_ENDPOINT_PIN_SHA256 = "YOUR_SOC_CERT_PIN"
const val AI_ENDPOINT_PIN_SHA256 = "YOUR_AI_CERT_PIN"
const val PLAY_INTEGRITY_API_KEY = "YOUR_PLAY_INTEGRITY_KEY"
```

### 5. Initialize
In your `Application.onCreate()`:
```kotlin
SecurityShieldManager.init(this)
```

### 6. Block on launch
```kotlin
if (SecurityShieldManager.blockIfCompromised(this)) {
    finish()
    return
}
```

### 7. Track payments/actions
```kotlin
val assessment = SuspiciousPaymentTracker.trackPayment(
    context = this,
    paymentAmount = 50000.0,
    paymentMode = "UPI",
    appVersion = BuildConfig.VERSION_NAME
)
if (assessment.isSuspicious || assessment.isRooted || assessment.aiVerdict == "BLOCK" ||
    assessment.isImeiBlocked || assessment.isCloned || !assessment.isApkIntegrityValid) {
    // Block — show generic error
}
```

---

## 📬 Admin alert payload (JSON)

```json
{
  "eventId": "uuid",
  "timestamp": "2026-12-26T10:15:30Z",
  "deviceFingerprint": "sha256hash",
  "riskScore": 95,
  "isSuspicious": true,
  "reasons": ["APK_INTEGRITY_INVALID", "ROOT_MANAGER_PACKAGE:com.kernelsu"],
  "isRooted": true,
  "isZygiskDetected": false,
  "isCustomKernel": false,
  "isRootManagerDetected": true,
  "isAntiAnalysisTriggered": false,
  "isHooked": false,
  "isImeiBlocked": false,
  "aiVerdict": "BLOCK",
  "aiRiskAdjustment": 10,
  "isPlayIntegrityValid": false,
  "isApkIntegrityValid": false,
  "isCloned": false,
  "isNativeDebuggerDetected": false,
  "hmacSignature": "base64hmac",
  "paymentAmount": 50000,
  "paymentMode": "UPI",
  "appVersion": "4.2.1"
}
```

---

## 🔐 Certificate Pinning

Pin the server TLS certificate in your OkHttp client:
```kotlin
CertificatePinner.Builder()
    .add("soc.your-app.example.com", "sha256/BASE64PIN")
    .add("ai.your-bank.com", "sha256/BASE64PIN")
    .build()
```

---

## ⚠️ Important security notes

- **Combine with Google Play Integrity API** server-side — client checks alone cannot bypass hardware-backed attestation
- **Never trust `isCompromised() == false` alone** for sensitive actions
- **Verify all integrity tokens on YOUR backend** with Google's public key
- **Set `AUTO_UNBLOCK_ON_CLEAN = false`** — require manual admin review before unblocking
- **Set `EXPECTED_SIGNATURE_SHA256`** to your real release certificate hash
- Use only on apps you own or have explicit authorization to protect

---

**Deploy under `com/appsecurity/shield/` to protect any Android APK / APKS / XAPK.**
