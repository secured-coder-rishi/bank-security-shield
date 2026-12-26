# Bank Security Shield — Universal Android Protection

A fully strict, drop-in security shield for any Android **APK / APKS / XAPK**.
Detects root, all root-manager forks, custom kernels, Zygisk, LSPosed, Frida,
emulators, debuggable builds, and repackaged APKs — then silently reports
suspicious payments/actions to your admin SOC.

---

## 🚨 What it detects

| Layer | What it catches | Action |
|-------|----------------|--------|
| **Root binaries** | `su`, Magisk, Zygisk, `busybox`, root daemons | BLOCK |
| **Root manager packages** | Magisk (Stable/Canary/Alpha/Delta/Kitsune/Tanuki), KernelSU (Next/SukiSU/RKSU), APatch, DirtyFrag/GhostLock, SuperSU, LuckPatcher, RootCloak, HMA-OSS | BLOCK |
| **Root manager processes** | `/proc/*/cmdline` scan for `magiskd`, `ksud`, `apatch`, `kernelsu`, etc. | BLOCK |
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
| **Custom kernel** | Kernel strings, `/proc/version`, `/proc/cmdline`, bootloader unlocked, verified boot orange/red, dm-verity disabled, `kptr_restrict=0`, suspicious kernel modules | BLOCK |
| **SUSFS / susfs4ksu** | Kernel-level root hiding patches (KernelSU + SUSFS) | BLOCK |
| **Native injection** | `LD_PRELOAD`, anonymous executable memory, `ro.dalvik.vm.native.bridge`, mount namespaces | BLOCK |
| **Magisk daemon** | `magiskd`, `/sbin/.magisk`, `/data/adb/magisk`, socket files | BLOCK |

---

## 📱 Supported platforms

- ✅ **Android APK / APKS / XAPK** — all install as standard Android apps, so this shield works on all three.
- ❌ **iOS (.ipa)** — requires a separate Swift/Objective-C implementation (different OS, different security APIs).

---

## ⚖️ Risk scoring (0–100)

| Condition | Weight |
|-----------|--------|
| Custom kernel detected | +50 |
| Zygisk fork detected | +50 |
| Root manager fork detected | +45 |
| Root detected | +40 |
| Hook / Frida / LSPosed / Substrate | +35 |
| Invalid signature (repacked APK) | +30 |
| Emulator detected | +30 |
| Unknown install source / sideloaded | +25 |
| Debuggable build | +20 |
| Suspicious system props (setprop/resetprop abuse) | +20 |
| ADB enabled | +15 |
| High payment amount | +15 |
| New device fingerprint | +10 |
| Unusual hour (00:00–06:00) + high amount | +10 |

**Super-strict mode:** Any one critical failure blocks the app instantly and sends a silent alert to your admin SOC.

---

## 🔧 Integration (5 minutes)

### 1. Copy the package
Copy `app/src/main/java/com/appsecurity/shield/` into your Android app's source tree.

### 2. Configure `SecurityConfig.kt`
```kotlin
object SecurityConfig {
    const val SUPER_STRICT_MODE = true
    const val SUSPICIOUS_THRESHOLD = 40
    const val SUSPICIOUS_AMOUNT_THRESHOLD = 10_000.0
    const val ADMIN_REPORT_ENDPOINT = "https://soc.your-app.example.com/v1/security/event"
    const val EXPECTED_SIGNATURE_SHA256 = "REPLACE_WITH_YOUR_RELEASE_CERT_SHA256"
}
```
Get your cert hash: `keytool -printcert -jarfile app-release.apk | grep SHA256`

### 3. Initialize
In your `Application.onCreate()`:
```kotlin
SecurityShieldManager.init(this)
```

### 4. Block on launch
In every launcher Activity `onCreate()`:
```kotlin
SecurityShieldManager.blockIfCompromised(this)
```

### 5. Trace payments/actions
```kotlin
val assessment = SuspiciousPaymentTracker.trackPayment(
    context = this,
    paymentAmount = 50000.0,
    paymentMode = "UPI",
    appVersion = BuildConfig.VERSION_NAME
)
if (assessment.isSuspicious || assessment.isRooted || assessment.isZygiskDetected ||
    assessment.isCustomKernel || assessment.isRootManagerDetected || assessment.isHooked) {
    // Block locally — show generic "transaction failed" to user
}
```

---

## 📬 Admin alert payload (JSON)

```json
{
  "event": "SUSPICIOUS_ACTION",
  "timestamp": "2026-12-26T10:15:30Z",
  "deviceFingerprint": "a3f7c9e1-...",
  "riskScore": 95,
  "isSuspicious": true,
  "reasons": ["CUSTOM_KERNEL_VERSION:kernelsu", "BOOTLOADER_UNLOCKED", "HIGH_AMOUNT:50000.0"],
  "isRooted": true,
  "isZygiskDetected": false,
  "isCustomKernel": true,
  "kernelType": "CUSTOM_KERNEL_VERSION:kernelsu",
  "isRootManagerDetected": true,
  "rootManagerName": "ROOT_MANAGER_PACKAGE:com.kernelsu",
  "isHooked": false,
  "isDebuggable": false,
  "isEmulator": false,
  "paymentAmount": 50000,
  "paymentMode": "UPI",
  "ip": "203.0.113.45",
  "appVersion": "4.2.1"
}
```

---

## ⚠️ Important security notes

- **No local check can bypass hardware-backed Play Integrity attestation.** Combine this shield with Google Play Integrity API server-side for maximum protection.
- **Never trust a device with custom kernel, Zygisk, or root manager detected.**
- Revoke any GitHub PAT after use: https://github.com/settings/tokens
- Use this only on apps you own or have explicit authorization to protect.

---

**Deploy the Kotlin files under `com/appsecurity/shield/` to protect any Android APK / APKS / XAPK.**
