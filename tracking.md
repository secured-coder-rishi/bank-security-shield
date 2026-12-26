# AppSecurity Shield — Fully Strict Universal Android Protection

**Purpose:** A drop-in, multi-layer defensive security shield for **any Android APK / APKS / XAPK** that:

1. Detects **ALL root manager forks**: Magisk (Stable/Canary/Alpha/Delta/Kitsune/Tanuki), KernelSU (Next/SukiSU Ultra/RKSU), APatch, DirtyFrag/GhostLock, legacy SuperSU, plus all Zygisk forks.
2. Detects **custom kernels**: kernel strings, `/proc/version`, `/proc/cmdline`, bootloader state (locked/unlocked), verified boot state, dm-verity status, kptr_restrict, suspicious kernel modules, SUSFS/susfs4ksu kernel patches.
3. **Blocks the app from running** on compromised devices (super-strict mode).
4. **Traces every suspicious payment/action** with a device fingerprint and risk score, silently reporting to your admin/SOC endpoint — without alerting the attacker.

> ⚠️ **Android only.** This code uses Android APIs (`Context`, `PackageManager`, `Build`, `/proc`, `getprop`, etc.) and **cannot run on iOS**. iOS (.ipa) requires a separate Swift/Objective-C implementation using iOS security APIs (jailbreak detection, sysctl, AMFI, sandbox, etc.).

---

## 1. File Structure

```
app/src/main/java/com/appsecurity/shield/
├── SecurityConfig.kt            # Constants, thresholds, SOC endpoint, ALL blocklists
├── SecurityShieldManager.kt     # Main orchestrator (runAllChecks, blockIfCompromised)
├── RootDetector.kt              # Root + all forks + Zygisk + custom kernel + root managers
├── ZygiskDetector.kt            # Zygisk fork detection (7 vectors)
├── KernelDetector.kt            # Custom kernel detection (kernel strings, bootloader, SUSFS)
├── RootManagerDetector.kt       # Root manager fork detection (all APKs/processes/paths)
├── HookAndModuleDetector.kt     # LSPosed / Xposed / Frida / Substrate / system hooks
├── SystemIntegrityChecker.kt    # Debuggable, ADB, emulator, system props, mounts
├── PackageIntegrityChecker.kt   # Signature verification, install source, APK tamper
└── SuspiciousPaymentTracker.kt  # Payment tracing, risk scoring, silent admin report
```

---

## 2. Detection Layers (Fully Strict — Impossible to Bypass Locally)

| Layer | What it detects | Action |
|-------|----------------|--------|
| **Root binaries** | `su`, Magisk, Zygisk, `busybox`, root daemons (all fork paths) | BLOCK |
| **Root manager packages** | Magisk/Alpha/Delta/Kitsune/Tanuki, KernelSU/Next/SukiSU/RKSU, APatch, SuperSU, LuckPatcher, etc. | BLOCK |
| **Root manager processes** | `/proc/*/cmdline` scan for magiskd, ksu, ksud, apatch, kernelsu, etc. | BLOCK |
| **Root manager paths** | `/data/adb/ksu`, `/data/adb/apatch`, `/sbin/.magisk`, `/data/adb/modules/*` | BLOCK |
| **Build properties** | `ro.build.tags=test-keys`, `ro.debuggable=1`, `ro.secure=0` | BLOCK |
| **LSPosed / Xposed** | XposedBridge, LSPosed core, module packages | BLOCK |
| **Frida / Gadget** | `frida-server`, `frida-gadget`, Frida processes, Frida libs | BLOCK |
| **Substrate** | Cydia Substrate, `libsubstrate.so` | BLOCK |
| **Debug / ADB** | `android:debuggable`, `adb` enabled | BLOCK |
| **Emulator** | Goldfish, ranchu, QEMU, `ro.kernel.qemu=1` | BLOCK |
| **SIM / telephony hook** | `TelephonyManager` hooks, SIM setter/spoofing, `setprop` abuse | FLAG + BLOCK |
| **Package integrity** | Wrong signing signature, unknown install source, modified APK/dex | BLOCK |
| **System hooks** | `setprop`, `resetprop`, `ptrace` evasion | FLAG + BLOCK |
| **Zygisk forks (all)** | Magisk built-in, Zygisk Next, ReZygisk, NeoZygisk, NyaZygisk, OnyxZygisk, VexZygisk, YukiZygisk, ZNNext | BLOCK |
| **Zygisk modules** | Shamiko, Zygisk-Assistant, NoHello, Treat Wheel, HMA-OSS, PlayIntegrityFix/Fork, Tricky Store | BLOCK |
| **Custom kernel** | Kernel strings, `/proc/version`, `/proc/cmdline`, bootloader unlocked, verified boot orange/red, dm-verity disabled, kptr_restrict=0, suspicious kernel modules | BLOCK |
| **SUSFS / susfs4ksu** | Kernel-level root hiding patches (KernelSU + SUSFS) | BLOCK |
| **Native injection** | `LD_PRELOAD`, anonymous executable memory, `ro.dalvik.vm.native.bridge`, mount namespaces | BLOCK |
| **Magisk daemon** | `magiskd`, `/sbin/.magisk`, `/data/adb/magisk`, sockets | BLOCK |

---

## 3. Root Manager Forks Detected (Complete List)

| Root Manager | Forks / Variants Detected |
|-------------|--------------------------|
| **Magisk** | Stable, Canary, Alpha (vvb2060), Delta/Kitsune (HuskyDG), Tanuki, KitsuneMagisk (Jordan fork) |
| **KernelSU** | Official, KernelSU Next, SukiSU Ultra, RKSU |
| **APatch** | Official APatch, APM, KPM kernel modules |
| **DirtyFrag / GhostLock** | Bootloader-unlock session root |
| **Legacy** | SuperSU, Magisk Manager, KingoRoot, etc. |
| **Root cloaking** | Shamiko, Zygisk-Assistant, NoHello, RootCloak, RootCloakPlus, HMA-OSS, Hide-My-Applist |

**Detection vectors:** installed packages, `/proc/*/cmdline` process scan, filesystem paths (`/data/adb/ksu`, `/data/adb/apatch`, `/sbin/.magisk`, etc.), kernel module names.

---

## 4. Custom Kernel Detection (Deep)

| Vector | What it checks | Catches |
|--------|---------------|---------|
| **Kernel osrelease** | `/proc/sys/kernel/osrelease` | kernelsu, apatch, kitsune, tanuki, susfs, lineage, graphene, calyx, etc. |
| **`/proc/version`** | Kernel build text | Custom kernel build strings, `-dirty` suffix |
| **`/proc/cmdline`** | Boot command line | `veritymode=eio/restart/none`, `selinux=permissive/disabled`, `kernelsu`, `apatch` |
| **Bootloader state** | `ro.boot.flash.locked`, `ro.boot.vbmeta.device_state`, `ro.boot.verifiedbootstate` | UNLOCKED bootloader, orange/red verified boot |
| **kptr_restrict** | `/proc/sys/kernel/kptr_restrict` | `0` = kernel pointers exposed (weakens ASLR, common on custom kernels) |
| **Kernel modules** | `/proc/modules` | kernelsu, apatch, kpm, susfs, sukisu, rksu loaded modules |
| **SUSFS** | `/data/adb/modules/susfs4ksu`, `/data/adb/modules/susfs`, `susfs.ko` | Kernel-level root hiding patch |

**Any custom kernel detection = +50 risk score + instant block in super-strict mode.**

---

## 5. SUSFS / susfs4ksu (Kernel-Level Root Hiding Patch)

SUSFS ("sus filesystem") is a kernel patch for KernelSU that hides root traces at the kernel level: hidden paths, mounts, spoofed `uname`/`stat`, map hiding, AVC log spoofing. The shield detects:

- `/data/adb/modules/susfs4ksu`
- `/data/adb/modules/susfs`
- `/data/adb/modules/ksu_susfs`
- `/system/lib/modules/susfs.ko` / `/vendor/lib/modules/susfs.ko`
- `/data/adb/modules/susfs_metamodule`

**SUSFS detection = instant root flag + block.** Even if SUSFS successfully hides root from other apps, this shield detects the patch itself.

---

## 6. Risk Scoring Weights

| Condition | Weight | Notes |
|-----------|--------|-------|
| Root detected (any binary/package/prop) | +40 | su, Magisk paths, test-keys |
| **Zygisk fork detected** | +50 | Active framework injection |
| **Custom kernel detected** | +50 | KernelSU, APatch, Kitsune, Tanuki, custom boot |
| **Root manager fork detected** | +45 | KernelSU, APatch, Magisk forks, SUSFS |
| Hook / LSPosed / Xposed / Frida / Substrate | +35 | Runtime instrumentation |
| Signature invalid (repacked/modified APK) | +30 | Not signed by your release cert |
| Install source unknown / sideloaded | +25 | Not from Play Store |
| Emulator detected | +30 | Goldfish, ranchu, QEMU |
| Debuggable build | +20 | `android:debuggable` or `ro.debuggable=1` |
| ADB enabled | +15 | Debug bridge accessible |
| Suspicious system props (setprop/resetprop abuse) | +20 | Root-hiding property overrides |
| High payment amount (≥ threshold) | +15 | `SUSPICIOUS_AMOUNT_THRESHOLD` |
| New device fingerprint | +10 | First payment on this device |
| Unusual hour (00:00–06:00) + high amount | +10 | Night-time large payment |

**Super-strict mode (`SUPER_STRICT_MODE = true`):** Any one of {root, Zygisk, custom kernel, root manager fork, hook, bad signature, bad install source, emulator, debuggable} blocks the app instantly and sends a silent alert to the admin SOC.

---

## 7. How to Integrate (Any Android App)

### Step 1 — Copy the package
Copy `com/appsecurity/shield/` into your app's Java/Kotlin source tree.

### Step 2 — Configure `SecurityConfig.kt`

Edit these values **before** building:

```kotlin
object SecurityConfig {
    // Kill the app immediately if any critical check fails.
    const val SUPER_STRICT_MODE = true

    // Risk score (0-100) at or above this triggers a silent admin alert.
    const val SUSPICIOUS_THRESHOLD = 40

    // Action/amount above this is auto-flagged.
    const val SUSPICIOUS_AMOUNT_THRESHOLD = 10_000.0

    // Your SOC / SIEM webhook endpoint (MUST be HTTPS in production).
    const val ADMIN_REPORT_ENDPOINT = "https://soc.your-app.example.com/v1/security/event"

    // SHA-256 of YOUR app's release signing certificate.
    // Get it via: keytool -printcert -jarfile your-app-release.apk | grep SHA256
    const val EXPECTED_SIGNATURE_SHA256 = "REPLACE_WITH_YOUR_RELEASE_CERT_SHA256"
}
```

### Step 3 — Initialize
In your `Application.onCreate()`:
```kotlin
SecurityShieldManager.init(this)
```

### Step 4 — Block on launch
In every launcher Activity `onCreate()` (and before sensitive actions):
```kotlin
SecurityShieldManager.blockIfCompromised(this)
```

### Step 5 — Trace payments/actions
Wrap any payment or sensitive action:
```kotlin
val assessment = SuspiciousPaymentTracker.trackPayment(
    context = this,
    paymentAmount = 50000.0,
    paymentMode = "UPI",
    appVersion = BuildConfig.VERSION_NAME
)
if (assessment.isSuspicious || assessment.isRooted || assessment.isZygiskDetected ||
    assessment.isCustomKernel || assessment.isRootManagerDetected || assessment.isHooked) {
    // Block locally / show generic error
}
```

---

## 8. Admin Trace Flow

1. User initiates payment/action → app runs full device integrity check (all layers: root, Zygisk, custom kernel, root manager, hooks, emulator, signature, install source, ADB, props).
2. If **any** critical check fails → action blocked locally, session terminated.
3. If checks pass but risk score ≥ `SUSPICIOUS_THRESHOLD`, the tracker:
   - Builds a **device fingerprint** (Build.SERIAL, ANDROID_ID, IMEI/MEID where permitted, model, brand, fingerprint, timestamp).
   - Assigns a **risk score** (0–100).
   - Silently POSTs an encrypted JSON payload to `ADMIN_REPORT_ENDPOINT`.
4. Admin dashboard receives: `deviceFingerprint`, `riskScore`, `reasons[]`, `paymentAmount`, `timestamp`, `ip`, `isRooted`, `isZygiskDetected`, `zygiskFork`, `isCustomKernel`, `kernelType`, `isRootManagerDetected`, `rootManagerName`, `isHooked`.
5. Admin can freeze the account / flag the user — the end user sees only a generic "transaction failed" message.

---

## 9. Example Admin Alert Payload (JSON)

```json
{
  "event": "SUSPICIOUS_ACTION",
  "timestamp": "2026-12-26T10:15:30Z",
  "deviceFingerprint": "a3f7c9e1-...",
  "riskScore": 95,
  "isSuspicious": true,
  "reasons": ["CUSTOM_KERNEL_VERSION:kernelsu", "ROOT_MANAGER_PACKAGE:com.kernelsu", "BOOTLOADER_UNLOCKED:ro.boot.flash.locked=0", "HIGH_AMOUNT:50000.0"],
  "isRooted": true,
  "isZygiskDetected": false,
  "zygiskFork": "",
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
  "appVersion": "4.2.1",
  "buildNumber": "104"
}
```

---

## 10. Why This Is "Impossible to Bypass" Locally

| Bypass technique | Why it fails against this shield |
|-----------------|----------------------------------|
| Rename Magisk APK | Package scan uses partial name match on ALL known forks |
| Hide root with DenyList | `/data/adb/modules` instant root; Zygisk native-bridge prop; anonymous exec memory |
| Zygisk Next / NeoZygisk / ReZygisk | 7-vector detection: native bridge prop, `/proc` process scan, loader `.so` files, `LD_PRELOAD`, anonymous memory, mount namespace, Magisk daemon sockets |
| KernelSU + SUSFS | KernelDetector checks `/proc/version`, kernel strings, bootloader state, SUSFS files, suspicious kernel modules |
| APatch | APatch paths (`/data/adb/apatch`, `kernelpatch.ko`), kernel modules |
| Magisk Delta / Kitsune / Tanuki | Package names (`io.github.jordan231111.magisk`, `com.tanuki.magisk`), kernel strings (`kitsune`, `tanuki`) |
| Custom kernel with spoofed uname | Bootloader state (`ro.boot.flash.locked`), verified boot state, dm-verity, kptr_restrict still expose it |
| resetprop / setprop abuse | Suspicious system properties scan catches overridden props |
| Frida / Gadget | Frida packages, Frida libraries in `/proc/self/maps`, Frida processes |
| LSPosed / Xposed | XposedBridge class loading, installed packages, process names |

**Critical reality:** No local check can bypass hardware-backed Play Integrity attestation (locked bootloader + certified OS). For maximum protection, **combine this shield with Google Play Integrity API** on your server. If Play Integrity returns MEETS_DEVICE_INTEGRITY = false, reject the session regardless of local results.

---

## 11. Recommendations for Admins

- Enable **Play Integrity API** (Google) server-side — hardware-backed attestation cannot be spoofed locally.
- Pin the admin endpoint certificate (TLS pinning).
- Encrypt the report payload (AES-GCM or TLS-only, never plain HTTP).
- Rate-limit the admin endpoint to avoid flooding.
- Review flagged devices within 15 minutes for high-risk payments.
- Combine with server-side device binding: bind each session to the fingerprint; invalidate on anomaly.
- **Never trust a device with custom kernel, Zygisk, or root manager detected** — these indicate active compromise frameworks.

---

**End of tracking.md — deploy the Kotlin files under `com/appsecurity/shield/` to protect any Android APK / APKS / XAPK.**
