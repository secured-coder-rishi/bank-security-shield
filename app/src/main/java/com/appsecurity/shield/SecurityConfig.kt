package com.appsecurity.shield

object SecurityConfig {

    const val SUPER_STRICT_MODE = true
    const val SUSPICIOUS_THRESHOLD = 30
    const val SUSPICIOUS_AMOUNT_THRESHOLD = 10_000.0
    const val ADMIN_REPORT_ENDPOINT = "https://soc.your-app.example.com/v1/security/event"
    const val EXPECTED_SIGNATURE_SHA256 = "REPLACE_WITH_YOUR_RELEASE_CERT_SHA256"

    val ROOT_MANAGER_PACKAGES = listOf(

        "com.topjohnwu.magisk",
        "com.topjohnwu.magisk.manager",

        "io.github.jordan231111.magisk",
        "com.topjohnwu.magisk.alpha",
        "com.topjohnwu.magisk.delta",
        "com.magisk.delta",
        "com.tanuki.magisk",
        "org.tanuki.magisk",

        "com.kernelsu",
        "org.kernelsu",
        "com.kernelsunext",
        "org.kernelsunext",
        "com.sukisu",
        "org.sukisu",
        "com.rksu",
        "org.rksu",

        "com.androidpatch.apatch",
        "org.apatch",
        "com.bmax121.apatch",

        "eu.chainfire.supersu",
        "com.noshufou.android.su",
        "com.thirdparty.superuser",
        "com.koushikdutta.superuser",
        "com.zachspong.temprootremove",
        "com.ramdroid.appquarantine",
        "com.github.android_root_visibility",
        "com.dimonvideo.luckypatcher",
        "com.android.lucky.patchers",
        "com.chelpus.luckypatcher",
        "com.xabcon.android.luckypatcher",
        "com.ronin.superuser",
        "com.saurik.substrate",
        "com.saurik.substrate.lite",
        "com.saurik.substrate.boot",
        "de.robv.android.xposed.installer",
        "com.koushikdutta.rommanager",
        "com.koushikdutta.rommanager.license",
        "com.joeykrim.rootcheck",
        "com.joeykrim.rootcheckfree",
        "com.noshufou.android.su.elite",
        "com.koushikdutta.rommanager.clockworkmod",

        "org.lsposed.shamiko",
        "com.snake4.zygiskassistant",
        "com.mhmrdd.nohello",
        "com.devadvance.rootcloak",
        "com.devadvance.rootcloakplus",
        "com.hma.oss",
        "com.frknkrc44.hmaoss",
        "dr.tsng.hidemyapplist",
        "org.lsposed.hidemyapplist",

        "com.kowx712.playintegrityfix",
        "org.osm0sis.playintegrityfork",
        "com.trickystore",
        "com.tricky.store"
    )

    val ROOT_MANAGER_PROCESS_NAMES = listOf(
        "magisk", "magiskd", "magiskinit", "magiskboot", "magiskhide",
        "kitsune", "tanuki", "magiskdelta",
        "kernelsu", "ksud", "ksu", "kernelsunext", "sukisu", "rksu",
        "apatch", "kernelpatch", "kpm", "apm",
        "supersu", "superuser", "su",
        "dirtyfrag", "ghostlock",
        "susfs", "ksu_susfs", "susfs4ksu",
        "zygisk", "zygiskd", "zygisknext", "rezygisk", "neozygisk",
        "nyazygisk", "onyxzygisk", "vexzygisk", "yukizygisk", "znnext",
        "shamiko", "frida-server", "frida-gadget", "gadget"
    )

    val ROOT_MANAGER_PATHS = listOf(

        "/sbin/.magisk", "/sbin/.magisk/magisk", "/sbin/.magisk/mirror",
        "/data/adb/magisk", "/data/adb/magisk/magisk", "/data/adb/magisk/magiskd",
        "/data/adb/magisk/magiskinit", "/data/adb/magisk/magiskboot",
        "/data/adb/magisk.db", "/data/adb/magisk.img",
        "/cache/magisk", "/data/adb/magisk.apk",

        "/data/adb/modules/kitsune", "/data/adb/modules/tanuki",
        "/data/adb/modules/magiskdelta",

        "/data/adb/ksu", "/data/adb/ksud",
        "/data/adb/modules/kernelsu", "/data/adb/modules/kernelsunext",
        "/data/adb/modules/sukisu", "/data/adb/modules/rksu",

        "/data/adb/apatch", "/data/adb/apatch_modules",
        "/data/adb/modules/apatch", "/data/adb/modules/kpm",

        "/data/adb/modules", "/data/adb/zygisk", "/data/adb/aplist",
        "/data/adb/deny.list", "/data/adb/ksud", "/data/adb/tricky_stpre"
    )

    val SUSFS_PATHS = listOf(
        "/data/adb/modules/susfs4ksu",
        "/data/adb/modules/susfs",
        "/data/adb/modules/ksu_susfs",
        "/system/lib/modules/susfs.ko",
        "/vendor/lib/modules/susfs.ko",
        "/data/adb/modules/susfs_metamodule"
    )

    val CUSTOM_KERNEL_STRINGS = listOf(
        "kernelsu", "ksu", "apatch", "kernelpatch", "sukisu", "rksu",
        "kitsune", "tanuki", "magiskdelta", "dirtyfrag", "ghostlock",
        "susfs", "zygisknext", "rezygisk", "neozygisk",
        "custom", "dirty", "test", "debug", "unsigned",
        "lineage", "pixel-experience", "crDroid", "evolution", "project elixir",
        "exthm", "bliss", "derpfest", "corvus", "crust", "iodé", "graphene",
        "calyx", "replicant", "copperhead"
    )

    val CUSTOM_KERNEL_CMDLINE = listOf(
        "androidboot.veritymode=eio",
        "androidboot.veritymode=restart",
        "androidboot.verity=none",
        "androidboot.selinux=permissive",
        "androidboot.selinux=disabled",
        "selinux=0", "enforcing=0",
        "kernelsu", "apatch", "susfs"
    )

    val SUSPICIOUS_KERNEL_MODULES = listOf(
        "kernelsu", "ksu", "apatch", "kernelpatch", "kpm", "susfs",
        "sukisu", "rksu", "magisk", "zygisk"
    )

    val SU_PATHS = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su",
        "/system/bin/.ext/.su", "/system/usr/we-need-root/su",
        "/system/etc/su", "/data/local/su", "/data/local/xbin/su",
        "/data/local/bin/su", "/data/app/eu.chainfire.supersu*/",
        "/system/sd/xbin/su", "/system/bin/failsafe/su",
        "/data/local/tmp/su",

        "/data/adb/magisk", "/data/adb/modules", "/data/adb/zygisk",
        "/data/adb/aplist", "/data/adb/deny.list", "/data/adb/ksud",
        "/data/adb/tricky_stpre", "/data/adb/magisk.apk",
        "/data/adb/magisk_merge", "/data/adb/magisk_debug",
        "/data/adb/magisk.img", "/data/adb/magisk.db", "/data/adb/modules.d",
        "/sbin/.magisk", "/cache/magisk",

        "/data/adb/ksu", "/data/adb/apatch", "/data/adb/apatch_modules",

        "/debug_ramdisk/.magisk", "/data/adb/magisk/zips",
        "/data/adb/magisk/magisk", "/data/adb/magisk/boot.img",
        "/data/adb/magisk/init"
    )

    val ZYGISK_PATHS = listOf(
        "/data/adb/modules/*/zygisk/lib",
        "/data/adb/modules/*/zygisk/loader32.so",
        "/data/adb/modules/*/zygisk/loader64.so",
        "/data/adb/modules/*/lib/arm64/libzygisk.so",
        "/data/adb/modules/*/lib/arm/libzygisk.so",
        "/data/adb/modules/*/lib/x86_64/libzygisk.so",
        "/data/adb/modules/*/lib/x86/libzygisk.so",
        "/data/adb/magisk/zygisk",
        "/data/adb/magisk/zygisk/loader32.so",
        "/data/adb/magisk/zygisk/loader64.so",
        "/data/adb/magisk/zygisk/libzygisk.so",
        "/data/adb/modules/*/module.prop",
        "/data/adb/modules/*/system.prop",
        "/data/adb/modules/*/post-fs-data.sh",
        "/data/adb/modules/*/service.sh",
        "/data/adb/modules/shamiko",
        "/data/adb/modules/zygisk-assistant",
        "/data/adb/modules/nohello",
        "/data/adb/modules/treatwheel",
        "/data/adb/modules/hma_oss_zygisk",
        "/data/adb/modules/playintegrityfix",
        "/data/adb/modules/playintegrityfork"
    )

    val ZYGISK_FORK_PACKAGES = listOf(
        "app.zygisknext", "com.drtsng.zygisknext", "org.lsposed.zygisknext",
        "com.performanc.rezygisk", "org.rezygisk",
        "com.jingmatrix.neozygisk", "org.neozygisk",
        "com.hsskyboy.nyazygisk", "com.nkbe.nyazygisk",
        "com.onyxzygisk", "org.onyxzygisk",
        "com.lxyaox.vexzygisk", "org.vexzygisk",
        "com.rouyashiki.yukizygisk", "org.yukizygisk",
        "com.verybaad.znnext", "org.znnext"
    )

    val ZYGISK_MODULE_IDS = listOf(
        "zygisk", "zygisknext", "rezygisk", "neozygisk", "nyazygisk",
        "onyxzygisk", "vexzygisk", "yukizygisk", "znnext",
        "shamiko", "playintegrityfix", "playintegrityfork",
        "zygisk-assistant", "nohello", "treatwheel", "hma_oss_zygisk",
        "trickystore", "susfs4ksu", "susfs"
    )

    val FRIDA_PACKAGES = listOf(
        "re.frida.server", "re.frida.gadget", "re.frida", "frida",
        "frida-server", "frida-gadget", "com.frida", "io.frida"
    )
    val FRIDA_LIBRARIES = listOf(
        "frida-gadget", "frida-server", "libfrida-gadget.so", "libfrida.so",
        "gadget", "frida-agent", "frida-core", "frida-java"
    )

    val XPosed_LSPosed_PACKAGES = listOf(
        "de.robv.android.xposed", "de.robv.android.xposed.installer",
        "org.lsposed.lsposed", "org.lsposed.manager", "org.lsposed.xposed",
        "me.weisho.exp", "me.weisho.exposed", "com.saurik.substrate"
    )
    val XPOSED_CLASS_MARKERS = listOf(
        "de.robv.android.xposed.XposedBridge",
        "de.robv.android.xposed.IXposedHookLoadPackage",
        "org.lsposed.lsposed.XposedBridge",
        "org.lsposed.lsposed.core.XposedBridge",
        "me.weisho.exp.XposedBridge",
        "com.saurik.substrate.MS",
        "com.saurik.substrate.MS$2",
        "XposedBridge", "XposedBridgeHook", "XposedHelpers",
        "org.lsposed.hiddenapibypass"
    )

    val SUSPICIOUS_SYSTEM_PROPERTIES = mapOf(
        "ro.debuggable" to "1",
        "ro.secure" to "0",
        "ro.build.type" to "userdebug",
        "ro.build.tags" to "test-keys",
        "ro.build.selinux" to "0",
        "init.svc.adbd" to "running",
        "service.adb.root" to "1",
        "ro.kernel.qemu" to "1",
        "ro.hardware" to "goldfish",
        "ro.hardware" to "ranchu",
        "ro.hardware" to "vbox86",
        "ro.hardware" to "vbox86f",
        "ro.product.model" to "sdk",
        "ro.product.model" to "google_sdk",
        "ro.product.model" to "Emulator",
        "ro.product.model" to "Android SDK built for x86",
        "ro.dalvik.vm.native.bridge" to null,
        "magisk.version" to null,
        "magisk.debug" to null,
        "init.magisk.version" to null,
        "init.magisk.versioncode" to null,
        "persist.sys.magisk" to "1",
        "persist.sys.root_access" to "1",
        "ro.rooted" to "1",
        "ro.build.rooted" to "1",
        "ro.boot.flash.locked" to "0",
        "ro.boot.vbmeta.device_state" to null,
        "ro.boot.verifiedbootstate" to null
    )

    val ROOT_PACKAGE_NAMES = listOf(
        "com.noshufou.android.su", "com.thirdparty.superuser",
        "eu.chainfire.supersu", "com.koushikdutta.superuser",
        "com.zachspong.temprootremove", "com.ramdroid.appquarantine",
        "com.github.android_root_visibility",
        "com.topjohnwu.magisk", "com.topjohnwu.magisk.manager",
        "io.github.jordan231111.magisk",
        "com.kernelsu", "org.kernelsu", "com.kernelsunext", "org.kernelsunext",
        "com.sukisu", "org.sukisu", "com.rksu", "org.rksu",
        "com.androidpatch.apatch", "org.apatch", "com.bmax121.apatch",
        "com.dimonvideo.luckypatcher", "com.android.lucky.patchers",
        "com.chelpus.luckypatcher", "com.xabcon.android.luckypatcher",
        "com.ronin.superuser", "com.saurik.substrate",
        "com.saurik.substrate.lite", "com.saurik.substrate.boot",
        "de.robv.android.xposed.installer",
        "com.koushikdutta.rommanager", "com.koushikdutta.rommanager.license",
        "com.joeykrim.rootcheck", "com.joeykrim.rootcheckfree",
        "com.noshufou.android.su.elite",
        "com.koushikdutta.rommanager.clockworkmod",
        "org.lsposed.shamiko", "com.snake4.zygiskassistant",
        "com.mhmrdd.nohello", "com.devadvance.rootcloak",
        "com.devadvance.rootcloakplus", "com.hma.oss",
        "com.frknkrc44.hmaoss", "dr.tsng.hidemyapplist",
        "org.lsposed.hidemyapplist",
        "com.kowx712.playintegrityfix", "org.osm0sis.playintegrityfork",
        "com.trickystore", "com.tricky.store"
    )
    val ROOT_CLOAKING_PACKAGES = listOf(
        "com.topjohnwu.magisk", "com.topjohnwu.magisk.manager",
        "org.lsposed.shamiko", "com.snake4.zygiskassistant",
        "com.mhmrdd.nohello", "com.devadvance.rootcloak",
        "com.devadvance.rootcloakplus", "com.hma.oss",
        "com.frknkrc44.hmaoss"
    )

    val ANALYSIS_TOOL_PROCESSES = listOf(
        "frida", "gadget", "xposed", "riru", "substrate",
        "dirtyfrag", "ghostlock", "susfs", "ksud",
        "magiskd", "magiskinit", "magiskboot",
        "kernelsu", "apatch", "kernelpatch", "kpm",
        "sukisu", "rksu", "kitsune", "tanuki",
        "luckypatcher", "rootcloak", "shamiko",
        "hidemyapplist", "hma_oss", "playintegrity"
    )

    const val CERT_PINNING_ENABLED = true
    const val SOC_ENDPOINT_PIN_SHA256 = "REPLACE_WITH_SOC_CERT_SHA256"
    const val AI_ENDPOINT_PIN_SHA256 = "REPLACE_WITH_AI_CERT_SHA256"
    const val PLAY_INTEGRITY_ENABLED = true

    const val PLAY_INTEGRITY_API_KEY = "REPLACE_WITH_PLAY_INTEGRITY_API_KEY"
    const val IMEI_BLOCKLIST_ENABLED = true
    const val BLOCKLIST_RETENTION_DAYS = 90
    const val AUTO_UNBLOCK_ON_CLEAN = false

    const val INFO_TXT_ENABLED = true
}
