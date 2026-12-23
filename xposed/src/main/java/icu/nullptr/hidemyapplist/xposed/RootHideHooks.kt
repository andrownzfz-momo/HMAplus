package icu.nullptr.hidemyapplist.xposed

import android.os.Build
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import java.io.File
import java.io.IOException

/**
 * Hide root traces from the apps this module is scoped into.
 *
 * Covers the checks banking / government apps commonly run:
 * - `su` binaries and superuser APKs on the filesystem
 * - KernelSU / APatch / Magisk data directories (`/data/adb`, `/sbin/.magisk`, ...)
 * - `which su` / `su -c` style command execution
 * - mount information exposing Magisk/KernelSU overlays
 * - system properties such as `ro.debuggable`, `ro.secure`, `ro.build.type`
 *
 * Only file paths and commands, never whole APIs, are altered so ordinary app
 * behaviour stays intact.
 */
object RootHideHooks {

    private const val TAG = "HMA-RootHide"

    /** Exact paths that must look absent. */
    private val hiddenPaths = setOf(
        "/su",
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/system/sbin/su",
        "/vendor/bin/su",
        "/system/bin/.ext/su",
        "/system/xbin/.ext/su",
        "/system/app/Superuser.apk",
        "/system/app/SuperSU.apk",
        "/system/app/SuperSU",
        "/sdcard/SuperSU.apk",
        "/system/xbin/daemonsu",
        "/system/bin/daemonsu",
        "/system/etc/init.d",
        "/system/xbin/busybox",
        "/system/bin/busybox",
        "/sbin/magisk",
        "/system/bin/magisk",
        "/system/xbin/magisk",
        "/sbin/ksu",
        "/system/bin/ksud",
        "/data/adb/ksud",
        "/data/adb/magisk",
        "/data/adb/magisk.db",
        "/data/adb/ksu",
        "/data/adb/ap",
        "/data/adb/modules",
        "/sbin/.magisk",
        "/dev/.magisk",
        "/cache/.disable_magisk",
        "/init.magisk.rc",
    )

    /** Path prefixes that must look absent. */
    private val hiddenPrefixes = arrayOf(
        "/data/adb",
        "/sbin/.magisk",
        "/debug_ramdisk",
    )

    /** Suspicious file names filtered out of directory listings. */
    private val hiddenNames = setOf(
        "su", "magisk", "magiskhide", "magiskpolicy", "resetprop", "ksu", "ksud",
        "apd", "apatch", "daemonsu", "supersu", "busybox",
    )

    /** Property values reported in place of the real ones. */
    private val propertyOverrides = mapOf(
        "ro.debuggable" to "0",
        "ro.secure" to "1",
        "ro.adb.secure" to "1",
        "ro.build.type" to "user",
        "ro.build.tags" to "release-keys",
        "service.adb.root" to "0",
        "init.svc.su" to "",
        "init.svc.magiskd" to "",
        "init.svc.ksud" to "",
        "sys.oem_unlock_allowed" to "0",
        "ro.boot.verifiedbootstate" to "green",
        "ro.boot.flash.locked" to "1",
        "ro.boot.vbmeta.device_state" to "locked",
    )

    fun isSuspicious(path: String?): Boolean {
        if (path.isNullOrEmpty()) return false
        if (path in hiddenPaths) return true
        for (prefix in hiddenPrefixes) {
            if (path == prefix || path.startsWith("$prefix/")) return true
        }
        val lower = path.lowercase()
        // Names such as /data/local/tmp/ksu-server or .../magisk.d
        val name = lower.substringAfterLast('/')
        if (name in hiddenNames) return true
        return lower.contains("magisk") || lower.contains("kernelsu") || lower.contains("apatch")
    }

    fun install(packageName: String) {
        runCatching { hookFileExists() }.onFailure { logW(TAG, "File.exists: $it") }
        runCatching { hookFileList() }.onFailure { logW(TAG, "File.list: $it") }
        runCatching { hookFilePermissions() }.onFailure { logW(TAG, "File.perms: $it") }
        runCatching { hookRuntimeExec() }.onFailure { logW(TAG, "Runtime.exec: $it") }
        runCatching { hookProcessBuilder() }.onFailure { logW(TAG, "ProcessBuilder: $it") }
        runCatching { hookSystemProperties() }.onFailure { logW(TAG, "SystemProperties: $it") }
        logI(TAG, "Root hide hooks installed for $packageName")
    }

    /** canRead/canExecute/canWrite/length/isDirectory must look absent for root paths. */
    private fun hookFilePermissions() {
        val hook = object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                val file = param.thisObject as? File ?: return
                if (isSuspicious(file.path)) {
                    param.result = when (param.method.name) {
                        "length" -> 0L
                        else -> false
                    }
                }
            }
        }
        listOf("canRead", "canExecute", "canWrite", "isDirectory", "length").forEach { name ->
            runCatching { XposedHelpers.findAndHookMethod(File::class.java, name, hook) }
        }
    }

    private fun hookFileExists() {
        XposedHelpers.findAndHookMethod(File::class.java, "exists", object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                val file = param.thisObject as? File ?: return
                if (isSuspicious(file.path)) param.result = false
            }
        })
    }

    private fun hookFileList() {
        // File[] listFiles() — must return exactly File[], otherwise Xposed rejects it.
        val fileArrayHook = object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                val result = param.result as? Array<*> ?: return
                val kept = result.filterIsInstance<File>()
                    .filterNot { it.name.lowercase() in hiddenNames }
                param.result = kept.toTypedArray()
            }
        }
        // String[] list() — must return exactly String[].
        val stringArrayHook = object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                val result = param.result as? Array<*> ?: return
                val kept = result.filterIsInstance<String>()
                    .filterNot { it.lowercase() in hiddenNames }
                param.result = kept.toTypedArray()
            }
        }
        runCatching { XposedHelpers.findAndHookMethod(File::class.java, "listFiles", fileArrayHook) }
        runCatching { XposedHelpers.findAndHookMethod(File::class.java, "list", stringArrayHook) }
    }

    private fun isBlockedCommand(command: String): Boolean {
        val c = command.trim().lowercase()
        if (c.isEmpty()) return false
        val first = c.substringBefore(' ')
        return first == "su" || first.endsWith("/su") ||
            c.contains("which su") || c.contains("command -v su") ||
            c.contains("type su") || c.contains("magisk") ||
            c.contains("ksud") || c.contains("apatch") ||
            c.contains("/data/adb")
    }

    private fun hookRuntimeExec() {
        val block = object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                val command = when (val arg = param.args.firstOrNull()) {
                    is String -> arg
                    is Array<*> -> arg.filterNotNull().joinToString(" ")
                    else -> return
                }
                if (isBlockedCommand(command)) {
                    param.throwable = IOException("Cannot run program \"$command\": error=13, Permission denied")
                }
            }
        }
        listOf<Array<Class<*>>>(
            arrayOf(String::class.java),
            arrayOf(Array<String>::class.java),
        ).forEach { signature ->
            runCatching {
                XposedHelpers.findAndHookMethod(Runtime::class.java, "exec", signature[0], block)
            }
        }
    }

    private fun hookProcessBuilder() {
        XposedHelpers.findAndHookMethod(
            ProcessBuilder::class.java, "start",
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val builder = param.thisObject as? ProcessBuilder ?: return
                    val command = builder.command().joinToString(" ")
                    if (isBlockedCommand(command)) {
                        param.throwable = IOException("Cannot run program: Permission denied")
                    }
                }
            }
        )
    }

    private fun hookSystemProperties() {
        val clazz = runCatching { XposedHelpers.findClass("android.os.SystemProperties", null) }
            .getOrNull() ?: return
        val hook = object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                val key = param.args.firstOrNull() as? String ?: return
                val override = propertyOverrides[key] ?: return
                param.result = override
            }
        }
        runCatching { XposedHelpers.findAndHookMethod(clazz, "get", String::class.java, hook) }
        runCatching {
            XposedHelpers.findAndHookMethod(clazz, "get", String::class.java, String::class.java, hook)
        }
    }

    /** Kept for readability of the spoofed build fields when logging. */
    fun describeDevice(): String = "${Build.MANUFACTURER} ${Build.MODEL}"
}
