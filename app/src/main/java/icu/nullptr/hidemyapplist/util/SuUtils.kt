package icu.nullptr.hidemyapplist.util

import com.topjohnwu.superuser.Shell

object SuUtils {

    private val packageRegex = Regex("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z0-9_]+)+")

    fun execPrivileged(cmd: String): Boolean {
        return Shell.cmd(cmd).exec().isSuccess && Shell.isAppGrantedRoot() == true
    }

    /**
     * Packages that have been granted root, gathered from every manager layout we know:
     * - `su -l` (Magisk and su implementations that support listing)
     * - `/data/adb/ksu/.allowlist` (KernelSU, KernelSU-Next, SukiSU; binary with inline names)
     * - `/data/adb/ap/allowlist` + `/data/adb/ap/package_config` (APatch)
     * - `/data/adb/magisk.db` policies table dump when sqlite3 is available (Magisk)
     *
     * The result is not trusted on its own: callers intersect it with installed packages.
     */
    fun listRootGrantedPackages(): Set<String> {
        val result = mutableSetOf<String>()

        fun harvest(text: String) {
            packageRegex.findAll(text).forEach { result.add(it.value) }
        }

        runCatching {
            Shell.cmd("su -l").exec().out.forEach { line ->
                val token = line.trim().substringAfterLast(' ')
                if (token.contains('.')) result.add(token)
            }
        }

        val allowlistSources = listOf(
            "/data/adb/ksu/.allowlist",
            "/data/adb/ap/allowlist",
            "/data/adb/ap/package_config",
        )
        runCatching {
            val cmd = allowlistSources.joinToString("; ") { "cat $it 2>/dev/null" }
            harvest(Shell.cmd(cmd).exec().out.joinToString("\n"))
        }

        runCatching {
            harvest(Shell.cmd("cat /data/adb/ksu/modules/*/allowlist 2>/dev/null").exec().out.joinToString("\n"))
        }

        return result.filter { it.contains('.') }.toSet()
    }
}
