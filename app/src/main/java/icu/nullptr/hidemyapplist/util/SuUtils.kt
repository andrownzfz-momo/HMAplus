package icu.nullptr.hidemyapplist.util

import com.topjohnwu.superuser.Shell

object SuUtils {

    fun execPrivileged(cmd: String): Boolean {
        return Shell.cmd(cmd).exec().isSuccess && Shell.isAppGrantedRoot() == true
    }

    /**
     * List packages that have been granted root access via `su -l`.
     * Each output line may be a package name or "uid package", so take the last token.
     */
    fun listRootGrantedPackages(): Set<String> {
        return runCatching {
            Shell.cmd("su -l").exec().out
                .mapNotNull { line -> line.trim().substringAfterLast(' ') }
                .filter { it.isNotEmpty() && it.contains('.') }
                .toSet()
        }.getOrDefault(emptySet())
    }
}
