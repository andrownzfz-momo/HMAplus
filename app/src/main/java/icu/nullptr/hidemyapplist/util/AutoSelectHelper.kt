package icu.nullptr.hidemyapplist.util

import android.content.pm.PackageManager
import icu.nullptr.hidemyapplist.common.Constants
import icu.nullptr.hidemyapplist.common.JsonConfig
import icu.nullptr.hidemyapplist.hmaApp
import icu.nullptr.hidemyapplist.service.ConfigManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext

object AutoSelectHelper {

    /** Blacklist template used by the one-tap actions. */
    const val BLACKLIST_TEMPLATE = "黑名单"

    /** Well-known root / module management packages that should be hidden. */
    private val rootToolPackages = setOf(
        // LSPosed
        "org.lsposed.manager",
        "org.lsposed.daemon",
        // KernelSU family
        "me.weishu.kernelsu",
        "top.ksu",
        "com.dergoogler.mmrl",
        "io.github.a13e300.ksuwebui",
        // Magisk / APatch
        "com.topjohnwu.magisk",
        "me.bmax.apatch",
    )

    /**
     * Keyword fragments that identify detection-sensitive apps (banks, payments,
     * 交管12123, etc.) that scan for root / Xposed. Kept specific enough to avoid
     * matching unrelated packages such as "...payload".
     */
    private val detectionKeywords = listOf(
        "bank",
        "icbc",
        "ccb",
        "unionpay",
        "alipay",
        "jt12123",
        "mobilebank",
        "payment",
        "paypal",
        "nextpay",
        "mipay",
        "fingerprintpay",
        "finance",
        "creditcard",
    )

    @Volatile
    private var rootGrantedCache: Set<String>? = null

    /**
     * An app is an Xposed/LSPosed module when it declares the `xposedmodule` meta-data.
     * The value is a Boolean in most modules but a string in some, so any value other
     * than an explicit "false"/false counts as a module.
     */
    fun isXposedModule(packageName: String): Boolean {
        return runCatching {
            val info = hmaApp.packageManager.getApplicationInfo(packageName, PackageManager.GET_META_DATA)
            val meta = info.metaData ?: return false
            if (!meta.containsKey("xposedmodule")) return false
            when (val value = meta.get("xposedmodule")) {
                null -> false
                is Boolean -> value
                else -> !value.toString().equals("false", ignoreCase = true)
            }
        }.getOrDefault(false)
    }

    /**
     * Hidden targets for the blacklist: root/module tools, LSPosed modules,
     * root-granted apps, and HMA itself.
     */
    suspend fun getAutoSelectPackages(): Set<String> = withContext(Dispatchers.IO) {
        val installed = PackageHelper.appList.first()
        val rootGranted = rootGrantedCache ?: SuUtils.listRootGrantedPackages().also { rootGrantedCache = it }
        installed.filter { pkg ->
            pkg !in Constants.packagesShouldNotHide &&
                (pkg in rootToolPackages ||
                    pkg == Constants.APP_PACKAGE_NAME ||
                    isXposedModule(pkg) ||
                    pkg in rootGranted)
        }.toSet()
    }

    /** Installed bank / detection apps matched by package-name keyword. */
    suspend fun getPresetDetectionPackages(): Set<String> = withContext(Dispatchers.IO) {
        PackageHelper.appList.first().filter { pkg ->
            pkg !in Constants.packagesShouldNotHide &&
                detectionKeywords.any { pkg.lowercase().contains(it) }
        }.toSet()
    }

    /**
     * 一键开启黑名单: merge the hidden targets into the blacklist template.
     * Existing template entries are preserved.
     *
     * @return number of newly added entries
     */
    suspend fun applyBlacklistTemplate(): Int = withContext(Dispatchers.IO) {
        val targets = getAutoSelectPackages()
        val existing = ConfigManager.getTemplateTargetAppList(BLACKLIST_TEMPLATE).toMutableSet()
        val before = existing.size
        existing.addAll(targets)
        if (!ConfigManager.hasTemplate(BLACKLIST_TEMPLATE) || existing.size != before) {
            ConfigManager.updateTemplate(BLACKLIST_TEMPLATE, JsonConfig.Template(false, existing))
        }
        existing.size - before
    }

    /**
     * 一键开启银行类: enable every installed bank / detection app as a hide scope
     * target and apply the blacklist template to it.
     *
     * @return number of apps changed
     */
    suspend fun applyBanksWithBlacklist(): Int = withContext(Dispatchers.IO) {
        applyBlacklistTemplate()
        var changed = 0
        getPresetDetectionPackages().forEach { pkg ->
            val existing = ConfigManager.getAppConfig(pkg)
            if (existing != null && !existing.useWhitelist &&
                existing.applyTemplates.contains(BLACKLIST_TEMPLATE)
            ) return@forEach
            val cfg = existing?.copy() ?: JsonConfig.AppConfig()
            cfg.useWhitelist = false
            cfg.applyTemplates.add(BLACKLIST_TEMPLATE)
            ConfigManager.setAppConfig(pkg, cfg)
            changed++
        }
        changed
    }

    /**
     * 启用黑名单的App: apply the blacklist template to every enabled blacklist-mode
     * scope app. HMA itself is skipped so its own app list stays complete.
     *
     * @return number of apps changed
     */
    suspend fun applyBlacklistToScope(): Int = withContext(Dispatchers.IO) {
        applyBlacklistTemplate()
        var changed = 0
        PackageHelper.appList.first().forEach { pkg ->
            if (pkg == Constants.APP_PACKAGE_NAME) return@forEach
            val cfg = ConfigManager.getAppConfig(pkg) ?: return@forEach
            if (cfg.useWhitelist || cfg.applyTemplates.contains(BLACKLIST_TEMPLATE)) return@forEach
            cfg.applyTemplates.add(BLACKLIST_TEMPLATE)
            ConfigManager.setAppConfig(pkg, cfg)
            changed++
        }
        changed
    }
}
