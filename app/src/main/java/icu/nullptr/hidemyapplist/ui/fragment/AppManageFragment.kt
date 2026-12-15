package icu.nullptr.hidemyapplist.ui.fragment

import android.os.Bundle
import android.view.MenuItem
import android.view.View
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.google.android.material.transition.MaterialSharedAxis
import com.nullptr.hma.R
import icu.nullptr.hidemyapplist.service.ConfigManager
import icu.nullptr.hidemyapplist.ui.adapter.AppManageAdapter
import icu.nullptr.hidemyapplist.ui.util.makeToast
import icu.nullptr.hidemyapplist.ui.util.navController
import icu.nullptr.hidemyapplist.util.AutoSelectHelper
import kotlinx.coroutines.launch

class AppManageFragment : AppSelectFragment() {

    override val firstComparator: Comparator<String> = Comparator.comparing(ConfigManager::isHideEnabled).reversed()

    override val appMenuRes: Int = R.menu.menu_app_manage

    override val adapter = AppManageAdapter {
        val args = AppSettingsFragmentArgs(it)
        navController.navigate(R.id.nav_app_settings, args.toBundle())
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enterTransition = MaterialSharedAxis(MaterialSharedAxis.Z, true)
        returnTransition = MaterialSharedAxis(MaterialSharedAxis.Z, false)
    }

    /** 预先预设: enable bank / detection apps with the blacklist when opened. */
    private fun runBanksPreset() {
        lifecycleScope.launch {
            val changed = AutoSelectHelper.applyBanksWithBlacklist()
            if (changed > 0) {
                refreshList()
                makeToast(getString(R.string.auto_banks_enabled, changed))
            }
        }
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        runBanksPreset()
    }

    override fun onMenuOptionSelected(item: MenuItem) {
        when (item.itemId) {
            R.id.menu_auto_blacklist -> lifecycleScope.launch {
                val added = AutoSelectHelper.applyBlacklistTemplate()
                makeToast(
                    if (added > 0) getString(R.string.auto_blacklist_added, added)
                    else getString(R.string.auto_blacklist_none)
                )
            }
            R.id.menu_auto_banks -> lifecycleScope.launch {
                val changed = AutoSelectHelper.applyBanksWithBlacklist()
                if (changed > 0) {
                    refreshList()
                    makeToast(getString(R.string.auto_banks_enabled, changed))
                } else {
                    val banks = AutoSelectHelper.getPresetDetectionPackages()
                    makeToast(
                        if (banks.isEmpty()) getString(R.string.auto_banks_none)
                        else getString(R.string.auto_banks_already)
                    )
                }
            }
            R.id.menu_apply_blacklist -> lifecycleScope.launch {
                val changed = AutoSelectHelper.applyBlacklistToScope()
                if (changed > 0) refreshList()
                makeToast(
                    if (changed > 0) getString(R.string.apply_blacklist_done, changed)
                    else getString(R.string.apply_blacklist_none)
                )
            }
            else -> super.onMenuOptionSelected(item)
        }
    }
}
