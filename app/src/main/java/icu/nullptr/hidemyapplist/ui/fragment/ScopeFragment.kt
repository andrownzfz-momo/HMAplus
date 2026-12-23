package icu.nullptr.hidemyapplist.ui.fragment

import android.os.Bundle
import android.view.MenuItem
import androidx.fragment.app.setFragmentResult
import androidx.lifecycle.lifecycleScope
import androidx.navigation.fragment.navArgs
import com.nullptr.hma.R
import icu.nullptr.hidemyapplist.ui.adapter.AppScopeAdapter
import icu.nullptr.hidemyapplist.ui.util.makeToast
import icu.nullptr.hidemyapplist.ui.util.navController
import icu.nullptr.hidemyapplist.util.AutoSelectHelper
import kotlinx.coroutines.launch

class ScopeFragment : AppSelectFragment() {

    private lateinit var checked: MutableSet<String>

    override val firstComparator: Comparator<String> = Comparator.comparing { !checked.contains(it) }

    override val appMenuRes: Int = R.menu.menu_scope

    override val adapter by lazy {
        val args by navArgs<ScopeFragmentArgs>()
        checked = args.checked.toMutableSet()
        // Show all installed apps so users can pick which apps to apply the template to,
        // even when nothing has been applied yet (otherwise the list would be empty).
        AppScopeAdapter(checked, null)
    }

    /** One tap: check every LSPosed module, root manager and root-granted app. */
    private fun selectModulesAndRoot() {
        lifecycleScope.launch {
            val packages = AutoSelectHelper.getAutoSelectPackages()
            var added = 0
            packages.forEach { if (checked.add(it)) added++ }
            refreshList()
            makeToast(
                if (added > 0) getString(R.string.select_modules_root_done, added)
                else getString(R.string.select_modules_root_none)
            )
        }
    }

    override fun onMenuOptionSelected(item: MenuItem) {
        if (item.itemId == R.id.menu_select_modules_root) {
            selectModulesAndRoot()
            return
        }
        super.onMenuOptionSelected(item)
    }

    override fun onBack() {
        setFragmentResult("app_select", Bundle().apply {
            putStringArrayList("checked", ArrayList(checked))
        })
        navController.navigateUp()
    }
}
