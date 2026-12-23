package icu.nullptr.hidemyapplist.xposed

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.NetworkInfo
import android.net.NetworkRequest
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedHelpers
import java.net.NetworkInterface

/**
 * Hide VPN presence from the apps this module is scoped into by LSPosed.
 *
 * Ported from NoVPNDetect (github.com/RuslanUC/NoVPNDetect, originally
 * yuri-project/novpndetect on Bitbucket), with two original bugs fixed:
 * - NetworkInterface.getByName assigned a null argument for unseen interfaces
 *   (broke lookups of normal interfaces such as wlan0);
 * - NetworkInterface.isUp compared against the already-renamed interface name,
 *   so VPN interfaces were never reported as down.
 * Per-call debug logging from the original was dropped.
 */
object VpnHideHooks {

    private const val TAG = "HMA-VpnHide"

    /** Stable random replacement names: tun0 -> e.g. "k3f9". */
    private val renamedInterfaces = HashMap<String, String>()

    private fun randomName(length: Int): String {
        val chars = "abcdefghijklmnopqrstuvwxyz0123456789"
        return (1..length).map { chars.random() }.joinToString("")
    }

    private fun isVpnName(name: String?): Boolean =
        name != null && (name.startsWith("tun") || name.startsWith("ppp") || name.startsWith("pptp"))

    fun install(packageName: String) {
        runCatching { hookConnectivityManager() }
            .onFailure { logW(TAG, "hookConnectivityManager: $it") }
        runCatching { hookNetworkInfo() }
            .onFailure { logW(TAG, "hookNetworkInfo: $it") }
        runCatching { hookNetworkCapabilities() }
            .onFailure { logW(TAG, "hookNetworkCapabilities: $it") }
        runCatching { hookLinkProperties() }
            .onFailure { logW(TAG, "hookLinkProperties: $it") }
        runCatching { hookNetworkInterface() }
            .onFailure { logW(TAG, "hookNetworkInterface: $it") }
        runCatching { hookNetworkRequestBuilder() }
            .onFailure { logW(TAG, "hookNetworkRequestBuilder: $it") }
        logI(TAG, "VPN hide hooks installed for $packageName")
    }

    /** ConnectivityManager.getNetworkInfo(TYPE_VPN) pretends there is no VPN network. */
    private fun hookConnectivityManager() {
        XposedHelpers.findAndHookMethod(
            ConnectivityManager::class.java, "getNetworkInfo", Int::class.java,
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (param.args[0] == ConnectivityManager.TYPE_VPN) param.result = null
                }
            }
        )
    }

    /** NetworkInfo reports VPN type/name as WIFI. */
    private fun hookNetworkInfo() {
        val asWifi = object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                if (param.result == ConnectivityManager.TYPE_VPN) {
                    param.result = ConnectivityManager.TYPE_WIFI
                }
            }
        }
        val nameAsWifi = object : XC_MethodHook() {
            override fun afterHookedMethod(param: MethodHookParam) {
                val res = param.result
                if (res is String && res.contains("VPN", ignoreCase = true)) {
                    param.result = "WIFI"
                }
            }
        }
        XposedHelpers.findAndHookMethod(NetworkInfo::class.java, "getType", asWifi)
        XposedHelpers.findAndHookMethod(NetworkInfo::class.java, "getSubtype", asWifi)
        XposedHelpers.findAndHookMethod(NetworkInfo::class.java, "getTypeName", nameAsWifi)
        XposedHelpers.findAndHookMethod(NetworkInfo::class.java, "getSubtypeName", nameAsWifi)
    }

    /**
     * NetworkCapabilities: TRANSPORT_VPN is never reported, the underlying
     * transport (wlan/cellular/ethernet) is reported instead, and the
     * NOT_VPN/INTERNET/VALIDATED capabilities are always present.
     */
    private fun hookNetworkCapabilities() {
        XposedHelpers.findAndHookMethod(
            NetworkCapabilities::class.java, "hasTransport", Int::class.java,
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val transport = param.args[0] as Int
                    // Only mask VPN; never override the real transport reported by the
                    // system, which some apps rely on for routing decisions.
                    if (transport == NetworkCapabilities.TRANSPORT_VPN) param.result = false
                }
            }
        )
        XposedHelpers.findAndHookMethod(
            NetworkCapabilities::class.java, "getCapabilities",
            object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val result = param.result as? IntArray ?: return
                    if (!result.contains(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                        param.result = result + NetworkCapabilities.NET_CAPABILITY_NOT_VPN
                    }
                }
            }
        )
        XposedHelpers.findAndHookMethod(
            NetworkCapabilities::class.java, "hasCapability", Int::class.java,
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    when (param.args[0] as Int) {
                        NetworkCapabilities.NET_CAPABILITY_NOT_VPN,
                        NetworkCapabilities.NET_CAPABILITY_INTERNET,
                        NetworkCapabilities.NET_CAPABILITY_VALIDATED -> param.result = true
                    }
                }
            }
        )
    }

    /** The real uplink interface instead of "tun0" in link properties. */
    private fun hookLinkProperties() {
        XposedHelpers.findAndHookMethod(
            LinkProperties::class.java, "getInterfaceName",
            object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val name = param.result as? String ?: return
                    if (!name.startsWith("tun")) return
                    physicalInterfaceName()?.let { param.result = it }
                        ?: run { param.result = "wlan0" }
                }
            }
        )
    }

    /** VPN interfaces are renamed to random strings, reported down and non-virtual. */
    private fun hookNetworkInterface() {
        XposedHelpers.findAndHookMethod(
            NetworkInterface::class.java, "getName",
            object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val name = param.result as? String ?: return
                    if (isVpnName(name)) {
                        param.result = renamedInterfaces.getOrPut(name) { randomName(name.length) }
                    }
                }
            }
        )
        XposedHelpers.findAndHookMethod(
            NetworkInterface::class.java, "isVirtual",
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    param.result = false
                }
            }
        )
        XposedHelpers.findAndHookMethod(
            NetworkInterface::class.java, "getByName", String::class.java,
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (isVpnName(param.args[0] as? String)) param.result = null
                }
            }
        )
        XposedHelpers.findAndHookMethod(
            NetworkInterface::class.java, "isUp",
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    // Read the raw field: getName() is already renamed by our hook.
                    val raw = runCatching {
                        XposedHelpers.getObjectField(param.thisObject, "name") as? String
                    }.getOrNull()
                    if (isVpnName(raw)) param.result = false
                }
            }
        )
    }

    /**
     * Network requests: a NOT_VPN capability is not enforced (so requests still
     * match the VPN network) and VPN transport is always added, so callbacks
     * receive the VPN network which the capability hooks then mask as normal.
     */
    private fun hookNetworkRequestBuilder() {
        XposedHelpers.findAndHookMethod(
            NetworkRequest.Builder::class.java, "addCapability", Int::class.java,
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (param.args[0] == NetworkCapabilities.NET_CAPABILITY_NOT_VPN) {
                        param.result = param.thisObject
                    }
                }
            }
        )
        XposedHelpers.findAndHookMethod(
            NetworkRequest.Builder::class.java, "addTransportType", Int::class.java,
            object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (param.args[0] != NetworkCapabilities.TRANSPORT_VPN) {
                        (param.thisObject as NetworkRequest.Builder)
                            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                    }
                }
            }
        )
    }

    /** First uplink-looking interface, or null. */
    private fun physicalInterfaceName(): String? {
        val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
        for (iface in interfaces) {
            if (!iface.isUp || iface.isLoopback) continue
            val name = iface.name ?: continue
            if (name.contains("wlan") || name.contains("rmnet_data") || name.contains("eth")) {
                return name
            }
        }
        return null
    }

    /** Best guess of the real transport from the interface list. */
    private fun probableTransport(): Int {
        val interfaces = NetworkInterface.getNetworkInterfaces() ?: return NetworkCapabilities.TRANSPORT_WIFI
        for (iface in interfaces) {
            if (!iface.isUp || iface.isLoopback) continue
            val name = iface.name ?: continue
            when {
                name.contains("wlan") -> return NetworkCapabilities.TRANSPORT_WIFI
                name.contains("rmnet_data") -> return NetworkCapabilities.TRANSPORT_CELLULAR
                name.contains("eth") -> return NetworkCapabilities.TRANSPORT_ETHERNET
            }
        }
        return NetworkCapabilities.TRANSPORT_WIFI
    }
}
