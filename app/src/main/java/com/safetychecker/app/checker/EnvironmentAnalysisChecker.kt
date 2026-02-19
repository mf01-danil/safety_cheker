package com.safetychecker.app.checker

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.UserManager
import android.provider.Settings
import android.telephony.TelephonyManager
import android.view.inputmethod.InputMethodManager
import com.safetychecker.app.model.*
import java.security.KeyStore
import java.util.Locale
import java.util.TimeZone

class EnvironmentAnalysisChecker : BaseChecker {
    override val category = CheckCategory.ENVIRONMENT_ANALYSIS

    override suspend fun runChecks(context: Context): CategoryResult {
        val items = mutableListOf<CheckItem>()
        items.add(checkSuspiciousApps(context))
        items.add(checkVpnClientApps(context))
        items.add(checkWifiBssid(context))
        items.add(checkKeyboard(context))
        items.add(checkDeveloperOptions(context))
        items.add(checkUsbDebugging(context))
        items.add(checkAdbOverNetwork())
        items.add(checkMockLocation(context))
        items.add(checkCustomCaCertificates())
        items.add(checkDeviceAdminApps(context))
        items.add(checkNotificationListeners(context))
        items.add(checkWorkProfile(context))
        items.add(checkAdvertisingId(context))
        items.add(checkSimStatus(context))
        items.add(checkTimezoneLanguage())
        items.add(checkCellTowerInfo(context))
        return CategoryResult(category = category, items = items)
    }

    private fun checkSuspiciousApps(context: Context): CheckItem {
        val suspiciousPackages = mapOf(
            "com.truedevelopersstudio.automatictap.autoclicker" to "Auto Clicker",
            "com.rise.automatic.clicker" to "Auto Clicker",
            "com.lbe.parallel.intl" to "Parallel Space",
            "com.excelliance.dualaid" to "Dual Space",
            "com.ludashi.dualspace" to "Dual Space Lite",
            "info.cloneapp.app" to "Clone App",
            "com.guoshi.httpcanary" to "HTTP Canary",
            "com.minhui.networkcapture" to "Packet Capture",
            "com.charlesproxy.android" to "Charles Proxy",
            "de.robv.android.xposed.installer" to "Xposed Installer",
            "org.meowcat.edxposed.manager" to "EdXposed Manager",
            "org.lsposed.manager" to "LSPosed Manager",
            "com.saurik.substrate" to "Cydia Substrate",
            "com.chelpus.lackypatch" to "Lucky Patcher",
            "com.forpda.lp" to "Lucky Patcher",
            "com.nianticlabs.pokemongo.pokemon" to "Fake GPS (Pokemon)",
            "com.lexa.fakegps" to "Fake GPS Location",
            "com.theappninjas.fakegpsfreerout" to "Fake GPS Route",
            "eu.faircode.xlua" to "XLua (hook framework)",
            "net.dinglisch.android.taskerm" to "Tasker (automator)",
            "com.arlosoft.macrodroid" to "MacroDroid (automator)",
            "com.llamalab.automate" to "Automate (automator)",
            "com.x0.strai" to "AutoInput",
            "com.buzbuz.smartautoclicker" to "Smart AutoClicker",
            "com.tafayor.selfai.smartautoclicker" to "Auto Click (Tafayor)"
        )
        val pm = context.packageManager
        val found = mutableListOf<String>()
        for ((pkg, name) in suspiciousPackages) {
            try {
                pm.getPackageInfo(pkg, 0)
                found.add("$name ($pkg)")
            } catch (_: PackageManager.NameNotFoundException) { }
        }
        return if (found.isNotEmpty()) {
            CheckItem("Suspicious Apps", CheckStatus.DANGER, "Found ${found.size}: ${found.joinToString("; ")}")
        } else {
            CheckItem("Suspicious Apps", CheckStatus.OK, "No suspicious apps detected")
        }
    }

    private fun checkVpnClientApps(context: Context): CheckItem {
        val vpnPackages = mapOf(
            "com.nordvpn.android" to "NordVPN",
            "com.expressvpn.vpn" to "ExpressVPN",
            "de.blinkt.openvpn" to "OpenVPN for Android",
            "net.openvpn.openvpn" to "OpenVPN Connect",
            "org.strongswan.android" to "strongSwan VPN",
            "com.wireguard.android" to "WireGuard",
            "com.surfshark.vpnclient.android" to "Surfshark",
            "com.privateinternetaccess.android" to "PIA VPN",
            "com.aloha.browser" to "Aloha Browser (VPN)",
            "com.cloudflare.onedotonedotonedotone" to "1.1.1.1 (Cloudflare)",
            "com.psiphon3" to "Psiphon",
            "org.torproject.android" to "Orbot (Tor)",
            "com.tunnelbear.android" to "TunnelBear",
            "com.protonvpn.android" to "ProtonVPN",
            "com.mullvad.vpn" to "Mullvad VPN",
            "com.windscribe.vpn" to "Windscribe"
        )
        val pm = context.packageManager
        val found = mutableListOf<String>()
        for ((pkg, name) in vpnPackages) {
            try {
                pm.getPackageInfo(pkg, 0)
                found.add("$name ($pkg)")
            } catch (_: PackageManager.NameNotFoundException) { }
        }
        return if (found.isNotEmpty()) {
            CheckItem("VPN Client Apps", CheckStatus.WARNING, "Found ${found.size}: ${found.joinToString("; ")}")
        } else {
            CheckItem("VPN Client Apps", CheckStatus.OK, "No VPN client apps detected")
        }
    }

    @Suppress("DEPRECATION")
    private fun checkWifiBssid(context: Context): CheckItem {
        return try {
            val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            val info = wifiManager.connectionInfo
            val bssid = info?.bssid
            when {
                bssid == null || bssid == "02:00:00:00:00:00" ->
                    CheckItem("Wi-Fi BSSID", CheckStatus.WARNING, "BSSID unavailable (no permission or not connected)")
                else ->
                    CheckItem("Wi-Fi BSSID", CheckStatus.OK, "BSSID: $bssid")
            }
        } catch (e: Exception) {
            CheckItem("Wi-Fi BSSID", CheckStatus.WARNING, "Could not read BSSID: ${e.message}")
        }
    }

    private fun checkKeyboard(context: Context): CheckItem {
        val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        val currentIme = Settings.Secure.getString(context.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD) ?: "Unknown"
        val enabledImes = imm.enabledInputMethodList.map { it.packageName }
        return CheckItem("Active Keyboard", CheckStatus.OK,
            "Current: $currentIme\nEnabled: ${enabledImes.joinToString()}")
    }

    private fun checkDeveloperOptions(context: Context): CheckItem {
        val devEnabled = Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0)
        return if (devEnabled == 1) {
            CheckItem("Developer Options", CheckStatus.WARNING, "Developer Options are ENABLED")
        } else {
            CheckItem("Developer Options", CheckStatus.OK, "Developer Options are disabled")
        }
    }

    private fun checkUsbDebugging(context: Context): CheckItem {
        val adbEnabled = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0)
        return if (adbEnabled == 1) {
            CheckItem("USB Debugging", CheckStatus.WARNING, "USB Debugging is ENABLED")
        } else {
            CheckItem("USB Debugging", CheckStatus.OK, "USB Debugging is disabled")
        }
    }

    private fun checkAdbOverNetwork(): CheckItem {
        val adbPort = executeCommand("getprop service.adb.tcp.port")
        return when {
            !adbPort.isNullOrEmpty() && adbPort != "0" && adbPort != "-1" ->
                CheckItem("ADB over Network", CheckStatus.DANGER, "ADB TCP port is open: $adbPort")
            else ->
                CheckItem("ADB over Network", CheckStatus.OK, "ADB over network is not active")
        }
    }

    private fun checkMockLocation(context: Context): CheckItem {
        @Suppress("DEPRECATION")
        val mockLocationEnabled = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                // On API 23+, mock location is per-app, check if any app is set
                val mockApp = Settings.Secure.getString(context.contentResolver, "mock_location") ?: ""
                mockApp.isNotEmpty() && mockApp != "0"
            } else {
                Settings.Secure.getInt(context.contentResolver, Settings.Secure.ALLOW_MOCK_LOCATION, 0) == 1
            }
        } catch (_: Exception) { false }

        return if (mockLocationEnabled) {
            CheckItem("Mock Location", CheckStatus.DANGER, "Mock location is ENABLED (GPS spoofing possible)")
        } else {
            CheckItem("Mock Location", CheckStatus.OK, "Mock location is disabled")
        }
    }

    private fun checkCustomCaCertificates(): CheckItem {
        return try {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null)
            val aliases = ks.aliases().toList()
            val userCerts = mutableListOf<String>()

            // System certs are in /system/etc/security/cacerts/
            // User-installed certs are in a different store
            val userCertDir = java.io.File("/data/misc/user/0/cacerts-added/")
            if (userCertDir.exists()) {
                val userCertFiles = userCertDir.listFiles()
                if (userCertFiles != null && userCertFiles.isNotEmpty()) {
                    userCerts.addAll(userCertFiles.map { it.name })
                }
            }

            // Also check via prop
            val userCertCount = userCerts.size

            if (userCertCount > 0) {
                CheckItem("Custom CA Certificates", CheckStatus.WARNING,
                    "$userCertCount user-installed CA certificate(s) found (MITM possible)\nFiles: ${userCerts.joinToString()}")
            } else {
                CheckItem("Custom CA Certificates", CheckStatus.OK,
                    "No user-installed CA certificates (total system CAs: ${aliases.size})")
            }
        } catch (e: Exception) {
            CheckItem("Custom CA Certificates", CheckStatus.WARNING, "Could not check: ${e.message}")
        }
    }

    private fun checkDeviceAdminApps(context: Context): CheckItem {
        return try {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            val admins = dpm.activeAdmins
            if (admins.isNullOrEmpty()) {
                CheckItem("Device Admin Apps", CheckStatus.OK, "No device admin apps active")
            } else {
                val adminNames = admins.map { "${it.packageName}/${it.className}" }
                CheckItem("Device Admin Apps", CheckStatus.WARNING,
                    "Active device admins (${admins.size}): ${adminNames.joinToString("; ")}")
            }
        } catch (e: Exception) {
            CheckItem("Device Admin Apps", CheckStatus.WARNING, "Could not check: ${e.message}")
        }
    }

    private fun checkNotificationListeners(context: Context): CheckItem {
        return try {
            val enabledListeners = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners") ?: ""
            if (enabledListeners.isEmpty()) {
                CheckItem("Notification Listeners", CheckStatus.OK, "No notification listener services enabled")
            } else {
                val listeners = enabledListeners.split(":").filter { it.isNotEmpty() }
                    .map { ComponentName.unflattenFromString(it)?.packageName ?: it }
                CheckItem("Notification Listeners", CheckStatus.WARNING,
                    "Active listeners (${listeners.size}): ${listeners.joinToString("; ")}\nCan read OTP codes from notifications")
            }
        } catch (e: Exception) {
            CheckItem("Notification Listeners", CheckStatus.WARNING, "Could not check: ${e.message}")
        }
    }

    private fun checkWorkProfile(context: Context): CheckItem {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                val um = context.getSystemService(Context.USER_SERVICE) as UserManager
                val profiles = um.userProfiles
                val profileCount = profiles.size
                if (profileCount > 1) {
                    CheckItem("Work Profile / Multi-User", CheckStatus.WARNING,
                        "$profileCount user profiles detected (work profile or multi-user active)")
                } else {
                    CheckItem("Work Profile / Multi-User", CheckStatus.OK, "Single user profile (normal)")
                }
            } else {
                CheckItem("Work Profile / Multi-User", CheckStatus.OK, "API < 21, check not available")
            }
        } catch (e: Exception) {
            CheckItem("Work Profile / Multi-User", CheckStatus.WARNING, "Could not check: ${e.message}")
        }
    }

    private fun checkAdvertisingId(context: Context): CheckItem {
        return try {
            val adIdInfo = Settings.Secure.getString(context.contentResolver, "advertising_id") ?: ""
            val limitTracking = Settings.Secure.getInt(context.contentResolver, "limit_ad_tracking", 0)

            val details = StringBuilder()
            if (adIdInfo.isNotEmpty()) {
                details.appendLine("Advertising ID: $adIdInfo")
            } else {
                details.appendLine("Advertising ID: Not available via Settings")
            }
            details.appendLine("Limit Ad Tracking: ${if (limitTracking == 1) "Yes" else "No"}")

            val allZero = adIdInfo == "00000000-0000-0000-0000-000000000000"

            val status = when {
                allZero -> CheckStatus.WARNING
                limitTracking == 1 -> CheckStatus.WARNING
                else -> CheckStatus.OK
            }
            val warning = when {
                allZero -> " (zeroed out / reset)"
                limitTracking == 1 -> " (tracking limited)"
                else -> ""
            }
            CheckItem("Advertising ID", status, "${details.toString().trim()}$warning")
        } catch (e: Exception) {
            CheckItem("Advertising ID", CheckStatus.OK, "Could not read: ${e.message}")
        }
    }

    private fun checkSimStatus(context: Context): CheckItem {
        return try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            val simState = tm.simState
            val simStateName = when (simState) {
                TelephonyManager.SIM_STATE_ABSENT -> "Absent"
                TelephonyManager.SIM_STATE_NETWORK_LOCKED -> "Network Locked"
                TelephonyManager.SIM_STATE_PIN_REQUIRED -> "PIN Required"
                TelephonyManager.SIM_STATE_PUK_REQUIRED -> "PUK Required"
                TelephonyManager.SIM_STATE_READY -> "Ready"
                TelephonyManager.SIM_STATE_UNKNOWN -> "Unknown"
                else -> "Other ($simState)"
            }
            val operator = tm.networkOperatorName ?: "N/A"
            val simOperator = tm.simOperatorName ?: "N/A"
            val networkCountry = tm.networkCountryIso ?: "N/A"
            val simCountry = tm.simCountryIso ?: "N/A"

            val details = StringBuilder()
            details.appendLine("SIM State: $simStateName")
            details.appendLine("Network Operator: $operator")
            details.appendLine("SIM Operator: $simOperator")
            details.appendLine("Network Country: $networkCountry")
            details.appendLine("SIM Country: $simCountry")

            val status = when {
                simState == TelephonyManager.SIM_STATE_ABSENT ->
                    CheckStatus.WARNING
                networkCountry.isNotEmpty() && simCountry.isNotEmpty() &&
                        networkCountry != simCountry ->
                    CheckStatus.WARNING
                else -> CheckStatus.OK
            }
            CheckItem("SIM Status", status, details.toString().trim())
        } catch (e: Exception) {
            CheckItem("SIM Status", CheckStatus.WARNING, "Could not read SIM info: ${e.message}")
        }
    }

    private fun checkTimezoneLanguage(): CheckItem {
        val tz = TimeZone.getDefault()
        val tzId = tz.id
        val tzOffset = tz.rawOffset / (1000 * 60 * 60)
        val locale = Locale.getDefault()
        val language = locale.language
        val country = locale.country
        val displayLocale = locale.displayName

        val deviceLanguage = executeCommand("getprop persist.sys.language") ?: ""
        val deviceCountry = executeCommand("getprop persist.sys.country") ?: ""

        val details = StringBuilder()
        details.appendLine("Timezone: $tzId (UTC${if (tzOffset >= 0) "+" else ""}$tzOffset)")
        details.appendLine("Locale: $displayLocale ($language-$country)")
        if (deviceLanguage.isNotEmpty()) details.appendLine("System Language: $deviceLanguage")
        if (deviceCountry.isNotEmpty()) details.appendLine("System Country: $deviceCountry")

        return CheckItem("Timezone & Language", CheckStatus.OK, details.toString().trim())
    }

    private fun checkCellTowerInfo(context: Context): CheckItem {
        return try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            val networkOperator = tm.networkOperator
            if (networkOperator.isNullOrEmpty() || networkOperator.length < 5) {
                return CheckItem("Cell Tower Info", CheckStatus.WARNING,
                    "No cellular network available (MCC/MNC unavailable)")
            }
            val mcc = networkOperator.substring(0, 3)
            val mnc = networkOperator.substring(3)
            val phoneType = when (tm.phoneType) {
                TelephonyManager.PHONE_TYPE_GSM -> "GSM"
                TelephonyManager.PHONE_TYPE_CDMA -> "CDMA"
                TelephonyManager.PHONE_TYPE_SIP -> "SIP"
                else -> "None/Unknown"
            }
            val networkType = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    when (tm.dataNetworkType) {
                        TelephonyManager.NETWORK_TYPE_LTE -> "LTE"
                        TelephonyManager.NETWORK_TYPE_NR -> "5G NR"
                        TelephonyManager.NETWORK_TYPE_HSPAP -> "HSPA+"
                        TelephonyManager.NETWORK_TYPE_UMTS -> "UMTS"
                        TelephonyManager.NETWORK_TYPE_EDGE -> "EDGE"
                        TelephonyManager.NETWORK_TYPE_GPRS -> "GPRS"
                        else -> "Other"
                    }
                } else {
                    "N/A (API < 24)"
                }
            } catch (_: SecurityException) { "Permission denied" }

            val details = StringBuilder()
            details.appendLine("MCC: $mcc, MNC: $mnc")
            details.appendLine("Phone Type: $phoneType")
            details.appendLine("Network Type: $networkType")

            CheckItem("Cell Tower Info", CheckStatus.OK, details.toString().trim())
        } catch (e: Exception) {
            CheckItem("Cell Tower Info", CheckStatus.WARNING, "Could not read: ${e.message}")
        }
    }
}
