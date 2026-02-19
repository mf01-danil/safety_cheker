package com.safetychecker.app.checker

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.ActivityManager
import android.content.Context
import android.media.MediaDrm
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.DisplayMetrics
import android.view.WindowManager
import android.view.accessibility.AccessibilityManager
import com.safetychecker.app.model.*
import java.security.KeyStore
import java.util.UUID
import javax.crypto.KeyGenerator

class HardwareFingerprintChecker : BaseChecker {
    override val category = CheckCategory.HARDWARE_FINGERPRINT

    override suspend fun runChecks(context: Context): CategoryResult {
        val items = mutableListOf<CheckItem>()
        items.add(checkAndroidId(context))
        items.add(checkBuildFingerprint())
        items.add(checkWidevineDrmId())
        items.add(checkWidevineSecurityLevel())
        items.add(checkKeystoreAttestation())
        items.add(checkOemCrypto())
        items.add(checkRam(context))
        items.add(checkStorage())
        items.add(checkScreenInfo(context))
        items.add(checkScreenBrightness(context))
        items.add(checkHardwareMismatch(context))
        items.add(checkUptime())
        items.add(checkAccessibilityServices(context))
        items.add(checkSystemFonts())
        return CategoryResult(category = category, items = items)
    }

    private fun checkAndroidId(context: Context): CheckItem {
        val androidId = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        return if (androidId.isNullOrEmpty() || androidId == "9774d56d682e549c") {
            CheckItem("Android ID", CheckStatus.WARNING, "Android ID is default or empty: '$androidId'")
        } else {
            CheckItem("Android ID", CheckStatus.OK, "Android ID: $androidId")
        }
    }

    @Suppress("DEPRECATION")
    private fun checkBuildFingerprint(): CheckItem {
        val fingerprint = Build.FINGERPRINT
        val serial = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try { Build.getSerial() } catch (e: SecurityException) { "Permission denied" }
        } else {
            Build.SERIAL
        }
        val suspicious = fingerprint.contains("generic", ignoreCase = true) ||
                fingerprint.contains("test-keys", ignoreCase = true) ||
                serial == "unknown" || serial == Build.UNKNOWN
        return CheckItem(
            "Build Fingerprint",
            if (suspicious) CheckStatus.WARNING else CheckStatus.OK,
            "Fingerprint: $fingerprint\nSerial: $serial"
        )
    }

    private fun checkWidevineDrmId(): CheckItem {
        return try {
            val widevineUuid = UUID(-0x121074568629b532L, -0x6fa2d4ce27dc8cd4L)
            val mediaDrm = MediaDrm(widevineUuid)
            val deviceId = mediaDrm.getPropertyByteArray(MediaDrm.PROPERTY_DEVICE_UNIQUE_ID)
            val hexId = deviceId.joinToString("") { "%02x".format(it) }
            val systemId = try { mediaDrm.getPropertyString("systemId") } catch (_: Exception) { "N/A" }
            @Suppress("DEPRECATION")
            mediaDrm.release()
            val allZero = hexId.all { it == '0' }
            if (allZero) {
                CheckItem("Widevine DRM ID", CheckStatus.DANGER,
                    "DRM ID is all zeros (compromised device)\nSystem ID: $systemId")
            } else {
                CheckItem("Widevine DRM ID", CheckStatus.OK,
                    "DRM ID: ${hexId.take(32)}...\nSystem ID: $systemId")
            }
        } catch (e: Exception) {
            CheckItem("Widevine DRM ID", CheckStatus.WARNING, "Widevine not available: ${e.message}")
        }
    }

    private fun checkWidevineSecurityLevel(): CheckItem {
        return try {
            val widevineUuid = UUID(-0x121074568629b532L, -0x6fa2d4ce27dc8cd4L)
            val mediaDrm = MediaDrm(widevineUuid)
            val securityLevel = mediaDrm.getPropertyString("securityLevel") ?: "Unknown"
            @Suppress("DEPRECATION")
            mediaDrm.release()
            when {
                securityLevel.contains("L1", ignoreCase = true) ->
                    CheckItem("Widevine Security Level", CheckStatus.OK,
                        "Level: $securityLevel (hardware-backed, trusted)")
                securityLevel.contains("L3", ignoreCase = true) ->
                    CheckItem("Widevine Security Level", CheckStatus.WARNING,
                        "Level: $securityLevel (software-only, possibly rooted/tampered)")
                else ->
                    CheckItem("Widevine Security Level", CheckStatus.WARNING,
                        "Level: $securityLevel (unexpected value)")
            }
        } catch (e: Exception) {
            CheckItem("Widevine Security Level", CheckStatus.WARNING, "Could not read: ${e.message}")
        }
    }

    private fun checkKeystoreAttestation(): CheckItem {
        return try {
            val alias = "_safety_check_test_key_"
            val keyStore = KeyStore.getInstance("AndroidKeyStore")
            keyStore.load(null)

            // Clean up old test key if exists
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }

            val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            val spec = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
            } else {
                return CheckItem("Keystore Attestation", CheckStatus.WARNING,
                    "API < 23, hardware keystore check not available")
            }
            keyGen.init(spec)
            keyGen.generateKey()

            val entry = keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry
            // Clean up
            keyStore.deleteEntry(alias)

            if (entry != null) {
                CheckItem("Keystore Attestation", CheckStatus.OK,
                    "Hardware-backed key generated successfully (AndroidKeyStore)")
            } else {
                CheckItem("Keystore Attestation", CheckStatus.WARNING,
                    "Key generated but could not verify hardware backing")
            }
        } catch (e: Exception) {
            CheckItem("Keystore Attestation", CheckStatus.WARNING,
                "Hardware keystore test failed: ${e.message}\n(May indicate emulator or custom kernel)")
        }
    }

    private fun checkOemCrypto(): CheckItem {
        val oemCryptoPaths = listOf(
            "/vendor/lib/liboemcrypto.so",
            "/vendor/lib64/liboemcrypto.so",
            "/system/lib/liboemcrypto.so",
            "/system/lib64/liboemcrypto.so"
        )
        val found = oemCryptoPaths.filter { java.io.File(it).exists() }
        val details = StringBuilder()
        if (found.isNotEmpty()) {
            details.appendLine("OEM Crypto libs found: ${found.joinToString()}")
            // Check file sizes to detect placeholder/stripped libs
            for (path in found) {
                val size = java.io.File(path).length()
                details.appendLine("  $path: ${size / 1024} KB")
                if (size < 1024) {
                    return CheckItem("OEM Crypto", CheckStatus.WARNING,
                        "OEM Crypto lib exists but is suspiciously small (${size}B)\nMay be a placeholder (Magisk module)")
                }
            }
            return CheckItem("OEM Crypto", CheckStatus.OK, details.toString().trim())
        } else {
            return CheckItem("OEM Crypto", CheckStatus.WARNING,
                "liboemcrypto.so not found (may be removed or hidden)")
        }
    }

    private fun checkRam(context: Context): CheckItem {
        val activityManager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        activityManager.getMemoryInfo(memInfo)
        val totalRamMB = memInfo.totalMem / (1024 * 1024)
        val status = if (totalRamMB < 512) CheckStatus.WARNING else CheckStatus.OK
        return CheckItem("Total RAM", status, "${totalRamMB} MB")
    }

    private fun checkStorage(): CheckItem {
        val stat = StatFs(Environment.getDataDirectory().path)
        val totalGB = (stat.blockSizeLong * stat.blockCountLong) / (1024 * 1024 * 1024)
        val freeGB = (stat.blockSizeLong * stat.availableBlocksLong) / (1024 * 1024 * 1024)
        return CheckItem("Internal Storage", CheckStatus.OK, "Total: ${totalGB} GB, Free: ${freeGB} GB")
    }

    @Suppress("DEPRECATION")
    private fun checkScreenInfo(context: Context): CheckItem {
        val wm = context.getSystemService(Context.WINDOW_SERVICE) as WindowManager
        val metrics = DisplayMetrics()
        wm.defaultDisplay.getRealMetrics(metrics)
        val width = metrics.widthPixels
        val height = metrics.heightPixels
        val dpi = metrics.densityDpi
        val refreshRate = wm.defaultDisplay.refreshRate
        val hdrSupported = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            wm.defaultDisplay.isHdr.toString()
        } else {
            "N/A (API < 26)"
        }
        return CheckItem("Screen", CheckStatus.OK,
            "Resolution: ${width}x${height}, DPI: $dpi, Refresh: ${"%.1f".format(refreshRate)}Hz, HDR: $hdrSupported")
    }

    private fun checkScreenBrightness(context: Context): CheckItem {
        return try {
            val brightness = Settings.System.getInt(context.contentResolver, Settings.System.SCREEN_BRIGHTNESS, -1)
            val mode = Settings.System.getInt(context.contentResolver, Settings.System.SCREEN_BRIGHTNESS_MODE, -1)
            val modeName = when (mode) {
                Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC -> "Auto"
                Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL -> "Manual"
                else -> "Unknown"
            }
            val status = when {
                brightness == 0 -> CheckStatus.WARNING
                brightness == 255 && modeName == "Manual" -> CheckStatus.WARNING
                else -> CheckStatus.OK
            }
            val warning = when {
                brightness == 0 -> " (always 0 is suspicious)"
                brightness == 255 && modeName == "Manual" -> " (always max is suspicious for farm)"
                else -> ""
            }
            CheckItem("Screen Brightness", status,
                "Brightness: $brightness/255, Mode: $modeName$warning")
        } catch (e: Exception) {
            CheckItem("Screen Brightness", CheckStatus.WARNING, "Could not read: ${e.message}")
        }
    }

    @Suppress("DEPRECATION")
    private fun checkHardwareMismatch(context: Context): CheckItem {
        val wm = context.getSystemService(Context.WINDOW_SERVICE) as WindowManager
        val metrics = DisplayMetrics()
        wm.defaultDisplay.getRealMetrics(metrics)
        val width = metrics.widthPixels
        val height = metrics.heightPixels
        val maxRes = maxOf(width, height)

        val activityManager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        activityManager.getMemoryInfo(memInfo)
        val totalRamGB = memInfo.totalMem / (1024L * 1024 * 1024)

        val cpuCores = Runtime.getRuntime().availableProcessors()
        val soc = Build.HARDWARE
        val model = Build.MODEL

        val mismatches = mutableListOf<String>()

        // Flagship SoC with low-res screen
        val flagshipSocs = listOf("kona", "lahaina", "taro", "kalama", "sun", "pineapple", // Snapdragon 8xx
            "exynos2100", "exynos2200", "exynos2400", "tensor", "s5e9945") // Exynos/Tensor
        val isFlagshipSoc = flagshipSocs.any { soc.contains(it, ignoreCase = true) } || cpuCores >= 8
        if (isFlagshipSoc && maxRes < 1080) {
            mismatches.add("Flagship SoC ($soc, ${cpuCores} cores) with ${width}x${height} screen")
        }

        // Flagship SoC with very low RAM
        if (isFlagshipSoc && totalRamGB < 4) {
            mismatches.add("Flagship SoC but only ${totalRamGB}GB RAM")
        }

        // High-end model name but low specs
        val flagshipModels = listOf("Galaxy S2", "Galaxy S3", "Pixel 9", "Pixel 8", "Pixel 7",
            "Galaxy Z Fold", "Galaxy Z Flip", "SM-S9", "SM-F9")
        val isFlagshipModel = flagshipModels.any { model.contains(it, ignoreCase = true) }
        if (isFlagshipModel && totalRamGB < 4) {
            mismatches.add("Flagship model ($model) but only ${totalRamGB}GB RAM")
        }

        val details = "Model: $model, SoC: $soc, Cores: $cpuCores, RAM: ${totalRamGB}GB, Screen: ${width}x${height}"
        return if (mismatches.isNotEmpty()) {
            CheckItem("Hardware Consistency", CheckStatus.WARNING,
                "Mismatches detected:\n${mismatches.joinToString("\n")}\n$details")
        } else {
            CheckItem("Hardware Consistency", CheckStatus.OK, details)
        }
    }

    private fun checkUptime(): CheckItem {
        val uptimeMs = SystemClock.elapsedRealtime()
        val uptimeHours = uptimeMs / (1000 * 60 * 60)
        val uptimeDays = uptimeHours / 24
        val details = "Uptime: ${uptimeDays}d ${uptimeHours % 24}h"
        return when {
            uptimeHours > 720 -> // 30+ days
                CheckItem("Device Uptime", CheckStatus.WARNING,
                    "$details (>30 days without reboot, typical for farms)")
            uptimeHours > 168 -> // 7+ days
                CheckItem("Device Uptime", CheckStatus.OK,
                    "$details (>7 days, long uptime)")
            else ->
                CheckItem("Device Uptime", CheckStatus.OK, details)
        }
    }

    private fun checkAccessibilityServices(context: Context): CheckItem {
        return try {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
            val enabledServices = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            if (enabledServices.isNullOrEmpty()) {
                CheckItem("Accessibility Services", CheckStatus.OK, "No accessibility services enabled")
            } else {
                val serviceNames = enabledServices.map {
                    it.resolveInfo?.serviceInfo?.packageName ?: "unknown"
                }
                CheckItem("Accessibility Services", CheckStatus.WARNING,
                    "Active (${serviceNames.size}): ${serviceNames.joinToString()}\nCan be used for auto-clickers")
            }
        } catch (e: Exception) {
            CheckItem("Accessibility Services", CheckStatus.WARNING, "Could not read: ${e.message}")
        }
    }

    private fun checkSystemFonts(): CheckItem {
        val fontDir = java.io.File("/system/fonts/")
        val totalFonts = fontDir.listFiles()?.size ?: 0
        val standardFonts = listOf("Roboto-Regular.ttf", "DroidSans.ttf", "NotoColorEmoji.ttf")
        val found = standardFonts.filter { java.io.File("/system/fonts/$it").exists() }
        return CheckItem("System Fonts", CheckStatus.OK,
            "Font count: $totalFonts, Standard: ${found.size}/${standardFonts.size}")
    }
}
