package com.safetychecker.app.checker

import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.camera2.CameraManager
import android.os.BatteryManager
import android.os.Build
import com.safetychecker.app.model.*

class EmulatorDetectionChecker : BaseChecker {
    override val category = CheckCategory.EMULATOR_DETECTION

    override suspend fun runChecks(context: Context): CategoryResult {
        val items = mutableListOf<CheckItem>()
        items.add(checkTtyDrivers())
        items.add(checkCpuInfo())
        items.add(checkBatteryTemperature(context))
        items.add(checkBatteryVoltage(context))
        items.add(checkBatteryLevelAndCharging(context))
        items.add(checkInputDevices())
        items.add(checkBuildProperties())
        items.add(checkCameraInfo(context))
        items.add(checkBluetooth(context))
        items.add(checkBasebandVersion())
        items.add(checkKernelVersion())
        items.add(checkThermalZones())
        items.add(checkCpuFreqScaling())
        return CategoryResult(category = category, items = items)
    }

    private fun checkTtyDrivers(): CheckItem {
        val content = readFileContent("/proc/tty/drivers")
        val emulatorDrivers = listOf("goldfish", "qemu", "vboxguest")
        val found = emulatorDrivers.filter { content?.contains(it, ignoreCase = true) == true }
        return if (found.isNotEmpty()) {
            CheckItem("TTY Drivers", CheckStatus.DANGER, "Emulator drivers found: ${found.joinToString()}")
        } else {
            CheckItem("TTY Drivers", CheckStatus.OK, "No emulator drivers in /proc/tty/drivers")
        }
    }

    private fun checkCpuInfo(): CheckItem {
        val cpuInfo = readFileContent("/proc/cpuinfo") ?: ""
        val isX86 = cpuInfo.contains("GenuineIntel", ignoreCase = true) ||
                cpuInfo.contains("AuthenticAMD", ignoreCase = true) ||
                Build.SUPPORTED_ABIS.any { it.startsWith("x86") }
        return if (isX86) {
            CheckItem("CPU Architecture", CheckStatus.WARNING, "x86 architecture detected (possible emulator)")
        } else {
            CheckItem("CPU Architecture", CheckStatus.OK, "ARM architecture (${Build.SUPPORTED_ABIS.joinToString()})")
        }
    }

    @Suppress("DEPRECATION")
    private fun checkBatteryTemperature(context: Context): CheckItem {
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val temp = batteryIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1) ?: -1
        val tempC = temp / 10.0
        return when {
            temp == 0 -> CheckItem("Battery Temperature", CheckStatus.DANGER, "Temperature is 0.0C (emulator signature)")
            temp == 250 -> CheckItem("Battery Temperature", CheckStatus.WARNING, "Temperature is exactly 25.0C (possibly static/emulator)")
            temp < 0 -> CheckItem("Battery Temperature", CheckStatus.WARNING, "Could not read battery temperature")
            else -> CheckItem("Battery Temperature", CheckStatus.OK, "Temperature: ${tempC}C (dynamic, appears real)")
        }
    }

    @Suppress("DEPRECATION")
    private fun checkBatteryVoltage(context: Context): CheckItem {
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val voltage = batteryIntent?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1) ?: -1
        return when {
            voltage <= 0 -> CheckItem("Battery Voltage", CheckStatus.WARNING, "Could not read battery voltage or voltage is 0")
            voltage < 3000 || voltage > 5000 -> CheckItem("Battery Voltage", CheckStatus.WARNING, "Unusual voltage: ${voltage}mV")
            else -> CheckItem("Battery Voltage", CheckStatus.OK, "Voltage: ${voltage}mV (normal range)")
        }
    }

    @Suppress("DEPRECATION")
    private fun checkBatteryLevelAndCharging(context: Context): CheckItem {
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val percentage = if (level >= 0 && scale > 0) (level * 100) / scale else -1
        val plugged = batteryIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) ?: -1
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1

        val chargingSource = when (plugged) {
            BatteryManager.BATTERY_PLUGGED_AC -> "AC"
            BatteryManager.BATTERY_PLUGGED_USB -> "USB"
            BatteryManager.BATTERY_PLUGGED_WIRELESS -> "Wireless"
            0 -> "Not plugged"
            else -> "Unknown ($plugged)"
        }
        val batteryStatus = when (status) {
            BatteryManager.BATTERY_STATUS_CHARGING -> "Charging"
            BatteryManager.BATTERY_STATUS_DISCHARGING -> "Discharging"
            BatteryManager.BATTERY_STATUS_FULL -> "Full"
            BatteryManager.BATTERY_STATUS_NOT_CHARGING -> "Not Charging"
            else -> "Unknown ($status)"
        }

        val details = "Level: $percentage%, Status: $batteryStatus, Source: $chargingSource"
        val suspicious = (percentage == 50 && plugged == BatteryManager.BATTERY_PLUGGED_AC) ||
                (percentage == 100 && status == BatteryManager.BATTERY_STATUS_FULL && plugged == BatteryManager.BATTERY_PLUGGED_AC)

        return if (suspicious) {
            CheckItem("Battery Level & Charging", CheckStatus.WARNING,
                "Static battery pattern (possible emulator)\n$details")
        } else {
            CheckItem("Battery Level & Charging", CheckStatus.OK, details)
        }
    }

    private fun checkInputDevices(): CheckItem {
        val content = readFileContent("/proc/bus/input/devices") ?: ""
        val suspicious = listOf("usb_keyboard", "qemu", "goldfish")
        val found = suspicious.filter { content.contains(it, ignoreCase = true) }
        return if (found.isNotEmpty()) {
            CheckItem("Input Devices", CheckStatus.WARNING, "Suspicious input devices: ${found.joinToString()}")
        } else {
            CheckItem("Input Devices", CheckStatus.OK, "Input devices appear normal")
        }
    }

    private fun checkBuildProperties(): CheckItem {
        val suspiciousValues = listOf(
            "generic", "google_sdk", "sdk_gphone", "goldfish",
            "vbox86", "emulator", "ranchu", "nox", "bluestacks"
        )
        val buildFields = mapOf(
            "BRAND" to Build.BRAND,
            "MODEL" to Build.MODEL,
            "MANUFACTURER" to Build.MANUFACTURER,
            "HARDWARE" to Build.HARDWARE,
            "PRODUCT" to Build.PRODUCT,
            "DEVICE" to Build.DEVICE,
            "BOARD" to Build.BOARD
        )
        val matches = mutableListOf<String>()
        for ((field, value) in buildFields) {
            for (suspect in suspiciousValues) {
                if (value.contains(suspect, ignoreCase = true)) {
                    matches.add("$field=$value")
                }
            }
        }
        return if (matches.isNotEmpty()) {
            CheckItem("Build Properties", CheckStatus.DANGER, "Emulator indicators: ${matches.joinToString("; ")}")
        } else {
            CheckItem("Build Properties", CheckStatus.OK, "Build properties appear legitimate")
        }
    }

    private fun checkCameraInfo(context: Context): CheckItem {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                val cameraManager = context.getSystemService(Context.CAMERA_SERVICE) as CameraManager
                val cameraIds = cameraManager.cameraIdList
                val cameraCount = cameraIds.size

                if (cameraCount == 0) {
                    CheckItem("Camera", CheckStatus.DANGER, "No cameras detected (emulator signature)")
                } else {
                    val details = StringBuilder()
                    details.appendLine("Cameras: $cameraCount")
                    for (id in cameraIds) {
                        val chars = cameraManager.getCameraCharacteristics(id)
                        val facing = chars.get(android.hardware.camera2.CameraCharacteristics.LENS_FACING)
                        val facingName = when (facing) {
                            android.hardware.camera2.CameraCharacteristics.LENS_FACING_FRONT -> "Front"
                            android.hardware.camera2.CameraCharacteristics.LENS_FACING_BACK -> "Back"
                            android.hardware.camera2.CameraCharacteristics.LENS_FACING_EXTERNAL -> "External"
                            else -> "Unknown"
                        }
                        val focalLengths = chars.get(android.hardware.camera2.CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS)
                        details.appendLine("  Camera $id: $facingName, Focal: ${focalLengths?.joinToString() ?: "N/A"}")
                    }
                    val status = if (cameraCount == 1) CheckStatus.WARNING else CheckStatus.OK
                    CheckItem("Camera", status, details.toString().trim())
                }
            } else {
                val hasCam = context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
                if (hasCam) {
                    CheckItem("Camera", CheckStatus.OK, "Camera feature available")
                } else {
                    CheckItem("Camera", CheckStatus.DANGER, "No camera feature (emulator)")
                }
            }
        } catch (e: Exception) {
            CheckItem("Camera", CheckStatus.WARNING, "Could not enumerate cameras: ${e.message}")
        }
    }

    private fun checkBluetooth(context: Context): CheckItem {
        return try {
            val hasBt = context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH)
            if (!hasBt) {
                return CheckItem("Bluetooth", CheckStatus.WARNING, "Bluetooth feature not available (possible emulator)")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR2) {
                val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
                val adapter = btManager?.adapter
                if (adapter == null) {
                    CheckItem("Bluetooth", CheckStatus.WARNING, "Bluetooth adapter is null (possible emulator)")
                } else {
                    val name = try { adapter.name } catch (_: SecurityException) { "Permission denied" }
                    val address = try { adapter.address } catch (_: SecurityException) { "Permission denied" }
                    val enabled = adapter.isEnabled
                    CheckItem("Bluetooth", CheckStatus.OK,
                        "Adapter: $name, Address: $address, Enabled: $enabled")
                }
            } else {
                CheckItem("Bluetooth", CheckStatus.OK, "Bluetooth feature present")
            }
        } catch (e: Exception) {
            CheckItem("Bluetooth", CheckStatus.WARNING, "Could not check Bluetooth: ${e.message}")
        }
    }

    private fun checkBasebandVersion(): CheckItem {
        val baseband = Build.getRadioVersion() ?: ""
        val expectedBaseband = executeCommand("getprop ro.build.expect.baseband") ?: ""

        val details = StringBuilder()
        details.appendLine("Radio version: ${baseband.ifEmpty { "N/A" }}")
        if (expectedBaseband.isNotEmpty()) details.appendLine("Expected: $expectedBaseband")

        return when {
            baseband.isEmpty() ->
                CheckItem("Baseband Version", CheckStatus.WARNING,
                    "No radio/baseband version (possible emulator)\n$details")
            baseband.contains("emulator", ignoreCase = true) || baseband.contains("ranchu", ignoreCase = true) ->
                CheckItem("Baseband Version", CheckStatus.DANGER,
                    "Emulator baseband detected\n$details")
            else ->
                CheckItem("Baseband Version", CheckStatus.OK, details.toString().trim())
        }
    }

    private fun checkKernelVersion(): CheckItem {
        val procVersion = readFileContent("/proc/version") ?: ""
        val kernelVersion = System.getProperty("os.version") ?: "Unknown"

        val details = StringBuilder()
        details.appendLine("Kernel: $kernelVersion")
        if (procVersion.isNotEmpty()) {
            details.appendLine("Full: ${procVersion.take(120)}")
        }

        val suspicious = mutableListOf<String>()
        if (procVersion.contains("android", ignoreCase = true).not() && procVersion.isNotEmpty()) {
            suspicious.add("Non-Android kernel")
        }
        if (procVersion.contains("qemu", ignoreCase = true) || procVersion.contains("goldfish", ignoreCase = true)) {
            suspicious.add("Emulator kernel")
        }

        return if (suspicious.isNotEmpty()) {
            CheckItem("Kernel Version", CheckStatus.WARNING,
                "Suspicious: ${suspicious.joinToString()}\n$details")
        } else {
            CheckItem("Kernel Version", CheckStatus.OK, details.toString().trim())
        }
    }

    private fun checkThermalZones(): CheckItem {
        return try {
            val thermalDir = java.io.File("/sys/class/thermal/")
            val zones = thermalDir.listFiles()?.filter { it.name.startsWith("thermal_zone") } ?: emptyList()
            val zoneCount = zones.size

            if (zoneCount == 0) {
                return CheckItem("Thermal Zones", CheckStatus.DANGER,
                    "No thermal zones found (emulator signature)")
            }

            val temps = mutableListOf<String>()
            for (zone in zones.take(5)) {
                val type = readFileContent("${zone.absolutePath}/type")?.trim() ?: "unknown"
                val temp = readFileContent("${zone.absolutePath}/temp")?.trim() ?: "N/A"
                val tempC = temp.toIntOrNull()?.let { it / 1000.0 }
                temps.add("$type: ${tempC ?: temp}C")
            }

            val allZero = zones.all {
                val t = readFileContent("${it.absolutePath}/temp")?.trim()?.toIntOrNull() ?: -1
                t == 0
            }

            if (allZero) {
                CheckItem("Thermal Zones", CheckStatus.WARNING,
                    "All thermal zones report 0C (possible emulator)\nZones: $zoneCount")
            } else {
                CheckItem("Thermal Zones", CheckStatus.OK,
                    "Zones: $zoneCount\n${temps.joinToString("\n")}")
            }
        } catch (e: Exception) {
            CheckItem("Thermal Zones", CheckStatus.WARNING, "Could not read: ${e.message}")
        }
    }

    private fun checkCpuFreqScaling(): CheckItem {
        return try {
            val cpuDir = java.io.File("/sys/devices/system/cpu/")
            val cpuDirs = cpuDir.listFiles()?.filter {
                it.name.matches(Regex("cpu\\d+"))
            } ?: emptyList()

            val freqs = mutableListOf<String>()
            var staticCount = 0
            for (cpu in cpuDirs.take(4)) {
                val curFreq = readFileContent("${cpu.absolutePath}/cpufreq/scaling_cur_freq")?.trim()
                val minFreq = readFileContent("${cpu.absolutePath}/cpufreq/scaling_min_freq")?.trim()
                val maxFreq = readFileContent("${cpu.absolutePath}/cpufreq/scaling_max_freq")?.trim()
                val governor = readFileContent("${cpu.absolutePath}/cpufreq/scaling_governor")?.trim()

                if (curFreq != null) {
                    val curMhz = curFreq.toLongOrNull()?.div(1000) ?: 0
                    val minMhz = minFreq?.toLongOrNull()?.div(1000) ?: 0
                    val maxMhz = maxFreq?.toLongOrNull()?.div(1000) ?: 0
                    freqs.add("${cpu.name}: ${curMhz}MHz (${minMhz}-${maxMhz}), gov: $governor")

                    if (curFreq == minFreq && curFreq == maxFreq) {
                        staticCount++
                    }
                }
            }

            if (freqs.isEmpty()) {
                CheckItem("CPU Frequency", CheckStatus.WARNING, "Could not read CPU frequency (restricted access)")
            } else if (staticCount == freqs.size) {
                CheckItem("CPU Frequency", CheckStatus.WARNING,
                    "All CPUs at fixed frequency (possible emulator)\n${freqs.joinToString("\n")}")
            } else {
                CheckItem("CPU Frequency", CheckStatus.OK, freqs.joinToString("\n"))
            }
        } catch (e: Exception) {
            CheckItem("CPU Frequency", CheckStatus.WARNING, "Could not read: ${e.message}")
        }
    }
}
