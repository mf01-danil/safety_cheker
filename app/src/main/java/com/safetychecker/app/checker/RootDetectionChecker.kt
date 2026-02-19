package com.safetychecker.app.checker

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import com.safetychecker.app.model.*

class RootDetectionChecker : BaseChecker {
    override val category = CheckCategory.ROOT_DETECTION

    override suspend fun runChecks(context: Context): CategoryResult {
        val items = mutableListOf<CheckItem>()
        items.add(checkSuBinaries())
        items.add(checkBusybox())
        items.add(checkMagiskPath())
        items.add(checkZygiskArtifacts())
        items.add(checkMountPoints())
        items.add(checkMountRw())
        items.add(checkPathEnvVar())
        items.add(checkLdPreload())
        items.add(checkBuildTags())
        items.add(checkDebuggable())
        items.add(checkSecure())
        items.add(checkVerifiedBoot())
        items.add(checkSelinux())
        items.add(checkPtraceDebugger())
        items.add(checkZygoteInjection())
        items.add(checkNativeCodeStrings())
        items.add(checkRootManagerPackages(context))
        return CategoryResult(category = category, items = items)
    }

    private fun checkSuBinaries(): CheckItem {
        val paths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
            "/data/local/su", "/data/local/xbin/su", "/data/local/bin/su",
            "/system/bin/daemonsu", "/system/xbin/daemonsu"
        )
        val found = paths.filter { java.io.File(it).exists() }
        return if (found.isNotEmpty()) {
            CheckItem("su Binary", CheckStatus.DANGER, "Found at: ${found.joinToString()}")
        } else {
            CheckItem("su Binary", CheckStatus.OK, "No su binary found in known paths")
        }
    }

    private fun checkBusybox(): CheckItem {
        val paths = listOf(
            "/system/bin/busybox", "/system/xbin/busybox", "/sbin/busybox",
            "/data/local/bin/busybox", "/data/adb/magisk/busybox"
        )
        val found = paths.filter { java.io.File(it).exists() }
        val whichResult = executeCommand("which busybox")
        if (!whichResult.isNullOrEmpty() && !found.contains(whichResult)) {
            return CheckItem("Busybox", CheckStatus.WARNING, "Busybox in PATH: $whichResult")
        }
        return if (found.isNotEmpty()) {
            CheckItem("Busybox", CheckStatus.DANGER, "Found at: ${found.joinToString()}")
        } else {
            CheckItem("Busybox", CheckStatus.OK, "Busybox not found")
        }
    }

    private fun checkMagiskPath(): CheckItem {
        val magiskPaths = listOf(
            "/sbin/.magisk/", "/data/adb/magisk/", "/data/adb/",
            "/data/adb/modules/", "/data/adb/ksu/", "/data/adb/ap/"
        )
        val found = magiskPaths.filter { java.io.File(it).exists() }
        return if (found.isNotEmpty()) {
            CheckItem("Magisk / Root Directory", CheckStatus.DANGER, "Found: ${found.joinToString()}")
        } else {
            CheckItem("Magisk / Root Directory", CheckStatus.OK, "No root directories found")
        }
    }

    private fun checkZygiskArtifacts(): CheckItem {
        val zygiskPaths = listOf(
            "/data/adb/magisk/zygisk/",
            "/data/adb/modules/zygisksu/",
            "/data/adb/modules/shamiko/",
            "/data/adb/modules/playintegrityfix/",
            "/dev/zygisk/"
        )
        val found = zygiskPaths.filter { java.io.File(it).exists() }
        val propsCheck = executeCommand("getprop ro.zygote")
        return if (found.isNotEmpty()) {
            CheckItem("Zygisk Artifacts", CheckStatus.DANGER, "Zygisk modules found: ${found.joinToString()}")
        } else {
            CheckItem("Zygisk Artifacts", CheckStatus.OK, "No Zygisk artifacts found (zygote: $propsCheck)")
        }
    }

    private fun checkMountPoints(): CheckItem {
        val mounts = readFileContent("/proc/mounts") ?: ""
        val suspiciousMounts = mutableListOf<String>()
        for (line in mounts.lines()) {
            if (line.contains("/system") && line.contains("overlay")) {
                suspiciousMounts.add("overlay on /system")
            }
            if (line.contains("/vendor") && line.contains("overlay")) {
                suspiciousMounts.add("overlay on /vendor")
            }
            if (line.contains("magisk") || line.contains("ksu")) {
                suspiciousMounts.add(line.take(80))
            }
        }
        return if (suspiciousMounts.isNotEmpty()) {
            CheckItem("Mount Points", CheckStatus.DANGER,
                "Suspicious mounts: ${suspiciousMounts.joinToString("; ")}")
        } else {
            CheckItem("Mount Points", CheckStatus.OK, "No suspicious overlay/module mounts detected")
        }
    }

    private fun checkMountRw(): CheckItem {
        val mounts = readFileContent("/proc/mounts") ?: ""
        val rwPartitions = mutableListOf<String>()
        val criticalPaths = listOf("/system", "/vendor", "/product")
        for (line in mounts.lines()) {
            for (path in criticalPaths) {
                if (line.contains(" $path ") || line.endsWith(" $path")) {
                    if (line.contains(" rw,") || line.contains(" rw ")) {
                        rwPartitions.add("$path is RW")
                    }
                }
            }
        }
        return if (rwPartitions.isNotEmpty()) {
            CheckItem("RW Partitions", CheckStatus.DANGER,
                "Critical partitions mounted read-write: ${rwPartitions.joinToString("; ")}")
        } else {
            CheckItem("RW Partitions", CheckStatus.OK, "System partitions are read-only")
        }
    }

    private fun checkPathEnvVar(): CheckItem {
        val path = System.getenv("PATH") ?: ""
        val suspicious = listOf("/su/bin", "/magisk")
        val found = suspicious.filter { path.contains(it, ignoreCase = true) }
        return if (found.isNotEmpty()) {
            CheckItem("PATH Variable", CheckStatus.WARNING, "Suspicious dirs in PATH: ${found.joinToString()}")
        } else {
            CheckItem("PATH Variable", CheckStatus.OK, "PATH looks clean")
        }
    }

    private fun checkLdPreload(): CheckItem {
        val ldPreload = System.getenv("LD_PRELOAD")
        return if (!ldPreload.isNullOrEmpty()) {
            CheckItem("LD_PRELOAD", CheckStatus.DANGER, "LD_PRELOAD is set: $ldPreload")
        } else {
            CheckItem("LD_PRELOAD", CheckStatus.OK, "LD_PRELOAD is not set")
        }
    }

    private fun checkBuildTags(): CheckItem {
        val tags = Build.TAGS ?: ""
        return when {
            tags.contains("test-keys") -> CheckItem("Build Tags", CheckStatus.DANGER, "Build tags: $tags (test-keys = custom ROM)")
            tags.contains("release-keys") -> CheckItem("Build Tags", CheckStatus.OK, "Build tags: $tags (official build)")
            else -> CheckItem("Build Tags", CheckStatus.WARNING, "Build tags: '$tags' (unusual value)")
        }
    }

    private fun checkDebuggable(): CheckItem {
        val value = executeCommand("getprop ro.debuggable")
        return when (value) {
            "1" -> CheckItem("ro.debuggable", CheckStatus.DANGER, "Device is debuggable (ro.debuggable=1)")
            "0" -> CheckItem("ro.debuggable", CheckStatus.OK, "Device is not debuggable (ro.debuggable=0)")
            else -> CheckItem("ro.debuggable", CheckStatus.WARNING, "Could not read ro.debuggable: '$value'")
        }
    }

    private fun checkSecure(): CheckItem {
        val value = executeCommand("getprop ro.secure")
        return when (value) {
            "1" -> CheckItem("ro.secure", CheckStatus.OK, "ADB root disabled (ro.secure=1)")
            "0" -> CheckItem("ro.secure", CheckStatus.DANGER, "ADB root enabled (ro.secure=0)")
            else -> CheckItem("ro.secure", CheckStatus.WARNING, "Could not read ro.secure: '$value'")
        }
    }

    private fun checkVerifiedBoot(): CheckItem {
        val vbState = executeCommand("getprop ro.boot.verifiedbootstate")
        val vbMeta = executeCommand("getprop ro.boot.vbmeta.device_state")
        val flashLocked = executeCommand("getprop ro.boot.flash.locked")

        val details = StringBuilder()
        details.appendLine("Verified Boot State: ${vbState ?: "N/A"}")
        details.appendLine("VBMeta Device State: ${vbMeta ?: "N/A"}")
        details.appendLine("Flash Locked: ${flashLocked ?: "N/A"}")

        val status = when {
            vbState == "green" -> CheckStatus.OK
            vbState == "yellow" -> CheckStatus.WARNING
            vbState == "orange" -> CheckStatus.DANGER
            vbState == "red" -> CheckStatus.DANGER
            vbMeta == "unlocked" -> CheckStatus.DANGER
            flashLocked == "0" -> CheckStatus.DANGER
            else -> CheckStatus.OK
        }
        return CheckItem("Verified Boot", status, details.toString().trim())
    }

    private fun checkSelinux(): CheckItem {
        val getenforce = executeCommand("getenforce")
        val selinuxProp = executeCommand("getprop ro.boot.selinux")

        val details = StringBuilder()
        details.appendLine("getenforce: ${getenforce ?: "N/A"}")
        details.appendLine("ro.boot.selinux: ${selinuxProp ?: "N/A"}")

        val status = when {
            getenforce?.contains("Permissive", ignoreCase = true) == true -> CheckStatus.DANGER
            getenforce?.contains("Disabled", ignoreCase = true) == true -> CheckStatus.DANGER
            selinuxProp == "permissive" -> CheckStatus.DANGER
            selinuxProp == "disabled" -> CheckStatus.DANGER
            getenforce?.contains("Enforcing", ignoreCase = true) == true -> CheckStatus.OK
            else -> CheckStatus.WARNING
        }
        return CheckItem("SELinux Status", status, details.toString().trim())
    }

    private fun checkPtraceDebugger(): CheckItem {
        val debuggerConnected = Debug.isDebuggerConnected()
        val tracerPid = try {
            val statusContent = readFileContent("/proc/self/status") ?: ""
            val tracerLine = statusContent.lines().find { it.startsWith("TracerPid:") }
            val pid = tracerLine?.substringAfter(":")?.trim()?.toIntOrNull() ?: 0
            pid
        } catch (_: Exception) { 0 }

        val details = StringBuilder()
        details.appendLine("Debugger connected: $debuggerConnected")
        details.appendLine("TracerPid: $tracerPid")

        val status = when {
            debuggerConnected -> CheckStatus.DANGER
            tracerPid > 0 -> CheckStatus.DANGER
            else -> CheckStatus.OK
        }
        val warning = if (status == CheckStatus.DANGER) " (process is being debugged/traced)" else ""
        return CheckItem("Debugger / Ptrace", status, "${details.toString().trim()}$warning")
    }

    private fun checkZygoteInjection(): CheckItem {
        val maps = readFileContent("/proc/self/maps") ?: ""
        val suspiciousLibs = listOf("xposed", "lsposed", "edxposed", "riru", "zygisk", "frida", "substrate")
        val found = suspiciousLibs.filter { maps.contains(it, ignoreCase = true) }
        return if (found.isNotEmpty()) {
            CheckItem("Zygote Injection", CheckStatus.DANGER, "Injected libraries detected: ${found.joinToString()}")
        } else {
            CheckItem("Zygote Injection", CheckStatus.OK, "No injected libraries in process memory maps")
        }
    }

    private fun checkNativeCodeStrings(): CheckItem {
        val maps = readFileContent("/proc/self/maps") ?: ""
        val hidingFrameworks = listOf(
            "shamiko", "magiskhide", "magisk_hide",
            "libmagisk", "libzygisk", "librirud",
            "resetprop", "hideprops", "denylist"
        )
        val found = hidingFrameworks.filter { maps.contains(it, ignoreCase = true) }

        val libDirs = listOf("/data/local/tmp/", "/data/app/")
        val suspiciousLibs = listOf("frida-agent", "gadget", "libhook", "libinject")
        val foundFiles = mutableListOf<String>()
        for (dir in libDirs) {
            for (lib in suspiciousLibs) {
                val files = java.io.File(dir).listFiles()
                files?.filter { it.name.contains(lib, ignoreCase = true) }?.forEach {
                    foundFiles.add(it.absolutePath)
                }
            }
        }

        val allFound = found + foundFiles
        return if (allFound.isNotEmpty()) {
            CheckItem("Native Code / Hide Frameworks", CheckStatus.DANGER,
                "Root hiding artifacts: ${allFound.joinToString("; ")}")
        } else {
            CheckItem("Native Code / Hide Frameworks", CheckStatus.OK,
                "No root-hiding framework artifacts detected")
        }
    }

    private fun checkRootManagerPackages(context: Context): CheckItem {
        val rootPackages = listOf(
            "com.topjohnwu.magisk",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.noshufou.android.su",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "com.kingroot.kinguser",
            "com.kingo.root",
            "com.smedialink.oneclickroot",
            "com.zhiqupk.root.global",
            "me.weishu.kernelsu",
            "me.bmax.apatch"
        )
        val pm = context.packageManager
        val found = rootPackages.filter { pkg ->
            try {
                pm.getPackageInfo(pkg, 0)
                true
            } catch (e: PackageManager.NameNotFoundException) {
                false
            }
        }
        return if (found.isNotEmpty()) {
            CheckItem("Root Manager Packages", CheckStatus.DANGER, "Found: ${found.joinToString()}")
        } else {
            CheckItem("Root Manager Packages", CheckStatus.OK, "No root manager packages detected")
        }
    }
}
