package com.safetychecker.app.report

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.safetychecker.app.model.CategoryResult
import com.safetychecker.app.model.CheckStatus
import java.io.File
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportGenerator {

    fun generateReport(results: List<CategoryResult>, riskScore: Int): String {
        val sb = StringBuilder()
        val timestamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
        val device = "${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE}, API ${Build.VERSION.SDK_INT})"

        sb.appendLine("╔══════════════════════════════════════════════╗")
        sb.appendLine("║          SAFETY CHECKER REPORT               ║")
        sb.appendLine("╚══════════════════════════════════════════════╝")
        sb.appendLine()
        sb.appendLine("Date:    $timestamp")
        sb.appendLine("Device:  $device")
        sb.appendLine("Build:   ${Build.FINGERPRINT}")
        sb.appendLine()
        sb.appendLine("═══════════════════════════════════════════════")
        sb.appendLine("  OVERALL RISK SCORE: $riskScore / 100")
        sb.appendLine("  Risk Level: ${riskLabel(riskScore)}")
        sb.appendLine("═══════════════════════════════════════════════")
        sb.appendLine()

        for (result in results) {
            val okCount = result.items.count { it.status == CheckStatus.OK }
            val statusIcon = when (result.overallStatus) {
                CheckStatus.OK -> "[OK]"
                CheckStatus.WARNING -> "[WARNING]"
                CheckStatus.DANGER -> "[DANGER]"
            }

            sb.appendLine("───────────────────────────────────────────────")
            sb.appendLine("  ${result.category.displayName}  $statusIcon")
            sb.appendLine("  Passed: $okCount / ${result.items.size}")
            sb.appendLine("───────────────────────────────────────────────")

            for (item in result.items) {
                val icon = when (item.status) {
                    CheckStatus.OK -> "  ✓"
                    CheckStatus.WARNING -> "  ⚠"
                    CheckStatus.DANGER -> "  ✗"
                }
                sb.appendLine("$icon ${item.name}")
                for (line in item.details.lines()) {
                    sb.appendLine("    $line")
                }
            }
            sb.appendLine()
        }

        sb.appendLine("═══════════════════════════════════════════════")
        sb.appendLine("  End of report")
        sb.appendLine("═══════════════════════════════════════════════")

        return sb.toString()
    }

    fun saveToDownloads(context: Context, report: String): Result<String> {
        val timestamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val fileName = "safety_report_$timestamp.txt"

        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                // Android 10+ : use MediaStore
                val contentValues = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.MIME_TYPE, "text/plain")
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                }
                val uri = context.contentResolver.insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, contentValues
                ) ?: return Result.failure(Exception("Failed to create file in Downloads"))

                context.contentResolver.openOutputStream(uri)?.use { stream: OutputStream ->
                    stream.write(report.toByteArray())
                }
                Result.success(fileName)
            } else {
                // Android 9 and below: write directly
                val downloadsDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                if (!downloadsDir.exists()) downloadsDir.mkdirs()
                val file = File(downloadsDir, fileName)
                file.writeText(report)
                Result.success(fileName)
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun riskLabel(score: Int): String = when {
        score < 20 -> "Low Risk"
        score < 40 -> "Moderate"
        score < 60 -> "Elevated"
        score < 80 -> "High Risk"
        else -> "Critical"
    }
}
