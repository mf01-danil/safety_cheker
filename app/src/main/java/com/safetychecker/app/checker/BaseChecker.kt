package com.safetychecker.app.checker

import android.content.Context
import com.safetychecker.app.model.CategoryResult
import com.safetychecker.app.model.CheckCategory

interface BaseChecker {
    val category: CheckCategory
    suspend fun runChecks(context: Context): CategoryResult
}

fun executeCommand(command: String): String? {
    return try {
        val process = Runtime.getRuntime().exec(arrayOf("sh", "-c", command))
        val output = process.inputStream.bufferedReader().readText()
        process.waitFor()
        output.trim().ifEmpty { null }
    } catch (e: Exception) {
        null
    }
}

fun readFileContent(path: String): String? {
    return try {
        java.io.File(path).readText().trim().ifEmpty { null }
    } catch (e: Exception) {
        null
    }
}
