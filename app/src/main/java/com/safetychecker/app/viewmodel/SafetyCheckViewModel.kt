package com.safetychecker.app.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.safetychecker.app.checker.*
import com.safetychecker.app.model.CategoryResult
import com.safetychecker.app.model.CheckCategory
import com.safetychecker.app.model.CheckItem
import com.safetychecker.app.model.CheckStatus
import com.safetychecker.app.report.ReportGenerator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class SafetyCheckUiState(
    val isRunning: Boolean = false,
    val hasRun: Boolean = false,
    val results: List<CategoryResult> = emptyList(),
    val overallRiskScore: Int = 0,
    val currentCheckName: String = "",
    val reportSaved: String? = null,
    val reportError: String? = null
)

class SafetyCheckViewModel(application: Application) : AndroidViewModel(application) {

    private val _uiState = MutableStateFlow(SafetyCheckUiState())
    val uiState: StateFlow<SafetyCheckUiState> = _uiState.asStateFlow()

    private val checkers: List<BaseChecker> = listOf(
        RootDetectionChecker(),
        EmulatorDetectionChecker(),
        HardwareFingerprintChecker(),
        EnvironmentAnalysisChecker(),
        BehavioralBiometricsChecker(),
        NetworkStackChecker()
    )

    fun startChecks() {
        viewModelScope.launch {
            _uiState.update { it.copy(isRunning = true, hasRun = false, results = emptyList(), overallRiskScore = 0) }

            val results = mutableListOf<CategoryResult>()

            for (checker in checkers) {
                _uiState.update { it.copy(currentCheckName = checker.category.displayName) }

                val result = withContext(Dispatchers.IO) {
                    try {
                        checker.runChecks(getApplication())
                    } catch (e: Exception) {
                        CategoryResult(
                            category = checker.category,
                            items = listOf(
                                CheckItem("Error", CheckStatus.WARNING, "Check failed: ${e.message}")
                            )
                        )
                    }
                }
                results.add(result)
                _uiState.update { it.copy(results = results.toList()) }
            }

            val totalRisk = results.sumOf { it.riskScore }.coerceIn(0, 100)

            _uiState.update {
                it.copy(
                    isRunning = false,
                    hasRun = true,
                    overallRiskScore = totalRisk,
                    currentCheckName = ""
                )
            }
        }
    }

    fun saveReport() {
        val state = _uiState.value
        if (!state.hasRun || state.results.isEmpty()) return

        viewModelScope.launch {
            val report = ReportGenerator.generateReport(state.results, state.overallRiskScore)
            val result = withContext(Dispatchers.IO) {
                ReportGenerator.saveToDownloads(getApplication(), report)
            }
            result.onSuccess { fileName ->
                _uiState.update { it.copy(reportSaved = fileName, reportError = null) }
            }.onFailure { error ->
                _uiState.update { it.copy(reportSaved = null, reportError = error.message) }
            }
        }
    }

    fun clearReportMessage() {
        _uiState.update { it.copy(reportSaved = null, reportError = null) }
    }

    fun toggleCategoryExpanded(category: CheckCategory) {
        _uiState.update { state ->
            state.copy(
                results = state.results.map { result ->
                    if (result.category == category) {
                        result.copy(isExpanded = !result.isExpanded)
                    } else result
                }
            )
        }
    }
}
