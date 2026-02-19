package com.safetychecker.app.ui.screen

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Save
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.safetychecker.app.ui.components.CategoryCard
import com.safetychecker.app.ui.components.RiskScoreCard
import com.safetychecker.app.ui.components.StartCheckButton
import com.safetychecker.app.viewmodel.SafetyCheckViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SafetyCheckScreen(
    viewModel: SafetyCheckViewModel = viewModel()
) {
    val uiState by viewModel.uiState.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(uiState.reportSaved, uiState.reportError) {
        uiState.reportSaved?.let {
            snackbarHostState.showSnackbar("Report saved: Download/$it")
            viewModel.clearReportMessage()
        }
        uiState.reportError?.let {
            snackbarHostState.showSnackbar("Error: $it")
            viewModel.clearReportMessage()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Safety Checker") },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { paddingValues ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(paddingValues)
                .verticalScroll(rememberScrollState()),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            StartCheckButton(
                isRunning = uiState.isRunning,
                currentCheckName = uiState.currentCheckName,
                onClick = { viewModel.startChecks() }
            )

            if (uiState.hasRun) {
                RiskScoreCard(score = uiState.overallRiskScore)
            }

            if (uiState.results.isNotEmpty()) {
                Spacer(modifier = Modifier.height(8.dp))
                uiState.results.forEach { result ->
                    CategoryCard(
                        result = result,
                        onToggleExpand = { viewModel.toggleCategoryExpanded(result.category) }
                    )
                }
                Spacer(modifier = Modifier.height(12.dp))
            }

            if (uiState.hasRun && !uiState.isRunning) {
                OutlinedButton(
                    onClick = { viewModel.saveReport() },
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp)
                        .height(48.dp)
                ) {
                    Icon(Icons.Filled.Save, contentDescription = null)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Save Report to Downloads")
                }
                Spacer(modifier = Modifier.height(16.dp))
            }

            if (!uiState.hasRun && !uiState.isRunning && uiState.results.isEmpty()) {
                Spacer(modifier = Modifier.height(48.dp))
                Text(
                    text = "Tap the button above to run a comprehensive\ndevice safety check",
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.5f)
                )
            }
        }
    }
}
