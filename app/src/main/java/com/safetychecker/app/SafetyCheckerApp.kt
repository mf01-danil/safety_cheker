package com.safetychecker.app

import androidx.compose.runtime.Composable
import com.safetychecker.app.ui.screen.SafetyCheckScreen
import com.safetychecker.app.ui.theme.SafetyCheckerTheme

@Composable
fun SafetyCheckerApp() {
    SafetyCheckerTheme {
        SafetyCheckScreen()
    }
}
