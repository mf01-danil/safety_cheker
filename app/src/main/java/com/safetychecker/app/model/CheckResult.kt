package com.safetychecker.app.model

enum class CheckStatus {
    OK,
    WARNING,
    DANGER
}

data class CheckItem(
    val name: String,
    val status: CheckStatus,
    val details: String
)

data class CategoryResult(
    val category: CheckCategory,
    val items: List<CheckItem>,
    val isExpanded: Boolean = false
) {
    val overallStatus: CheckStatus
        get() = when {
            items.any { it.status == CheckStatus.DANGER } -> CheckStatus.DANGER
            items.any { it.status == CheckStatus.WARNING } -> CheckStatus.WARNING
            else -> CheckStatus.OK
        }

    val riskScore: Int
        get() {
            val dangerCount = items.count { it.status == CheckStatus.DANGER }
            val warningCount = items.count { it.status == CheckStatus.WARNING }
            val total = items.size.coerceAtLeast(1)
            val rawScore = (dangerCount * 2 + warningCount).toFloat()
            val maxPossible = (total * 2).toFloat()
            return ((rawScore / maxPossible) * 17).toInt().coerceIn(0, 17)
        }
}
