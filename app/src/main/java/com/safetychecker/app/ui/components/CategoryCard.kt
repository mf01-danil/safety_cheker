package com.safetychecker.app.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Sensors
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.safetychecker.app.model.CategoryResult
import com.safetychecker.app.model.CheckStatus
import com.safetychecker.app.ui.theme.StatusDanger
import com.safetychecker.app.ui.theme.StatusOk
import com.safetychecker.app.ui.theme.StatusWarning

@Composable
fun CategoryCard(
    result: CategoryResult,
    onToggleExpand: () -> Unit,
    modifier: Modifier = Modifier
) {
    val statusColor = when (result.overallStatus) {
        CheckStatus.OK -> StatusOk
        CheckStatus.WARNING -> StatusWarning
        CheckStatus.DANGER -> StatusDanger
    }

    val categoryIcon = when (result.category.iconName) {
        "Security" -> Icons.Filled.Security
        "Devices" -> Icons.Filled.Devices
        "Fingerprint" -> Icons.Filled.Fingerprint
        "Apps" -> Icons.Filled.Apps
        "Sensors" -> Icons.Filled.Sensors
        "Wifi" -> Icons.Filled.Wifi
        else -> Icons.Filled.Info
    }

    Card(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onToggleExpand() }
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = categoryIcon,
                    contentDescription = null,
                    tint = statusColor,
                    modifier = Modifier.size(28.dp)
                )
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = result.category.displayName,
                        style = MaterialTheme.typography.titleMedium
                    )
                    val okCount = result.items.count { it.status == CheckStatus.OK }
                    Text(
                        text = "$okCount/${result.items.size} checks passed",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                    )
                }
                Surface(
                    color = statusColor.copy(alpha = 0.15f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = result.overallStatus.name,
                        color = statusColor,
                        style = MaterialTheme.typography.labelSmall,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
                Spacer(modifier = Modifier.width(8.dp))
                Icon(
                    imageVector = if (result.isExpanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                    contentDescription = "Toggle"
                )
            }

            AnimatedVisibility(
                visible = result.isExpanded,
                enter = expandVertically(),
                exit = shrinkVertically()
            ) {
                Column(modifier = Modifier.padding(bottom = 12.dp)) {
                    HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp))
                    Spacer(modifier = Modifier.height(8.dp))
                    result.items.forEach { item ->
                        CheckItemRow(item = item, modifier = Modifier.padding(horizontal = 8.dp))
                    }
                }
            }
        }
    }
}
