package com.example.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Business
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.BlockReason
import com.example.data.TrafficLogEntity
import com.example.ui.MainUiState
import com.example.ui.TelemetryFilterTab
import com.example.ui.theme.CordonAmber
import com.example.ui.theme.CordonCrimson
import com.example.ui.theme.CordonCyan
import com.example.ui.theme.CordonEmerald
import com.example.ui.theme.JetBrainsMonoFamily
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val AD_BLOCK_REASONS = setOf(
    BlockReason.HOST_BLOCK.name,
    BlockReason.REGEX_AD_PATTERN.name,
    BlockReason.IP_AD_RANGE.name
)

@Composable
fun InspectorScreen(
    state: MainUiState,
    onSelectFilter: (TelemetryFilterTab) -> Unit,
    onAddCustomRule: (String, String) -> Unit,
    onClearLogs: () -> Unit,
    modifier: Modifier = Modifier
) {
    val filteredLogs = remember(state.trafficLogs, state.telemetryFilterTab) {
        when (state.telemetryFilterTab) {
            TelemetryFilterTab.ALL -> state.trafficLogs
            TelemetryFilterTab.ADS -> state.trafficLogs.filter { it.isBlocked && it.blockReason in AD_BLOCK_REASONS }
            TelemetryFilterTab.LEAKS -> state.trafficLogs.filter { it.isBlocked && it.blockReason !in AD_BLOCK_REASONS }
            TelemetryFilterTab.ALLOWED -> state.trafficLogs.filter { !it.isBlocked }
        }
    }

    Column(
        modifier = modifier.fillMaxSize(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Row(
            modifier = Modifier
                .widthIn(max = 840.dp)
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            LazyRow(
                modifier = Modifier.weight(1f),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(TelemetryFilterTab.entries) { tab ->
                    FilterChip(
                        selected = state.telemetryFilterTab == tab,
                        onClick = { onSelectFilter(tab) },
                        label = { Text(tab.label) },
                        modifier = Modifier.testTag("inspector_filter_${tab.name.lowercase()}")
                    )
                }
            }
            if (state.trafficLogs.isNotEmpty()) {
                TextButton(
                    onClick = onClearLogs,
                    modifier = Modifier.testTag("inspector_clear_logs_button")
                ) {
                    Text("Clear")
                }
            }
        }

        if (filteredLogs.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(32.dp),
                contentAlignment = Alignment.Center
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Dns,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(42.dp)
                    )
                    Text(
                        text = "No matching traffic logs yet",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = "Activate the Shield or run a Wire Probe on the Shield tab to inspect live attribution & verdicts.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 20.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                items(filteredLogs, key = { "log_${it.id}" }) { log ->
                    InspectorLogCard(
                        log = log,
                        onBlockDomain = { onAddCustomRule(log.domain, "BLOCK") },
                        onWhitelistDomain = { onAddCustomRule(log.domain, "ALLOW") }
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun InspectorLogCard(
    log: TrafficLogEntity,
    onBlockDomain: () -> Unit,
    onWhitelistDomain: () -> Unit
) {
    val context = LocalContext.current
    val appIconBitmap = remember(log.packageName) {
        if (log.packageName.isBlank() || log.packageName == "probe.local") {
            null
        } else {
            runCatching {
                val drawable = context.packageManager.getApplicationIcon(log.packageName)
                inspectorDrawableToBitmap(drawable)
            }.getOrNull()
        }
    }

    val isAdBlocked = log.isBlocked && log.blockReason in AD_BLOCK_REASONS
    val isOemBlocked = log.isBlocked && log.blockReason == BlockReason.OEM_TELEMETRY.name
    val statusLabel: String
    val statusColor: Color
    val statusIcon = when {
        !log.isBlocked -> {
            statusLabel = "ALLOWED"
            statusColor = CordonEmerald
            Icons.Rounded.CheckCircle
        }
        isAdBlocked -> {
            statusLabel = "AD BLOCKED"
            statusColor = CordonAmber
            Icons.Rounded.Block
        }
        isOemBlocked -> {
            statusLabel = "OEM BLOCKED"
            statusColor = CordonCrimson
            Icons.Rounded.WarningAmber
        }
        else -> {
            statusLabel = "LEAK BLOCKED"
            statusColor = CordonCrimson
            Icons.Rounded.WarningAmber
        }
    }

    val reasonBadgeText = remember(log.blockReason) {
        when (log.blockReason) {
            BlockReason.REGEX_AD_PATTERN.name -> "REGEX_AD"
            BlockReason.IP_AD_RANGE.name -> "IP_AD_DROP"
            BlockReason.DOH_LEAK.name -> "DOH_BYPASS"
            BlockReason.OEM_TELEMETRY.name -> "OEM_TELEMETRY"
            else -> log.blockReason
        }
    }

    val attributionLabel = remember(log.companyName, log.trackerCategory, log.blockReason) {
        val company = log.companyName?.takeIf { it.isNotBlank() }
        val category = log.trackerCategory?.takeIf { it.isNotBlank() }
        when {
            company != null && category != null -> "$company • $category"
            company != null -> company
            category != null -> category
            log.blockReason == BlockReason.OEM_TELEMETRY.name -> "OEM Telemetry"
            else -> null
        }
    }

    val attributionColor = remember(log.trackerCategory, isOemBlocked) {
        val cat = log.trackerCategory?.lowercase().orEmpty()
        when {
            isOemBlocked || "telemetry" in cat || "fingerprint" in cat -> CordonCrimson
            "ad" in cat || "analytics" in cat -> CordonAmber
            else -> CordonCyan
        }
    }

    val timeText = remember(log.timestamp) {
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(log.timestamp))
    }

    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(16.dp)),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    if (appIconBitmap != null) {
                        Image(
                            bitmap = appIconBitmap,
                            contentDescription = "${log.appName} icon",
                            modifier = Modifier
                                .size(30.dp)
                                .clip(RoundedCornerShape(8.dp))
                        )
                    } else {
                        Box(
                            modifier = Modifier
                                .size(30.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .background(statusColor.copy(alpha = 0.16f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = statusIcon,
                                contentDescription = statusLabel,
                                tint = statusColor,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = log.appName,
                            style = MaterialTheme.typography.titleSmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (log.packageName.isNotBlank() && log.packageName != log.appName) {
                            Text(
                                text = log.packageName,
                                fontFamily = JetBrainsMonoFamily,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }

                Surface(
                    color = statusColor.copy(alpha = 0.16f),
                    shape = RoundedCornerShape(999.dp)
                ) {
                    Text(
                        text = statusLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = statusColor,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                    )
                }
            }

            Text(
                text = log.domain,
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                FlowRow(
                    modifier = Modifier.weight(1f),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (attributionLabel != null) {
                        Surface(
                            color = attributionColor.copy(alpha = 0.16f),
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier.testTag("inspector_attribution_${log.id}")
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Business,
                                    contentDescription = "Tracker Attribution",
                                    tint = attributionColor,
                                    modifier = Modifier.size(12.dp)
                                )
                                Text(
                                    text = attributionLabel,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = attributionColor,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }

                    Surface(
                        color = CordonCyan.copy(alpha = 0.12f),
                        shape = RoundedCornerShape(6.dp)
                    ) {
                        Text(
                            text = reasonBadgeText,
                            style = MaterialTheme.typography.labelSmall,
                            color = CordonCyan,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 3.dp)
                        )
                    }
                    Text(
                        text = "${log.queryType} · $timeText",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.align(Alignment.CenterVertically)
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(
                        onClick = onBlockDomain,
                        modifier = Modifier.testTag("inspector_block_${log.id}")
                    ) {
                        Text("Block", color = CordonCrimson)
                    }
                    TextButton(
                        onClick = onWhitelistDomain,
                        modifier = Modifier.testTag("inspector_whitelist_${log.id}")
                    ) {
                        Text("Whitelist", color = CordonEmerald)
                    }
                }
            }
        }
    }
}

private fun inspectorDrawableToBitmap(drawable: Drawable): ImageBitmap {
    if (drawable is BitmapDrawable && drawable.bitmap != null) {
        return drawable.bitmap.asImageBitmap()
    }
    val width = drawable.intrinsicWidth.coerceAtLeast(48)
    val height = drawable.intrinsicHeight.coerceAtLeast(48)
    val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bitmap)
    drawable.setBounds(0, 0, canvas.width, canvas.height)
    drawable.draw(canvas)
    return bitmap.asImageBitmap()
}
