package com.example.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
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
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.BlockReason
import com.example.data.TrafficLogEntity
import com.example.ui.MainUiState
import com.example.ui.TelemetryFilterTab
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
                .padding(horizontal = 20.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            LazyRow(
                modifier = Modifier.weight(1f),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(TelemetryFilterTab.entries) { tab ->
                    val selected = state.telemetryFilterTab == tab
                    Surface(
                        onClick = { onSelectFilter(tab) },
                        shape = RoundedCornerShape(999.dp),
                        color = if (selected) {
                            MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerLow
                        },
                        modifier = Modifier
                            .defaultMinSize(minHeight = 40.dp)
                            .testTag("inspector_filter_${tab.name.lowercase()}")
                    ) {
                        Box(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 9.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = tab.label,
                                style = MaterialTheme.typography.labelMedium,
                                color = if (selected) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                }
            }
            if (state.trafficLogs.isNotEmpty()) {
                TextButton(
                    onClick = onClearLogs,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("inspector_clear_logs_button")
                ) {
                    Text(
                        text = "Clear",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        softWrap = false
                    )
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
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(64.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.surfaceContainerLow),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Dns,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(28.dp)
                        )
                    }
                    Text(
                        text = "No matching activity",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = "Turn on the Shield or run a Wire Probe on the Shield tab to see live queries and tracker attribution.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.widthIn(max = 300.dp)
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 24.dp),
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
    val isPhishingBlocked = log.isBlocked && log.blockReason == BlockReason.PHISHING_BLOCK.name
    val isTrackerBlocked = log.isBlocked && log.blockReason == BlockReason.TRACKER_BLOCK.name
    val isWebRtcStunBlocked = log.isBlocked && log.blockReason == BlockReason.WEBRTC_STUN.name

    val statusLabel: String
    val statusColor: Color
    val statusIcon = when {
        !log.isBlocked -> {
            statusLabel = "Allowed"
            statusColor = MaterialTheme.colorScheme.primary
            Icons.Rounded.CheckCircle
        }
        isPhishingBlocked -> {
            statusLabel = "Phishing"
            statusColor = MaterialTheme.colorScheme.error
            Icons.Rounded.WarningAmber
        }
        isWebRtcStunBlocked -> {
            statusLabel = "WebRTC Leak"
            statusColor = MaterialTheme.colorScheme.error
            Icons.Rounded.WarningAmber
        }
        isTrackerBlocked -> {
            statusLabel = "Tracker"
            statusColor = MaterialTheme.colorScheme.error
            Icons.Rounded.WarningAmber
        }
        isAdBlocked -> {
            statusLabel = "Ad Blocked"
            statusColor = MaterialTheme.colorScheme.tertiary
            Icons.Rounded.Block
        }
        isOemBlocked -> {
            statusLabel = "OEM Telemetry"
            statusColor = MaterialTheme.colorScheme.error
            Icons.Rounded.WarningAmber
        }
        else -> {
            statusLabel = "Blocked"
            statusColor = MaterialTheme.colorScheme.error
            Icons.Rounded.WarningAmber
        }
    }

    val reasonHint = remember(log.blockReason) {
        when (log.blockReason) {
            BlockReason.REGEX_AD_PATTERN.name -> "Regex"
            BlockReason.IP_AD_RANGE.name -> "IP Drop"
            BlockReason.DOH_LEAK.name -> "DoH"
            BlockReason.WEBRTC_STUN.name -> "STUN"
            BlockReason.OEM_TELEMETRY.name -> "OEM"
            BlockReason.TRACKER_BLOCK.name -> "Tracker"
            BlockReason.PHISHING_BLOCK.name -> "Phishing"
            BlockReason.HOST_BLOCK.name -> "Hostlist"
            BlockReason.CNAME_CLOAK.name -> "CNAME"
            BlockReason.CUSTOM_RULE.name -> "Custom"
            BlockReason.WHITELISTED.name -> "Safelist"
            BlockReason.QUARANTINE.name -> "Quarantine"
            BlockReason.NETWORK_POLICY.name -> "Policy"
            BlockReason.APP_FIREWALL.name -> "Firewall"
            BlockReason.ALLOWED.name -> "Direct"
            else -> log.blockReason
        }
    }

    val attributionLabel = remember(log.companyName, log.trackerCategory, log.blockReason) {
        val company = log.companyName?.takeIf { it.isNotBlank() }
        val category = log.trackerCategory?.takeIf { it.isNotBlank() }
        when {
            company != null && category != null -> "$company · $category"
            company != null -> company
            category != null -> category
            log.blockReason == BlockReason.OEM_TELEMETRY.name -> "OEM Telemetry"
            log.blockReason == BlockReason.PHISHING_BLOCK.name -> "Phishing & Abuse"
            else -> null
        }
    }

    val attributionColor = when {
        isPhishingBlocked || isOemBlocked -> MaterialTheme.colorScheme.error
        isAdBlocked -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.secondary
    }

    val timeText = remember(log.timestamp) {
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(log.timestamp))
    }

    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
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
                                .size(28.dp)
                                .clip(RoundedCornerShape(7.dp))
                        )
                    } else {
                        Box(
                            modifier = Modifier
                                .size(28.dp)
                                .clip(RoundedCornerShape(7.dp))
                                .background(statusColor.copy(alpha = 0.14f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = statusIcon,
                                contentDescription = statusLabel,
                                tint = statusColor,
                                modifier = Modifier.size(15.dp)
                            )
                        }
                    }

                    Text(
                        text = log.appName,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Text(
                        text = "· $timeText",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f)
                    )
                }

                Surface(
                    color = statusColor.copy(alpha = 0.12f),
                    shape = RoundedCornerShape(999.dp)
                ) {
                    Text(
                        text = statusLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = statusColor,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp)
                    )
                }
            }

            Text(
                text = log.domain,
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.titleSmall,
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
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (attributionLabel != null) {
                        Surface(
                            color = attributionColor.copy(alpha = 0.12f),
                            shape = RoundedCornerShape(8.dp),
                            modifier = Modifier.testTag("inspector_attribution_${log.id}")
                        ) {
                            Text(
                                text = attributionLabel,
                                style = MaterialTheme.typography.labelSmall,
                                color = attributionColor,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }
                    Text(
                        text = "$reasonHint · ${log.queryType}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.align(Alignment.CenterVertically)
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                    TextButton(
                        onClick = onBlockDomain,
                        contentPadding = PaddingValues(horizontal = 10.dp),
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("inspector_block_${log.id}")
                    ) {
                        Text(
                            text = "Block",
                            color = MaterialTheme.colorScheme.error,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                    TextButton(
                        onClick = onWhitelistDomain,
                        contentPadding = PaddingValues(horizontal = 10.dp),
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("inspector_whitelist_${log.id}")
                    ) {
                        Text(
                            text = "Allow",
                            color = MaterialTheme.colorScheme.primary,
                            maxLines = 1,
                            softWrap = false
                        )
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
