package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.CustomDomainRuleEntity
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

@Composable
fun TelemetryScreen(
    state: MainUiState,
    onSelectFilter: (TelemetryFilterTab) -> Unit,
    onAddCustomRule: (String, String) -> Unit,
    onRemoveCustomRule: (String) -> Unit,
    onClearLogs: () -> Unit,
    onExportCsv: () -> Unit,
    onExportPcap: () -> Unit,
    onDismissExportMessage: () -> Unit,
    modifier: Modifier = Modifier
) {
    var domainInput by remember { mutableStateOf("") }

    val filteredLogs = remember(state.trafficLogs, state.telemetryFilterTab) {
        when (state.telemetryFilterTab) {
            TelemetryFilterTab.ALL -> state.trafficLogs
            TelemetryFilterTab.BLOCKED -> state.trafficLogs.filter { it.isBlocked }
            TelemetryFilterTab.ALLOWED -> state.trafficLogs.filter { !it.isBlocked }
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        item {
            Surface(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(18.dp)),
                shape = RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.surfaceContainer
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "EXPORT TRAFFIC VAULT (LATEST 2,500 LOGS)",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            onClick = onExportCsv,
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("export_csv_button")
                        ) {
                            Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.size(6.dp))
                            Text("Export .CSV")
                        }
                        OutlinedButton(
                            onClick = onExportPcap,
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("export_pcap_button")
                        ) {
                            Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.size(6.dp))
                            Text("Export .PCAP")
                        }
                    }

                    AnimatedVisibility(visible = state.exportStatusMessage != null) {
                        state.exportStatusMessage?.let { msg ->
                            Surface(
                                color = CordonEmerald.copy(alpha = 0.14f),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = msg,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = CordonEmerald,
                                        modifier = Modifier.weight(1f)
                                    )
                                    TextButton(onClick = onDismissExportMessage) {
                                        Text("OK")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        item {
            Surface(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(18.dp)),
                shape = RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.surfaceContainer
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "CUSTOM DOMAIN OVERRIDE",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = domainInput,
                        onValueChange = { domainInput = it },
                        singleLine = true,
                        label = { Text("Domain (e.g. tracker.example.com)") },
                        textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = JetBrainsMonoFamily),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("custom_rule_domain_input")
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = {
                                if (domainInput.isNotBlank()) {
                                    onAddCustomRule(domainInput, "BLOCK")
                                    domainInput = ""
                                }
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = CordonCrimson,
                                contentColor = MaterialTheme.colorScheme.onError
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("custom_rule_block_button")
                        ) {
                            Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.size(6.dp))
                            Text("Block Domain")
                        }
                        OutlinedButton(
                            onClick = {
                                if (domainInput.isNotBlank()) {
                                    onAddCustomRule(domainInput, "ALLOW")
                                    domainInput = ""
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("custom_rule_allow_button")
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.size(6.dp))
                            Text("Allow Domain")
                        }
                    }
                }
            }
        }

        if (state.customDomainRules.isNotEmpty()) {
            item {
                Text(
                    text = "ACTIVE CUSTOM RULES (${state.customDomainRules.size})",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier
                        .widthIn(max = 840.dp)
                        .fillMaxWidth()
                )
            }
            items(state.customDomainRules, key = { "rule_${it.domain}" }) { rule ->
                CustomRuleRow(
                    rule = rule,
                    onDelete = { onRemoveCustomRule(rule.domain) }
                )
            }
        }

        item {
            Row(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TelemetryFilterTab.entries.forEach { tab ->
                        FilterChip(
                            selected = state.telemetryFilterTab == tab,
                            onClick = { onSelectFilter(tab) },
                            label = { Text(tab.label) },
                            modifier = Modifier.testTag("telemetry_filter_${tab.name.lowercase()}")
                        )
                    }
                }
                if (state.trafficLogs.isNotEmpty()) {
                    TextButton(
                        onClick = onClearLogs,
                        modifier = Modifier.testTag("clear_dns_logs_button")
                    ) {
                        Text("Clear")
                    }
                }
            }
        }

        if (filteredLogs.isEmpty()) {
            item {
                Surface(
                    modifier = Modifier
                        .widthIn(max = 840.dp)
                        .fillMaxWidth()
                        .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(18.dp)),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer
                ) {
                    Column(
                        modifier = Modifier.padding(28.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Dns,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(38.dp)
                        )
                        Text(
                            text = "No traffic logs captured yet",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "Engage the Local Cordon or run a DNS & CIDR Wire Probe on the Cordon tab to inspect packets locally.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            items(filteredLogs, key = { "log_${it.id}" }) { log ->
                TrafficLogCard(
                    log = log,
                    onToggleRule = {
                        val nextRule = if (log.isBlocked) "ALLOW" else "BLOCK"
                        onAddCustomRule(log.domain, nextRule)
                    }
                )
            }
        }
    }
}

@Composable
private fun CustomRuleRow(
    rule: CustomDomainRuleEntity,
    onDelete: () -> Unit
) {
    val color = if (rule.ruleType == "BLOCK") CordonCrimson else CordonEmerald
    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth()
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(14.dp)),
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Surface(
                color = color.copy(alpha = 0.16f),
                shape = RoundedCornerShape(6.dp)
            ) {
                Text(
                    text = rule.ruleType,
                    style = MaterialTheme.typography.labelSmall,
                    color = color,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                )
            }
            Text(
                text = rule.domain,
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            IconButton(
                onClick = onDelete,
                modifier = Modifier.testTag("delete_rule_${rule.domain}")
            ) {
                Icon(
                    imageVector = Icons.Rounded.DeleteOutline,
                    contentDescription = "Delete custom rule ${rule.domain}"
                )
            }
        }
    }
}

@Composable
private fun TrafficLogCard(
    log: TrafficLogEntity,
    onToggleRule: () -> Unit
) {
    val accent = when {
        log.isBlocked -> CordonCrimson
        log.blockReason == "WHITELISTED" -> CordonAmber
        else -> CordonEmerald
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
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(accent.copy(alpha = 0.15f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = if (log.isBlocked) Icons.Rounded.Block else Icons.Rounded.CheckCircle,
                    contentDescription = log.blockReason,
                    tint = accent,
                    modifier = Modifier.size(18.dp)
                )
            }

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = log.domain,
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Surface(
                        color = accent.copy(alpha = 0.16f),
                        shape = RoundedCornerShape(6.dp)
                    ) {
                        Text(
                            text = log.blockReason,
                            style = MaterialTheme.typography.labelSmall,
                            color = accent,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                }
                Text(
                    text = "${log.appName} (${log.packageName}) · ${log.queryType} · $timeText",
                    style = MaterialTheme.typography.bodySmall,
                    color = CordonCyan.copy(alpha = 0.85f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            TextButton(
                onClick = onToggleRule,
                modifier = Modifier.testTag("toggle_log_rule_${log.id}")
            ) {
                Text(
                    text = if (log.isBlocked) "Allow" else "Block",
                    color = if (log.isBlocked) CordonEmerald else CordonCrimson
                )
            }
        }
    }
}
