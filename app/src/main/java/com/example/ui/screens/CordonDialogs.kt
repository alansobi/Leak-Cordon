package com.example.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.clickable
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import com.example.data.AppRuleEntity
import com.example.data.BlockReason
import com.example.data.TrafficLogEntity
import com.example.data.prefs.DnsUpstreamMode
import com.example.data.prefs.FirewallPreferences
import com.example.engine.DomainVerdict
import com.example.engine.SystemDnsSnapshot
import com.example.ui.theme.JetBrainsMonoFamily
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
internal fun DialogKeyValueLine(
    label: String,
    value: String,
    valueColor: Color = MaterialTheme.colorScheme.onSurface,
    monospace: Boolean = true
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            fontFamily = if (monospace) JetBrainsMonoFamily else null,
            style = MaterialTheme.typography.bodySmall,
            color = valueColor
        )
    }
}

@Composable
fun TrafficLogDetailDialog(
    log: TrafficLogEntity,
    appIcon: ImageBitmap?,
    onDismiss: () -> Unit,
    onCopyDomain: () -> Unit,
    onBlockDomain: () -> Unit,
    onWhitelistDomain: () -> Unit
) {
    val fullTimestamp = remember(log.timestamp) {
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.getDefault()).format(Date(log.timestamp))
    }
    val verdictColor = when {
        !log.isBlocked -> MaterialTheme.colorScheme.primary
        log.blockReason in setOf(
            BlockReason.HOST_BLOCK.name,
            BlockReason.REGEX_AD_PATTERN.name,
            BlockReason.IP_AD_RANGE.name
        ) -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.error
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (appIcon != null) {
                    Image(
                        bitmap = appIcon,
                        contentDescription = "${log.appName} icon",
                        modifier = Modifier
                            .size(32.dp)
                            .clip(RoundedCornerShape(8.dp))
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .size(32.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .background(verdictColor.copy(alpha = 0.14f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = verdictColor,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = log.appName,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = log.packageName.ifBlank { "system" },
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                DialogKeyValueLine(
                    label = "DESTINATION",
                    value = log.domain,
                    valueColor = MaterialTheme.colorScheme.onSurface
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
                val verdictPrefix = when {
                    !log.isBlocked -> "ALLOWED"
                    log.blockReason == BlockReason.CNAME_CLOAK.name -> "BLOCK (CNAME)"
                    else -> "BLOCKED"
                }
                DialogKeyValueLine(
                    label = "VERDICT / REASON",
                    value = "$verdictPrefix (${log.blockReason})",
                    valueColor = verdictColor
                )
                DialogKeyValueLine(
                    label = "PROTOCOL & QUERY",
                    value = log.queryType
                )
                DialogKeyValueLine(
                    label = "TIMESTAMP",
                    value = fullTimestamp
                )
                val attr = listOfNotNull(
                    log.companyName?.takeIf { it.isNotBlank() },
                    log.trackerCategory?.takeIf { it.isNotBlank() }
                ).joinToString(" · ")
                if (attr.isNotEmpty()) {
                    DialogKeyValueLine(
                        label = "ATTRIBUTION",
                        value = attr,
                        valueColor = MaterialTheme.colorScheme.secondary,
                        monospace = false
                    )
                }
                Spacer(modifier = Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(
                        onClick = {
                            onBlockDomain()
                            onDismiss()
                        },
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.error.copy(alpha = 0.14f),
                            contentColor = MaterialTheme.colorScheme.error
                        ),
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 46.dp)
                            .testTag("inspector_block_${log.id}")
                    ) {
                        Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Block", maxLines = 1, softWrap = false)
                    }
                    FilledTonalButton(
                        onClick = {
                            onWhitelistDomain()
                            onDismiss()
                        },
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                            contentColor = MaterialTheme.colorScheme.primary
                        ),
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 46.dp)
                            .testTag("inspector_whitelist_${log.id}")
                    ) {
                        Icon(Icons.Rounded.CheckCircle, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Allow", maxLines = 1, softWrap = false)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        },
        dismissButton = {
            TextButton(onClick = onCopyDomain) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("Copy Host")
            }
        }
    )
}

@Composable
fun AppFirewallDetailDialog(
    app: AppRuleEntity,
    appIcon: ImageBitmap?,
    isAutoDetectedBanking: Boolean,
    onDismiss: () -> Unit,
    onSetBypass: (Boolean) -> Unit,
    onSetInternetBlocked: (Boolean) -> Unit,
    onSetAllowWifi: (Boolean) -> Unit,
    onSetAllowMobileData: (Boolean) -> Unit,
    onSetBlockWhenScreenOff: (Boolean) -> Unit,
    onApproveQuarantine: () -> Unit
) {
    val effectiveBypass = isAutoDetectedBanking || app.isBypassedForBanking
    val effectiveWifi = !app.isInternetBlocked && !app.isQuarantined && app.allowWifi
    val effectiveMobile = !app.isInternetBlocked && !app.isQuarantined && app.allowMobileData

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                if (appIcon != null) {
                    Image(
                        bitmap = appIcon,
                        contentDescription = "${app.appName} icon",
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(8.dp))
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainerHigh),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Android,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = app.appName,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "${app.packageName} · ${app.blockedCount} hits",
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                if (app.isQuarantined) {
                    Surface(
                        color = MaterialTheme.colorScheme.tertiary.copy(alpha = 0.14f),
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 8.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "New app held in quarantine offline until approved.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.tertiary
                            )
                            Button(
                                onClick = onApproveQuarantine,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .defaultMinSize(minHeight = 46.dp)
                                    .testTag("app_approve_quarantine_${app.packageName}")
                            ) {
                                Text("Allow Network Access")
                            }
                        }
                    }
                }

                DialogSwitchRow(
                    label = "Wi-Fi Access",
                    checked = effectiveWifi,
                    enabled = !isAutoDetectedBanking && !app.isInternetBlocked && !app.isQuarantined,
                    accent = MaterialTheme.colorScheme.primary,
                    onCheckedChange = onSetAllowWifi,
                    testTag = "app_wifi_${app.packageName}"
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
                DialogSwitchRow(
                    label = "Mobile Data Access",
                    checked = effectiveMobile,
                    enabled = !isAutoDetectedBanking && !app.isInternetBlocked && !app.isQuarantined,
                    accent = MaterialTheme.colorScheme.secondary,
                    onCheckedChange = onSetAllowMobileData,
                    testTag = "app_mobile_${app.packageName}"
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
                DialogSwitchRow(
                    label = "Lock When Screen Off",
                    checked = app.blockWhenScreenOff,
                    enabled = !isAutoDetectedBanking,
                    accent = MaterialTheme.colorScheme.error,
                    onCheckedChange = onSetBlockWhenScreenOff,
                    testTag = "app_screen_off_${app.packageName}"
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
                DialogSwitchRow(
                    label = if (isAutoDetectedBanking) "Banking Bypass (Locked)" else "Banking / UPI Bypass",
                    checked = effectiveBypass,
                    enabled = !isAutoDetectedBanking,
                    locked = isAutoDetectedBanking,
                    accent = MaterialTheme.colorScheme.tertiary,
                    onCheckedChange = onSetBypass,
                    testTag = "app_bypass_${app.packageName}"
                )
                if (!isAutoDetectedBanking) {
                    HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
                    DialogSwitchRow(
                        label = "Block All Internet",
                        checked = app.isInternetBlocked,
                        enabled = true,
                        accent = MaterialTheme.colorScheme.error,
                        onCheckedChange = onSetInternetBlocked,
                        testTag = "app_block_${app.packageName}"
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Done")
            }
        }
    )
}

@Composable
private fun DialogSwitchRow(
    label: String,
    checked: Boolean,
    enabled: Boolean,
    accent: Color,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String,
    locked: Boolean = false
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            if (locked) {
                Icon(
                    imageVector = Icons.Rounded.Lock,
                    contentDescription = "Locked",
                    tint = accent,
                    modifier = Modifier.size(14.dp)
                )
            }
            Text(
                text = label,
                style = MaterialTheme.typography.bodyMedium,
                color = if (checked) accent else MaterialTheme.colorScheme.onSurface
            )
        }
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                checkedTrackColor = accent,
                uncheckedThumbColor = MaterialTheme.colorScheme.onSurfaceVariant,
                uncheckedTrackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                uncheckedBorderColor = Color.Transparent
            ),
            modifier = Modifier.testTag(testTag)
        )
    }
}

@Composable
fun PolicyDetailDialog(
    title: String,
    description: String,
    technicalNote: String,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text(text = title, style = MaterialTheme.typography.titleMedium)
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = technicalNote,
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.secondary,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        }
    )
}

@Composable
fun ProbeVerdictDialog(
    verdict: DomainVerdict,
    onDismiss: () -> Unit
) {
    val accent = if (verdict.blocked) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text(
                text = if (verdict.blocked) "Probe Blocked" else "Probe Allowed",
                style = MaterialTheme.typography.titleMedium,
                color = accent
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                DialogKeyValueLine("TARGET", verdict.domain)
                DialogKeyValueLine("REASON", verdict.blockReason.name, valueColor = accent)
                verdict.matchedRule?.let {
                    DialogKeyValueLine("MATCHED_RULE", it)
                }
                val attr = listOfNotNull(
                    verdict.companyName?.takeIf { it.isNotBlank() },
                    verdict.trackerCategory?.takeIf { it.isNotBlank() }
                ).joinToString(" · ")
                if (attr.isNotEmpty()) {
                    DialogKeyValueLine("ATTRIBUTION", attr, valueColor = MaterialTheme.colorScheme.tertiary, monospace = false)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        }
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SanitizerResultDialog(
    cleanUrl: String,
    strippedParams: List<String>,
    originalUrl: String? = null,
    copied: Boolean,
    onCopy: () -> Unit,
    onShare: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text(
                text = if (strippedParams.isNotEmpty()) {
                    "Removed ${strippedParams.size} Tracking Tag(s)"
                } else {
                    "Clean URL Verified"
                },
                style = MaterialTheme.typography.titleMedium,
                color = if (strippedParams.isNotEmpty()) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (!originalUrl.isNullOrBlank() && originalUrl != cleanUrl) {
                    DialogKeyValueLine("ORIGINAL", originalUrl, valueColor = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                DialogKeyValueLine("CLEAN_URL", cleanUrl)
                if (strippedParams.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        strippedParams.forEach { param ->
                            Surface(
                                color = MaterialTheme.colorScheme.error.copy(alpha = 0.14f),
                                shape = RoundedCornerShape(6.dp)
                            ) {
                                Text(
                                    text = "-$param",
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                )
                            }
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(
                        onClick = onCopy,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 46.dp)
                            .testTag("sanitizer_copy_result_button")
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (copied) "Copied" else "Copy", maxLines = 1, softWrap = false)
                    }
                    FilledTonalButton(
                        onClick = onShare,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 46.dp)
                            .testTag("sanitizer_share_result_button")
                    ) {
                        Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Share", maxLines = 1, softWrap = false)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Close")
            }
        }
    )
}

@Composable
fun Socks5ProxyDialog(
    enabled: Boolean,
    initialHost: String,
    initialPort: Int,
    onSave: (Boolean, String, Int) -> Unit,
    onDismiss: () -> Unit
) {
    var hostInput by remember(initialHost) { mutableStateOf(initialHost) }
    var portInput by remember(initialPort) { mutableStateOf(initialPort.toString()) }
    var proxyEnabled by remember(enabled) { mutableStateOf(enabled) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text("Local Exit Proxy (SOCKS5)", style = MaterialTheme.typography.titleMedium)
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                DialogSwitchRow(
                    label = "Route TCP & DNS through Orbot",
                    checked = proxyEnabled,
                    enabled = true,
                    accent = MaterialTheme.colorScheme.primary,
                    onCheckedChange = { proxyEnabled = it },
                    testTag = "socks5_dialog_switch"
                )
                Text(
                    text = "Masks carrier IP when Orbot is active; drops QUIC/non-DNS UDP to prevent IP leaks.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Surface(
                    onClick = {
                        hostInput = "127.0.0.1"
                        portInput = "9050"
                    },
                    shape = RoundedCornerShape(999.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier.testTag("socks5_orbot_preset_chip")
                ) {
                    Text(
                        text = "Orbot Preset (127.0.0.1:9050)",
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.secondary,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp)
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = hostInput,
                        onValueChange = { hostInput = it },
                        singleLine = true,
                        label = { Text("Host") },
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFamily),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow
                        ),
                        modifier = Modifier
                            .weight(1.7f)
                            .testTag("socks5_host_input")
                    )
                    OutlinedTextField(
                        value = portInput,
                        onValueChange = { raw -> portInput = raw.filter { it.isDigit() }.take(5) },
                        singleLine = true,
                        label = { Text("Port") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFamily),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("socks5_port_input")
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val port = portInput.toIntOrNull()?.coerceIn(1, 65535) ?: 9050
                    onSave(proxyEnabled, hostInput, port)
                    onDismiss()
                },
                modifier = Modifier.testTag("socks5_save_button")
            ) {
                Text("Save Endpoint")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@Composable
fun PrivacyScopeDialog(onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text("Local Firewall Scope & Leak Guide", style = MaterialTheme.typography.titleMedium)
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                DialogKeyValueLine(
                    label = "1. PUBLIC IP & GEOIP",
                    value = "Local VpnService filters packets on-device without a remote server, so sites see your carrier IP unless SOCKS5 Proxy chaining is enabled with Orbot.",
                    monospace = false
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
                DialogKeyValueLine(
                    label = "2. WEBRTC & EPHEMERAL TUN IPS",
                    value = "Leak Cordon generates fresh randomized RFC 1918 /30 IPv4 and ULA /126 IPv6 TUN addresses on every start and drops STUN probes (UDP 3478/5349/19302 & 0x2112A442).",
                    monospace = false
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
                DialogKeyValueLine(
                    label = "3. BROWSER & TLS JA3 SIGNATURES",
                    value = "Android VPN tunnels cannot rewrite Chrome JS Canvas/WebGL or TLS ClientHello ciphers. Pair Leak Cordon with Tor Browser, Mull, or Brave for browser fingerprint defense.",
                    monospace = false
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Got It")
            }
        }
    )
}

@Composable
fun AddFilterListDialog(
    onAdd: (name: String, url: String) -> Unit,
    onDismiss: () -> Unit
) {
    var nameInput by remember { mutableStateOf("") }
    var urlInput by remember { mutableStateOf("") }
    val trimmedUrl = urlInput.trim()
    val isValidHttps = trimmedUrl.startsWith("https://", ignoreCase = true) && trimmedUrl.length > 10

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text("Add Remote Filter List", style = MaterialTheme.typography.titleMedium)
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Supports plain domains, 0.0.0.0 hosts files, and ||domain^ AdBlock syntax. Compiled to disk-mapped storage (<40 MB RAM).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = nameInput,
                    onValueChange = { nameInput = it },
                    singleLine = true,
                    label = { Text("List Name (optional)") },
                    placeholder = { Text("My Custom Blocklist") },
                    textStyle = MaterialTheme.typography.bodySmall,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("add_filter_list_name_input")
                )
                OutlinedTextField(
                    value = urlInput,
                    onValueChange = { urlInput = it },
                    singleLine = true,
                    label = { Text("HTTPS Feed URL") },
                    placeholder = { Text("https://example.com/hosts.txt") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFamily),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("add_filter_list_url_input")
                )
                if (trimmedUrl.isNotEmpty() && !isValidHttps) {
                    Text(
                        text = "URL must begin with https://",
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    onAdd(nameInput.trim(), trimmedUrl)
                    onDismiss()
                },
                enabled = isValidHttps,
                modifier = Modifier.testTag("add_filter_list_confirm")
            ) {
                Text("Add & Sync")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DnsUpstreamDialog(
    currentMode: DnsUpstreamMode,
    currentCustomHostname: String,
    systemDnsSnapshot: SystemDnsSnapshot,
    onSave: (DnsUpstreamMode, String) -> Unit,
    onDismiss: () -> Unit
) {
    var selectedMode by remember(currentMode) { mutableStateOf(currentMode) }
    var customHostInput by remember(currentCustomHostname) { mutableStateOf(currentCustomHostname) }
    val sanitizedCustomHost = FirewallPreferences.sanitizeDotHostname(customHostInput)
    val isSaveEnabled = selectedMode != DnsUpstreamMode.CUSTOM_DOT ||
        (sanitizedCustomHost.isNotEmpty() && '.' in sanitizedCustomHost)

    val detectedBanner = when {
        !systemDnsSnapshot.privateDnsServerName.isNullOrBlank() ->
            "System Private DNS: ${systemDnsSnapshot.privateDnsServerName} (DoT:853)"
        systemDnsSnapshot.systemDnsServers.isNotEmpty() ->
            "System Network DNS: ${systemDnsSnapshot.systemDnsServers.take(2).joinToString(", ")}"
        else ->
            "System Network DNS: Detecting active interface..."
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Text("DNS Upstream Resolver", style = MaterialTheme.typography.titleMedium)
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Surface(
                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.11f),
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = detectedBanner,
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
                    )
                }

                Text(
                    text = "Local blocklists & CNAME filters always run first. Allowed queries forward through protected sockets.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                DnsUpstreamMode.entries.forEach { mode ->
                    val isSelected = selectedMode == mode
                    val subtitle = when (mode) {
                        DnsUpstreamMode.AUTO_SYSTEM -> systemDnsSnapshot.privateDnsServerName?.let {
                            "Syncs with Private DNS ($it)"
                        } ?: "Syncs with Wi-Fi / Mobile DNS"
                        DnsUpstreamMode.CLOUDFLARE -> "one.one.one.one · TLS port 853"
                        DnsUpstreamMode.QUAD9 -> "dns.quad9.net · TLS port 853"
                        DnsUpstreamMode.GOOGLE -> "dns.google · TLS port 853"
                        DnsUpstreamMode.CUSTOM_DOT -> "Any RFC 7858 DNS-over-TLS host"
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(MaterialTheme.shapes.small)
                            .background(
                                if (isSelected) MaterialTheme.colorScheme.primary.copy(alpha = 0.10f)
                                else Color.Transparent
                            )
                            .clickable { selectedMode = mode }
                            .minimumInteractiveComponentSize()
                            .padding(horizontal = 6.dp, vertical = 4.dp)
                            .testTag("dns_upstream_option_${mode.name}"),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        RadioButton(
                            selected = isSelected,
                            onClick = { selectedMode = mode },
                            colors = RadioButtonDefaults.colors(
                                selectedColor = MaterialTheme.colorScheme.primary,
                                unselectedColor = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = mode.label,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = subtitle,
                                fontFamily = JetBrainsMonoFamily,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }

                if (selectedMode == DnsUpstreamMode.CUSTOM_DOT) {
                    OutlinedTextField(
                        value = customHostInput,
                        onValueChange = { customHostInput = it },
                        singleLine = true,
                        label = { Text("Custom DoT Hostname") },
                        placeholder = { Text("dns.nextdns.io") },
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFamily),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("dns_custom_dot_input")
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf("dns.nextdns.io", "dns.adguard-dns.com", "security.cloudflare-dns.com").forEach { preset ->
                            Surface(
                                onClick = { customHostInput = preset },
                                shape = RoundedCornerShape(999.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHigh
                            ) {
                                Text(
                                    text = preset,
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.secondary,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    onSave(selectedMode, sanitizedCustomHost)
                    onDismiss()
                },
                enabled = isSaveEnabled,
                modifier = Modifier.testTag("dns_upstream_save_button")
            ) {
                Text("Apply Upstream")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}


