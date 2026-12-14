package com.example.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Backup
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.CustomDomainRuleEntity
import com.example.data.FilterListEntity
import com.example.data.SanitizedLinkEntity
import com.example.data.prefs.DnsUpstreamMode
import com.example.engine.DnsUpstreamPlan
import com.example.engine.SystemDnsDetector
import com.example.ui.MainUiState
import com.example.ui.theme.JetBrainsMonoFamily

@Composable
fun ToolsScreen(
    state: MainUiState,
    onAddCustomRule: (String, String) -> Unit,
    onRemoveCustomRule: (String) -> Unit,
    onSanitizeLink: (String) -> Unit,
    onClearSanitizerHistory: () -> Unit,
    onExportCsv: () -> Unit,
    onExportPcap: () -> Unit,
    onUpdateSocks5Config: (Boolean, String, Int) -> Unit,
    onUpdateDnsUpstreamConfig: (DnsUpstreamMode, String) -> Unit,
    onToggleFilterList: (String, Boolean) -> Unit,
    onAddFilterList: (String, String) -> Unit,
    onRemoveFilterList: (String) -> Unit,
    onSyncFilterListsNow: () -> Unit,
    onExportConfigJson: () -> Unit,
    onImportConfigJson: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var ruleInput by remember { mutableStateOf("") }
    var urlInput by remember { mutableStateOf("") }
    var copiedBanner by remember { mutableStateOf(false) }

    var showLatestSanitizeDialog by remember { mutableStateOf(false) }
    var selectedHistoryItem by remember { mutableStateOf<SanitizedLinkEntity?>(null) }
    var selectedCustomRule by remember { mutableStateOf<CustomDomainRuleEntity?>(null) }
    var showSocksDialog by remember { mutableStateOf(false) }
    var showDnsUpstreamDialog by remember { mutableStateOf(false) }
    var showPrivacyGuideDialog by remember { mutableStateOf(false) }
    var showAddFilterListDialog by remember { mutableStateOf(false) }

    if (showLatestSanitizeDialog) {
        state.lastSanitizeResult?.let { result ->
            SanitizerResultDialog(
                cleanUrl = result.cleanUrl,
                strippedParams = result.strippedParams,
                copied = copiedBanner,
                onCopy = {
                    copyToClipboard(context, result.cleanUrl)
                    copiedBanner = true
                },
                onShare = { sharePlainText(context, result.cleanUrl) },
                onDismiss = { showLatestSanitizeDialog = false }
            )
        }
    }

    selectedHistoryItem?.let { item ->
        val paramsList = remember(item.strippedParams) {
            item.strippedParams.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        }
        SanitizerResultDialog(
            cleanUrl = item.cleanUrl,
            strippedParams = paramsList,
            originalUrl = item.originalUrl,
            copied = copiedBanner,
            onCopy = {
                copyToClipboard(context, item.cleanUrl)
                copiedBanner = true
            },
            onShare = { sharePlainText(context, item.cleanUrl) },
            onDismiss = { selectedHistoryItem = null }
        )
    }

    selectedCustomRule?.let { rule ->
        val scopeNote = when {
            rule.domain.startsWith("regex:", ignoreCase = true) ->
                "PATTERN=${rule.domain} | Matches regex against DNS queries & TLS SNI"
            rule.domain.startsWith("*.") ->
                "WILDCARD=${rule.domain} | Matches apex ${rule.domain.removePrefix("*.")} + all subdomains"
            else ->
                "HOST=${rule.domain} | Matches exact host + subdomains"
        }
        PolicyDetailDialog(
            title = "Custom ${rule.ruleType} Rule",
            description = "Active user rule takes priority over built-in hostlists.",
            technicalNote = scopeNote,
            onDismiss = { selectedCustomRule = null }
        )
    }

    if (showSocksDialog) {
        Socks5ProxyDialog(
            enabled = state.settings.socks5ProxyEnabled,
            initialHost = state.settings.socks5Host,
            initialPort = state.settings.socks5Port,
            onSave = onUpdateSocks5Config,
            onDismiss = { showSocksDialog = false }
        )
    }

    if (showDnsUpstreamDialog) {
        DnsUpstreamDialog(
            currentMode = state.settings.dnsUpstreamMode,
            currentCustomHostname = state.settings.customDotHostname,
            systemDnsSnapshot = state.systemDnsSnapshot,
            onSave = onUpdateDnsUpstreamConfig,
            onDismiss = { showDnsUpstreamDialog = false }
        )
    }

    if (showPrivacyGuideDialog) {
        PrivacyScopeDialog(onDismiss = { showPrivacyGuideDialog = false })
    }

    if (showAddFilterListDialog) {
        AddFilterListDialog(
            onAdd = onAddFilterList,
            onDismiss = { showAddFilterListDialog = false }
        )
    }

    LazyColumn(
        modifier = modifier
            .widthIn(max = 840.dp)
            .fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Compact URL Sanitizer bar
        item(key = "url_sanitizer_bar") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionMiniHeader(
                    left = "URL SANITIZER",
                    right = "STRIP TRACKERS & REDIRECTS"
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = {
                            urlInput = it
                            copiedBanner = false
                        },
                        singleLine = true,
                        placeholder = { Text("Paste dirty link or text") },
                        shape = MaterialTheme.shapes.small,
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFamily),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("sanitizer_url_input")
                    )
                    Button(
                        onClick = {
                            copiedBanner = false
                            onSanitizeLink(urlInput)
                        },
                        shape = MaterialTheme.shapes.small,
                        contentPadding = PaddingValues(horizontal = 14.dp),
                        modifier = Modifier
                            .defaultMinSize(minHeight = 48.dp)
                            .testTag("sanitizer_strip_button")
                    ) {
                        Icon(Icons.Rounded.CleaningServices, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Clean", maxLines = 1, softWrap = false)
                    }
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Surface(
                        onClick = {
                            val sample = "https://example.com/news?id=42&utm_source=social&fbclid=IwAR3xYz9&igshid=ab12&mc_eid=ff01"
                            urlInput = sample
                            copiedBanner = false
                            onSanitizeLink(sample)
                        },
                        shape = RoundedCornerShape(6.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        modifier = Modifier.testTag("sanitizer_sample_chip")
                    ) {
                        Text(
                            text = "Try sample URL",
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                        )
                    }
                }

                AnimatedVisibility(
                    visible = state.lastSanitizeResult != null,
                    enter = fadeIn(),
                    exit = fadeOut()
                ) {
                    state.lastSanitizeResult?.let { result ->
                        val accent = if (result.strippedParams.isNotEmpty()) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.tertiary
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(MaterialTheme.shapes.small)
                                .background(accent.copy(alpha = 0.11f))
                                .clickable { showLatestSanitizeDialog = true }
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Surface(
                                color = accent.copy(alpha = 0.18f),
                                shape = RoundedCornerShape(4.dp)
                            ) {
                                Text(
                                    text = if (result.strippedParams.isNotEmpty()) "-${result.strippedParams.size}" else "OK",
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = accent,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                )
                            }
                            Text(
                                text = result.cleanUrl,
                                fontFamily = JetBrainsMonoFamily,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = {
                                    copyToClipboard(context, result.cleanUrl)
                                    copiedBanner = true
                                },
                                modifier = Modifier.size(36.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = "Copy clean URL",
                                    tint = accent,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                                contentDescription = "Open details",
                                tint = accent,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }
            }
        }

        // 2. Utility Console Rows (DNS Upstream + SOCKS5 Proxy + Exports + Leak Guide)
        item(key = "network_system_rows") {
            val activePlan = remember(
                state.settings.dnsUpstreamMode,
                state.settings.customDotHostname,
                state.systemDnsSnapshot
            ) {
                SystemDnsDetector.resolveUpstreamPlan(state.settings, state.systemDnsSnapshot)
            }
            val isEncryptedUpstream = activePlan is DnsUpstreamPlan.DoT
            val upstreamBadge = when {
                state.settings.socks5ProxyEnabled -> "SOCKS5"
                isEncryptedUpstream -> "DoT 853"
                else -> "AUTO"
            }

            Column(modifier = Modifier.fillMaxWidth()) {
                SectionMiniHeader(
                    left = "NETWORK & SYSTEM",
                    right = "TAP ROW TO CONFIGURE"
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)

                // DNS Upstream & System Private DNS Sync row
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumInteractiveComponentSize()
                        .clickable { showDnsUpstreamDialog = true }
                        .padding(vertical = 8.dp)
                        .testTag("dns_upstream_row"),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Dns,
                        contentDescription = null,
                        tint = if (isEncryptedUpstream) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.secondary
                        },
                        modifier = Modifier.size(20.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "DNS Upstream",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = if (state.settings.socks5ProxyEnabled) {
                                "Bypassed via SOCKS5 (${state.settings.socks5Host}:${state.settings.socks5Port})"
                            } else {
                                activePlan.sourceLabel
                            },
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isEncryptedUpstream && !state.settings.socks5ProxyEnabled) {
                                MaterialTheme.colorScheme.primary
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Surface(
                        color = (if (isEncryptedUpstream) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary)
                            .copy(alpha = 0.14f),
                        shape = RoundedCornerShape(4.dp)
                    ) {
                        Text(
                            text = upstreamBadge,
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isEncryptedUpstream) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                        )
                    }
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                        contentDescription = "Configure DNS upstream",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f),
                        modifier = Modifier.size(18.dp)
                    )
                }

                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)

                // SOCKS5 / Orbot compact row
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumInteractiveComponentSize()
                        .clickable { showSocksDialog = true }
                        .padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.VpnKey,
                        contentDescription = null,
                        tint = if (state.settings.socks5ProxyEnabled) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.secondary
                        },
                        modifier = Modifier.size(20.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Local Exit Proxy (SOCKS5)",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = "${state.settings.socks5Host}:${state.settings.socks5Port} · ${if (state.settings.socks5ProxyEnabled) "Chained via Orbot" else "Tap to configure"}",
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Switch(
                        checked = state.settings.socks5ProxyEnabled,
                        onCheckedChange = { enabled ->
                            onUpdateSocks5Config(enabled, state.settings.socks5Host, state.settings.socks5Port)
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                            checkedTrackColor = MaterialTheme.colorScheme.primary,
                            uncheckedThumbColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            uncheckedTrackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                            uncheckedBorderColor = Color.Transparent
                        ),
                        modifier = Modifier.testTag("toggle_socks5_proxy")
                    )
                }

                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)

                // Audit Exports compact row
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumInteractiveComponentSize()
                        .padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Download,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Audit Log Exports",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = "Downloads/LeakCordon (up to 2,500 records)",
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    FilledTonalButton(
                        onClick = onExportCsv,
                        shape = RoundedCornerShape(6.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                        ),
                        modifier = Modifier
                            .defaultMinSize(minHeight = 40.dp)
                            .testTag("export_csv_button")
                    ) {
                        Text(".CSV", fontFamily = JetBrainsMonoFamily, style = MaterialTheme.typography.labelSmall)
                    }
                    FilledTonalButton(
                        onClick = onExportPcap,
                        shape = RoundedCornerShape(6.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                        ),
                        modifier = Modifier
                            .defaultMinSize(minHeight = 40.dp)
                            .testTag("export_pcap_button")
                    ) {
                        Text(".PCAP", fontFamily = JetBrainsMonoFamily, style = MaterialTheme.typography.labelSmall)
                    }
                }

                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)

                // Offline Config Backup & Restore (.json via SAF)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumInteractiveComponentSize()
                        .padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Backup,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Config Backup (.json)",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = "Profiles, toggles, rules, lists & app overrides",
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    FilledTonalButton(
                        onClick = onExportConfigJson,
                        shape = RoundedCornerShape(6.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                        ),
                        modifier = Modifier
                            .defaultMinSize(minHeight = 40.dp)
                            .testTag("export_config_json_button")
                    ) {
                        Text("Export", fontFamily = JetBrainsMonoFamily, style = MaterialTheme.typography.labelSmall)
                    }
                    FilledTonalButton(
                        onClick = onImportConfigJson,
                        shape = RoundedCornerShape(6.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                        ),
                        modifier = Modifier
                            .defaultMinSize(minHeight = 40.dp)
                            .testTag("import_config_json_button")
                    ) {
                        Text("Import", fontFamily = JetBrainsMonoFamily, style = MaterialTheme.typography.labelSmall)
                    }
                }

                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)

                // Privacy Scope & Leak Guide row -> opens dialog
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumInteractiveComponentSize()
                        .clickable { showPrivacyGuideDialog = true }
                        .padding(vertical = 10.dp)
                        .testTag("privacy_scope_guide_card"),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Info,
                        contentDescription = "Leak Guide",
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Local Firewall Scope & Leak Guide",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = "IP/GeoIP, WebRTC TUN randomization & TLS notes",
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                        contentDescription = "Open guide",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f),
                        modifier = Modifier.size(18.dp)
                    )
                }
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
            }
        }

        // 2B. Remote Filter Lists & Low-RAM Auto-Sync
        item(key = "filter_lists_header") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionMiniHeader(
                    left = "FILTER LISTS (${state.compiledRemoteDomainCount} COMPILED)",
                    right = "WI-FI 24H AUTO-SYNC"
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(
                        onClick = onSyncFilterListsNow,
                        enabled = !state.isSyncingFilterLists,
                        shape = MaterialTheme.shapes.small,
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                            contentColor = MaterialTheme.colorScheme.primary
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 44.dp)
                            .testTag("sync_filter_lists_button")
                    ) {
                        if (state.isSyncingFilterLists) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(15.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Syncing...", maxLines = 1, softWrap = false)
                        } else {
                            Icon(Icons.Rounded.Sync, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Sync Now", maxLines = 1, softWrap = false)
                        }
                    }
                    FilledTonalButton(
                        onClick = { showAddFilterListDialog = true },
                        shape = MaterialTheme.shapes.small,
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                            contentColor = MaterialTheme.colorScheme.onSurface
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 44.dp)
                            .testTag("open_add_filter_list_button")
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Custom URL", maxLines = 1, softWrap = false)
                    }
                }
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
            }
        }

        if (state.filterLists.isNotEmpty()) {
            items(
                items = state.filterLists,
                key = { "fl_${it.id}" },
                contentType = { "filter_list_row" }
            ) { filterList ->
                FilterListLogRow(
                    filterList = filterList,
                    onToggle = { enabled -> onToggleFilterList(filterList.id, enabled) },
                    onRemove = { onRemoveFilterList(filterList.id) }
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
            }
        }

        // 3. Custom Domain & Regex Rules
        item(key = "custom_rules_header") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SectionMiniHeader(
                    left = "CUSTOM RULES (${state.customDomainRules.size})",
                    right = "*.WILD OR REGEX:"
                )
                OutlinedTextField(
                    value = ruleInput,
                    onValueChange = { ruleInput = it },
                    singleLine = true,
                    placeholder = { Text("example.com, *.ads.net, or regex:pattern") },
                    shape = MaterialTheme.shapes.small,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFamily),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("custom_rule_domain_input")
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(
                        onClick = {
                            if (ruleInput.isNotBlank()) {
                                onAddCustomRule(ruleInput, "BLOCK")
                                ruleInput = ""
                            }
                        },
                        shape = MaterialTheme.shapes.small,
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.error.copy(alpha = 0.14f),
                            contentColor = MaterialTheme.colorScheme.error
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 46.dp)
                            .testTag("custom_rule_block_button")
                    ) {
                        Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Block Rule", maxLines = 1, softWrap = false)
                    }
                    FilledTonalButton(
                        onClick = {
                            if (ruleInput.isNotBlank()) {
                                onAddCustomRule(ruleInput, "ALLOW")
                                ruleInput = ""
                            }
                        },
                        shape = MaterialTheme.shapes.small,
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                            contentColor = MaterialTheme.colorScheme.primary
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 46.dp)
                            .testTag("custom_rule_allow_button")
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Whitelist", maxLines = 1, softWrap = false)
                    }
                }
            }
        }

        if (state.customDomainRules.isNotEmpty()) {
            items(
                items = state.customDomainRules,
                key = { "rule_${it.domain}" },
                contentType = { "custom_rule_row" }
            ) { rule ->
                CustomRuleLogRow(
                    rule = rule,
                    onClick = { selectedCustomRule = rule },
                    onDelete = { onRemoveCustomRule(rule.domain) }
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
            }
        }

        // 4. Recent Clean Links log list
        if (state.sanitizedLinks.isNotEmpty()) {
            item(key = "sanitized_links_header") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "CLEANED LINKS LOG (${state.sanitizedLinks.size})",
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    TextButton(
                        onClick = onClearSanitizerHistory,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("clear_sanitizer_history_button")
                    ) {
                        Text(
                            text = "Clear",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
            }

            items(
                items = state.sanitizedLinks,
                key = { "link_${it.id}" },
                contentType = { "sanitized_link_row" }
            ) { link ->
                SanitizedHistoryLogRow(
                    item = link,
                    onClick = {
                        copiedBanner = false
                        selectedHistoryItem = link
                    },
                    onCopy = { copyToClipboard(context, link.cleanUrl) }
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
            }
        }

        item(key = "tools_bottom_spacer") { Spacer(modifier = Modifier.height(8.dp)) }
    }
}

@Composable
private fun CustomRuleLogRow(
    rule: CustomDomainRuleEntity,
    onClick: () -> Unit,
    onDelete: () -> Unit
) {
    val isBlock = rule.ruleType == "BLOCK"
    val color = if (isBlock) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize()
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Surface(
            color = color.copy(alpha = 0.14f),
            shape = RoundedCornerShape(4.dp)
        ) {
            Text(
                text = if (isBlock) "BLK" else "ALW",
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.labelSmall,
                color = color,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
            )
        }
        Text(
            text = rule.domain,
            fontFamily = JetBrainsMonoFamily,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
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
                contentDescription = "Delete custom rule ${rule.domain}",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp)
            )
        }
    }
}

@Composable
private fun SanitizedHistoryLogRow(
    item: SanitizedLinkEntity,
    onClick: () -> Unit,
    onCopy: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize()
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Surface(
            color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
            shape = RoundedCornerShape(4.dp)
        ) {
            Text(
                text = if (item.strippedCount > 0) "-${item.strippedCount}" else "OK",
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
            )
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = item.cleanUrl,
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (item.strippedCount > 0) {
                Text(
                    text = "stripped: ${item.strippedParams}",
                    fontFamily = JetBrainsMonoFamily,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        IconButton(
            onClick = onCopy,
            modifier = Modifier.testTag("copy_sanitized_history_${item.id}")
        ) {
            Icon(
                imageVector = Icons.Rounded.ContentCopy,
                contentDescription = "Copy sanitized URL",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp)
            )
        }
    }
}

private fun copyToClipboard(context: Context, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("Clean URL", text))
}

private fun sharePlainText(context: Context, text: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(intent, "Share Clean Link"))
}

@Composable
private fun FilterListLogRow(
    filterList: FilterListEntity,
    onToggle: (Boolean) -> Unit,
    onRemove: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = filterList.name,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "${filterList.lastStatus} · ${filterList.url.removePrefix("https://")}",
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.labelSmall,
                color = if (filterList.lastStatus.startsWith("Failed", ignoreCase = true)) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (!filterList.isBuiltIn) {
            IconButton(
                onClick = onRemove,
                modifier = Modifier.testTag("delete_filter_list_${filterList.id}")
            ) {
                Icon(
                    imageVector = Icons.Rounded.DeleteOutline,
                    contentDescription = "Remove ${filterList.name}",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
        Switch(
            checked = filterList.isEnabled,
            onCheckedChange = onToggle,
            colors = SwitchDefaults.colors(
                checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                checkedTrackColor = MaterialTheme.colorScheme.primary,
                uncheckedThumbColor = MaterialTheme.colorScheme.onSurfaceVariant,
                uncheckedTrackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                uncheckedBorderColor = Color.Transparent
            ),
            modifier = Modifier.testTag("toggle_filter_list_${filterList.id}")
        )
    }
}

