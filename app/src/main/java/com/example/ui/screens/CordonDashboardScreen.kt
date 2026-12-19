package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.rounded.ScreenShare
import androidx.compose.material.icons.rounded.AccountBalance
import androidx.compose.material.icons.rounded.Bedtime
import androidx.compose.material.icons.rounded.GppGood
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NewReleases
import androidx.compose.material.icons.rounded.Payments
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WifiTetheringOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.prefs.ProtectionMode
import com.example.ui.MainUiState
import com.example.ui.theme.JetBrainsMonoFamily

private data class PolicyInfoPayload(
    val title: String,
    val description: String,
    val technicalNote: String
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CordonDashboardScreen(
    state: MainUiState,
    onToggleVpn: (Boolean) -> Unit,
    onToggleBankingAutoBypass: (Boolean) -> Unit,
    onTogglePaymentBypass: (Boolean) -> Unit,
    onToggleStrictBlocking: (Boolean) -> Unit,
    onToggleScreenOffLockdown: (Boolean) -> Unit,
    onToggleBlockDoHBypass: (Boolean) -> Unit,
    onToggleWebRtcStun: (Boolean) -> Unit,
    onToggleStartOnBoot: (Boolean) -> Unit,
    onToggleOemTelemetryBlocking: (Boolean) -> Unit,
    onSetProtectionMode: (ProtectionMode) -> Unit,
    onReviewQuarantined: () -> Unit,
    onProbeDomain: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val isActive = state.settings.vpnCurrentlyRunning
    val safeModeActive = state.settings.isPaymentSafeModeCurrentlyActive()
    val bundle = state.ruleBundle
    val quarantinedCount = state.quarantinedCount

    var probeText by remember { mutableStateOf("googleads.g.doubleclick.net") }
    var activePolicyInfo by remember { mutableStateOf<PolicyInfoPayload?>(null) }
    var showProbeDialog by remember { mutableStateOf(false) }

    activePolicyInfo?.let { info ->
        PolicyDetailDialog(
            title = info.title,
            description = info.description,
            technicalNote = info.technicalNote,
            onDismiss = { activePolicyInfo = null }
        )
    }

    if (showProbeDialog) {
        state.lastProbeVerdict?.let { verdict ->
            ProbeVerdictDialog(
                verdict = verdict,
                onDismiss = { showProbeDialog = false }
            )
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        if (state.screenGuardStatus.isVirtualDisplayActive) {
            item(key = "screen_guard") {
                Row(
                    modifier = Modifier
                        .widthIn(max = 840.dp)
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.small)
                        .background(MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.65f))
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.ScreenShare,
                        contentDescription = "Screen Sharing Detected",
                        tint = MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = "Screen share active (${state.screenGuardStatus.activeDisplayNames.joinToString(", ")}). Pause before banking.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }

        if (quarantinedCount > 0) {
            item(key = "quarantine_strip") {
                QuarantinedAppsAlertStrip(
                    quarantinedCount = quarantinedCount,
                    onReviewClick = onReviewQuarantined
                )
            }
        }

        item(key = "hero_section") {
            ShieldHeroSection(
                isActive = isActive,
                paymentSafeMode = safeModeActive,
                totalRulesCount = bundle.totalRuleCount + state.customDomainRules.size + state.compiledRemoteDomainCount,
                whitelistCount = bundle.essentialWhitelist.size,
                onToggleVpn = onToggleVpn,
                onTogglePaymentSafeMode = { onTogglePaymentBypass(!safeModeActive) }
            )
        }

        // Split telemetry bar (compact developer readout)
        item(key = "telemetry_bar") {
            Surface(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth(),
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainerLow
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CompactTelemetryCell(
                        label = "ADS BLOCKED",
                        value = state.adsBlockedCount.toString(),
                        accent = MaterialTheme.colorScheme.tertiary,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("metric_ads_blocked")
                    )
                    VerticalDivider(
                        modifier = Modifier.height(34.dp),
                        thickness = 0.5.dp,
                        color = MaterialTheme.colorScheme.outlineVariant
                    )
                    CompactTelemetryCell(
                        label = "TRACKERS & LEAKS",
                        value = state.leaksStoppedCount.toString(),
                        accent = MaterialTheme.colorScheme.error,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("metric_leaks_stopped")
                    )
                }
            }
        }

        // Protection Mode segmented bar + live transport indicator
        item(key = "protection_mode") {
            ProtectionModeStrip(
                selectedMode = state.settings.protectionMode,
                currentNetworkTransport = state.settings.currentNetworkTransport,
                onSelectMode = onSetProtectionMode,
                onInspectMode = {
                    val note = when (state.settings.protectionMode) {
                        ProtectionMode.BALANCED ->
                            "MODE=BALANCED | 4-layer DNS+SNI+CNAME+CIDR filtering | Per-app Wi-Fi/Cell + Banking auto-bypass"
                        ProtectionMode.STRICT_LOCKDOWN ->
                            "MODE=STRICT_LOCKDOWN | Forces OEM telemetry block + silences non-banking background traffic"
                        ProtectionMode.PUBLIC_WIFI_GUARD ->
                            "MODE=PUBLIC_WIFI_GUARD | Drops plaintext TCP/80 HTTP on Wi-Fi while filtering all DNS"
                    }
                    activePolicyInfo = PolicyInfoPayload(
                        title = "Protection Mode: ${state.settings.protectionMode.label}",
                        description = "Switch profiles anytime. Rules apply immediately on the local TUN tunnel without dropping active banking flows.",
                        technicalNote = note
                    )
                }
            )
        }

        // Shield Policy Controls as clean log/policy rows (tap label for technical dialog)
        item(key = "policy_controls") {
            Column(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth()
            ) {
                SectionMiniHeader(
                    left = "POLICY CONTROLS",
                    right = "TAP LABEL FOR DETAILS"
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)

                PolicyLogToggleRow(
                    title = "OEM Telemetry Guard",
                    tag = "${bundle.oemTelemetryHosts.size} hosts",
                    icon = Icons.Rounded.PhoneAndroid,
                    checked = state.settings.oemTelemetryBlockingEnabled,
                    onCheckedChange = onToggleOemTelemetryBlocking,
                    onOpenInfo = {
                        activePolicyInfo = PolicyInfoPayload(
                            title = "OEM & Manufacturer Telemetry",
                            description = "Blocks regional vendor analytics across Xiaomi/MIUI, Huawei/Honor, Oppo/ColorOS, Realme/HeyTap, Vivo, OnePlus, and Samsung.",
                            technicalNote = "LAYER=OEM_TELEMETRY | ${bundle.oemTelemetryHosts.size} domains + suffix wildcard match"
                        )
                    },
                    testTag = "toggle_oem_telemetry"
                )
                PolicyHairlineDivider()

                PolicyLogToggleRow(
                    title = "Strict Ad & IP Filter",
                    tag = "Regex + CNAME + CIDR",
                    icon = Icons.Rounded.Security,
                    checked = state.settings.strictTrackerBlocking,
                    onCheckedChange = onToggleStrictBlocking,
                    onOpenInfo = {
                        activePolicyInfo = PolicyInfoPayload(
                            title = "Aggressive Ad & IP Filtering",
                            description = "Enables regex subdomain pattern matching, CNAME cloaking unwrapper, and dedicated ad-server CIDR packet drops.",
                            technicalNote = "REGEX=${bundle.regexAdPatterns.size} | CNAME=${bundle.cnameCloakRoots.size} | CIDRS=${bundle.cidrAdRanges.size}"
                        )
                    },
                    testTag = "toggle_strict_blocking"
                )
                PolicyHairlineDivider()

                PolicyLogToggleRow(
                    title = "Screen-Off Lockdown",
                    tag = "Background",
                    icon = Icons.Rounded.Bedtime,
                    checked = state.settings.screenOffLockdownEnabled,
                    onCheckedChange = onToggleScreenOffLockdown,
                    onOpenInfo = {
                        activePolicyInfo = PolicyInfoPayload(
                            title = "Screen-Off Lockdown",
                            description = "Drops non-whitelisted background sockets and analytics beacons whenever the device screen turns off.",
                            technicalNote = "TRIGGER=ACTION_SCREEN_OFF | Essential push (FCM/mtalk) and banking apps remain excluded."
                        )
                    },
                    testTag = "toggle_screen_off_lockdown"
                )
                PolicyHairlineDivider()

                PolicyLogToggleRow(
                    title = "Banking & UPI Bypass",
                    tag = "${bundle.bankingPackages.size} pkgs",
                    icon = Icons.Rounded.AccountBalance,
                    checked = state.settings.bankingAutoBypass,
                    onCheckedChange = onToggleBankingAutoBypass,
                    onOpenInfo = {
                        activePolicyInfo = PolicyInfoPayload(
                            title = "Banking & UPI Auto-Bypass",
                            description = "Routes verified banking, UPI, and government identity apps directly outside VpnService to preserve Play Integrity and TLS pinning.",
                            technicalNote = "BYPASS_MODE=VpnService.Builder.addDisallowedApplication()"
                        )
                    },
                    testTag = "toggle_banking_auto_bypass"
                )
                PolicyHairlineDivider()

                PolicyLogToggleRow(
                    title = "Block DoT / DoH Bypass",
                    tag = "TCP/853 + DoH",
                    icon = Icons.Rounded.Shield,
                    checked = state.settings.blockDoHBypassEnabled,
                    onCheckedChange = onToggleBlockDoHBypass,
                    onOpenInfo = {
                        activePolicyInfo = PolicyInfoPayload(
                            title = "Block DoT / DoH Bypass",
                            description = "Closes port 853 (DNS-over-TLS) and known public DoH resolvers so apps cannot bypass local DNS filtering.",
                            technicalNote = "PORTS=TCP/UDP:853 | DOH_ENDPOINTS=${bundle.dohLeakDomains.size} | RCODE=RST/SERVFAIL"
                        )
                    },
                    testTag = "toggle_block_doh_bypass"
                )
                PolicyHairlineDivider()

                PolicyLogToggleRow(
                    title = "WebRTC & STUN Guard",
                    tag = "UDP STUN + TUN IP",
                    icon = Icons.Rounded.WifiTetheringOff,
                    checked = state.settings.blockWebRtcStunEnabled,
                    onCheckedChange = onToggleWebRtcStun,
                    onOpenInfo = {
                        activePolicyInfo = PolicyInfoPayload(
                            title = "WebRTC & STUN Guard",
                            description = "Drops UDP STUN probes to stop browsers exposing virtual/local interfaces and rotates ephemeral RFC 1918 /30 + ULA /126 TUN subnets every session.",
                            technicalNote = "PORTS=3478,5349,19302 | COOKIE=0x2112A442 (RFC 5389) | EPHEMERAL_TUN=ON"
                        )
                    },
                    testTag = "toggle_webrtc_stun_guard"
                )
                PolicyHairlineDivider()

                PolicyLogToggleRow(
                    title = "Start on Boot",
                    tag = "BootReceiver",
                    icon = Icons.Rounded.RestartAlt,
                    checked = state.settings.startOnBoot,
                    onCheckedChange = onToggleStartOnBoot,
                    onOpenInfo = {
                        activePolicyInfo = PolicyInfoPayload(
                            title = "Start on Boot",
                            description = "Automatically restores the local VPN firewall when Android finishes booting.",
                            technicalNote = "ACTION_BOOT_COMPLETED -> Start foreground LocalFirewallVpnService"
                        )
                    },
                    testTag = "toggle_start_on_boot"
                )
                HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)
            }
        }

        // Wire Probe (compact log bar; tap verdict line for full attribution dialog)
        item(key = "wire_probe") {
            Column(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                SectionMiniHeader(
                    left = "WIRE PROBE",
                    right = "OFFLINE ENGINE CHECK"
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = probeText,
                        onValueChange = { probeText = it },
                        singleLine = true,
                        placeholder = { Text("Domain or IPv4") },
                        shape = MaterialTheme.shapes.small,
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFamily),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dns_probe_input")
                    )
                    Button(
                        onClick = { onProbeDomain(probeText) },
                        shape = MaterialTheme.shapes.small,
                        contentPadding = PaddingValues(horizontal = 16.dp),
                        modifier = Modifier
                            .defaultMinSize(minHeight = 48.dp)
                            .testTag("dns_probe_button")
                    ) {
                        Text("Probe", maxLines = 1, softWrap = false)
                    }
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf(
                        "googleads.g.doubleclick.net",
                        "tracking.miui.com",
                        "adserver-99.example.org",
                        "dns.google",
                        "mtalk.google.com"
                    ).forEach { sample ->
                        Surface(
                            onClick = {
                                probeText = sample
                                onProbeDomain(sample)
                            },
                            shape = RoundedCornerShape(6.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            modifier = Modifier.testTag("probe_sample_${sample.replace('.', '_')}")
                        ) {
                            Text(
                                text = sample,
                                fontFamily = JetBrainsMonoFamily,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                            )
                        }
                    }
                }

                AnimatedVisibility(
                    visible = state.lastProbeVerdict != null,
                    enter = fadeIn(tween(180)),
                    exit = fadeOut(tween(140))
                ) {
                    state.lastProbeVerdict?.let { verdict ->
                        val vColor = if (verdict.blocked) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.primary
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(MaterialTheme.shapes.small)
                                .background(vColor.copy(alpha = 0.11f))
                                .clickable { showProbeDialog = true }
                                .padding(horizontal = 12.dp, vertical = 10.dp)
                                .testTag("probe_verdict_row"),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Surface(
                                color = vColor.copy(alpha = 0.18f),
                                shape = RoundedCornerShape(4.dp)
                            ) {
                                Text(
                                    text = if (verdict.blocked) "BLOCK" else "ALLOW",
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = vColor,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                )
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = verdict.domain,
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                val attr = verdict.companyName?.takeIf { it.isNotBlank() }
                                val sub = listOfNotNull(verdict.blockReason.name, attr).joinToString(" · ")
                                Text(
                                    text = sub,
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                                contentDescription = "Open probe details",
                                tint = vColor,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }
            }
        }

        item { Spacer(modifier = Modifier.height(8.dp)) }
    }
}

@Composable
internal fun SectionMiniHeader(
    left: String,
    right: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 2.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = left,
            fontFamily = JetBrainsMonoFamily,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = right,
            fontFamily = JetBrainsMonoFamily,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.65f)
        )
    }
}

@Composable
private fun PolicyHairlineDivider() {
    HorizontalDivider(
        thickness = 0.5.dp,
        color = MaterialTheme.colorScheme.outlineVariant
    )
}

@Composable
private fun CompactTelemetryCell(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier.padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(6.dp)
                    .clip(CircleShape)
                    .background(accent)
            )
            Text(
                text = label,
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Text(
            text = value,
            style = MaterialTheme.typography.headlineMedium,
            fontFamily = JetBrainsMonoFamily,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}

@Composable
private fun PolicyLogToggleRow(
    title: String,
    tag: String,
    icon: ImageVector,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    onOpenInfo: () -> Unit,
    testTag: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize()
            .clickable(onClick = onOpenInfo)
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (checked) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(20.dp)
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = tag,
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                checkedTrackColor = MaterialTheme.colorScheme.primary,
                uncheckedThumbColor = MaterialTheme.colorScheme.onSurfaceVariant,
                uncheckedTrackColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                uncheckedBorderColor = Color.Transparent
            ),
            modifier = Modifier.testTag(testTag)
        )
    }
}

@Composable
private fun QuarantinedAppsAlertStrip(
    quarantinedCount: Int,
    onReviewClick: () -> Unit
) {
    val amber = MaterialTheme.colorScheme.tertiary
    Row(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.small)
            .background(amber.copy(alpha = 0.12f))
            .clickable(onClick = onReviewClick)
            .padding(horizontal = 14.dp, vertical = 10.dp)
            .testTag("dashboard_quarantine_banner"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Icon(
            imageVector = Icons.Rounded.NewReleases,
            contentDescription = "Quarantined Apps Waiting",
            tint = amber,
            modifier = Modifier.size(18.dp)
        )
        Text(
            text = "$quarantinedCount app${if (quarantinedCount == 1) "" else "s"} held in quarantine",
            style = MaterialTheme.typography.titleSmall,
            color = amber,
            modifier = Modifier.weight(1f)
        )
        FilledTonalButton(
            onClick = onReviewClick,
            colors = ButtonDefaults.filledTonalButtonColors(
                containerColor = amber,
                contentColor = MaterialTheme.colorScheme.onTertiary
            ),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
            modifier = Modifier
                .defaultMinSize(minHeight = 40.dp)
                .testTag("dashboard_quarantine_review_button")
        ) {
            Text("Review", maxLines = 1, softWrap = false)
            Spacer(modifier = Modifier.width(4.dp))
            Icon(Icons.AutoMirrored.Rounded.ArrowForward, contentDescription = null, modifier = Modifier.size(15.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ProtectionModeStrip(
    selectedMode: ProtectionMode,
    currentNetworkTransport: String,
    onSelectMode: (ProtectionMode) -> Unit,
    onInspectMode: () -> Unit
) {
    val modeAccent = when (selectedMode) {
        ProtectionMode.BALANCED -> MaterialTheme.colorScheme.primary
        ProtectionMode.STRICT_LOCKDOWN -> MaterialTheme.colorScheme.error
        ProtectionMode.PUBLIC_WIFI_GUARD -> MaterialTheme.colorScheme.tertiary
    }

    Column(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = "PROTECTION PROFILE",
                    fontFamily = JetBrainsMonoFamily,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                IconButton(
                    onClick = onInspectMode,
                    modifier = Modifier.size(28.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Info,
                        contentDescription = "Mode info",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(15.dp)
                    )
                }
            }

            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                shape = RoundedCornerShape(6.dp)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.secondary)
                    )
                    Text(
                        text = currentNetworkTransport,
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }

        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            ProtectionMode.entries.forEachIndexed { index, mode ->
                SegmentedButton(
                    selected = selectedMode == mode,
                    onClick = { onSelectMode(mode) },
                    shape = SegmentedButtonDefaults.itemShape(index = index, count = ProtectionMode.entries.size),
                    colors = SegmentedButtonDefaults.colors(
                        activeContainerColor = modeAccent.copy(alpha = 0.16f),
                        activeContentColor = modeAccent,
                        activeBorderColor = modeAccent.copy(alpha = 0.45f),
                        inactiveContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        inactiveContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        inactiveBorderColor = MaterialTheme.colorScheme.outlineVariant
                    ),
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("mode_segment_${mode.name.lowercase()}")
                ) {
                    Text(
                        text = mode.label,
                        style = MaterialTheme.typography.labelMedium,
                        maxLines = 1,
                        softWrap = false,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun ShieldHeroSection(
    isActive: Boolean,
    paymentSafeMode: Boolean,
    totalRulesCount: Int,
    whitelistCount: Int,
    onToggleVpn: (Boolean) -> Unit,
    onTogglePaymentSafeMode: () -> Unit
) {
    val accentColor by animateColorAsState(
        targetValue = when {
            isActive && paymentSafeMode -> MaterialTheme.colorScheme.tertiary
            isActive -> MaterialTheme.colorScheme.primary
            else -> MaterialTheme.colorScheme.onSurfaceVariant
        },
        label = "cordonAccent"
    )

    val heroGlowBrush = remember(accentColor, isActive) {
        Brush.radialGradient(
            colors = listOf(
                accentColor.copy(alpha = if (isActive) 0.13f else 0.04f),
                Color.Transparent
            ),
            radius = 600f
        )
    }

    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(heroGlowBrush)
                .padding(horizontal = 20.dp, vertical = 20.dp)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(104.dp)
                        .clip(CircleShape)
                        .clickable { onToggleVpn(!isActive) }
                        .testTag("vpn_shield_orb_button"),
                    contentAlignment = Alignment.Center
                ) {
                    ShieldOrbRingCanvas(
                        isActive = isActive,
                        accentColor = accentColor
                    )

                    Box(
                        modifier = Modifier
                            .size(68.dp)
                            .clip(CircleShape)
                            .background(accentColor.copy(alpha = if (isActive) 0.16f else 0.08f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (isActive) Icons.Rounded.GppGood else Icons.Rounded.PowerSettingsNew,
                            contentDescription = if (isActive) "Pause Leak Cordon" else "Activate Leak Cordon",
                            tint = accentColor,
                            modifier = Modifier.size(32.dp)
                        )
                    }
                }

                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = when {
                            isActive && paymentSafeMode -> "Payment Safe Mode"
                            isActive -> "Shield Active"
                            else -> "Shield Paused"
                        },
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(12.dp)
                        )
                        Text(
                            text = "local-only · $totalRulesCount rules · $whitelistCount safelisted",
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.testTag("engine_mode_badge")
                    ) {
                        Text(
                            text = com.example.vpn.LocalFirewallVpnService.activeEngineModeLabel,
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { onToggleVpn(!isActive) },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isActive) {
                                MaterialTheme.colorScheme.surfaceContainerHigh
                            } else {
                                MaterialTheme.colorScheme.primary
                            },
                            contentColor = if (isActive) {
                                MaterialTheme.colorScheme.onSurface
                            } else {
                                MaterialTheme.colorScheme.onPrimary
                            }
                        ),
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 48.dp)
                            .testTag("vpn_primary_toggle_button")
                    ) {
                        Icon(
                            imageVector = if (isActive) Icons.Rounded.PowerSettingsNew else Icons.Rounded.VerifiedUser,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = if (isActive) "Pause" else "Activate",
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    FilledTonalButton(
                        onClick = onTogglePaymentSafeMode,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                        shape = MaterialTheme.shapes.small,
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = if (paymentSafeMode) {
                                MaterialTheme.colorScheme.tertiary.copy(alpha = 0.22f)
                            } else {
                                MaterialTheme.colorScheme.surfaceContainer
                            },
                            contentColor = MaterialTheme.colorScheme.tertiary
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 48.dp)
                            .testTag("payment_safe_mode_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Payments,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = if (paymentSafeMode) "End Safe" else "3m Pay",
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ShieldOrbRingCanvas(
    isActive: Boolean,
    accentColor: Color
) {
    if (!isActive) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val center = Offset(size.width / 2f, size.height / 2f)
            val maxRadius = size.minDimension / 2f - 4.dp.toPx()
            drawCircle(
                color = accentColor.copy(alpha = 0.1f),
                radius = maxRadius,
                center = center,
                style = Stroke(width = 1.5.dp.toPx())
            )
        }
        return
    }

    val infiniteTransition = rememberInfiniteTransition(label = "radarSweep")
    val sweepAngle = infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 4200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "sweepAngle"
    )
    val breathScale = infiniteTransition.animateFloat(
        initialValue = 0.96f,
        targetValue = 1.03f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "breathScale"
    )

    Canvas(modifier = Modifier.fillMaxSize()) {
        val center = Offset(size.width / 2f, size.height / 2f)
        val maxRadius = (size.minDimension / 2f - 4.dp.toPx()) * breathScale.value

        drawCircle(
            color = accentColor.copy(alpha = 0.2f),
            radius = maxRadius,
            center = center,
            style = Stroke(width = 1.5.dp.toPx())
        )
        drawArc(
            color = accentColor,
            startAngle = sweepAngle.value,
            sweepAngle = 64f,
            useCenter = false,
            style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round)
        )
    }
}

