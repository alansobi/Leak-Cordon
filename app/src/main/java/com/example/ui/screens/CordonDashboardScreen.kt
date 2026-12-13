package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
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
import androidx.compose.material.icons.automirrored.rounded.ScreenShare
import androidx.compose.material.icons.rounded.AccountBalance
import androidx.compose.material.icons.rounded.Bedtime
import androidx.compose.material.icons.rounded.GppGood
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NewReleases
import androidx.compose.material.icons.rounded.Payments
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Radar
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

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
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
    val quarantinedCount = remember(state.appRules) {
        state.appRules.count { it.isQuarantined }
    }

    var probeText by remember { mutableStateOf("googleads.g.doubleclick.net") }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        if (state.screenGuardStatus.isVirtualDisplayActive) {
            item {
                Surface(
                    modifier = Modifier
                        .widthIn(max = 840.dp)
                        .fillMaxWidth(),
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f)
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ScreenShare,
                            contentDescription = "Screen Sharing Detected",
                            tint = MaterialTheme.colorScheme.error
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = "Screen sharing active",
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.error
                            )
                            Text(
                                text = "${state.screenGuardStatus.activeDisplayNames.joinToString(", ")} detected. Pause casting before banking.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }
        }

        if (quarantinedCount > 0) {
            item {
                QuarantinedAppsAlertBanner(
                    quarantinedCount = quarantinedCount,
                    onReviewClick = onReviewQuarantined
                )
            }
        }

        item {
            ShieldHeroSection(
                isActive = isActive,
                paymentSafeMode = safeModeActive,
                totalRulesCount = bundle.totalRuleCount + state.customDomainRules.size,
                whitelistCount = bundle.essentialWhitelist.size,
                onToggleVpn = onToggleVpn,
                onTogglePaymentSafeMode = { onTogglePaymentBypass(!safeModeActive) }
            )
        }

        item {
            Row(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                MetricTile(
                    title = "Ads Blocked",
                    value = state.adsBlockedCount.toString(),
                    accent = MaterialTheme.colorScheme.tertiary,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("metric_ads_blocked")
                )
                MetricTile(
                    title = "Trackers & Leaks",
                    value = state.leaksStoppedCount.toString(),
                    accent = MaterialTheme.colorScheme.error,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("metric_leaks_stopped")
                )
            }
        }

        item {
            ProtectionModeSelectorCard(
                selectedMode = state.settings.protectionMode,
                currentNetworkTransport = state.settings.currentNetworkTransport,
                onSelectMode = onSetProtectionMode
            )
        }

        item {
            Column(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                SectionLabel(text = "Shield Controls")

                Surface(
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surfaceContainerLow
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        CordonToggleRow(
                            title = "OEM & Manufacturer Telemetry",
                            subtitle = if (state.settings.oemTelemetryBlockingEnabled) {
                                "Blocking ${bundle.oemTelemetryHosts.size} device analytics hosts"
                            } else {
                                "Permitted — tap to block manufacturer tracking"
                            },
                            icon = Icons.Rounded.PhoneAndroid,
                            checked = state.settings.oemTelemetryBlockingEnabled,
                            onCheckedChange = onToggleOemTelemetryBlocking,
                            testTag = "toggle_oem_telemetry"
                        )
                        ControlDivider()
                        CordonToggleRow(
                            title = "Aggressive Ad & IP Filtering",
                            subtitle = "Match rotating ad subdomains, CNAME cloaks & ad CIDRs",
                            icon = Icons.Rounded.Security,
                            checked = state.settings.strictTrackerBlocking,
                            onCheckedChange = onToggleStrictBlocking,
                            testTag = "toggle_strict_blocking"
                        )
                        ControlDivider()
                        CordonToggleRow(
                            title = "Screen-Off Lockdown",
                            subtitle = "Silence background trackers while the display is off",
                            icon = Icons.Rounded.Bedtime,
                            checked = state.settings.screenOffLockdownEnabled,
                            onCheckedChange = onToggleScreenOffLockdown,
                            testTag = "toggle_screen_off_lockdown"
                        )
                        ControlDivider()
                        CordonToggleRow(
                            title = "Banking & UPI Auto-Bypass",
                            subtitle = "Route banking and payment apps directly outside VPN",
                            icon = Icons.Rounded.AccountBalance,
                            checked = state.settings.bankingAutoBypass,
                            onCheckedChange = onToggleBankingAutoBypass,
                            testTag = "toggle_banking_auto_bypass"
                        )
                        ControlDivider()
                        CordonToggleRow(
                            title = "Block DoT / DoH Bypass",
                            subtitle = "Close port 853 and public encrypted DNS resolvers",
                            icon = Icons.Rounded.Shield,
                            checked = state.settings.blockDoHBypassEnabled,
                            onCheckedChange = onToggleBlockDoHBypass,
                            testTag = "toggle_block_doh_bypass"
                        )
                        ControlDivider()
                        CordonToggleRow(
                            title = "WebRTC & STUN Guard",
                            subtitle = "Block UDP STUN probes (3478/5349/19302) & rotate TUN IPs",
                            icon = Icons.Rounded.WifiTetheringOff,
                            checked = state.settings.blockWebRtcStunEnabled,
                            onCheckedChange = onToggleWebRtcStun,
                            testTag = "toggle_webrtc_stun_guard"
                        )
                        ControlDivider()
                        CordonToggleRow(
                            title = "Start on Boot",
                            subtitle = "Restore local firewall automatically after reboot",
                            icon = Icons.Rounded.RestartAlt,
                            checked = state.settings.startOnBoot,
                            onCheckedChange = onToggleStartOnBoot,
                            testTag = "toggle_start_on_boot"
                        )
                    }
                }
            }
        }

        item {
            Column(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                SectionLabel(text = "Wire Probe")

                Surface(
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier.animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))
                ) {
                    Column(
                        modifier = Modifier.padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Radar,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.secondary,
                                modifier = Modifier.size(20.dp)
                            )
                            Column {
                                Text(
                                    text = "Test any domain or IPv4 locally",
                                    style = MaterialTheme.typography.titleSmall
                                )
                                Text(
                                    text = "Verify exact match, regex, OEM telemetry, or DoH rules offline",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            OutlinedTextField(
                                value = probeText,
                                onValueChange = { probeText = it },
                                singleLine = true,
                                placeholder = { Text("Domain or IPv4") },
                                shape = MaterialTheme.shapes.small,
                                textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = JetBrainsMonoFamily),
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedContainerColor = MaterialTheme.colorScheme.surfaceContainer,
                                    unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainer,
                                    unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("dns_probe_input")
                            )
                            Button(
                                onClick = { onProbeDomain(probeText) },
                                shape = MaterialTheme.shapes.small,
                                contentPadding = PaddingValues(horizontal = 18.dp),
                                modifier = Modifier
                                    .defaultMinSize(minHeight = 52.dp)
                                    .testTag("dns_probe_button")
                            ) {
                                Text(
                                    text = "Probe",
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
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
                                    shape = RoundedCornerShape(999.dp),
                                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                    modifier = Modifier.testTag("probe_sample_${sample.replace('.', '_')}")
                                ) {
                                    Text(
                                        text = sample,
                                        fontFamily = JetBrainsMonoFamily,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                                    )
                                }
                            }
                        }

                        AnimatedVisibility(
                            visible = state.lastProbeVerdict != null,
                            enter = fadeIn(tween(220, easing = FastOutSlowInEasing)) +
                                expandVertically(spring(stiffness = Spring.StiffnessMediumLow)),
                            exit = fadeOut(tween(160)) + shrinkVertically()
                        ) {
                            state.lastProbeVerdict?.let { verdict ->
                                val vColor = if (verdict.blocked) {
                                    MaterialTheme.colorScheme.error
                                } else {
                                    MaterialTheme.colorScheme.primary
                                }
                                Surface(
                                    color = vColor.copy(alpha = 0.12f),
                                    shape = MaterialTheme.shapes.small,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(
                                        modifier = Modifier.padding(14.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp)
                                    ) {
                                        Text(
                                            text = "${if (verdict.blocked) "Blocked" else "Allowed"} · ${verdict.blockReason.name}",
                                            style = MaterialTheme.typography.labelMedium,
                                            color = vColor,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                        Text(
                                            text = verdict.domain,
                                            fontFamily = JetBrainsMonoFamily,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                        val probeAttr = listOfNotNull(
                                            verdict.companyName?.takeIf { it.isNotBlank() },
                                            verdict.trackerCategory?.takeIf { it.isNotBlank() }
                                        ).joinToString(" · ")
                                        if (probeAttr.isNotEmpty()) {
                                            Text(
                                                text = probeAttr,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.tertiary
                                            )
                                        }
                                        verdict.matchedRule?.let { rule ->
                                            Text(
                                                text = "Rule: $rule",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        item {
            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 4.dp)
    )
}

@Composable
private fun ControlDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(horizontal = 18.dp),
        thickness = 0.5.dp,
        color = MaterialTheme.colorScheme.outlineVariant
    )
}

@Composable
private fun QuarantinedAppsAlertBanner(
    quarantinedCount: Int,
    onReviewClick: () -> Unit
) {
    val amber = MaterialTheme.colorScheme.tertiary
    Surface(
        onClick = onReviewClick,
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth()
            .testTag("dashboard_quarantine_banner"),
        shape = MaterialTheme.shapes.medium,
        color = amber.copy(alpha = 0.12f)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.NewReleases,
                contentDescription = "Quarantined Apps Waiting",
                tint = amber
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "$quarantinedCount app${if (quarantinedCount == 1) "" else "s"} in quarantine",
                    style = MaterialTheme.typography.titleSmall,
                    color = amber
                )
                Text(
                    text = "Held offline until you grant network access.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            FilledTonalButton(
                onClick = onReviewClick,
                colors = ButtonDefaults.filledTonalButtonColors(
                    containerColor = amber,
                    contentColor = MaterialTheme.colorScheme.onTertiary
                ),
                contentPadding = PaddingValues(horizontal = 14.dp),
                modifier = Modifier
                    .defaultMinSize(minHeight = 48.dp)
                    .testTag("dashboard_quarantine_review_button")
            ) {
                Text("Review", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                Spacer(modifier = Modifier.width(4.dp))
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.ArrowForward,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ProtectionModeSelectorCard(
    selectedMode: ProtectionMode,
    currentNetworkTransport: String,
    onSelectMode: (ProtectionMode) -> Unit
) {
    val modeDescription = when (selectedMode) {
        ProtectionMode.BALANCED ->
            "Balanced 4-layer DNS blocking with per-app Wi-Fi/Mobile rules and UPI auto-bypass."
        ProtectionMode.STRICT_LOCKDOWN ->
            "Enforces OEM telemetry blocking and locks non-banking background traffic."
        ProtectionMode.PUBLIC_WIFI_GUARD ->
            "Blocks plaintext HTTP (port 80) on Wi-Fi while filtering active DNS queries."
    }

    val modeAccent = when (selectedMode) {
        ProtectionMode.BALANCED -> MaterialTheme.colorScheme.primary
        ProtectionMode.STRICT_LOCKDOWN -> MaterialTheme.colorScheme.error
        ProtectionMode.PUBLIC_WIFI_GUARD -> MaterialTheme.colorScheme.tertiary
    }

    Column(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Protection Mode",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = RoundedCornerShape(999.dp)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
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

        Surface(
            shape = MaterialTheme.shapes.large,
            color = MaterialTheme.colorScheme.surfaceContainerLow
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                SingleChoiceSegmentedButtonRow(
                    modifier = Modifier.fillMaxWidth()
                ) {
                    ProtectionMode.entries.forEachIndexed { index, mode ->
                        SegmentedButton(
                            selected = selectedMode == mode,
                            onClick = { onSelectMode(mode) },
                            shape = SegmentedButtonDefaults.itemShape(
                                index = index,
                                count = ProtectionMode.entries.size
                            ),
                            colors = SegmentedButtonDefaults.colors(
                                activeContainerColor = modeAccent.copy(alpha = 0.16f),
                                activeContentColor = modeAccent,
                                activeBorderColor = modeAccent.copy(alpha = 0.45f),
                                inactiveContainerColor = MaterialTheme.colorScheme.surfaceContainer,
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

                Text(
                    text = modeDescription,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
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

    val infiniteTransition = rememberInfiniteTransition(label = "radarSweep")
    val sweepAngle by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 4200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "sweepAngle"
    )
    val breathScale by infiniteTransition.animateFloat(
        initialValue = 0.96f,
        targetValue = 1.03f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "breathScale"
    )

    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth(),
        shape = MaterialTheme.shapes.extraLarge,
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    Brush.radialGradient(
                        colors = listOf(
                            accentColor.copy(alpha = if (isActive) 0.14f else 0.04f),
                            Color.Transparent
                        ),
                        radius = 680f
                    )
                )
                .padding(horizontal = 24.dp, vertical = 26.dp)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(128.dp)
                        .clip(CircleShape)
                        .clickable { onToggleVpn(!isActive) }
                        .testTag("vpn_shield_orb_button"),
                    contentAlignment = Alignment.Center
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val center = Offset(size.width / 2f, size.height / 2f)
                        val maxRadius = (size.minDimension / 2f - 4.dp.toPx()) *
                            if (isActive) breathScale else 1f

                        drawCircle(
                            color = accentColor.copy(alpha = if (isActive) 0.18f else 0.10f),
                            radius = maxRadius,
                            center = center,
                            style = Stroke(width = 1.5.dp.toPx())
                        )

                        if (isActive) {
                            drawArc(
                                color = accentColor,
                                startAngle = sweepAngle,
                                sweepAngle = 64f,
                                useCenter = false,
                                style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round)
                            )
                        }
                    }

                    Box(
                        modifier = Modifier
                            .size(80.dp)
                            .clip(CircleShape)
                            .background(accentColor.copy(alpha = if (isActive) 0.16f else 0.08f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (isActive) Icons.Rounded.GppGood else Icons.Rounded.PowerSettingsNew,
                            contentDescription = if (isActive) "Pause Leak Cordon" else "Activate Leak Cordon",
                            tint = accentColor,
                            modifier = Modifier.size(36.dp)
                        )
                    }
                }

                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = when {
                            isActive && paymentSafeMode -> "Payment Safe Mode"
                            isActive -> "Shield is Active"
                            else -> "Shield is Paused"
                        },
                        style = MaterialTheme.typography.headlineSmall,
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
                            modifier = Modifier.size(13.dp)
                        )
                        Text(
                            text = "Zero-cloud · $totalRulesCount rules · $whitelistCount safelisted",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.testTag("engine_mode_badge")
                    ) {
                        Text(
                            text = com.example.vpn.LocalFirewallVpnService.activeEngineModeLabel,
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        )
                    }
                }

                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = { onToggleVpn(!isActive) },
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
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 50.dp)
                            .testTag("vpn_primary_toggle_button")
                    ) {
                        Icon(
                            imageVector = if (isActive) Icons.Rounded.PowerSettingsNew else Icons.Rounded.VerifiedUser,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (isActive) "Pause Shield" else "Activate Shield",
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    FilledTonalButton(
                        onClick = onTogglePaymentSafeMode,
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
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 48.dp)
                            .testTag("payment_safe_mode_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Payments,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (paymentSafeMode) "End 3-Min Payment Safe Mode" else "3-Min Payment Safe Mode",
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
private fun MetricTile(
    title: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(accent)
                )
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelMedium,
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
}

@Composable
private fun CordonToggleRow(
    title: String,
    subtitle: String,
    icon: ImageVector,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize()
            .clickable { onCheckedChange(!checked) }
            .padding(horizontal = 18.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (checked) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
            modifier = Modifier.size(22.dp)
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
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
