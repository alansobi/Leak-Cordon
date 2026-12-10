package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ScreenShare
import androidx.compose.material.icons.rounded.AccountBalance
import androidx.compose.material.icons.rounded.AdsClick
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
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import com.example.ui.theme.CordonAmber
import com.example.ui.theme.CordonCrimson
import com.example.ui.theme.CordonCyan
import com.example.ui.theme.CordonEmerald
import com.example.ui.theme.CordonObsidian
import com.example.ui.theme.JetBrainsMonoFamily
import kotlin.math.cos
import kotlin.math.sin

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
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        if (state.screenGuardStatus.isVirtualDisplayActive) {
            item {
                Surface(
                    modifier = Modifier
                        .widthIn(max = 840.dp)
                        .fillMaxWidth()
                        .border(1.dp, CordonCrimson.copy(alpha = 0.6f), RoundedCornerShape(16.dp)),
                    shape = RoundedCornerShape(16.dp),
                    color = CordonCrimson.copy(alpha = 0.14f)
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ScreenShare,
                            contentDescription = "Screen Sharing Detected",
                            tint = CordonCrimson
                        )
                        Column {
                            Text(
                                text = "Screen Sharing / Virtual Display Active",
                                style = MaterialTheme.typography.titleSmall,
                                color = CordonCrimson,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Detected: ${state.screenGuardStatus.activeDisplayNames.joinToString(", ")}. Pause casting before UPI or banking actions.",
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
            ShieldHeroCard(
                isActive = isActive,
                paymentSafeMode = safeModeActive,
                totalRulesCount = bundle.totalRuleCount + state.customDomainRules.size,
                whitelistCount = bundle.essentialWhitelist.size,
                onToggleVpn = onToggleVpn,
                onTogglePaymentSafeMode = { onTogglePaymentBypass(!safeModeActive) }
            )
        }

        item {
            ZeroCloudAssuranceStrip()
        }

        // Live Split Counters from Room DB: Ads Blocked vs. Trackers & Leaks Stopped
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
                    accent = CordonAmber,
                    icon = Icons.Rounded.AdsClick,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("metric_ads_blocked")
                )
                MetricTile(
                    title = "Trackers & Leaks Stopped",
                    value = state.leaksStoppedCount.toString(),
                    accent = CordonCrimson,
                    icon = Icons.Rounded.Shield,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("metric_leaks_stopped")
                )
            }
        }

        // 3-Option Protection Mode Segmented Selector
        item {
            ProtectionModeSelectorCard(
                selectedMode = state.settings.protectionMode,
                currentNetworkTransport = state.settings.currentNetworkTransport,
                onSelectMode = onSetProtectionMode
            )
        }

        item {
            Surface(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(20.dp)),
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "LOCAL SHIELD CONTROLS",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(4.dp))

                    CordonToggleRow(
                        title = "Block OEM & Manufacturer Telemetry",
                        subtitle = if (state.settings.oemTelemetryBlockingEnabled) {
                            "Active — ${bundle.oemTelemetryHosts.size} manufacturer analytics hosts blocked"
                        } else {
                            "Paused — OEM telemetry domains are currently permitted"
                        },
                        icon = Icons.Rounded.PhoneAndroid,
                        accent = CordonCrimson,
                        checked = state.settings.oemTelemetryBlockingEnabled,
                        onCheckedChange = onToggleOemTelemetryBlocking,
                        testTag = "toggle_oem_telemetry"
                    )
                    CordonToggleRow(
                        title = "Aggressive Ad-Regex & IP Blocking",
                        subtitle = "Match rotating ad subdomains, CNAME cloaks & direct ad CIDRs locally",
                        icon = Icons.Rounded.Security,
                        accent = CordonEmerald,
                        checked = state.settings.strictTrackerBlocking,
                        onCheckedChange = onToggleStrictBlocking,
                        testTag = "toggle_strict_blocking"
                    )
                    CordonToggleRow(
                        title = "Strict Screen-Off Lockdown",
                        subtitle = "Block background telemetry & analytics beacons while screen is off",
                        icon = Icons.Rounded.Bedtime,
                        accent = CordonCrimson,
                        checked = state.settings.screenOffLockdownEnabled,
                        onCheckedChange = onToggleScreenOffLockdown,
                        testTag = "toggle_screen_off_lockdown"
                    )
                    CordonToggleRow(
                        title = "Banking Auto-Bypass",
                        subtitle = "Keep UPI, banking & DigiLocker apps outside VPN tunnel",
                        icon = Icons.Rounded.AccountBalance,
                        accent = CordonAmber,
                        checked = state.settings.bankingAutoBypass,
                        onCheckedChange = onToggleBankingAutoBypass,
                        testTag = "toggle_banking_auto_bypass"
                    )
                    CordonToggleRow(
                        title = "Block DoT / DoH Ad-Bypass",
                        subtitle = "Block port 853 & direct public DNS IPs used by ad SDKs",
                        icon = Icons.Rounded.Shield,
                        accent = CordonCyan,
                        checked = state.settings.blockDoHBypassEnabled,
                        onCheckedChange = onToggleBlockDoHBypass,
                        testTag = "toggle_block_doh_bypass"
                    )
                    CordonToggleRow(
                        title = "Restore Cordon on Boot",
                        subtitle = "Re-arm local VPN firewall automatically after restart",
                        icon = Icons.Rounded.RestartAlt,
                        accent = CordonCyan,
                        checked = state.settings.startOnBoot,
                        onCheckedChange = onToggleStartOnBoot,
                        testTag = "toggle_start_on_boot"
                    )
                }
            }
        }

        item {
            Surface(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(20.dp)),
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer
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
                            contentDescription = "Local 4-Layer Wire Probe",
                            tint = CordonCyan
                        )
                        Column {
                            Text(
                                text = "Local 4-Layer Wire Probe",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Test domains, OEM hosts, regex patterns, DoH endpoints, or raw IPv4 ad IPs locally",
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
                            label = { Text("Domain or IPv4 address") },
                            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = JetBrainsMonoFamily),
                            modifier = Modifier
                                .weight(1f)
                                .testTag("dns_probe_input")
                        )
                        Button(
                            onClick = { onProbeDomain(probeText) },
                            modifier = Modifier
                                .height(52.dp)
                                .testTag("dns_probe_button")
                        ) {
                            Text("Probe")
                        }
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(
                            "googleads.g.doubleclick.net",
                            "tracking.miui.com",
                            "adserver-99.example.org",
                            "dns.google",
                            "mtalk.google.com"
                        ).forEach { sample ->
                            AssistChip(
                                onClick = {
                                    probeText = sample
                                    onProbeDomain(sample)
                                },
                                label = {
                                    Text(
                                        text = sample,
                                        fontFamily = JetBrainsMonoFamily,
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                },
                                modifier = Modifier.testTag("probe_sample_${sample.replace('.', '_')}")
                            )
                        }
                    }

                    AnimatedVisibility(visible = state.lastProbeVerdict != null) {
                        state.lastProbeVerdict?.let { verdict ->
                            val vColor = if (verdict.blocked) CordonCrimson else CordonEmerald
                            Surface(
                                color = vColor.copy(alpha = 0.13f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, vColor.copy(alpha = 0.4f), RoundedCornerShape(12.dp))
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    Text(
                                        text = "${if (verdict.blocked) "BLOCKED" else "PASSED"} · ${verdict.blockReason.name}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = vColor,
                                        fontWeight = FontWeight.Bold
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
                                    ).joinToString(" • ")
                                    if (probeAttr.isNotEmpty()) {
                                        Text(
                                            text = "Attributed: $probeAttr",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = CordonAmber
                                        )
                                    }
                                    verdict.matchedRule?.let { rule ->
                                        Text(
                                            text = "Matched local rule: $rule",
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
}

@Composable
private fun QuarantinedAppsAlertBanner(
    quarantinedCount: Int,
    onReviewClick: () -> Unit
) {
    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth()
            .border(1.dp, CordonAmber.copy(alpha = 0.65f), RoundedCornerShape(16.dp))
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onReviewClick)
            .testTag("dashboard_quarantine_banner"),
        shape = RoundedCornerShape(16.dp),
        color = CordonAmber.copy(alpha = 0.14f)
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(CordonAmber.copy(alpha = 0.22f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.NewReleases,
                    contentDescription = "Quarantined Apps Waiting",
                    tint = CordonAmber
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "$quarantinedCount Quarantined App${if (quarantinedCount == 1) "" else "s"} Waiting",
                    style = MaterialTheme.typography.titleSmall,
                    color = CordonAmber,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "New apps are blocked offline until you approve Wi-Fi or Mobile Data.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            FilledTonalButton(
                onClick = onReviewClick,
                colors = ButtonDefaults.filledTonalButtonColors(
                    containerColor = CordonAmber,
                    contentColor = CordonObsidian
                ),
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("dashboard_quarantine_review_button")
            ) {
                Text("Review", fontWeight = FontWeight.Bold)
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
            "Standard 4-layer DNS & ad blocking with per-app Wi-Fi/Mobile policies and UPI auto-bypass."
        ProtectionMode.STRICT_LOCKDOWN ->
            "Forces OEM telemetry blocking ON and restricts background non-banking apps to strict offline rules."
        ProtectionMode.PUBLIC_WIFI_GUARD ->
            "Drops insecure plaintext HTTP (port 80) on untrusted Wi-Fi while shielding active DNS queries."
    }

    val modeAccent = when (selectedMode) {
        ProtectionMode.BALANCED -> CordonEmerald
        ProtectionMode.STRICT_LOCKDOWN -> CordonCrimson
        ProtectionMode.PUBLIC_WIFI_GUARD -> CordonAmber
    }

    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(20.dp)),
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "PROTECTION MODE",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Surface(
                    color = CordonCyan.copy(alpha = 0.14f),
                    shape = RoundedCornerShape(999.dp)
                ) {
                    Text(
                        text = "LINK: $currentNetworkTransport",
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = CordonCyan,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                    )
                }
            }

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
                            activeContainerColor = modeAccent.copy(alpha = 0.22f),
                            activeContentColor = modeAccent,
                            activeBorderColor = modeAccent.copy(alpha = 0.7f)
                        ),
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("mode_segment_${mode.name.lowercase()}")
                    ) {
                        Text(
                            text = mode.label,
                            style = MaterialTheme.typography.labelSmall,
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

@Composable
private fun ShieldHeroCard(
    isActive: Boolean,
    paymentSafeMode: Boolean,
    totalRulesCount: Int,
    whitelistCount: Int,
    onToggleVpn: (Boolean) -> Unit,
    onTogglePaymentSafeMode: () -> Unit
) {
    val accentColor by animateColorAsState(
        targetValue = when {
            isActive && paymentSafeMode -> CordonAmber
            isActive -> CordonEmerald
            else -> MaterialTheme.colorScheme.onSurfaceVariant
        },
        label = "cordonAccent"
    )

    val statusText = when {
        isActive && paymentSafeMode -> "Payment Safe Mode"
        isActive -> "Protected"
        else -> "Paused"
    }

    val infiniteTransition = rememberInfiniteTransition(label = "radarSweep")
    val sweepAngle by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 3600, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "sweepAngle"
    )

    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth()
            .border(
                width = 1.dp,
                color = if (isActive) accentColor.copy(alpha = 0.45f) else MaterialTheme.colorScheme.outlineVariant,
                shape = RoundedCornerShape(26.dp)
            ),
        shape = RoundedCornerShape(26.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    Brush.radialGradient(
                        colors = listOf(
                            accentColor.copy(alpha = if (isActive) 0.16f else 0.05f),
                            Color.Transparent
                        ),
                        radius = 750f
                    )
                )
                .padding(22.dp)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(134.dp)
                        .clip(CircleShape)
                        .clickable { onToggleVpn(!isActive) }
                        .testTag("vpn_shield_orb_button"),
                    contentAlignment = Alignment.Center
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val center = Offset(size.width / 2f, size.height / 2f)
                        val maxRadius = size.minDimension / 2f - 4.dp.toPx()

                        drawCircle(
                            color = accentColor.copy(alpha = 0.18f),
                            radius = maxRadius,
                            center = center,
                            style = Stroke(width = 2.dp.toPx())
                        )
                        drawCircle(
                            color = accentColor.copy(alpha = 0.12f),
                            radius = maxRadius * 0.72f,
                            center = center,
                            style = Stroke(width = 1.5.dp.toPx())
                        )

                        if (isActive) {
                            drawArc(
                                color = accentColor,
                                startAngle = sweepAngle,
                                sweepAngle = 80f,
                                useCenter = false,
                                style = Stroke(width = 3.5.dp.toPx(), cap = StrokeCap.Round)
                            )
                            val rad = Math.toRadians(sweepAngle.toDouble())
                            val dotX = center.x + (maxRadius * cos(rad)).toFloat()
                            val dotY = center.y + (maxRadius * sin(rad)).toFloat()
                            drawCircle(
                                color = accentColor,
                                radius = 4.dp.toPx(),
                                center = Offset(dotX, dotY)
                            )
                        }
                    }

                    Box(
                        modifier = Modifier
                            .size(76.dp)
                            .clip(CircleShape)
                            .background(accentColor.copy(alpha = if (isActive) 0.22f else 0.10f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (isActive) Icons.Rounded.GppGood else Icons.Rounded.PowerSettingsNew,
                            contentDescription = if (isActive) "Pause Leak Cordon" else "Activate Leak Cordon",
                            tint = accentColor,
                            modifier = Modifier.size(38.dp)
                        )
                    }
                }

                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Surface(
                        color = accentColor.copy(alpha = 0.14f),
                        shape = RoundedCornerShape(999.dp)
                    ) {
                        Text(
                            text = statusText.uppercase(),
                            style = MaterialTheme.typography.labelSmall,
                            color = accentColor,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp)
                        )
                    }
                    Text(
                        text = if (isActive) "Zero-Cloud Shield Active" else "Local Firewall Standby",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "$totalRulesCount block rules · $whitelistCount OS/UPI safelist entries",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Button(
                    onClick = { onToggleVpn(!isActive) },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (isActive) MaterialTheme.colorScheme.surfaceContainerHigh else CordonEmerald,
                        contentColor = if (isActive) MaterialTheme.colorScheme.onSurface else CordonObsidian
                    ),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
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
                        style = MaterialTheme.typography.labelLarge
                    )
                }

                OutlinedButton(
                    onClick = onTogglePaymentSafeMode,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("payment_safe_mode_button")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Payments,
                        contentDescription = null,
                        tint = CordonAmber,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = if (paymentSafeMode) "End 3-Min Payment Safe Mode" else "3-Min Payment Safe Mode",
                        color = CordonAmber,
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
        }
    }
}

@Composable
private fun ZeroCloudAssuranceStrip() {
    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth()
            .border(1.dp, CordonEmerald.copy(alpha = 0.30f), RoundedCornerShape(14.dp)),
        shape = RoundedCornerShape(14.dp),
        color = CordonEmerald.copy(alpha = 0.08f)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Lock,
                contentDescription = "Zero Cloud Guarantee",
                tint = CordonEmerald,
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = "NO INTERNET PERMISSION · 100% LOCAL · ZERO TELEMETRY",
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.labelSmall,
                color = CordonEmerald
            )
        }
    }
}

@Composable
private fun MetricTile(
    title: String,
    value: String,
    accent: Color,
    icon: ImageVector,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(18.dp)),
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceContainer
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(18.dp)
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
    accent: Color,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize()
            .clip(RoundedCornerShape(12.dp))
            .clickable { onCheckedChange(!checked) }
            .padding(vertical = 8.dp, horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(accent.copy(alpha = 0.14f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(20.dp)
            )
        }
        Column(modifier = Modifier.weight(1f)) {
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
                checkedThumbColor = CordonObsidian,
                checkedTrackColor = accent
            ),
            modifier = Modifier.testTag(testTag)
        )
    }
}
