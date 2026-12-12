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
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountBalance
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Bedtime
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NewReleases
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.SignalCellularAlt
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.AppRuleEntity
import com.example.engine.BankingBypassManager
import com.example.ui.AppFilterTab
import com.example.ui.MainUiState
import com.example.ui.theme.JetBrainsMonoFamily

@Composable
fun AppsFirewallScreen(
    state: MainUiState,
    onSearchChange: (String) -> Unit,
    onSelectFilter: (AppFilterTab) -> Unit,
    onSetBypassForBanking: (String, Boolean) -> Unit,
    onSetInternetBlocked: (String, Boolean) -> Unit,
    onSetAllowWifi: (String, Boolean) -> Unit,
    onSetAllowMobileData: (String, Boolean) -> Unit,
    onSetBlockWhenScreenOff: (String, Boolean) -> Unit,
    onSetQuarantined: (String, Boolean) -> Unit,
    onRefreshApps: () -> Unit,
    modifier: Modifier = Modifier
) {
    val quarantinedCount = remember(state.appRules) {
        state.appRules.count { it.isQuarantined }
    }

    val filteredApps = remember(state.appRules, state.appSearchQuery, state.appFilterTab) {
        val query = state.appSearchQuery.trim().lowercase()
        state.appRules.filter { app ->
            val matchesQuery = query.isEmpty() ||
                app.appName.lowercase().contains(query) ||
                app.packageName.lowercase().contains(query)
            val matchesTab = when (state.appFilterTab) {
                AppFilterTab.ALL -> true
                AppFilterTab.QUARANTINED -> app.isQuarantined
                AppFilterTab.BANKING -> app.isBypassedForBanking
                AppFilterTab.BLOCKED -> app.isInternetBlocked || (!app.allowWifi && !app.allowMobileData)
            }
            matchesQuery && matchesTab
        }
    }

    Column(
        modifier = modifier.fillMaxSize(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 840.dp)
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = state.appSearchQuery,
                    onValueChange = onSearchChange,
                    singleLine = true,
                    shape = RoundedCornerShape(999.dp),
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Rounded.Search,
                            contentDescription = "Search installed apps",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    },
                    placeholder = { Text("Search apps or packages") },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        focusedBorderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.6f),
                        unfocusedBorderColor = Color.Transparent
                    ),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("apps_search_input")
                )
                FilledTonalIconButton(
                    onClick = onRefreshApps,
                    colors = IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        contentColor = MaterialTheme.colorScheme.onSurface
                    ),
                    modifier = Modifier
                        .size(52.dp)
                        .testTag("apps_refresh_button")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Refresh,
                        contentDescription = "Rescan installed packages"
                    )
                }
            }

            LazyRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(AppFilterTab.entries) { tab ->
                    val selected = state.appFilterTab == tab
                    val labelText = if (tab == AppFilterTab.QUARANTINED && quarantinedCount > 0) {
                        "${tab.label} ($quarantinedCount)"
                    } else {
                        tab.label
                    }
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
                            .testTag("apps_filter_${tab.name.lowercase()}")
                    ) {
                        Box(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 9.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = labelText,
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
        }

        if (filteredApps.isEmpty()) {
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
                            imageVector = Icons.Rounded.Android,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(30.dp)
                        )
                    }
                    Text(
                        text = when {
                            state.isScanningApps -> "Scanning installed apps..."
                            state.appFilterTab == AppFilterTab.QUARANTINED -> "No apps in quarantine"
                            else -> "No matching applications"
                        },
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = if (state.appFilterTab == AppFilterTab.QUARANTINED) {
                            "Newly installed non-banking apps stay offline here until you approve them."
                        } else {
                            "Try clearing the search query or switching filter tabs."
                        },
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
                verticalArrangement = Arrangement.spacedBy(12.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                items(filteredApps, key = { it.packageName }) { app ->
                    val isAutoDetectedBanking = remember(
                        app.packageName,
                        app.appName,
                        state.ruleBundle.bankingPackages
                    ) {
                        BankingBypassManager.isBankingOrGovernmentApp(
                            packageName = app.packageName,
                            appLabel = app.appName,
                            allowlist = state.ruleBundle.bankingPackages
                        )
                    }
                    AppFirewallCard(
                        app = app,
                        isAutoDetectedBanking = isAutoDetectedBanking,
                        onSetBypass = { onSetBypassForBanking(app.packageName, it) },
                        onSetInternetBlocked = { onSetInternetBlocked(app.packageName, it) },
                        onSetAllowWifi = { onSetAllowWifi(app.packageName, it) },
                        onSetAllowMobileData = { onSetAllowMobileData(app.packageName, it) },
                        onSetBlockWhenScreenOff = { onSetBlockWhenScreenOff(app.packageName, it) },
                        onApproveQuarantine = { onSetQuarantined(app.packageName, false) }
                    )
                }
            }
        }
    }
}

@Composable
private fun AppFirewallCard(
    app: AppRuleEntity,
    isAutoDetectedBanking: Boolean,
    onSetBypass: (Boolean) -> Unit,
    onSetInternetBlocked: (Boolean) -> Unit,
    onSetAllowWifi: (Boolean) -> Unit,
    onSetAllowMobileData: (Boolean) -> Unit,
    onSetBlockWhenScreenOff: (Boolean) -> Unit,
    onApproveQuarantine: () -> Unit
) {
    val context = LocalContext.current
    val appIconBitmap = remember(app.packageName) {
        runCatching {
            val drawable = context.packageManager.getApplicationIcon(app.packageName)
            drawableToImageBitmap(drawable)
        }.getOrNull()
    }

    val effectiveBypass = isAutoDetectedBanking || app.isBypassedForBanking
    val effectiveWifiAllowed = !app.isInternetBlocked && !app.isQuarantined && app.allowWifi
    val effectiveMobileAllowed = !app.isInternetBlocked && !app.isQuarantined && app.allowMobileData

    val cardColor = when {
        app.isQuarantined -> MaterialTheme.colorScheme.tertiary.copy(alpha = 0.08f)
        app.isInternetBlocked -> MaterialTheme.colorScheme.error.copy(alpha = 0.07f)
        else -> MaterialTheme.colorScheme.surfaceContainerLow
    }

    Surface(
        modifier = Modifier
            .widthIn(max = 840.dp)
            .fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = cardColor
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                if (appIconBitmap != null) {
                    Image(
                        bitmap = appIconBitmap,
                        contentDescription = "${app.appName} icon",
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(10.dp))
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainerHigh),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Android,
                            contentDescription = "${app.appName} icon",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = app.appName,
                            style = MaterialTheme.typography.titleSmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (app.isQuarantined) {
                            StatusBadge(
                                text = "Quarantined",
                                icon = Icons.Rounded.NewReleases,
                                color = MaterialTheme.colorScheme.tertiary
                            )
                        } else if (effectiveBypass) {
                            StatusBadge(
                                text = if (isAutoDetectedBanking) "Banking" else "Bypass",
                                icon = Icons.Rounded.AccountBalance,
                                color = MaterialTheme.colorScheme.tertiary
                            )
                        }
                    }
                    Text(
                        text = app.packageName,
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            if (app.isQuarantined) {
                Surface(
                    color = MaterialTheme.colorScheme.tertiary.copy(alpha = 0.14f),
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            text = "Held offline until approved",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.tertiary,
                            modifier = Modifier.weight(1f)
                        )
                        FilledTonalButton(
                            onClick = onApproveQuarantine,
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = MaterialTheme.colorScheme.primary,
                                contentColor = MaterialTheme.colorScheme.onPrimary
                            ),
                            contentPadding = PaddingValues(horizontal = 14.dp),
                            modifier = Modifier
                                .defaultMinSize(minHeight = 48.dp)
                                .testTag("app_approve_quarantine_${app.packageName}")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "Allow",
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                NetGuardControlChip(
                    label = "Wi-Fi",
                    icon = Icons.Rounded.Wifi,
                    active = effectiveWifiAllowed,
                    enabled = !isAutoDetectedBanking && !app.isInternetBlocked && !app.isQuarantined,
                    activeColor = MaterialTheme.colorScheme.primary,
                    onClick = { onSetAllowWifi(!app.allowWifi) },
                    testTag = "app_wifi_${app.packageName}",
                    modifier = Modifier.weight(1f)
                )
                NetGuardControlChip(
                    label = "Mobile",
                    icon = Icons.Rounded.SignalCellularAlt,
                    active = effectiveMobileAllowed,
                    enabled = !isAutoDetectedBanking && !app.isInternetBlocked && !app.isQuarantined,
                    activeColor = MaterialTheme.colorScheme.secondary,
                    onClick = { onSetAllowMobileData(!app.allowMobileData) },
                    testTag = "app_mobile_${app.packageName}",
                    modifier = Modifier.weight(1f)
                )
                NetGuardControlChip(
                    label = "Screen-Off",
                    icon = Icons.Rounded.Bedtime,
                    active = app.blockWhenScreenOff,
                    enabled = !isAutoDetectedBanking,
                    activeColor = MaterialTheme.colorScheme.error,
                    onClick = { onSetBlockWhenScreenOff(!app.blockWhenScreenOff) },
                    testTag = "app_screen_off_${app.packageName}",
                    modifier = Modifier.weight(1f)
                )
            }

            HorizontalDivider(
                thickness = 0.5.dp,
                color = MaterialTheme.colorScheme.outlineVariant
            )

            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                AppRuleSwitchRow(
                    label = if (isAutoDetectedBanking) {
                        "Banking / UPI Bypass (Locked)"
                    } else {
                        "Banking / UPI Bypass"
                    },
                    checked = effectiveBypass,
                    enabled = !isAutoDetectedBanking,
                    locked = isAutoDetectedBanking,
                    accent = MaterialTheme.colorScheme.tertiary,
                    onCheckedChange = onSetBypass,
                    testTag = "app_bypass_${app.packageName}"
                )

                if (!isAutoDetectedBanking) {
                    AppRuleSwitchRow(
                        label = "Block All Internet",
                        checked = app.isInternetBlocked,
                        enabled = true,
                        locked = false,
                        accent = MaterialTheme.colorScheme.error,
                        onCheckedChange = onSetInternetBlocked,
                        testTag = "app_block_${app.packageName}"
                    )
                }
            }
        }
    }
}

@Composable
private fun StatusBadge(
    text: String,
    icon: ImageVector,
    color: Color
) {
    Surface(
        color = color.copy(alpha = 0.14f),
        shape = RoundedCornerShape(999.dp)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = text,
                tint = color,
                modifier = Modifier.size(11.dp)
            )
            Text(
                text = text,
                style = MaterialTheme.typography.labelSmall,
                color = color,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                softWrap = false
            )
        }
    }
}

@Composable
private fun NetGuardControlChip(
    label: String,
    icon: ImageVector,
    active: Boolean,
    enabled: Boolean,
    activeColor: Color,
    onClick: () -> Unit,
    testTag: String,
    modifier: Modifier = Modifier
) {
    val containerColor = if (active) {
        activeColor.copy(alpha = 0.14f)
    } else {
        MaterialTheme.colorScheme.surfaceContainer
    }
    val contentColor = if (active) {
        activeColor
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }

    Surface(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .minimumInteractiveComponentSize()
            .alpha(if (enabled) 1f else 0.5f)
            .testTag(testTag),
        shape = MaterialTheme.shapes.small,
        color = containerColor
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = icon,
                contentDescription = "$label ${if (active) "On" else "Off"}",
                tint = contentColor,
                modifier = Modifier.size(15.dp)
            )
            Spacer(modifier = Modifier.width(5.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = contentColor,
                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun AppRuleSwitchRow(
    label: String,
    checked: Boolean,
    enabled: Boolean,
    locked: Boolean,
    accent: Color,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize(),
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
                style = MaterialTheme.typography.bodySmall,
                color = if (checked) accent else MaterialTheme.colorScheme.onSurfaceVariant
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

private fun drawableToImageBitmap(drawable: Drawable): ImageBitmap {
    if (drawable is BitmapDrawable && drawable.bitmap != null) {
        return drawable.bitmap.asImageBitmap()
    }
    val width = drawable.intrinsicWidth.coerceAtLeast(64)
    val height = drawable.intrinsicHeight.coerceAtLeast(64)
    val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bitmap)
    drawable.setBounds(0, 0, canvas.width, canvas.height)
    drawable.draw(canvas)
    return bitmap.asImageBitmap()
}
