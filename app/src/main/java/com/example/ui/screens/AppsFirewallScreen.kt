package com.example.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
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
    val context = LocalContext.current
    var selectedPackageName by remember { mutableStateOf<String?>(null) }

    val selectedApp = remember(selectedPackageName, state.appRules) {
        selectedPackageName?.let { pkg -> state.appRules.firstOrNull { it.packageName == pkg } }
    }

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

    selectedApp?.let { app ->
        val isAutoDetectedBanking = remember(app.packageName, app.appName, state.ruleBundle.bankingPackages) {
            BankingBypassManager.isBankingOrGovernmentApp(
                packageName = app.packageName,
                appLabel = app.appName,
                allowlist = state.ruleBundle.bankingPackages
            )
        }
        val appIcon = remember(app.packageName) {
            runCatching {
                drawableToImageBitmap(context.packageManager.getApplicationIcon(app.packageName))
            }.getOrNull()
        }
        AppFirewallDetailDialog(
            app = app,
            appIcon = appIcon,
            isAutoDetectedBanking = isAutoDetectedBanking,
            onDismiss = { selectedPackageName = null },
            onSetBypass = { onSetBypassForBanking(app.packageName, it) },
            onSetInternetBlocked = { onSetInternetBlocked(app.packageName, it) },
            onSetAllowWifi = { onSetAllowWifi(app.packageName, it) },
            onSetAllowMobileData = { onSetAllowMobileData(app.packageName, it) },
            onSetBlockWhenScreenOff = { onSetBlockWhenScreenOff(app.packageName, it) },
            onApproveQuarantine = { onSetQuarantined(app.packageName, false) }
        )
    }

    Column(
        modifier = modifier.fillMaxSize(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 840.dp)
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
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
                    placeholder = { Text("Search apps or package IDs") },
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
                        .size(48.dp)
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
                            .size(56.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.surfaceContainerLow),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Android,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(28.dp)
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
                            "Newly installed non-banking apps stay offline until approved."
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
            Row(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surfaceContainerLow)
                    .padding(horizontal = 16.dp, vertical = 7.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "PACKAGES · ${filteredApps.size} LISTED",
                    fontFamily = JetBrainsMonoFamily,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "TAP APP TO CONFIGURE",
                    fontFamily = JetBrainsMonoFamily,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f)
                )
            }
            HorizontalDivider(thickness = 0.5.dp, color = MaterialTheme.colorScheme.outlineVariant)

            LazyColumn(
                modifier = Modifier
                    .widthIn(max = 840.dp)
                    .fillMaxSize(),
                contentPadding = PaddingValues(bottom = 24.dp)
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
                    AppFirewallLogRow(
                        app = app,
                        isAutoDetectedBanking = isAutoDetectedBanking,
                        onClick = { selectedPackageName = app.packageName },
                        onApproveQuarantine = { onSetQuarantined(app.packageName, false) }
                    )
                    HorizontalDivider(
                        modifier = Modifier.padding(horizontal = 16.dp),
                        thickness = 0.5.dp,
                        color = MaterialTheme.colorScheme.outlineVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun AppFirewallLogRow(
    app: AppRuleEntity,
    isAutoDetectedBanking: Boolean,
    onClick: () -> Unit,
    onApproveQuarantine: () -> Unit
) {
    val context = LocalContext.current
    val appIconBitmap = remember(app.packageName) {
        runCatching {
            drawableToImageBitmap(context.packageManager.getApplicationIcon(app.packageName))
        }.getOrNull()
    }

    val effectiveBypass = isAutoDetectedBanking || app.isBypassedForBanking
    val effectiveWifi = !app.isInternetBlocked && !app.isQuarantined && app.allowWifi
    val effectiveMobile = !app.isInternetBlocked && !app.isQuarantined && app.allowMobileData

    val statusCode: String
    val statusColor: Color
    when {
        app.isQuarantined -> {
            statusCode = "QUARANTINE"
            statusColor = MaterialTheme.colorScheme.tertiary
        }
        effectiveBypass -> {
            statusCode = if (isAutoDetectedBanking) "BANKING" else "BYPASS"
            statusColor = MaterialTheme.colorScheme.tertiary
        }
        app.isInternetBlocked || (!effectiveWifi && !effectiveMobile) -> {
            statusCode = "DENIED"
            statusColor = MaterialTheme.colorScheme.error
        }
        else -> {
            val parts = buildList {
                if (effectiveWifi) add("WIFI")
                if (effectiveMobile) add("CELL")
                if (app.blockWhenScreenOff) add("SLEEP-OFF")
            }
            statusCode = parts.joinToString("+")
            statusColor = if (effectiveWifi && effectiveMobile) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.secondary
            }
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .minimumInteractiveComponentSize()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 11.dp)
            .testTag("app_row_${app.packageName}"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (appIconBitmap != null) {
            Image(
                bitmap = appIconBitmap,
                contentDescription = "${app.appName} icon",
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(8.dp))
            )
        } else {
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainerHigh),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.Rounded.Android,
                    contentDescription = "${app.appName} icon",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp)
                )
            }
        }

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = app.appName,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            val hitsSuffix = if (app.blockedCount > 0) " · ${app.blockedCount} blocked" else ""
            Text(
                text = "${app.packageName}$hitsSuffix",
                fontFamily = JetBrainsMonoFamily,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        if (app.isQuarantined) {
            FilledTonalButton(
                onClick = onApproveQuarantine,
                colors = ButtonDefaults.filledTonalButtonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary
                ),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                modifier = Modifier
                    .defaultMinSize(minHeight = 40.dp)
                    .testTag("app_approve_quarantine_${app.packageName}")
            ) {
                Text("Allow", maxLines = 1, softWrap = false)
            }
        } else {
            Surface(
                color = statusColor.copy(alpha = 0.13f),
                shape = RoundedCornerShape(6.dp)
            ) {
                Text(
                    text = statusCode,
                    fontFamily = JetBrainsMonoFamily,
                    style = MaterialTheme.typography.labelSmall,
                    color = statusColor,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    softWrap = false,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                )
            }
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                contentDescription = "Configure ${app.appName}",
                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
                modifier = Modifier.size(18.dp)
            )
        }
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
