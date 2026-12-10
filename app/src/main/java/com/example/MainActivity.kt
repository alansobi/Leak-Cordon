package com.example

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.ui.AppFilterTab
import com.example.ui.MainViewModel
import com.example.ui.screens.AppsFirewallScreen
import com.example.ui.screens.CordonDashboardScreen
import com.example.ui.screens.InspectorScreen
import com.example.ui.screens.ToolsScreen
import com.example.ui.theme.CordonEmerald
import com.example.ui.theme.LeakCordonTheme

private sealed class CordonDestination(
    val route: String,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    data object Shield : CordonDestination(
        route = "shield",
        labelRes = R.string.nav_shield,
        selectedIcon = Icons.Rounded.Shield,
        unselectedIcon = Icons.Outlined.Shield
    )

    data object Inspector : CordonDestination(
        route = "inspector",
        labelRes = R.string.nav_inspector,
        selectedIcon = Icons.Rounded.Dns,
        unselectedIcon = Icons.Outlined.Dns
    )

    data object Apps : CordonDestination(
        route = "apps",
        labelRes = R.string.nav_apps,
        selectedIcon = Icons.Rounded.Apps,
        unselectedIcon = Icons.Outlined.Apps
    )

    data object Tools : CordonDestination(
        route = "tools",
        labelRes = R.string.nav_tools,
        selectedIcon = Icons.Rounded.Build,
        unselectedIcon = Icons.Outlined.Build
    )
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            LeakCordonTheme(darkTheme = true, dynamicColor = false) {
                LeakCordonAppShell()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LeakCordonAppShell(
    viewModel: MainViewModel = viewModel()
) {
    val context = LocalContext.current
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route ?: CordonDestination.Shield.route
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(uiState.exportOutcome) {
        val outcome = uiState.exportOutcome ?: return@LaunchedEffect
        val shareUri = outcome.fileInfo?.contentUri?.takeIf { it.scheme == "content" }
        val result = snackbarHostState.showSnackbar(
            message = outcome.message,
            actionLabel = if (shareUri != null) "Share" else null,
            withDismissAction = true,
            duration = SnackbarDuration.Long
        )
        if (result == SnackbarResult.ActionPerformed && shareUri != null) {
            runCatching {
                val shareIntent = Intent(Intent.ACTION_SEND).apply {
                    type = outcome.fileInfo.mimeType
                    putExtra(Intent.EXTRA_STREAM, shareUri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(Intent.createChooser(shareIntent, "Share Leak Cordon Export"))
            }
        }
        viewModel.dismissExportMessage()
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.startVpnService()
        }
    }

    val startOrRequestVpnPermission: () -> Unit = {
        runCatching {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                viewModel.startVpnService()
            }
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ ->
        startOrRequestVpnPermission()
    }

    val requestStartCordon: () -> Unit = {
        val needsNotificationPerm = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) != PackageManager.PERMISSION_GRANTED

        if (needsNotificationPerm) {
            runCatching {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }.onFailure {
                startOrRequestVpnPermission()
            }
        } else {
            startOrRequestVpnPermission()
        }
    }

    val destinations = listOf(
        CordonDestination.Shield,
        CordonDestination.Inspector,
        CordonDestination.Apps,
        CordonDestination.Tools
    )

    val navigateTo: (CordonDestination) -> Unit = { dest ->
        navController.navigate(dest.route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    val quarantinedCount = remember(uiState.appRules) {
        uiState.appRules.count { it.isQuarantined }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useNavigationRail = maxWidth >= 600.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            topBar = {
                CenterAlignedTopAppBar(
                    title = {
                        Text(
                            text = stringResource(R.string.app_name),
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                    },
                    colors = TopAppBarDefaults.centerAlignedTopAppBarColors(
                        containerColor = MaterialTheme.colorScheme.background,
                        titleContentColor = MaterialTheme.colorScheme.onBackground
                    )
                )
            },
            bottomBar = {
                if (!useNavigationRail) {
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface
                    ) {
                        destinations.forEach { dest ->
                            val selected = currentRoute == dest.route
                            val label = stringResource(dest.labelRes)
                            NavigationBarItem(
                                selected = selected,
                                onClick = { navigateTo(dest) },
                                icon = {
                                    if (dest == CordonDestination.Apps && quarantinedCount > 0) {
                                        BadgedBox(badge = { Badge { Text(quarantinedCount.toString()) } }) {
                                            Icon(
                                                imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                                contentDescription = label
                                            )
                                        }
                                    } else {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = label
                                        )
                                    }
                                },
                                label = { Text(label) },
                                modifier = Modifier.testTag("nav_bar_${dest.route}")
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useNavigationRail) {
                    NavigationRail(
                        containerColor = MaterialTheme.colorScheme.surface
                    ) {
                        destinations.forEach { dest ->
                            val selected = currentRoute == dest.route
                            val label = stringResource(dest.labelRes)
                            NavigationRailItem(
                                selected = selected,
                                onClick = { navigateTo(dest) },
                                icon = {
                                    val iconContent: @Composable () -> Unit = {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = label,
                                            tint = if (selected) CordonEmerald else MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    if (dest == CordonDestination.Apps && quarantinedCount > 0) {
                                        BadgedBox(badge = { Badge { Text(quarantinedCount.toString()) } }) {
                                            iconContent()
                                        }
                                    } else {
                                        iconContent()
                                    }
                                },
                                label = { Text(label) },
                                modifier = Modifier.testTag("nav_rail_${dest.route}")
                            )
                        }
                    }
                }

                NavHost(
                    navController = navController,
                    startDestination = CordonDestination.Shield.route,
                    modifier = Modifier.weight(1f)
                ) {
                    composable(CordonDestination.Shield.route) {
                        CordonDashboardScreen(
                            state = uiState,
                            onToggleVpn = { enable ->
                                if (enable) requestStartCordon() else viewModel.stopVpnService()
                            },
                            onToggleBankingAutoBypass = viewModel::toggleBankingAutoBypass,
                            onTogglePaymentBypass = viewModel::togglePaymentBypass,
                            onToggleStrictBlocking = viewModel::toggleStrictBlocking,
                            onToggleScreenOffLockdown = viewModel::toggleScreenOffLockdown,
                            onToggleBlockDoHBypass = viewModel::toggleBlockDoHBypass,
                            onToggleStartOnBoot = viewModel::toggleStartOnBoot,
                            onToggleOemTelemetryBlocking = viewModel::toggleOemTelemetryBlocking,
                            onSetProtectionMode = viewModel::setProtectionMode,
                            onReviewQuarantined = {
                                viewModel.selectAppFilter(AppFilterTab.QUARANTINED)
                                navigateTo(CordonDestination.Apps)
                            },
                            onProbeDomain = viewModel::probeDomain
                        )
                    }
                    composable(CordonDestination.Inspector.route) {
                        InspectorScreen(
                            state = uiState,
                            onSelectFilter = viewModel::selectTelemetryFilter,
                            onAddCustomRule = viewModel::addCustomDomainRule,
                            onClearLogs = viewModel::clearTrafficLogs
                        )
                    }
                    composable(CordonDestination.Apps.route) {
                        AppsFirewallScreen(
                            state = uiState,
                            onSearchChange = viewModel::updateAppSearchQuery,
                            onSelectFilter = viewModel::selectAppFilter,
                            onSetBypassForBanking = viewModel::setBypassForBanking,
                            onSetInternetBlocked = viewModel::setInternetBlocked,
                            onSetAllowWifi = viewModel::setAllowWifi,
                            onSetAllowMobileData = viewModel::setAllowMobileData,
                            onSetBlockWhenScreenOff = viewModel::setBlockWhenScreenOff,
                            onSetQuarantined = viewModel::setQuarantined,
                            onRefreshApps = viewModel::refreshInstalledApps
                        )
                    }
                    composable(CordonDestination.Tools.route) {
                        ToolsScreen(
                            state = uiState,
                            onAddCustomRule = viewModel::addCustomDomainRule,
                            onRemoveCustomRule = viewModel::removeCustomDomainRule,
                            onSanitizeLink = viewModel::sanitizeLink,
                            onClearSanitizerHistory = viewModel::clearSanitizedLinks,
                            onExportCsv = viewModel::exportLogsCsv,
                            onExportPcap = viewModel::exportLogsPcap
                        )
                    }
                }
            }
        }
    }
}
