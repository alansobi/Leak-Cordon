package com.example

import android.Manifest
import android.app.Activity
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
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.LinkOff
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import com.example.ui.MainViewModel
import com.example.ui.screens.AppsFirewallScreen
import com.example.ui.screens.CordonDashboardScreen
import com.example.ui.screens.SanitizerScreen
import com.example.ui.screens.TelemetryScreen
import com.example.ui.theme.CordonEmerald
import com.example.ui.theme.LeakCordonTheme

private sealed class CordonDestination(
    val route: String,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    data object Cordon : CordonDestination(
        route = "cordon",
        labelRes = R.string.nav_cordon,
        selectedIcon = Icons.Rounded.Shield,
        unselectedIcon = Icons.Outlined.Shield
    )

    data object Apps : CordonDestination(
        route = "apps",
        labelRes = R.string.nav_apps,
        selectedIcon = Icons.Rounded.Apps,
        unselectedIcon = Icons.Outlined.Apps
    )

    data object Telemetry : CordonDestination(
        route = "telemetry",
        labelRes = R.string.nav_telemetry,
        selectedIcon = Icons.Rounded.Dns,
        unselectedIcon = Icons.Outlined.Dns
    )

    data object Sanitizer : CordonDestination(
        route = "sanitizer",
        labelRes = R.string.nav_sanitizer,
        selectedIcon = Icons.Rounded.LinkOff,
        unselectedIcon = Icons.Outlined.LinkOff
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
    val currentRoute = backStackEntry?.destination?.route ?: CordonDestination.Cordon.route

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.startVpnService()
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ ->
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            viewModel.startVpnService()
        }
    }

    val requestStartCordon: () -> Unit = {
        val needsNotificationPerm = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) != PackageManager.PERMISSION_GRANTED

        if (needsNotificationPerm) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                viewModel.startVpnService()
            }
        }
    }

    val destinations = listOf(
        CordonDestination.Cordon,
        CordonDestination.Apps,
        CordonDestination.Telemetry,
        CordonDestination.Sanitizer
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

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useNavigationRail = maxWidth >= 600.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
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
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = label
                                    )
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
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = label,
                                        tint = if (selected) CordonEmerald else MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                },
                                label = { Text(label) },
                                modifier = Modifier.testTag("nav_rail_${dest.route}")
                            )
                        }
                    }
                }

                NavHost(
                    navController = navController,
                    startDestination = CordonDestination.Cordon.route,
                    modifier = Modifier.weight(1f)
                ) {
                    composable(CordonDestination.Cordon.route) {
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
                            onProbeDomain = viewModel::probeDomain
                        )
                    }
                    composable(CordonDestination.Apps.route) {
                        AppsFirewallScreen(
                            state = uiState,
                            onSearchChange = viewModel::updateAppSearchQuery,
                            onSelectFilter = viewModel::selectAppFilter,
                            onSetBypassForBanking = viewModel::setBypassForBanking,
                            onSetInternetBlocked = viewModel::setInternetBlocked,
                            onSetAdBlockEnabled = viewModel::setAdBlockEnabled,
                            onRefreshApps = viewModel::refreshInstalledApps
                        )
                    }
                    composable(CordonDestination.Telemetry.route) {
                        TelemetryScreen(
                            state = uiState,
                            onSelectFilter = viewModel::selectTelemetryFilter,
                            onAddCustomRule = viewModel::addCustomDomainRule,
                            onRemoveCustomRule = viewModel::removeCustomDomainRule,
                            onClearLogs = viewModel::clearTrafficLogs,
                            onExportCsv = viewModel::exportLogsCsv,
                            onExportPcap = viewModel::exportLogsPcap,
                            onDismissExportMessage = viewModel::dismissExportMessage
                        )
                    }
                    composable(CordonDestination.Sanitizer.route) {
                        SanitizerScreen(
                            state = uiState,
                            onSanitizeLink = viewModel::sanitizeLink,
                            onClearHistory = viewModel::clearSanitizedLinks
                        )
                    }
                }
            }
        }
    }
}
