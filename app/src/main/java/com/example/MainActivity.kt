package com.example

import android.Manifest
import android.animation.AnimatorSet
import android.animation.ObjectAnimator
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.animation.DecelerateInterpolator
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.core.animation.doOnEnd
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.ui.AppFilterTab
import com.example.ui.MainViewModel
import com.example.ui.screens.AppsFirewallScreen
import com.example.ui.screens.CordonDashboardScreen
import com.example.ui.screens.InspectorScreen
import com.example.ui.screens.ToolsScreen
import com.example.ui.theme.LeakCordonTheme
import kotlinx.coroutines.launch

private sealed class CordonDestination(
    val route: String,
    val labelRes: Int,
    val headerTitle: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    data object Shield : CordonDestination(
        route = "shield",
        labelRes = R.string.nav_shield,
        headerTitle = "Leak Cordon",
        selectedIcon = Icons.Rounded.Shield,
        unselectedIcon = Icons.Outlined.Shield
    )

    data object Inspector : CordonDestination(
        route = "inspector",
        labelRes = R.string.nav_inspector,
        headerTitle = "Inspector",
        selectedIcon = Icons.Rounded.Dns,
        unselectedIcon = Icons.Outlined.Dns
    )

    data object Apps : CordonDestination(
        route = "apps",
        labelRes = R.string.nav_apps,
        headerTitle = "App Firewall",
        selectedIcon = Icons.Rounded.Apps,
        unselectedIcon = Icons.Outlined.Apps
    )

    data object Tools : CordonDestination(
        route = "tools",
        labelRes = R.string.nav_tools,
        headerTitle = "Privacy Tools",
        selectedIcon = Icons.Rounded.Build,
        unselectedIcon = Icons.Outlined.Build
    )
}

class MainActivity : ComponentActivity() {

    private val mainViewModel: MainViewModel by viewModels()
    private var pendingTileVpnStart by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        val splashScreen = installSplashScreen()
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (intent?.getBooleanExtra(EXTRA_REQUEST_START_VPN, false) == true) {
            pendingTileVpnStart = true
        }

        splashScreen.setKeepOnScreenCondition {
            !mainViewModel.isStartupReady.value
        }
        splashScreen.setOnExitAnimationListener { splashScreenViewProvider ->
            val splashView = splashScreenViewProvider.view
            val iconView = runCatching { splashScreenViewProvider.iconView }.getOrNull()
            val alphaAnim = ObjectAnimator.ofFloat(splashView, View.ALPHA, 1f, 0f)
            if (iconView != null) {
                val scaleX = ObjectAnimator.ofFloat(iconView, View.SCALE_X, 1f, 1.08f)
                val scaleY = ObjectAnimator.ofFloat(iconView, View.SCALE_Y, 1f, 1.08f)
                AnimatorSet().apply {
                    playTogether(alphaAnim, scaleX, scaleY)
                    duration = 280L
                    interpolator = DecelerateInterpolator()
                    doOnEnd { splashScreenViewProvider.remove() }
                    start()
                }
            } else {
                alphaAnim.duration = 260L
                alphaAnim.interpolator = DecelerateInterpolator()
                alphaAnim.doOnEnd { splashScreenViewProvider.remove() }
                alphaAnim.start()
            }
        }

        setContent {
            LeakCordonTheme(darkTheme = true, dynamicColor = false) {
                LeakCordonAppShell(
                    viewModel = mainViewModel,
                    pendingTileVpnStart = pendingTileVpnStart,
                    onConsumedTileVpnStart = { pendingTileVpnStart = false }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra(EXTRA_REQUEST_START_VPN, false)) {
            pendingTileVpnStart = true
        }
    }

    companion object {
        const val EXTRA_REQUEST_START_VPN = "extra_request_start_vpn"
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LeakCordonAppShell(
    viewModel: MainViewModel = viewModel(),
    pendingTileVpnStart: Boolean = false,
    onConsumedTileVpnStart: () -> Unit = {}
) {
    val context = LocalContext.current
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }
    val coroutineScope = rememberCoroutineScope()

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

    val exportBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            viewModel.exportConfigJson(uri)
        }
    }

    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.importConfigJson(uri)
        }
    }

    LaunchedEffect(pendingTileVpnStart) {
        if (pendingTileVpnStart) {
            onConsumedTileVpnStart()
            requestStartCordon()
        }
    }

    val destinations = remember {
        listOf(
            CordonDestination.Shield,
            CordonDestination.Inspector,
            CordonDestination.Apps,
            CordonDestination.Tools
        )
    }

    val pagerState = rememberPagerState(initialPage = 0, pageCount = { destinations.size })
    val currentDestination = destinations[pagerState.currentPage]
    val currentRoute = currentDestination.route

    val navigateTo: (CordonDestination) -> Unit = { dest ->
        val idx = destinations.indexOf(dest).coerceAtLeast(0)
        if (idx != pagerState.currentPage) {
            coroutineScope.launch {
                pagerState.animateScrollToPage(
                    page = idx,
                    animationSpec = tween(durationMillis = 260, easing = FastOutSlowInEasing)
                )
            }
        }
    }

    BackHandler(enabled = pagerState.currentPage != 0) {
        coroutineScope.launch {
            pagerState.animateScrollToPage(
                page = 0,
                animationSpec = tween(durationMillis = 240, easing = FastOutSlowInEasing)
            )
        }
    }

    val quarantinedCount = uiState.quarantinedCount

    val isActive = uiState.settings.vpnCurrentlyRunning
    val safeMode = uiState.settings.isPaymentSafeModeCurrentlyActive()
    val statusColor by animateColorAsState(
        targetValue = when {
            isActive && safeMode -> MaterialTheme.colorScheme.tertiary
            isActive -> MaterialTheme.colorScheme.primary
            else -> MaterialTheme.colorScheme.onSurfaceVariant
        },
        label = "topBarStatusColor"
    )
    val statusLabel = when {
        isActive && safeMode -> "Safe Mode"
        isActive -> "Protected"
        else -> "Paused"
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useNavigationRail = maxWidth >= 600.dp

        Scaffold(
            contentWindowInsets = WindowInsets(0),
            containerColor = MaterialTheme.colorScheme.background,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            topBar = {
                TopAppBar(
                    title = {
                        Text(
                            text = currentDestination.headerTitle,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                    },
                    actions = {
                        Surface(
                            onClick = { navigateTo(CordonDestination.Shield) },
                            shape = RoundedCornerShape(999.dp),
                            color = statusColor.copy(alpha = 0.12f),
                            modifier = Modifier.padding(end = 16.dp)
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(statusColor)
                                )
                                Text(
                                    text = statusLabel,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = statusColor,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.background,
                        titleContentColor = MaterialTheme.colorScheme.onBackground
                    )
                )
            },
            bottomBar = {
                if (!useNavigationRail) {
                    Column {
                        HorizontalDivider(
                            thickness = 0.5.dp,
                            color = MaterialTheme.colorScheme.outlineVariant
                        )
                        NavigationBar(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            tonalElevation = 0.dp
                        ) {
                            destinations.forEach { dest ->
                                val selected = currentRoute == dest.route
                                val label = stringResource(dest.labelRes)
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { navigateTo(dest) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = MaterialTheme.colorScheme.primary,
                                        selectedTextColor = MaterialTheme.colorScheme.onSurface,
                                        indicatorColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                                        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                                    ),
                                    icon = {
                                        if (dest == CordonDestination.Apps && quarantinedCount > 0) {
                                            BadgedBox(
                                                badge = {
                                                    Badge(
                                                        containerColor = MaterialTheme.colorScheme.tertiary,
                                                        contentColor = MaterialTheme.colorScheme.onTertiary
                                                    ) {
                                                        Text(quarantinedCount.toString())
                                                    }
                                                }
                                            ) {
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
                                    label = {
                                        Text(
                                            text = label,
                                            style = MaterialTheme.typography.labelSmall,
                                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium
                                        )
                                    },
                                    modifier = Modifier.testTag("nav_bar_${dest.route}")
                                )
                            }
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
                        containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                    ) {
                        destinations.forEach { dest ->
                            val selected = currentRoute == dest.route
                            val label = stringResource(dest.labelRes)
                            NavigationRailItem(
                                selected = selected,
                                onClick = { navigateTo(dest) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = MaterialTheme.colorScheme.primary,
                                    selectedTextColor = MaterialTheme.colorScheme.onSurface,
                                    indicatorColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                                ),
                                icon = {
                                    val iconContent: @Composable () -> Unit = {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = label
                                        )
                                    }
                                    if (dest == CordonDestination.Apps && quarantinedCount > 0) {
                                        BadgedBox(
                                            badge = {
                                                Badge(
                                                    containerColor = MaterialTheme.colorScheme.tertiary,
                                                    contentColor = MaterialTheme.colorScheme.onTertiary
                                                ) {
                                                    Text(quarantinedCount.toString())
                                                }
                                            }
                                        ) {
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

                HorizontalPager(
                    state = pagerState,
                    beyondViewportPageCount = 3,
                    key = { index -> destinations[index].route },
                    modifier = Modifier.weight(1f)
                ) { page ->
                    when (destinations[page]) {
                        CordonDestination.Shield -> {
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
                                onToggleWebRtcStun = viewModel::toggleWebRtcStun,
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
                        CordonDestination.Inspector -> {
                            InspectorScreen(
                                state = uiState,
                                onSelectFilter = viewModel::selectTelemetryFilter,
                                onAddCustomRule = viewModel::addCustomDomainRule,
                                onClearLogs = viewModel::clearTrafficLogs
                            )
                        }
                        CordonDestination.Apps -> {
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
                        CordonDestination.Tools -> {
                            ToolsScreen(
                                state = uiState,
                                onAddCustomRule = viewModel::addCustomDomainRule,
                                onRemoveCustomRule = viewModel::removeCustomDomainRule,
                                onSanitizeLink = viewModel::sanitizeLink,
                                onClearSanitizerHistory = viewModel::clearSanitizedLinks,
                                onExportCsv = viewModel::exportLogsCsv,
                                onExportPcap = viewModel::exportLogsPcap,
                                onUpdateSocks5Config = viewModel::updateSocks5Config,
                                onUpdateDnsUpstreamConfig = viewModel::updateDnsUpstreamConfig,
                                onToggleFilterList = viewModel::toggleFilterList,
                                onAddFilterList = viewModel::addCustomFilterList,
                                onRemoveFilterList = viewModel::removeCustomFilterList,
                                onSyncFilterListsNow = viewModel::syncFilterListsNow,
                                onExportConfigJson = { exportBackupLauncher.launch("leak-cordon-backup.json") },
                                onImportConfigJson = {
                                    importBackupLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                                }
                            )
                        }
                    }
                }
            }
        }
    }
}
