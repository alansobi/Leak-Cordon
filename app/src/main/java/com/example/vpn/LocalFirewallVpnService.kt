package com.example.vpn

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.service.quicksettings.TileService
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.example.FirewallApplication
import com.example.MainActivity
import com.example.R
import com.example.data.AppRuleEntity
import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity
import com.example.data.prefs.FirewallSettings
import com.example.data.prefs.ProtectionMode
import com.example.data.repository.LeakCordonRepository
import com.example.engine.BankingBypassManager
import com.example.engine.DnsOverTlsForwarder
import com.example.engine.DnsPacketParser
import com.example.engine.DnsUpstreamPlan
import com.example.engine.NetworkTransportType
import com.example.engine.RuleEngine
import com.example.engine.ScreenGuardDetector
import com.example.engine.SocketUidResolver
import com.example.engine.StunPacketDetector
import com.example.engine.SystemDnsDetector
import com.example.engine.TunSubnetConfig
import com.example.engine.TunnelAppPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class LocalFirewallVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.leakcordon.firewall.ACTION_START"
        const val ACTION_STOP = "com.leakcordon.firewall.ACTION_STOP"
        const val ACTION_PAUSE = "com.leakcordon.firewall.ACTION_PAUSE"
        const val ACTION_RELOAD = "com.leakcordon.firewall.ACTION_RELOAD"
        const val ACTION_TOGGLE_PAYMENT_SAFE = "com.leakcordon.firewall.ACTION_TOGGLE_PAYMENT_SAFE"

        private const val CHANNEL_ID = FirewallApplication.CHANNEL_ID_VPN
        private const val NOTIFICATION_ID = 1001
        private const val TUN_MTU = 1500

        @Volatile
        var isTunnelActive: Boolean = false

        @Volatile
        private var activeInstance: LocalFirewallVpnService? = null

        @Volatile
        var activeEngineModeLabel: String =
            if (NativeEpollBridge.isAvailable()) "NATIVE EPOLL · 1500 MTU" else "FAST-PATH · 1500 MTU"

        /**
         * Hot-reloads filter lists, custom rules, and runtime flags without tearing down or
         * recreating the TUN interface (avoiding transient Private DNS connection popups).
         */
        fun hotReloadRulesIfActive() {
            activeInstance?.hotReloadRulesInMemory()
        }
    }

    private val serviceExceptionHandler = CoroutineExceptionHandler { _, _ ->
        runCatching { tunInterface?.close() }
        tunInterface = null
    }
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + serviceExceptionHandler)
    private val tunnelMutex = Mutex()
    private val tunWriteLock = Any()
    private val dnsInFlightSemaphore = Semaphore(48)
    private var tunInterface: ParcelFileDescriptor? = null
    private var nativeDetachedFd: Boolean = false
    private var packetLoopJob: Job? = null
    private var safeModeTimerJob: Job? = null
    private var settingsObserverJob: Job? = null
    private var appRulesObserverJob: Job? = null
    private var customRulesObserverJob: Job? = null
    private var dnsSnapshotObserverJob: Job? = null
    private var logConsumerJob: Job? = null

    @Volatile
    private var activeSubnet: TunSubnetConfig = TunSubnetConfig.generateEphemeral()

    @Volatile
    private var tunProxy: TunSessionProxy? = null

    private lateinit var repository: LeakCordonRepository
    private lateinit var screenGuardDetector: ScreenGuardDetector
    private lateinit var socketUidResolver: SocketUidResolver
    private lateinit var sharedRuleEngine: RuleEngine
    private lateinit var systemDnsDetector: SystemDnsDetector
    private lateinit var dotForwarder: DnsOverTlsForwarder

    private data class CachedDnsEntry(
        val payload: ByteArray,
        val expiresAtMs: Long
    )

    private data class PendingTrafficLog(
        val appName: String,
        val packageName: String,
        val domain: String,
        val queryType: String,
        val isBlocked: Boolean,
        val blockReason: BlockReason,
        val companyName: String?,
        val trackerCategory: String?
    )

    private val dnsCache = ConcurrentHashMap<String, CachedDnsEntry>()
    private val blockedFlowLogCooldown = ConcurrentHashMap<String, Long>()
    private val logChannel = Channel<PendingTrafficLog>(
        capacity = 256,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )

    private val isScreenOff = AtomicBoolean(false)
    private val currentNetworkTransport = AtomicReference(NetworkTransportType.WIFI)
    private val liveBlockedCounter = AtomicLong(0L)
    private val lastNotificationUpdateMs = AtomicLong(0L)

    @Volatile
    private var liveSettings: FirewallSettings = FirewallSettings()

    @Volatile
    private var liveCustomRules: List<CustomDomainRuleEntity> = emptyList()

    @Volatile
    private var latestAppRules: List<AppRuleEntity> = emptyList()

    @Volatile
    private var latestAppRuleMap: Map<String, AppRuleEntity> = emptyMap()

    @Volatile
    private var latestAllowlistPackages: Set<String> = emptySet()

    @Volatile
    private var activePolicy: TunnelAppPolicy = TunnelAppPolicy(
        disallowedPackages = emptySet(),
        internetBlockedPackages = emptySet(),
        adBlockDisabledPackages = emptySet()
    )

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    val changed = !isScreenOff.getAndSet(true)
                    if (changed) {
                        rebuildActivePolicySnapshot()
                        onDynamicEnvironmentChanged(rebuildTunnel = true)
                    }
                }
                Intent.ACTION_SCREEN_ON -> {
                    val changed = isScreenOff.getAndSet(false)
                    if (changed) {
                        rebuildActivePolicySnapshot()
                        onDynamicEnvironmentChanged(rebuildTunnel = true)
                    }
                }
            }
        }
    }

    private val defaultNetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            handlePhysicalNetworkStateChange(getSystemService(ConnectivityManager::class.java))
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            handlePhysicalNetworkStateChange(getSystemService(ConnectivityManager::class.java))
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            handlePhysicalNetworkStateChange(getSystemService(ConnectivityManager::class.java))
        }

        override fun onLost(network: Network) {
            handlePhysicalNetworkStateChange(getSystemService(ConnectivityManager::class.java))
        }
    }

    private val physicalNetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            handlePhysicalNetworkStateChange(getSystemService(ConnectivityManager::class.java))
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            handlePhysicalNetworkStateChange(getSystemService(ConnectivityManager::class.java))
        }

        override fun onLost(network: Network) {
            handlePhysicalNetworkStateChange(getSystemService(ConnectivityManager::class.java))
        }
    }

    private fun handlePhysicalNetworkStateChange(cm: ConnectivityManager?) {
        systemDnsDetector.refreshNow(excludedVirtualIps = activeSubnet.reservedIpSet())
        val detected = resolvePhysicalNetworkTransport(cm)
        val previous = currentNetworkTransport.getAndSet(detected)
        if (previous != detected) {
            dnsCache.clear()
            dotForwarder.resetPool()
            // Synchronously swap activePolicy before async tunnel rebuild so blocked mobile-data apps drop immediately.
            rebuildActivePolicySnapshot()
            serviceScope.launch {
                runCatching { repository.preferences.setCurrentNetworkTransport(detected.name) }
                onDynamicEnvironmentChanged(rebuildTunnel = true)
            }
        }
    }

    private val conntrackGeneration = AtomicLong(1L)

    private fun invalidateFastPathCaches() {
        conntrackGeneration.incrementAndGet()
        NativeEpollBridge.updateRuntimeFlags(
            stunBlock = liveSettings.blockWebRtcStunEnabled && !liveSettings.isPaymentSafeModeCurrentlyActive(),
            clearConntrack = true
        )
    }

    private fun rebuildActivePolicySnapshot(): TunnelAppPolicy {
        val rules = latestAppRules
        val allowlist = latestAllowlistPackages
        val policy = BankingBypassManager.buildTunnelPolicy(
            selfPackage = packageName,
            appRules = rules,
            allowlistPackages = allowlist,
            settings = liveSettings,
            networkType = currentNetworkTransport.get(),
            isScreenOff = isScreenOff.get()
        )
        activePolicy = policy
        invalidateFastPathCaches()
        return policy
    }

    private fun hotReloadRulesInMemory() {
        dnsCache.clear()
        dotForwarder.resetPool()
        invalidateFastPathCaches()
        refreshNotification(force = true)
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        repository = LeakCordonRepository(applicationContext)
        screenGuardDetector = ScreenGuardDetector(applicationContext)
        socketUidResolver = SocketUidResolver(applicationContext)
        sharedRuleEngine = FirewallApplication.getRuleEngine(applicationContext)
        systemDnsDetector = FirewallApplication.getSystemDnsDetector(applicationContext)
        dotForwarder = DnsOverTlsForwarder()
        latestAllowlistPackages = repository.getLocalRuleBundle().bankingPackages
        ensureNotificationChannel()

        val pm = getSystemService(PowerManager::class.java)
        isScreenOff.set(runCatching { pm?.isInteractive == false }.getOrDefault(false))

        val cm = getSystemService(ConnectivityManager::class.java)
        systemDnsDetector.startMonitoring()
        systemDnsDetector.refreshNow(excludedVirtualIps = activeSubnet.reservedIpSet())
        val initialTransport = resolvePhysicalNetworkTransport(cm)
        currentNetworkTransport.set(initialTransport)
        runCatching { cm?.registerDefaultNetworkCallback(defaultNetworkCallback) }
        runCatching {
            val physicalRequest = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            cm?.registerNetworkCallback(physicalRequest, physicalNetworkCallback)
        }

        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        runCatching {
            ContextCompat.registerReceiver(
                this,
                screenStateReceiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
        }
        runCatching { screenGuardDetector.startMonitoring() }

        dnsSnapshotObserverJob = serviceScope.launch {
            var lastHost: String? = systemDnsDetector.snapshot.value.privateDnsServerName
            var lastServers: List<String> = systemDnsDetector.snapshot.value.systemDnsServers
            var lastResolved: List<String> = systemDnsDetector.snapshot.value.resolvedPrivateDnsIps
            systemDnsDetector.snapshot.collect { snap ->
                if (snap.privateDnsServerName != lastHost ||
                    snap.systemDnsServers != lastServers ||
                    snap.resolvedPrivateDnsIps != lastResolved
                ) {
                    lastHost = snap.privateDnsServerName
                    lastServers = snap.systemDnsServers
                    lastResolved = snap.resolvedPrivateDnsIps
                    dnsCache.clear()
                    dotForwarder.resetPool()
                    invalidateFastPathCaches()
                }
            }
        }

        settingsObserverJob = serviceScope.launch {
            var prevDnsMode = liveSettings.dnsUpstreamMode
            var prevCustomHost = liveSettings.customDotHostname
            repository.settingsFlow.collect { latest ->
                liveSettings = latest
                if (latest.dnsUpstreamMode != prevDnsMode || latest.customDotHostname != prevCustomHost) {
                    prevDnsMode = latest.dnsUpstreamMode
                    prevCustomHost = latest.customDotHostname
                    dnsCache.clear()
                    dotForwarder.resetPool()
                }
                // Instant dynamic toggle without restarting the VPN tunnel:
                sharedRuleEngine.oemTelemetryEnabled =
                    latest.oemTelemetryBlockingEnabled || latest.protectionMode == ProtectionMode.STRICT_LOCKDOWN
                rebuildActivePolicySnapshot()
            }
        }

        appRulesObserverJob = serviceScope.launch {
            repository.appRulesFlow.collect { rules ->
                latestAppRules = rules
                latestAppRuleMap = rules.associateBy { it.packageName }
                rebuildActivePolicySnapshot()
            }
        }

        customRulesObserverJob = serviceScope.launch {
            repository.customDomainRulesFlow.collect { latestRules ->
                liveCustomRules = latestRules
            }
        }

        logConsumerJob = serviceScope.launch {
            for (item in logChannel) {
                runCatching {
                    repository.logTrafficEvent(
                        appName = item.appName,
                        packageName = item.packageName,
                        domain = item.domain,
                        queryType = item.queryType,
                        isBlocked = item.isBlocked,
                        blockReason = item.blockReason,
                        companyName = item.companyName,
                        trackerCategory = item.trackerCategory
                    )
                }
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                serviceScope.launch {
                    runCatching { repository.preferences.setVpnDesiredEnabled(false) }
                    stopTunnel()
                    runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                    requestTileStatesRefresh()
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_PAUSE -> {
                serviceScope.launch {
                    runCatching { repository.preferences.setVpnDesiredEnabled(false) }
                    stopTunnel()
                    val settings = runCatching { repository.preferences.getSnapshot() }.getOrDefault(liveSettings)
                    liveSettings = settings
                    runCatching { stopForeground(STOP_FOREGROUND_DETACH) }
                    val manager = getSystemService(NotificationManager::class.java)
                    if (manager != null) {
                        runCatching { manager.notify(NOTIFICATION_ID, buildPausedNotification(settings)) }
                    }
                    requestTileStatesRefresh()
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_TOGGLE_PAYMENT_SAFE -> {
                val wasActive = isTunnelActive
                if (!wasActive) {
                    startForegroundWithType(liveSettings)
                }
                serviceScope.launch {
                    val current = runCatching { repository.preferences.getSnapshot() }.getOrDefault(liveSettings)
                    val nextSafe = !current.isPaymentSafeModeCurrentlyActive()
                    runCatching { repository.preferences.setPaymentBypassActive(nextSafe) }
                    val updated = runCatching { repository.preferences.getSnapshot() }.getOrDefault(
                        current.copy(
                            paymentBypassActive = nextSafe,
                            paymentBypassExpiresAt = if (nextSafe) System.currentTimeMillis() + 180_000L else 0L
                        )
                    )
                    liveSettings = updated
                    if (wasActive || updated.vpnDesiredEnabled) {
                        restartTunnel(updated)
                        requestTileStatesRefresh()
                    } else {
                        runCatching { stopForeground(STOP_FOREGROUND_DETACH) }
                        val manager = getSystemService(NotificationManager::class.java)
                        if (manager != null) {
                            runCatching { manager.notify(NOTIFICATION_ID, buildPausedNotification(updated)) }
                        }
                        requestTileStatesRefresh()
                        stopSelf()
                    }
                }
                return if (wasActive) START_STICKY else START_NOT_STICKY
            }

            ACTION_RELOAD -> {
                // Promote to foreground synchronously in case caller used startForegroundService.
                startForegroundWithType(liveSettings)
                serviceScope.launch {
                    val settings = runCatching { repository.preferences.getSnapshot() }.getOrDefault(liveSettings)
                    liveSettings = settings
                    if (settings.vpnCurrentlyRunning || settings.vpnDesiredEnabled) {
                        restartTunnel(settings)
                        requestTileStatesRefresh()
                    } else {
                        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                        requestTileStatesRefresh()
                        stopSelf()
                    }
                }
                return START_STICKY
            }

            else -> {
                // Call startForeground synchronously inside onStartCommand to avoid ForegroundServiceDidNotStartInTimeException.
                startForegroundWithType(liveSettings)
                serviceScope.launch {
                    val settings = runCatching { repository.preferences.getSnapshot() }.getOrDefault(liveSettings)
                    liveSettings = settings
                    runCatching {
                        repository.preferences.setVpnDesiredEnabled(true)
                        repository.preferences.setCurrentNetworkTransport(currentNetworkTransport.get().name)
                    }
                    restartTunnel(settings)
                    requestTileStatesRefresh()
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        serviceScope.launch {
            repository.preferences.setVpnDesiredEnabled(false)
            stopTunnel()
            stopForeground(STOP_FOREGROUND_REMOVE)
            requestTileStatesRefresh()
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        if (activeInstance === this) activeInstance = null
        isTunnelActive = false
        settingsObserverJob?.cancel()
        appRulesObserverJob?.cancel()
        customRulesObserverJob?.cancel()
        dnsSnapshotObserverJob?.cancel()
        safeModeTimerJob?.cancel()
        packetLoopJob?.cancel()
        logConsumerJob?.cancel()
        runCatching { tunProxy?.close() }
        tunProxy = null
        runCatching { dotForwarder.close() }
        runCatching { systemDnsDetector.stopMonitoring() }
        runCatching { logChannel.close() }
        dnsCache.clear()
        blockedFlowLogCooldown.clear()
        val cm = getSystemService(ConnectivityManager::class.java)
        runCatching { cm?.unregisterNetworkCallback(defaultNetworkCallback) }
        runCatching { cm?.unregisterNetworkCallback(physicalNetworkCallback) }
        runCatching { unregisterReceiver(screenStateReceiver) }
        runCatching { screenGuardDetector.stopMonitoring() }
        runCatching { tunInterface?.close() }
        tunInterface = null
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun onDynamicEnvironmentChanged(rebuildTunnel: Boolean) {
        refreshNotification(force = true)
        if (!rebuildTunnel) return
        serviceScope.launch {
            val settings = repository.preferences.getSnapshot()
            liveSettings = settings
            if (settings.vpnCurrentlyRunning || settings.vpnDesiredEnabled) {
                restartTunnel(settings)
            }
        }
    }

    private fun resolvePhysicalNetworkTransport(cm: ConnectivityManager?): NetworkTransportType {
        if (cm == null) return NetworkTransportType.OTHER
        val bestCaps = runCatching {
            @Suppress("DEPRECATION")
            cm.allNetworks.mapNotNull { net ->
                val caps = cm.getNetworkCapabilities(net) ?: return@mapNotNull null
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
                val validatedScore = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 100 else 0
                val notSuspendedScore = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
                ) 40 else 0
                val transportScore = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 20
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 15
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 10
                    else -> 5
                }
                (validatedScore + notSuspendedScore + transportScore) to caps
            }.maxByOrNull { it.first }?.second
        }.getOrNull()

        if (bestCaps != null) {
            return classifyNetwork(bestCaps)
        }

        val activeCaps = runCatching { cm.activeNetwork?.let { cm.getNetworkCapabilities(it) } }.getOrNull()
        return if (activeCaps != null && !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            classifyNetwork(activeCaps)
        } else {
            NetworkTransportType.OTHER
        }
    }

    private fun classifyNetwork(caps: NetworkCapabilities): NetworkTransportType {
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                val isCaptivePortal = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                val isOpenSecurity = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    val wifiInfo = caps.transportInfo as? WifiInfo
                    val sec = wifiInfo?.currentSecurityType
                    sec == WifiInfo.SECURITY_TYPE_OPEN || sec == WifiInfo.SECURITY_TYPE_WEP
                } else {
                    false
                }
                if (isCaptivePortal || isOpenSecurity) {
                    NetworkTransportType.PUBLIC_WIFI
                } else {
                    NetworkTransportType.WIFI
                }
            }
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkTransportType.MOBILE
            else -> NetworkTransportType.OTHER
        }
    }

    private fun startForegroundWithType(settings: FirewallSettings) {
        ensureNotificationChannel()
        val notification = buildNotification(
            settings = settings,
            blockedCount = liveBlockedCounter.get(),
            screenOffLockdown = settings.screenOffLockdownEnabled && isScreenOff.get(),
            networkType = currentNetworkTransport.get()
        )
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        }.onFailure {
            runCatching { startForeground(NOTIFICATION_ID, notification) }
        }
    }

    private suspend fun restartTunnel(settings: FirewallSettings) = tunnelMutex.withLock {
        stopTunnelInternal()
        dnsCache.clear()
        dotForwarder.resetPool()
        schedulePaymentSafeModeAutoRestore(settings)
        startForegroundWithType(settings)

        val cm = getSystemService(ConnectivityManager::class.java)
        val subnet = TunSubnetConfig.generateEphemeral()
        activeSubnet = subnet
        // Synchronously resolve system Private DNS IPs BEFORE builder.establish() so Android's
        // immediate port-853 probe never fails with a transient popup.
        systemDnsDetector.resolveAndCachePrivateDnsNow(excludedVirtualIps = subnet.reservedIpSet())

        val ruleBundle = repository.getLocalRuleBundle()
        latestAllowlistPackages = ruleBundle.bankingPackages
        sharedRuleEngine.oemTelemetryEnabled =
            settings.oemTelemetryBlockingEnabled || settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN

        val appRules = repository.getAllAppRulesOnce()
        latestAppRules = appRules
        latestAppRuleMap = appRules.associateBy { it.packageName }
        val customRules = repository.getCustomDomainRulesOnce()
        liveCustomRules = customRules
        val networkType = resolvePhysicalNetworkTransport(cm)
        currentNetworkTransport.set(networkType)
        runCatching { repository.preferences.setCurrentNetworkTransport(networkType.name) }

        val policy = BankingBypassManager.buildTunnelPolicy(
            selfPackage = packageName,
            appRules = appRules,
            allowlistPackages = ruleBundle.bankingPackages,
            settings = settings,
            networkType = networkType,
            isScreenOff = isScreenOff.get()
        )
        activePolicy = policy

        val hasInternetPermission = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.INTERNET
        ) == PackageManager.PERMISSION_GRANTED

        // Try dual-stack IPv4+IPv6 first; fall back to IPv4-only on IPv6-disabled kernels/carriers.
        val pfd = establishTunnel(
            includeIpv6 = true,
            subnet = subnet,
            policy = policy
        ) ?: establishTunnel(
            includeIpv6 = false,
            subnet = subnet,
            policy = policy
        )

        if (pfd == null) {
            isTunnelActive = false
            runCatching { repository.preferences.setVpnRunning(false) }
            runCatching { repository.preferences.setVpnDesiredEnabled(false) }
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            stopSelf()
            return@withLock
        }

        tunInterface = pfd
        nativeDetachedFd = false
        isTunnelActive = true
        repository.preferences.setVpnRunning(true)

        packetLoopJob = serviceScope.launch {
            if (NativeEpollBridge.isAvailable()) {
                val detachedFd = runCatching { pfd.detachFd() }.getOrElse { -1 }
                if (detachedFd >= 0) {
                    nativeDetachedFd = true
                    tunInterface = null
                    activeEngineModeLabel = "NATIVE EPOLL · $TUN_MTU MTU"
                    runNativeEngineLoop(
                        tunFd = detachedFd,
                        settings = settings,
                        hasInternetPermission = hasInternetPermission,
                        ruleEngine = sharedRuleEngine
                    )
                    return@launch
                }
            }
            activeEngineModeLabel = "FAST-PATH · $TUN_MTU MTU"
            runPacketInspectionLoop(
                pfd = pfd,
                hasInternetPermission = hasInternetPermission,
                ruleEngine = sharedRuleEngine
            )
        }
    }

    private fun establishTunnel(
        includeIpv6: Boolean,
        subnet: TunSubnetConfig,
        policy: TunnelAppPolicy
    ): ParcelFileDescriptor? = runCatching {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(TUN_MTU)
            .addAddress(subnet.tunIpv4, subnet.ipv4PrefixLength)
            .addDnsServer(subnet.dnsIpv4)
            .addRoute("0.0.0.0", 0)
            .setBlocking(true)

        if (includeIpv6) {
            builder.addAddress(subnet.tunIpv6, subnet.ipv6PrefixLength)
            builder.addDnsServer(subnet.dnsIpv6)
            builder.addRoute("::", 0)
        }

        BankingBypassManager.applyExclusionsToVpnBuilder(builder, policy)
        builder.establish()
    }.getOrNull()

    private fun schedulePaymentSafeModeAutoRestore(settings: FirewallSettings) {
        safeModeTimerJob?.cancel()
        if (!settings.paymentBypassActive) return
        val remainingMs = (settings.paymentBypassExpiresAt - System.currentTimeMillis())
        if (remainingMs <= 0L) {
            safeModeTimerJob = serviceScope.launch {
                repository.preferences.setPaymentBypassActive(false)
                val refreshed = repository.preferences.getSnapshot()
                restartTunnel(refreshed)
            }
            return
        }
        safeModeTimerJob = serviceScope.launch {
            delay(remainingMs)
            repository.preferences.setPaymentBypassActive(false)
            val refreshed = repository.preferences.getSnapshot()
            if (refreshed.vpnCurrentlyRunning || refreshed.vpnDesiredEnabled) {
                restartTunnel(refreshed)
            }
        }
    }

    private suspend fun stopTunnel() = tunnelMutex.withLock {
        stopTunnelInternal()
        liveBlockedCounter.set(0L)
        repository.preferences.setVpnRunning(false)
        requestTileStatesRefresh()
    }

    private fun requestTileStatesRefresh() {
        runCatching {
            TileService.requestListeningState(
                applicationContext,
                ComponentName(applicationContext, com.example.tile.LeakCordonTileService::class.java)
            )
            TileService.requestListeningState(
                applicationContext,
                ComponentName(applicationContext, com.example.tile.PaymentTileService::class.java)
            )
        }
    }

    private fun stopTunnelInternal() {
        isTunnelActive = false
        if (nativeDetachedFd) {
            NativeEpollBridge.stopNativeTunnel()
            nativeDetachedFd = false
        }
        packetLoopJob?.cancel()
        packetLoopJob = null
        runCatching { tunProxy?.close() }
        tunProxy = null
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    private fun runNativeEngineLoop(
        tunFd: Int,
        settings: FirewallSettings,
        hasInternetPermission: Boolean,
        ruleEngine: RuleEngine
    ) {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val callbacks = object : NativeTunnelCallbacks {
            override fun protectSocketFd(fd: Int): Boolean = protect(fd)

            override fun resolveFlowPolicy(
                protocol: Int,
                ipVersion: Int,
                srcIp: ByteArray,
                srcPort: Int,
                dstIp: ByteArray,
                dstPort: Int
            ): Long {
                val owner = socketUidResolver.resolveOwner(
                    srcIp = srcIp,
                    srcPort = srcPort,
                    dstIp = dstIp,
                    dstPort = dstPort,
                    protocol = protocol,
                    appRuleMap = latestAppRuleMap
                )
                val ownerPkg = owner.packageName
                val appLabel = owner.appName
                val policy = activePolicy
                val live = liveSettings
                val networkType = currentNetworkTransport.get()
                val paymentSafe = live.isPaymentSafeModeCurrentlyActive()
                val isAppInternetBlocked = ownerPkg in policy.internetBlockedPackages || !hasInternetPermission
                val isAppAdBlockEnabled = ownerPkg !in policy.adBlockDisabledPackages
                val isBankingDisallowed = ownerPkg in policy.disallowedPackages
                val destIpStr = com.example.engine.IpPacketHeader.formatIp(dstIp)

                val publicWifiHttpDrop = !isBankingDisallowed &&
                    !paymentSafe &&
                    (live.protectionMode == ProtectionMode.PUBLIC_WIFI_GUARD || networkType == NetworkTransportType.PUBLIC_WIFI) &&
                    protocol == DnsPacketParser.PROTO_TCP &&
                    dstPort == 80

                if (publicWifiHttpDrop) {
                    logBlockedFlowWithCooldown(appLabel, ownerPkg, destIpStr, "HTTP:80", BlockReason.NETWORK_POLICY, null, "Cleartext HTTP Dropped", dstPort)
                    return ((owner.uid.toLong() and 0xFFFFFFFFL) shl 32) or 2L
                }

                val dnsSnap = systemDnsDetector.snapshot.value
                val allowedDotIps = if (dnsSnap.privateDnsServerName != null) {
                    dnsSnap.resolvedPrivateDnsIpBytes
                } else {
                    emptyList()
                }
                val ipVerdict = ruleEngine.evaluateDestinationIp(
                    destIpBytes = dstIp,
                    destIpString = destIpStr,
                    destPort = dstPort,
                    blockPublicDnsBypass = live.blockDoHBypassEnabled && !paymentSafe,
                    allowedDotServerIpBytes = allowedDotIps
                )

                if (isAppInternetBlocked || (isAppAdBlockEnabled && ipVerdict != null)) {
                    val reason = when {
                        ownerPkg in policy.quarantinedPackages -> BlockReason.QUARANTINE
                        ownerPkg in policy.networkPolicyBlockedPackages -> BlockReason.NETWORK_POLICY
                        isAppInternetBlocked -> BlockReason.APP_FIREWALL
                        ipVerdict != null -> ipVerdict.blockReason
                        else -> BlockReason.APP_FIREWALL
                    }
                    logBlockedFlowWithCooldown(
                        appLabel,
                        ownerPkg,
                        destIpStr,
                        if (dstPort == 853) "DoT" else "${if (protocol == DnsPacketParser.PROTO_UDP) "UDP" else "TCP"}:$dstPort",
                        reason,
                        ipVerdict?.companyName,
                        ipVerdict?.trackerCategory,
                        dstPort
                    )
                    val code = if (protocol == DnsPacketParser.PROTO_TCP) 2L else 1L
                    return ((owner.uid.toLong() and 0xFFFFFFFFL) shl 32) or code
                }

                val adBit = if (isAppAdBlockEnabled) 0x10000L else 0L
                return ((owner.uid.toLong() and 0xFFFFFFFFL) shl 32) or adBit
            }

            override fun evaluateSniOrHost(uid: Int, domain: String, isTls: Boolean): Boolean {
                val live = liveSettings
                val strictEff = live.strictTrackerBlocking ||
                    live.protectionMode == ProtectionMode.STRICT_LOCKDOWN ||
                    live.protectionMode == ProtectionMode.PUBLIC_WIFI_GUARD
                val screenLock = isScreenOff.get() &&
                    (live.screenOffLockdownEnabled || live.protectionMode == ProtectionMode.STRICT_LOCKDOWN)
                val oemEff = live.oemTelemetryBlockingEnabled ||
                    live.protectionMode == ProtectionMode.STRICT_LOCKDOWN
                val verdict = ruleEngine.evaluateDomain(
                    rawDomain = domain,
                    customRules = liveCustomRules,
                    strictMode = strictEff,
                    paymentSafeMode = live.isPaymentSafeModeCurrentlyActive(),
                    screenOffLockdown = screenLock,
                    oemTelemetryOverride = oemEff
                )
                if (verdict.blocked) {
                    val owner = socketUidResolver.resolveOwnerByUid(uid, latestAppRuleMap)
                    recordAndNotify(
                        appName = if (owner.uid > 0) owner.appName else "UID $uid",
                        packageName = if (owner.uid > 0) owner.packageName else "uid:$uid",
                        domain = verdict.domain,
                        queryType = if (isTls) "TLS_SNI" else "HTTP_HOST",
                        isBlocked = true,
                        blockReason = verdict.blockReason,
                        companyName = verdict.companyName,
                        trackerCategory = verdict.trackerCategory
                    )
                    return false
                }
                return true
            }

            override fun handleDnsPacket(rawPacket: ByteArray, length: Int) {
                val parsedDns = DnsPacketParser.parseDnsQuery(rawPacket, length) ?: return
                val header = DnsPacketParser.extractIpHeader(rawPacket, length) ?: return
                val owner = socketUidResolver.resolveOwner(
                    header.sourceIp, header.sourcePort, header.destIp, header.destPort, header.protocol, latestAppRuleMap
                )
                dispatchDnsQuery(
                    parsedDns = parsedDns,
                    ipHeader = header,
                    ownerUid = owner.uid,
                    ownerPkg = owner.packageName,
                    appLabel = owner.appName,
                    hasInternetPermission = hasInternetPermission,
                    ruleEngine = ruleEngine,
                    writePacket = { pkt -> NativeEpollBridge.writePacket(pkt) }
                )
            }

            override fun notifyEventBlocked(uid: Int, domainOrIp: String, protocolLabel: String, reasonCode: Int) {
                val owner = socketUidResolver.resolveOwnerByUid(uid, latestAppRuleMap)
                logBlockedFlowWithCooldown(
                    appName = if (owner.uid > 0) owner.appName else "Browser / WebRTC",
                    packageName = if (owner.uid > 0) owner.packageName else "uid:$uid",
                    domain = domainOrIp,
                    queryType = protocolLabel,
                    blockReason = BlockReason.WEBRTC_STUN,
                    companyName = null,
                    trackerCategory = "WebRTC STUN Leak",
                    destPort = 3478
                )
            }
        }

        NativeEpollBridge.runNativeTunnel(
            tunFd = tunFd,
            stunBlock = settings.blockWebRtcStunEnabled && !settings.isPaymentSafeModeCurrentlyActive(),
            socks5Enabled = settings.isSocks5ActiveValid(),
            socksHost = settings.socks5Host,
            socksPort = settings.socks5Port,
            callbacks = callbacks
        )
    }

    private data class FastFlowVerdict(
        val owner: com.example.engine.ResolvedSocketOwner,
        val isAppAdBlockEnabled: Boolean,
        val allowedFastPath: Boolean
    )

    private fun computeFlowHashKey(
        proto: Int,
        srcPort: Int,
        dstPort: Int,
        dstIp: ByteArray
    ): Long {
        var h = (proto.toLong() shl 40) or ((srcPort.toLong() and 0xFFFFL) shl 24) or (dstPort.toLong() and 0xFFFFL)
        for (b in dstIp) {
            h = (h * 31L) xor (b.toLong() and 0xFFL)
        }
        return h
    }

    private fun dispatchDnsQuery(
        parsedDns: com.example.engine.ParsedDnsPacket,
        ipHeader: com.example.engine.IpPacketHeader,
        ownerUid: Int,
        ownerPkg: String,
        appLabel: String,
        hasInternetPermission: Boolean,
        ruleEngine: RuleEngine,
        writePacket: (ByteArray) -> Unit
    ) {
        val policy = activePolicy
        val settings = liveSettings
        val customRules = liveCustomRules
        val sysDnsSnapshot = systemDnsDetector.snapshot.value
        val isQuarantined = ownerPkg in policy.quarantinedPackages
        val isNetworkPolicyBlocked = ownerPkg in policy.networkPolicyBlockedPackages
        val isAppInternetBlocked = ownerPkg in policy.internetBlockedPackages
        val isAppAdBlockEnabled = ownerPkg !in policy.adBlockDisabledPackages
        val paymentSafeMode = settings.isPaymentSafeModeCurrentlyActive()
        val strictModeEffective = settings.strictTrackerBlocking ||
            settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN ||
            settings.protectionMode == ProtectionMode.PUBLIC_WIFI_GUARD
        val screenLockdown = isScreenOff.get() &&
            (settings.screenOffLockdownEnabled || settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN)

        if (isAppInternetBlocked) {
            val reason = when {
                isQuarantined -> BlockReason.QUARANTINE
                isNetworkPolicyBlocked -> BlockReason.NETWORK_POLICY
                else -> BlockReason.APP_FIREWALL
            }
            if (parsedDns.isTcp) {
                DnsPacketParser.buildTcpRstResponse(ipHeader)?.let(writePacket)
            } else {
                writePacket(DnsPacketParser.buildSinkholeDnsResponse(parsedDns, zeroIpAnswer = false))
            }
            recordAndNotify(appLabel, ownerPkg, parsedDns.domain, parsedDns.qTypeName, true, reason)
            return
        }

        // Allow Android OS / netd (UID < 10000) to resolve the system's configured Private DNS hostname
        // without hitting the browser DoH-bypass blocklist.
        val isSystemPrivateDnsHostLookup = ownerUid < 10000 &&
            !sysDnsSnapshot.privateDnsServerName.isNullOrBlank() &&
            parsedDns.domain.equals(sysDnsSnapshot.privateDnsServerName, ignoreCase = true)

        val domainVerdict = if (isSystemPrivateDnsHostLookup) {
            com.example.engine.DomainVerdict(
                domain = parsedDns.domain.lowercase(),
                blocked = false,
                blockReason = BlockReason.ALLOWED,
                matchedRule = "system_private_dns"
            )
        } else {
            ruleEngine.evaluateDomain(
                rawDomain = parsedDns.domain,
                customRules = customRules,
                strictMode = strictModeEffective,
                paymentSafeMode = paymentSafeMode,
                screenOffLockdown = screenLockdown
            )
        }

        if (isAppAdBlockEnabled && domainVerdict.blocked) {
            if (parsedDns.isTcp) {
                DnsPacketParser.buildTcpRstResponse(ipHeader)?.let(writePacket)
            } else {
                writePacket(DnsPacketParser.buildSinkholeDnsResponse(parsedDns, zeroIpAnswer = true))
            }
            recordAndNotify(
                appLabel, ownerPkg, domainVerdict.domain, parsedDns.qTypeName,
                true, domainVerdict.blockReason, domainVerdict.companyName, domainVerdict.trackerCategory
            )
            return
        }

        if (parsedDns.isTcp) {
            DnsPacketParser.buildTcpRstResponse(ipHeader)?.let(writePacket)
            return
        }

        val cacheKey = "${domainVerdict.domain}|${parsedDns.qType}"
        val cachedEntry = dnsCache[cacheKey]
        if (cachedEntry != null && System.currentTimeMillis() < cachedEntry.expiresAtMs) {
            val patchedPayload = DnsPacketParser.rewriteDnsTransactionId(cachedEntry.payload, parsedDns.transactionId)
            writePacket(DnsPacketParser.wrapDnsPayloadInUdpIp(parsedDns, patchedPayload))
            recordAndNotify(
                appLabel, ownerPkg, domainVerdict.domain, parsedDns.qTypeName,
                false, domainVerdict.blockReason, domainVerdict.companyName, domainVerdict.trackerCategory
            )
            return
        }

        if (!hasInternetPermission) {
            writePacket(DnsPacketParser.buildServFailDnsResponse(parsedDns))
            return
        }

        if (dnsInFlightSemaphore.tryAcquire()) {
            val refreshedSnapshot = if (sysDnsSnapshot.systemDnsServers.isEmpty() && sysDnsSnapshot.privateDnsServerName == null) {
                systemDnsDetector.refreshNow(excludedVirtualIps = activeSubnet.reservedIpSet())
            } else {
                sysDnsSnapshot
            }
            serviceScope.launch {
                try {
                    val upstreamReply = if (settings.isSocks5ActiveValid()) {
                        DnsPacketParser.forwardDnsViaSocks5(
                            dnsQueryPayload = parsedDns.rawDnsPayload,
                            socksHost = settings.socks5Host,
                            socksPort = settings.socks5Port,
                            protectTcpSocket = { sock -> protect(sock) }
                        )
                    } else {
                        when (val plan = SystemDnsDetector.resolveUpstreamPlan(settings, refreshedSnapshot)) {
                            is DnsUpstreamPlan.DoT -> {
                                val targetIps = if (plan.candidateIps.isNotEmpty()) {
                                    plan.candidateIps
                                } else {
                                    systemDnsDetector.resolveDotTargetIps(
                                        hostname = plan.sniHostname,
                                        protectUdpSocket = { ds -> protect(ds) }
                                    )
                                }
                                val dotReply = dotForwarder.forwardQuery(
                                    dnsQueryPayload = parsedDns.rawDnsPayload,
                                    sniHostname = plan.sniHostname,
                                    candidateIps = targetIps,
                                    protectSocket = { sock -> protect(sock) },
                                    preferIpv6 = (parsedDns.ipVersion == 6)
                                )
                                dotReply ?: if (plan.fallbackPlainDnsIps.isNotEmpty()) {
                                    DnsPacketParser.forwardDnsQueryWithFallback(
                                        dnsQueryPayload = parsedDns.rawDnsPayload,
                                        systemDnsServers = plan.fallbackPlainDnsIps,
                                        protectSocket = { sock -> protect(sock) },
                                        preferIpv6 = (parsedDns.ipVersion == 6)
                                    )
                                } else {
                                    null
                                }
                            }
                            is DnsUpstreamPlan.PlainUdp -> {
                                DnsPacketParser.forwardDnsQueryWithFallback(
                                    dnsQueryPayload = parsedDns.rawDnsPayload,
                                    systemDnsServers = plan.servers,
                                    protectSocket = { sock -> protect(sock) },
                                    preferIpv6 = (parsedDns.ipVersion == 6)
                                )
                            }
                        }
                    }
                    if (upstreamReply != null) {
                        val cnames = DnsPacketParser.extractCnameChain(upstreamReply)
                        val cnameVerdict = ruleEngine.evaluateCnameTargets(
                            queryDomain = parsedDns.domain,
                            cnameTargets = cnames,
                            customRules = customRules,
                            strictMode = strictModeEffective,
                            paymentSafeMode = paymentSafeMode
                        )
                        if (isAppAdBlockEnabled && cnameVerdict.blocked) {
                            writePacket(DnsPacketParser.rewriteDnsResponseAsBlocked(parsedDns, zeroIpAnswer = true))
                            recordAndNotify(
                                appLabel, ownerPkg, cnameVerdict.domain, parsedDns.qTypeName,
                                true, BlockReason.CNAME_CLOAK, cnameVerdict.companyName, cnameVerdict.trackerCategory
                            )
                        } else {
                            val rcode = upstreamReply[3].toInt() and 0x0F
                            if (rcode == 0) {
                                if (dnsCache.size >= 512) dnsCache.clear()
                                dnsCache[cacheKey] = CachedDnsEntry(upstreamReply, System.currentTimeMillis() + 60_000L)
                            }
                            writePacket(DnsPacketParser.wrapDnsPayloadInUdpIp(parsedDns, upstreamReply))
                            recordAndNotify(
                                appLabel, ownerPkg, domainVerdict.domain, parsedDns.qTypeName,
                                false, domainVerdict.blockReason, domainVerdict.companyName, domainVerdict.trackerCategory
                            )
                        }
                    } else {
                        writePacket(DnsPacketParser.buildServFailDnsResponse(parsedDns))
                    }
                } finally {
                    dnsInFlightSemaphore.release()
                }
            }
        } else {
            writePacket(DnsPacketParser.buildServFailDnsResponse(parsedDns))
        }
    }

    private suspend fun runPacketInspectionLoop(
        pfd: ParcelFileDescriptor,
        hasInternetPermission: Boolean,
        ruleEngine: RuleEngine
    ) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)
        val fastConntrackCache = HashMap<Long, FastFlowVerdict>(1024)
        var lastGeneration = conntrackGeneration.get()
        systemDnsDetector.refreshNow(excludedVirtualIps = activeSubnet.reservedIpSet())

        fun writePacketToTun(packet: ByteArray) {
            synchronized(tunWriteLock) {
                runCatching { output.write(packet) }
            }
        }

        val proxy = TunSessionProxy(
            protectSocket = { sock -> protect(sock) },
            protectDatagramSocket = { dsock -> protect(dsock) },
            writeToTun = ::writePacketToTun,
            getSettings = { liveSettings },
            getRuleEngine = { ruleEngine },
            getCustomRules = { liveCustomRules },
            isScreenOff = { isScreenOff.get() },
            onEventLog = ::recordAndNotify
        )
        tunProxy = proxy

        try {
            while (true) {
                val length = runCatching { input.read(buffer) }.getOrElse { -1 }
                if (length < 0) break
                if (length == 0) continue

                try {
                    val curGen = conntrackGeneration.get()
                    if (curGen != lastGeneration) {
                        fastConntrackCache.clear()
                        lastGeneration = curGen
                    }

                    val ipHeader = DnsPacketParser.extractIpHeader(buffer, length) ?: continue
                    if (ipHeader.protocol != DnsPacketParser.PROTO_TCP && ipHeader.protocol != DnsPacketParser.PROTO_UDP) {
                        continue
                    }

                    // 0. Fast-path check for already-verified established non-DNS 5-tuple flows
                    if (ipHeader.destPort != 53 && !(ipHeader.protocol == DnsPacketParser.PROTO_TCP && ipHeader.destPort == 80)) {
                        val flowKeyLong = computeFlowHashKey(ipHeader.protocol, ipHeader.sourcePort, ipHeader.destPort, ipHeader.destIp)
                        val cachedFlow = fastConntrackCache[flowKeyLong]
                        if (cachedFlow != null && cachedFlow.allowedFastPath) {
                            if (ipHeader.protocol == DnsPacketParser.PROTO_UDP) {
                                val settings = liveSettings
                                if (settings.blockWebRtcStunEnabled &&
                                    !settings.isPaymentSafeModeCurrentlyActive() &&
                                    StunPacketDetector.isStunPacket(ipHeader.destPort, buffer, length, ipHeader.headerLength)
                                ) {
                                    logBlockedFlowWithCooldown(
                                        cachedFlow.owner.appName, cachedFlow.owner.packageName, ipHeader.destIpString,
                                        "STUN:UDP/${ipHeader.destPort}", BlockReason.WEBRTC_STUN, null, "WebRTC STUN Leak", ipHeader.destPort
                                    )
                                    continue
                                }
                                proxy.handleUdpPacket(ipHeader, buffer, length)
                            } else {
                                proxy.handleTcpPacket(
                                    header = ipHeader,
                                    rawPacket = buffer,
                                    length = length,
                                    ownerPkg = cachedFlow.owner.packageName,
                                    appLabel = cachedFlow.owner.appName,
                                    isAppAdBlockEnabled = cachedFlow.isAppAdBlockEnabled
                                )
                            }
                            continue
                        }
                    }

                    val parsedDns = if (ipHeader.destPort == 53) {
                        DnsPacketParser.parseDnsQuery(buffer, length)
                    } else {
                        null
                    }

                    // Drop multicast, broadcast, loopback, or link-local chatter silently (except virtual DNS)
                    if (parsedDns == null && isNonRoutableDestination(ipHeader.destIp)) {
                        continue
                    }

                    val owner = socketUidResolver.resolveOwner(
                        srcIp = ipHeader.sourceIp,
                        srcPort = ipHeader.sourcePort,
                        dstIp = ipHeader.destIp,
                        dstPort = ipHeader.destPort,
                        protocol = ipHeader.protocol,
                        appRuleMap = latestAppRuleMap
                    )
                    val ownerPkg = owner.packageName
                    val appLabel = owner.appName

                    // 1. Check IPv4 / IPv6 DNS queries FIRST (UDP/TCP port 53)
                    if (parsedDns != null) {
                        dispatchDnsQuery(
                            parsedDns = parsedDns,
                            ipHeader = ipHeader,
                            ownerUid = owner.uid,
                            ownerPkg = ownerPkg,
                            appLabel = appLabel,
                            hasInternetPermission = hasInternetPermission,
                            ruleEngine = ruleEngine,
                            writePacket = ::writePacketToTun
                        )
                        continue
                    }

                    // TCP/53 SYN or control segment without DNS payload -> reset quickly so caller uses UDP/53
                    if (ipHeader.protocol == DnsPacketParser.PROTO_TCP && ipHeader.destPort == 53) {
                        DnsPacketParser.buildTcpRstResponse(ipHeader)?.let(::writePacketToTun)
                        continue
                    }

                    val settings = liveSettings
                    val policy = activePolicy
                    val networkType = currentNetworkTransport.get()
                    val isQuarantined = ownerPkg in policy.quarantinedPackages
                    val isNetworkPolicyBlocked = ownerPkg in policy.networkPolicyBlockedPackages
                    val isAppInternetBlocked = ownerPkg in policy.internetBlockedPackages
                    val isAppAdBlockEnabled = ownerPkg !in policy.adBlockDisabledPackages
                    val isBankingDisallowed = ownerPkg in policy.disallowedPackages
                    val paymentSafeMode = settings.isPaymentSafeModeCurrentlyActive()

                    // 2. WebRTC / STUN UDP Leak Drop (ports 3478/5349/19302 or STUN Magic Cookie 0x2112A442)
                    if (ipHeader.protocol == DnsPacketParser.PROTO_UDP &&
                        settings.blockWebRtcStunEnabled &&
                        !paymentSafeMode &&
                        !isBankingDisallowed &&
                        StunPacketDetector.isStunPacket(ipHeader.destPort, buffer, length, ipHeader.headerLength)
                    ) {
                        logBlockedFlowWithCooldown(
                            appName = appLabel,
                            packageName = ownerPkg,
                            domain = ipHeader.destIpString,
                            queryType = "STUN:UDP/${ipHeader.destPort}",
                            blockReason = BlockReason.WEBRTC_STUN,
                            companyName = null,
                            trackerCategory = "WebRTC STUN Leak",
                            destPort = ipHeader.destPort
                        )
                        continue
                    }

                    val publicWifiCleartextDrop = !isBankingDisallowed &&
                        !paymentSafeMode &&
                        (settings.protectionMode == ProtectionMode.PUBLIC_WIFI_GUARD ||
                            networkType == NetworkTransportType.PUBLIC_WIFI) &&
                        ipHeader.protocol == DnsPacketParser.PROTO_TCP &&
                        ipHeader.destPort == 80

                    // 3. Non-DNS Firewall, Public Wi-Fi Guard HTTP:80, DoT:853, DoH IP, Layer 4 CIDR IP Enforcement
                    if (publicWifiCleartextDrop) {
                        DnsPacketParser.buildTcpRstResponse(ipHeader)?.let(::writePacketToTun)
                        logBlockedFlowWithCooldown(
                            appName = appLabel,
                            packageName = ownerPkg,
                            domain = ipHeader.destIpString,
                            queryType = "HTTP:80",
                            blockReason = BlockReason.NETWORK_POLICY,
                            companyName = null,
                            trackerCategory = "Cleartext HTTP Dropped",
                            destPort = ipHeader.destPort
                        )
                        continue
                    }

                    val dnsSnap = systemDnsDetector.snapshot.value
                    val allowedDotIps = if (dnsSnap.privateDnsServerName != null) {
                        dnsSnap.resolvedPrivateDnsIpBytes
                    } else {
                        emptyList()
                    }
                    val ipVerdict = ruleEngine.evaluateDestinationIp(
                        destIpBytes = ipHeader.destIp,
                        destIpString = ipHeader.destIpString,
                        destPort = ipHeader.destPort,
                        blockPublicDnsBypass = settings.blockDoHBypassEnabled && !paymentSafeMode,
                        allowedDotServerIpBytes = allowedDotIps
                    )

                    if (isAppInternetBlocked || (isAppAdBlockEnabled && ipVerdict != null) || !hasInternetPermission) {
                        val reason = when {
                            isQuarantined -> BlockReason.QUARANTINE
                            isNetworkPolicyBlocked -> BlockReason.NETWORK_POLICY
                            isAppInternetBlocked -> BlockReason.APP_FIREWALL
                            ipVerdict != null -> ipVerdict.blockReason
                            else -> BlockReason.APP_FIREWALL
                        }
                        if (ipHeader.protocol == DnsPacketParser.PROTO_TCP) {
                            DnsPacketParser.buildTcpRstResponse(ipHeader)?.let(::writePacketToTun)
                        } else if (ipHeader.protocol == DnsPacketParser.PROTO_UDP) {
                            DnsPacketParser.buildIcmpPortUnreachable(buffer, length, ipHeader)?.let(::writePacketToTun)
                        }
                        logBlockedFlowWithCooldown(
                            appName = appLabel,
                            packageName = ownerPkg,
                            domain = ipHeader.destIpString,
                            queryType = when {
                                ipHeader.destPort == 853 -> "DoT"
                                ipHeader.protocol == DnsPacketParser.PROTO_UDP -> "UDP:${ipHeader.destPort}"
                                else -> "TCP:${ipHeader.destPort}"
                            },
                            blockReason = reason,
                            companyName = ipVerdict?.companyName,
                            trackerCategory = ipVerdict?.trackerCategory,
                            destPort = ipHeader.destPort
                        )
                        continue
                    }

                    // Cache verified allowed 5-tuple in conntrack fast path
                    if (ipHeader.destPort != 53 && owner.uid > 0) {
                        if (fastConntrackCache.size >= 2048) fastConntrackCache.clear()
                        val flowKeyLong = computeFlowHashKey(ipHeader.protocol, ipHeader.sourcePort, ipHeader.destPort, ipHeader.destIp)
                        fastConntrackCache[flowKeyLong] = FastFlowVerdict(
                            owner = owner,
                            isAppAdBlockEnabled = isAppAdBlockEnabled,
                            allowedFastPath = true
                        )
                    }

                    // 4. Allowed non-DNS TCP & UDP -> forward accurately through non-blocking NIO proxy
                    when (ipHeader.protocol) {
                        DnsPacketParser.PROTO_TCP -> proxy.handleTcpPacket(
                            header = ipHeader,
                            rawPacket = buffer,
                            length = length,
                            ownerPkg = ownerPkg,
                            appLabel = appLabel,
                            isAppAdBlockEnabled = isAppAdBlockEnabled
                        )
                        DnsPacketParser.PROTO_UDP -> proxy.handleUdpPacket(
                            header = ipHeader,
                            rawPacket = buffer,
                            length = length
                        )
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Throwable) {
                    // Ignore malformed packets or transient socket/DB glitches without dropping the VPN loop.
                }
            }
        } finally {
            if (tunProxy === proxy) tunProxy = null
            runCatching { proxy.close() }
        }
    }

    private fun isNonRoutableDestination(destIp: ByteArray): Boolean {
        if (destIp.size == 4) {
            val b0 = destIp[0].toInt() and 0xFF
            val b1 = destIp[1].toInt() and 0xFF
            val b2 = destIp[2].toInt() and 0xFF
            val b3 = destIp[3].toInt() and 0xFF
            if (b0 == 0 || b0 == 127) return true
            if ((b0 and 0xF0) == 224) return true // 224.0.0.0/4 multicast
            if (b0 == 255 && b1 == 255 && b2 == 255 && b3 == 255) return true // broadcast
            if (b0 == 169 && b1 == 254) return true // link-local
            return false
        }
        if (destIp.size == 16) {
            val b0 = destIp[0].toInt() and 0xFF
            val b1 = destIp[1].toInt() and 0xFF
            if (b0 == 0xFF) return true // ff00::/8 multicast
            if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return true // fe80::/10 link-local
            val isUnspecifiedOrLoopback = destIp.take(15).all { it.toInt() == 0 } &&
                (destIp[15].toInt() == 0 || destIp[15].toInt() == 1)
            return isUnspecifiedOrLoopback
        }
        return true
    }

    private fun logBlockedFlowWithCooldown(
        appName: String,
        packageName: String,
        domain: String,
        queryType: String,
        blockReason: BlockReason,
        companyName: String?,
        trackerCategory: String?,
        destPort: Int
    ) {
        val now = System.currentTimeMillis()
        val key = "$packageName|$domain:$destPort|${blockReason.name}"
        val prev = blockedFlowLogCooldown[key]
        if (prev != null && now - prev < 4_000L) return
        if (blockedFlowLogCooldown.size >= 512) {
            blockedFlowLogCooldown.clear()
        }
        blockedFlowLogCooldown[key] = now
        recordAndNotify(
            appName = appName,
            packageName = packageName,
            domain = domain,
            queryType = queryType,
            isBlocked = true,
            blockReason = blockReason,
            companyName = companyName,
            trackerCategory = trackerCategory
        )
    }

    private fun recordAndNotify(
        appName: String,
        packageName: String,
        domain: String,
        queryType: String,
        isBlocked: Boolean,
        blockReason: BlockReason,
        companyName: String? = null,
        trackerCategory: String? = null
    ) {
        if (isBlocked) {
            liveBlockedCounter.incrementAndGet()
            refreshNotification(force = false)
        }
        logChannel.trySend(
            PendingTrafficLog(
                appName = appName,
                packageName = packageName,
                domain = domain,
                queryType = queryType,
                isBlocked = isBlocked,
                blockReason = blockReason,
                companyName = companyName,
                trackerCategory = trackerCategory
            )
        )
    }

    private fun refreshNotification(force: Boolean) {
        val now = System.currentTimeMillis()
        val prev = lastNotificationUpdateMs.get()
        if (!force && now - prev < 1500L) return
        if (!lastNotificationUpdateMs.compareAndSet(prev, now)) return

        val settings = liveSettings
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val notification = buildNotification(
            settings = settings,
            blockedCount = liveBlockedCounter.get(),
            screenOffLockdown = settings.screenOffLockdownEnabled && isScreenOff.get(),
            networkType = currentNetworkTransport.get()
        )
        runCatching { manager.notify(NOTIFICATION_ID, notification) }
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.vpn_notification_channel_desc)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(
        settings: FirewallSettings,
        blockedCount: Long,
        screenOffLockdown: Boolean,
        networkType: NetworkTransportType
    ): Notification {
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val payToggleIntent = PendingIntent.getForegroundService(
            this,
            2,
            Intent(this, LocalFirewallVpnService::class.java).apply { action = ACTION_TOGGLE_PAYMENT_SAFE },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val pauseIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, LocalFirewallVpnService::class.java).apply { action = ACTION_PAUSE },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val safeModeActive = settings.isPaymentSafeModeCurrentlyActive()
        val titleText = if (safeModeActive) {
            "Leak Cordon Active · 3m Pay"
        } else {
            getString(R.string.vpn_notification_title)
        }
        val payActionLabel = if (safeModeActive) "End 3m Pay" else "3m Pay"

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle(titleText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openAppIntent)
            .addAction(
                R.drawable.ic_payment_tile,
                payActionLabel,
                payToggleIntent
            )
            .addAction(
                R.drawable.ic_shield_notification,
                "Pause",
                pauseIntent
            )
            .build()
    }

    private fun buildPausedNotification(settings: FirewallSettings): Notification {
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val payToggleIntent = PendingIntent.getForegroundService(
            this,
            2,
            Intent(this, LocalFirewallVpnService::class.java).apply { action = ACTION_TOGGLE_PAYMENT_SAFE },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val resumeIntent = PendingIntent.getForegroundService(
            this,
            3,
            Intent(this, LocalFirewallVpnService::class.java).apply { action = ACTION_START },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val safeModeActive = settings.isPaymentSafeModeCurrentlyActive()
        val titleText = if (safeModeActive) {
            "Leak Cordon Paused · 3m Pay"
        } else {
            getString(R.string.vpn_notification_paused_title)
        }
        val payActionLabel = if (safeModeActive) "End 3m Pay" else "3m Pay"

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle(titleText)
            .setOngoing(false)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openAppIntent)
            .addAction(
                R.drawable.ic_payment_tile,
                payActionLabel,
                payToggleIntent
            )
            .addAction(
                R.drawable.ic_shield_notification,
                "Resume",
                resumeIntent
            )
            .build()
    }
}
