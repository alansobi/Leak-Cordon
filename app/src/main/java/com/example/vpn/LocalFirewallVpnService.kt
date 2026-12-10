package com.example.vpn

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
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
import com.example.engine.DnsPacketParser
import com.example.engine.NetworkTransportType
import com.example.engine.RuleEngine
import com.example.engine.ScreenGuardDetector
import com.example.engine.SocketUidResolver
import com.example.engine.TunnelAppPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class LocalFirewallVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.leakcordon.firewall.ACTION_START"
        const val ACTION_STOP = "com.leakcordon.firewall.ACTION_STOP"
        const val ACTION_RELOAD = "com.leakcordon.firewall.ACTION_RELOAD"

        private const val CHANNEL_ID = FirewallApplication.CHANNEL_ID_VPN
        private const val NOTIFICATION_ID = 1001
        private const val TUN_IPV4 = "10.111.222.1"
        private const val VIRTUAL_DNS_V4 = "10.111.222.2"
        private const val TUN_IPV6 = "fd00:111:222::1"
        private const val VIRTUAL_DNS_V6 = "fd00:111:222::2"
    }

    private val serviceExceptionHandler = CoroutineExceptionHandler { _, _ ->
        runCatching { tunInterface?.close() }
        tunInterface = null
    }
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + serviceExceptionHandler)
    private val tunnelMutex = Mutex()
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var safeModeTimerJob: Job? = null
    private var settingsObserverJob: Job? = null

    private lateinit var repository: LeakCordonRepository
    private lateinit var screenGuardDetector: ScreenGuardDetector
    private lateinit var socketUidResolver: SocketUidResolver
    private lateinit var sharedRuleEngine: RuleEngine

    private val isScreenOff = AtomicBoolean(false)
    private val currentNetworkTransport = AtomicReference(NetworkTransportType.WIFI)
    private val liveBlockedCounter = AtomicLong(0L)
    private val lastNotificationUpdateMs = AtomicLong(0L)

    @Volatile
    private var liveSettings: FirewallSettings = FirewallSettings()

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    val changed = !isScreenOff.getAndSet(true)
                    if (changed) {
                        onDynamicEnvironmentChanged(rebuildTunnel = true)
                    }
                }
                Intent.ACTION_SCREEN_ON -> {
                    val changed = isScreenOff.getAndSet(false)
                    if (changed) {
                        onDynamicEnvironmentChanged(rebuildTunnel = true)
                    }
                }
            }
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val detected = classifyNetwork(networkCapabilities)
            val previous = currentNetworkTransport.getAndSet(detected)
            if (previous != detected) {
                serviceScope.launch {
                    repository.preferences.setCurrentNetworkTransport(detected.name)
                    onDynamicEnvironmentChanged(rebuildTunnel = true)
                }
            }
        }

        override fun onLost(network: Network) {
            val cm = getSystemService(ConnectivityManager::class.java)
            val activeCaps = cm?.activeNetwork?.let { cm.getNetworkCapabilities(it) }
            val detected = if (activeCaps != null) classifyNetwork(activeCaps) else NetworkTransportType.OTHER
            val previous = currentNetworkTransport.getAndSet(detected)
            if (previous != detected) {
                serviceScope.launch {
                    repository.preferences.setCurrentNetworkTransport(detected.name)
                    onDynamicEnvironmentChanged(rebuildTunnel = true)
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        repository = LeakCordonRepository(applicationContext)
        screenGuardDetector = ScreenGuardDetector(applicationContext)
        socketUidResolver = SocketUidResolver(applicationContext)
        sharedRuleEngine = FirewallApplication.getRuleEngine(applicationContext)
        ensureNotificationChannel()

        val pm = getSystemService(PowerManager::class.java)
        isScreenOff.set(runCatching { pm?.isInteractive == false }.getOrDefault(false))

        val cm = getSystemService(ConnectivityManager::class.java)
        val initialCaps = runCatching { cm?.activeNetwork?.let { cm.getNetworkCapabilities(it) } }.getOrNull()
        val initialTransport = if (initialCaps != null) classifyNetwork(initialCaps) else NetworkTransportType.WIFI
        currentNetworkTransport.set(initialTransport)
        runCatching { cm?.registerDefaultNetworkCallback(networkCallback) }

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

        settingsObserverJob = serviceScope.launch {
            repository.settingsFlow.collect { latest ->
                liveSettings = latest
                // Instant dynamic toggle without restarting the VPN tunnel:
                sharedRuleEngine.oemTelemetryEnabled =
                    latest.oemTelemetryBlockingEnabled || latest.protectionMode == ProtectionMode.STRICT_LOCKDOWN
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
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_RELOAD -> {
                // Promote to foreground synchronously in case caller used startForegroundService.
                startForegroundWithType(liveSettings)
                serviceScope.launch {
                    val settings = runCatching { repository.preferences.getSnapshot() }.getOrDefault(liveSettings)
                    liveSettings = settings
                    if (settings.vpnCurrentlyRunning || settings.vpnDesiredEnabled) {
                        restartTunnel(settings)
                    } else {
                        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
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
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        settingsObserverJob?.cancel()
        safeModeTimerJob?.cancel()
        packetLoopJob?.cancel()
        val cm = getSystemService(ConnectivityManager::class.java)
        runCatching { cm?.unregisterNetworkCallback(networkCallback) }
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
        schedulePaymentSafeModeAutoRestore(settings)
        startForegroundWithType(settings)

        val ruleBundle = repository.getLocalRuleBundle()
        sharedRuleEngine.oemTelemetryEnabled =
            settings.oemTelemetryBlockingEnabled || settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN

        val appRules = repository.getAllAppRulesOnce()
        val appRuleMap = appRules.associateBy { it.packageName }
        val customRules = repository.getCustomDomainRulesOnce()
        val networkType = currentNetworkTransport.get()

        val policy = BankingBypassManager.buildTunnelPolicy(
            selfPackage = packageName,
            appRules = appRules,
            allowlistPackages = ruleBundle.bankingPackages,
            settings = settings,
            networkType = networkType,
            isScreenOff = isScreenOff.get()
        )

        val hasInternetPermission = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.INTERNET
        ) == PackageManager.PERMISSION_GRANTED

        // Try dual-stack IPv4+IPv6 first; fall back to IPv4-only on IPv6-disabled kernels/carriers.
        val pfd = establishTunnel(
            includeIpv6 = true,
            hasInternetPermission = hasInternetPermission,
            settings = settings,
            ruleBundle = ruleBundle,
            policy = policy
        ) ?: establishTunnel(
            includeIpv6 = false,
            hasInternetPermission = hasInternetPermission,
            settings = settings,
            ruleBundle = ruleBundle,
            policy = policy
        )

        if (pfd == null) {
            runCatching { repository.preferences.setVpnRunning(false) }
            runCatching { repository.preferences.setVpnDesiredEnabled(false) }
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            stopSelf()
            return@withLock
        }

        tunInterface = pfd
        repository.preferences.setVpnRunning(true)

        packetLoopJob = serviceScope.launch {
            runPacketInspectionLoop(
                pfd = pfd,
                hasInternetPermission = hasInternetPermission,
                ruleEngine = sharedRuleEngine,
                appRuleMap = appRuleMap,
                policy = policy,
                customRules = customRules,
                networkType = networkType
            )
        }
    }

    private fun establishTunnel(
        includeIpv6: Boolean,
        hasInternetPermission: Boolean,
        settings: FirewallSettings,
        ruleBundle: com.example.engine.LocalRuleBundle,
        policy: TunnelAppPolicy
    ): ParcelFileDescriptor? = runCatching {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(1500)
            .addAddress(TUN_IPV4, 24)
            .addDnsServer(VIRTUAL_DNS_V4)
            .setBlocking(true)

        if (includeIpv6) {
            runCatching {
                builder.addAddress(TUN_IPV6, 64)
                builder.addDnsServer(VIRTUAL_DNS_V6)
            }
        }

        if (hasInternetPermission) {
            builder.addRoute("0.0.0.0", 0)
            if (includeIpv6) {
                runCatching { builder.addRoute("::", 0) }
            }
        } else {
            builder.addRoute(VIRTUAL_DNS_V4, 32)
            if (includeIpv6) {
                runCatching { builder.addRoute(VIRTUAL_DNS_V6, 128) }
            }
            ruleBundle.cidrAdRanges.forEach { cidr ->
                val parts = cidr.cidr.split('/')
                if (parts.size == 2) {
                    val prefix = parts[1].toIntOrNull()
                    if (prefix != null) {
                        runCatching { builder.addRoute(parts[0], prefix) }
                    }
                }
            }
            if (settings.blockDoHBypassEnabled) {
                RuleEngine.PUBLIC_DNS_BYPASS_IPS.forEach { ip ->
                    val isV6 = ip.contains(':')
                    if (!isV6 || includeIpv6) {
                        val prefix = if (isV6) 128 else 32
                        runCatching { builder.addRoute(ip, prefix) }
                    }
                }
            }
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
    }

    private fun stopTunnelInternal() {
        packetLoopJob?.cancel()
        packetLoopJob = null
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    private suspend fun runPacketInspectionLoop(
        pfd: ParcelFileDescriptor,
        hasInternetPermission: Boolean,
        ruleEngine: RuleEngine,
        appRuleMap: Map<String, AppRuleEntity>,
        policy: TunnelAppPolicy,
        customRules: List<CustomDomainRuleEntity>,
        networkType: NetworkTransportType
    ) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val systemDnsServers = resolveSystemDnsServers(cm)

        while (true) {
            val length = runCatching { input.read(buffer) }.getOrElse { -1 }
            if (length < 0) break
            if (length == 0) continue

            try {
                val ipHeader = DnsPacketParser.extractIpHeader(buffer, length) ?: continue
            val owner = socketUidResolver.resolveOwner(
                srcIp = ipHeader.sourceIp,
                srcPort = ipHeader.sourcePort,
                dstIp = ipHeader.destIp,
                dstPort = ipHeader.destPort,
                protocol = ipHeader.protocol,
                appRuleMap = appRuleMap
            )
            val ownerPkg = owner.packageName
            val appLabel = owner.appName

            val settings = liveSettings
            val isQuarantined = ownerPkg in policy.quarantinedPackages
            val isNetworkPolicyBlocked = ownerPkg in policy.networkPolicyBlockedPackages
            val isAppInternetBlocked = ownerPkg in policy.internetBlockedPackages
            val isAppAdBlockEnabled = ownerPkg !in policy.adBlockDisabledPackages
            val isBankingDisallowed = ownerPkg in policy.disallowedPackages
            val paymentSafeMode = settings.isPaymentSafeModeCurrentlyActive()
            val strictModeEffective = settings.strictTrackerBlocking ||
                settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN ||
                settings.protectionMode == ProtectionMode.PUBLIC_WIFI_GUARD
            val screenLockdown = isScreenOff.get() &&
                (settings.screenOffLockdownEnabled || settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN)
            val publicWifiCleartextDrop = !isBankingDisallowed &&
                !paymentSafeMode &&
                (settings.protectionMode == ProtectionMode.PUBLIC_WIFI_GUARD ||
                    networkType == NetworkTransportType.PUBLIC_WIFI) &&
                ipHeader.protocol == DnsPacketParser.PROTO_TCP &&
                ipHeader.destPort == 80

            // 0. Public Wi-Fi Guard: drop unencrypted HTTP (port 80) cleartext flows cleanly
            if (publicWifiCleartextDrop) {
                DnsPacketParser.buildTcpRstResponse(ipHeader)?.let { rst ->
                    runCatching { output.write(rst) }
                }
                recordAndNotify(
                    appName = appLabel,
                    packageName = ownerPkg,
                    domain = ipHeader.destIpString,
                    queryType = "HTTP:80",
                    isBlocked = true,
                    blockReason = BlockReason.NETWORK_POLICY,
                    trackerCategory = "Cleartext HTTP Dropped"
                )
                continue
            }

            // 1. Check Per-App Quarantine / Network Policy / Firewall + Layer 4 Direct IP / DoT
            val ipVerdict = ruleEngine.evaluateDestinationIp(
                destIpBytes = ipHeader.destIp,
                destIpString = ipHeader.destIpString,
                destPort = ipHeader.destPort,
                blockPublicDnsBypass = settings.blockDoHBypassEnabled && !paymentSafeMode
            )

            if (isAppInternetBlocked || (isAppAdBlockEnabled && ipVerdict != null)) {
                val reason = when {
                    isQuarantined -> BlockReason.QUARANTINE
                    isNetworkPolicyBlocked -> BlockReason.NETWORK_POLICY
                    isAppInternetBlocked -> BlockReason.APP_FIREWALL
                    else -> ipVerdict!!.blockReason
                }
                if (ipHeader.protocol == DnsPacketParser.PROTO_TCP) {
                    DnsPacketParser.buildTcpRstResponse(ipHeader)?.let { rst ->
                        runCatching { output.write(rst) }
                    }
                }
                recordAndNotify(
                    appName = appLabel,
                    packageName = ownerPkg,
                    domain = ipHeader.destIpString,
                    queryType = if (ipHeader.destPort == 853) "DoT" else "RAW_IP",
                    isBlocked = true,
                    blockReason = reason,
                    companyName = ipVerdict?.companyName,
                    trackerCategory = ipVerdict?.trackerCategory
                )
                continue
            }

            // 2. Check IPv4 / IPv6 DNS queries (UDP/TCP port 53)
            val parsedDns = DnsPacketParser.parseDnsQuery(buffer, length)
            if (parsedDns != null) {
                val domainVerdict = ruleEngine.evaluateDomain(
                    rawDomain = parsedDns.domain,
                    customRules = customRules,
                    strictMode = strictModeEffective,
                    paymentSafeMode = paymentSafeMode,
                    screenOffLockdown = screenLockdown
                )

                if (isAppAdBlockEnabled && domainVerdict.blocked) {
                    val sinkholeReply = DnsPacketParser.buildSinkholeDnsResponse(parsedDns, zeroIpAnswer = true)
                    runCatching { output.write(sinkholeReply) }
                    recordAndNotify(
                        appName = appLabel,
                        packageName = ownerPkg,
                        domain = domainVerdict.domain,
                        queryType = parsedDns.qTypeName,
                        isBlocked = true,
                        blockReason = domainVerdict.blockReason,
                        companyName = domainVerdict.companyName,
                        trackerCategory = domainVerdict.trackerCategory
                    )
                    continue
                }

                // Forward upstream when INTERNET permission is available and inspect CNAMEs
                if (hasInternetPermission && !parsedDns.isTcp) {
                    val upstreamReply = DnsPacketParser.forwardDnsQueryWithFallback(
                        dnsQueryPayload = parsedDns.rawDnsPayload,
                        systemDnsServers = systemDnsServers,
                        protectSocket = { sock -> protect(sock) }
                    )
                    if (upstreamReply != null) {
                        val cnames = DnsPacketParser.parseDnsResponseCnames(upstreamReply)
                        val cnameVerdict = ruleEngine.evaluateCnameTargets(
                            queryDomain = parsedDns.domain,
                            cnameTargets = cnames,
                            customRules = customRules,
                            strictMode = strictModeEffective,
                            paymentSafeMode = paymentSafeMode
                        )
                        if (isAppAdBlockEnabled && cnameVerdict.blocked) {
                            val sinkholeReply = DnsPacketParser.buildSinkholeDnsResponse(parsedDns, zeroIpAnswer = true)
                            runCatching { output.write(sinkholeReply) }
                            recordAndNotify(
                                appName = appLabel,
                                packageName = ownerPkg,
                                domain = cnameVerdict.domain,
                                queryType = parsedDns.qTypeName,
                                isBlocked = true,
                                blockReason = BlockReason.CNAME_CLOAK,
                                companyName = cnameVerdict.companyName,
                                trackerCategory = cnameVerdict.trackerCategory
                            )
                        } else {
                            val replyPacket = DnsPacketParser.wrapDnsPayloadInUdpIp(parsedDns, upstreamReply)
                            runCatching { output.write(replyPacket) }
                            recordAndNotify(
                                appName = appLabel,
                                packageName = ownerPkg,
                                domain = domainVerdict.domain,
                                queryType = parsedDns.qTypeName,
                                isBlocked = false,
                                blockReason = domainVerdict.blockReason,
                                companyName = domainVerdict.companyName,
                                trackerCategory = domainVerdict.trackerCategory
                            )
                        }
                        continue
                    }
                }

                // Offline sinkhole fallback when no INTERNET permission is declared
                val localReply = DnsPacketParser.buildSinkholeDnsResponse(parsedDns, zeroIpAnswer = true)
                runCatching { output.write(localReply) }
                recordAndNotify(
                    appName = appLabel,
                    packageName = ownerPkg,
                    domain = domainVerdict.domain,
                    queryType = parsedDns.qTypeName,
                    isBlocked = domainVerdict.blocked,
                    blockReason = domainVerdict.blockReason,
                    companyName = domainVerdict.companyName,
                    trackerCategory = domainVerdict.trackerCategory
                )
            }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                // Ignore malformed packets or transient socket/DB glitches without dropping the VPN loop.
            }
        }
    }

    private suspend fun recordAndNotify(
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
        repository.logTrafficEvent(
            appName = appName,
            packageName = packageName,
            domain = domain,
            queryType = queryType,
            isBlocked = isBlocked,
            blockReason = blockReason,
            companyName = companyName,
            trackerCategory = trackerCategory
        )
    }

    private fun refreshNotification(force: Boolean) {
        val now = System.currentTimeMillis()
        val prev = lastNotificationUpdateMs.get()
        if (!force && now - prev < 1500L) return
        if (!lastNotificationUpdateMs.compareAndSet(prev, now)) return

        serviceScope.launch {
            val settings = repository.preferences.getSnapshot()
            val manager = getSystemService(NotificationManager::class.java) ?: return@launch
            val notification = buildNotification(
                settings = settings,
                blockedCount = liveBlockedCounter.get(),
                screenOffLockdown = settings.screenOffLockdownEnabled && isScreenOff.get(),
                networkType = currentNetworkTransport.get()
            )
            runCatching { manager.notify(NOTIFICATION_ID, notification) }
        }
    }

    private fun resolveSystemDnsServers(cm: ConnectivityManager?): List<String> {
        if (cm == null) return emptyList()
        return runCatching {
            val active = cm.activeNetwork ?: return emptyList()
            val props = cm.getLinkProperties(active) ?: return emptyList()
            props.dnsServers.mapNotNull { it.hostAddress }
        }.getOrDefault(emptyList())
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

        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, LocalFirewallVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val statusMode = when {
            settings.isPaymentSafeModeCurrentlyActive() -> "Payment Safe Mode (3m)"
            settings.protectionMode == ProtectionMode.PUBLIC_WIFI_GUARD ||
                networkType == NetworkTransportType.PUBLIC_WIFI -> "Public Wi-Fi Guard"
            settings.protectionMode == ProtectionMode.STRICT_LOCKDOWN ||
                screenOffLockdown -> "Strict Lockdown"
            else -> "Balanced Cordon · ${networkType.name}"
        }

        val bodyText = "$statusMode · $blockedCount ads & trackers blocked locally"

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(bodyText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openAppIntent)
            .addAction(
                R.drawable.ic_shield_notification,
                "Pause Cordon",
                stopIntent
            )
            .build()
    }
}
