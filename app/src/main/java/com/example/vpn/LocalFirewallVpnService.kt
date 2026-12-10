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
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.example.FirewallApplication
import com.example.MainActivity
import com.example.R
import com.example.data.AppRuleEntity
import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity
import com.example.data.prefs.FirewallSettings
import com.example.data.repository.LeakCordonRepository
import com.example.engine.BankingBypassManager
import com.example.engine.DnsPacketParser
import com.example.engine.RuleEngine
import com.example.engine.ScreenGuardDetector
import com.example.engine.TunnelAppPolicy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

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

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var safeModeTimerJob: Job? = null

    private lateinit var repository: LeakCordonRepository
    private lateinit var screenGuardDetector: ScreenGuardDetector

    private val isScreenOff = AtomicBoolean(false)
    private val liveBlockedCounter = AtomicLong(0L)
    private val lastNotificationUpdateMs = AtomicLong(0L)

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    isScreenOff.set(true)
                    refreshNotification(force = true)
                }
                Intent.ACTION_SCREEN_ON -> {
                    isScreenOff.set(false)
                    refreshNotification(force = true)
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        repository = LeakCordonRepository(applicationContext)
        screenGuardDetector = ScreenGuardDetector(applicationContext)
        ensureNotificationChannel()

        val pm = getSystemService(PowerManager::class.java)
        isScreenOff.set(pm?.isInteractive == false)

        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        ContextCompat.registerReceiver(
            this,
            screenStateReceiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        screenGuardDetector.startMonitoring()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                serviceScope.launch {
                    repository.preferences.setVpnDesiredEnabled(false)
                    stopTunnel()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_RELOAD -> {
                serviceScope.launch {
                    val settings = repository.preferences.getSnapshot()
                    if (settings.vpnCurrentlyRunning || settings.vpnDesiredEnabled) {
                        restartTunnel(settings)
                    }
                }
                return START_STICKY
            }

            else -> {
                serviceScope.launch {
                    val settings = repository.preferences.getSnapshot()
                    startForegroundWithType(settings)
                    repository.preferences.setVpnDesiredEnabled(true)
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
        safeModeTimerJob?.cancel()
        packetLoopJob?.cancel()
        runCatching { unregisterReceiver(screenStateReceiver) }
        runCatching { screenGuardDetector.stopMonitoring() }
        runCatching { tunInterface?.close() }
        tunInterface = null
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startForegroundWithType(settings: FirewallSettings) {
        val notification = buildNotification(
            paymentSafeMode = settings.isPaymentSafeModeCurrentlyActive(),
            blockedCount = liveBlockedCounter.get(),
            screenOffLockdown = settings.screenOffLockdownEnabled && isScreenOff.get()
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private suspend fun restartTunnel(settings: FirewallSettings) {
        stopTunnelInternal()
        schedulePaymentSafeModeAutoRestore(settings)
        startForegroundWithType(settings)

        val ruleBundle = repository.getLocalRuleBundle()
        val ruleEngine = RuleEngine(ruleBundle)
        val appRules = repository.getAllAppRulesOnce()
        val appRuleMap = appRules.associateBy { it.packageName }
        val customRules = repository.getCustomDomainRulesOnce()

        val policy = BankingBypassManager.buildTunnelPolicy(
            selfPackage = packageName,
            appRules = appRules,
            allowlistPackages = ruleBundle.bankingPackages,
            settings = settings
        )

        val hasInternetPermission = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.INTERNET
        ) == PackageManager.PERMISSION_GRANTED

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(1500)
            .addAddress(TUN_IPV4, 24)
            .addDnsServer(VIRTUAL_DNS_V4)
            .addAddress(TUN_IPV6, 64)
            .addDnsServer(VIRTUAL_DNS_V6)
            .setBlocking(true)

        if (hasInternetPermission) {
            // Full dual-stack DNS/IP interception when upstream forwarding socket permission is present
            builder.addRoute("0.0.0.0", 0)
            builder.addRoute("::", 0)
        } else {
            // Zero-INTERNET offline architecture: intercept local DNS sinkhole + hardcoded ad CIDR ranges + public DNS bypass IPs
            builder.addRoute(VIRTUAL_DNS_V4, 32)
            builder.addRoute(VIRTUAL_DNS_V6, 128)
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
                    val prefix = if (ip.contains(':')) 128 else 32
                    runCatching { builder.addRoute(ip, prefix) }
                }
            }
        }

        BankingBypassManager.applyExclusionsToVpnBuilder(builder, policy)

        val pfd = runCatching { builder.establish() }.getOrNull()
        if (pfd == null) {
            repository.preferences.setVpnRunning(false)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        tunInterface = pfd
        repository.preferences.setVpnRunning(true)

        packetLoopJob = serviceScope.launch {
            runPacketInspectionLoop(
                pfd = pfd,
                hasInternetPermission = hasInternetPermission,
                ruleEngine = ruleEngine,
                appRuleMap = appRuleMap,
                policy = policy,
                customRules = customRules,
                settings = settings
            )
        }
    }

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

    private suspend fun stopTunnel() {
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
        settings: FirewallSettings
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

            val ipHeader = DnsPacketParser.extractIpHeader(buffer, length) ?: continue
            val ownerPkg = resolveOwnerPackage(
                cm = cm,
                srcIp = ipHeader.sourceIp,
                srcPort = ipHeader.sourcePort,
                dstIp = ipHeader.destIp,
                dstPort = ipHeader.destPort,
                protocol = ipHeader.protocol
            )
            val appLabel = appRuleMap[ownerPkg]?.appName ?: resolveAppLabel(ownerPkg)
            val isAppInternetBlocked = ownerPkg in policy.internetBlockedPackages
            val isAppAdBlockEnabled = ownerPkg !in policy.adBlockDisabledPackages
            val paymentSafeMode = settings.isPaymentSafeModeCurrentlyActive()
            val screenLockdown = settings.screenOffLockdownEnabled && isScreenOff.get()

            // 1. Check Layer 4 (Direct IP / DoT port 853 / Public DNS bypass) first
            val ipVerdict = ruleEngine.evaluateDestinationIp(
                destIpBytes = ipHeader.destIp,
                destIpString = ipHeader.destIpString,
                destPort = ipHeader.destPort,
                blockPublicDnsBypass = settings.blockDoHBypassEnabled && !paymentSafeMode
            )

            if (isAppInternetBlocked || (isAppAdBlockEnabled && ipVerdict != null)) {
                val reason = if (isAppInternetBlocked) BlockReason.APP_FIREWALL else ipVerdict!!.blockReason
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
                    blockReason = reason
                )
                continue
            }

            // 2. Check IPv4 / IPv6 DNS queries (UDP/TCP port 53)
            val parsedDns = DnsPacketParser.parseDnsQuery(buffer, length)
            if (parsedDns != null) {
                val domainVerdict = ruleEngine.evaluateDomain(
                    rawDomain = parsedDns.domain,
                    customRules = customRules,
                    strictMode = settings.strictTrackerBlocking,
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
                        blockReason = domainVerdict.blockReason
                    )
                    continue
                }

                // Allowed query: forward upstream when INTERNET permission is available and inspect CNAMEs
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
                            strictMode = settings.strictTrackerBlocking,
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
                                blockReason = BlockReason.CNAME_CLOAK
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
                                blockReason = domainVerdict.blockReason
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
                    blockReason = domainVerdict.blockReason
                )
            }
        }
    }

    private suspend fun recordAndNotify(
        appName: String,
        packageName: String,
        domain: String,
        queryType: String,
        isBlocked: Boolean,
        blockReason: BlockReason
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
            blockReason = blockReason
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
                paymentSafeMode = settings.isPaymentSafeModeCurrentlyActive(),
                blockedCount = liveBlockedCounter.get(),
                screenOffLockdown = settings.screenOffLockdownEnabled && isScreenOff.get()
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

    private fun resolveOwnerPackage(
        cm: ConnectivityManager?,
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        protocol: Int
    ): String {
        if (cm == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return "system"
        return runCatching {
            val srcAddr = java.net.InetAddress.getByAddress(srcIp)
            val dstAddr = java.net.InetAddress.getByAddress(dstIp)
            val uid = cm.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(srcAddr, srcPort),
                InetSocketAddress(dstAddr, dstPort)
            )
            if (uid > 0) {
                packageManager.getPackagesForUid(uid)?.firstOrNull() ?: "uid:$uid"
            } else {
                "system"
            }
        }.getOrDefault("system")
    }

    private fun resolveAppLabel(packageName: String): String {
        if (packageName == "system" || packageName.startsWith("uid:")) return "Android System"
        return runCatching {
            val appInfo = packageManager.getApplicationInfo(packageName, 0)
            packageManager.getApplicationLabel(appInfo).toString()
        }.getOrDefault(packageName)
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
        paymentSafeMode: Boolean,
        blockedCount: Long,
        screenOffLockdown: Boolean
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
            paymentSafeMode -> "Payment Safe Mode (3m)"
            screenOffLockdown -> "Strict Screen-Off Lockdown"
            else -> "4-Layer Ad & Tracker Cordon"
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
