package com.example.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.R
import com.example.data.AppRuleEntity
import com.example.data.BlockReason
import com.example.data.CustomDomainRuleEntity
import com.example.data.prefs.FirewallSettings
import com.example.data.repository.LeakCordonRepository
import com.example.engine.DnsPacketParser
import com.example.engine.LocalRuleBundle
import com.example.engine.TrackerBlocklistEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress

class LocalFirewallVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.leakcordon.firewall.ACTION_START"
        const val ACTION_STOP = "com.leakcordon.firewall.ACTION_STOP"
        const val ACTION_RELOAD = "com.leakcordon.firewall.ACTION_RELOAD"

        private const val CHANNEL_ID = "leak_cordon_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val TUN_ADDRESS = "10.111.222.1"
        private const val VIRTUAL_DNS = "10.111.222.2"
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private lateinit var repository: LeakCordonRepository

    override fun onCreate() {
        super.onCreate()
        repository = LeakCordonRepository(applicationContext)
        ensureNotificationChannel()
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
                    startForegroundWithType(settings.paymentBypassActive)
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
        packetLoopJob?.cancel()
        runCatching { tunInterface?.close() }
        tunInterface = null
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startForegroundWithType(paymentBypassActive: Boolean) {
        val notification = buildNotification(paymentBypassActive)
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
        startForegroundWithType(settings.paymentBypassActive)

        val appRules = repository.getAllAppRulesOnce()
        val ruleMap = appRules.associateBy { it.packageName }
        val customRules = repository.getCustomDomainRulesOnce()
        val ruleBundle = repository.getLocalRuleBundle()

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(1500)
            .addAddress(TUN_ADDRESS, 24)
            .addDnsServer(VIRTUAL_DNS)
            .addRoute(VIRTUAL_DNS, 32)
            .setBlocking(true)

        // Exclude Leak Cordon itself
        runCatching { builder.addDisallowedApplication(packageName) }

        // Exclude banking/UPI/government apps & explicitly bypassed apps from TUN
        appRules.forEach { rule ->
            val shouldBypass = rule.isBypassedForBanking &&
                (settings.bankingAutoBypass || settings.paymentBypassActive)
            if (shouldBypass) {
                runCatching { builder.addDisallowedApplication(rule.packageName) }
            }
        }

        // Also disallow any package from banking_allowlist.json even before initial DB scan
        if (settings.bankingAutoBypass || settings.paymentBypassActive) {
            ruleBundle.bankingPackages.forEach { pkg ->
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }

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
                appRuleMap = ruleMap,
                ruleBundle = ruleBundle,
                customRules = customRules,
                strictMode = settings.strictTrackerBlocking
            )
        }
    }

    private suspend fun stopTunnel() {
        stopTunnelInternal()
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
        appRuleMap: Map<String, AppRuleEntity>,
        ruleBundle: LocalRuleBundle,
        customRules: List<CustomDomainRuleEntity>,
        strictMode: Boolean
    ) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

        while (true) {
            val length = runCatching { input.read(buffer) }.getOrElse { -1 }
            if (length < 0) break
            if (length == 0) continue

            val parsedDns = DnsPacketParser.parseIpv4UdpDnsQuery(buffer, length)
            if (parsedDns != null) {
                val ownerPkg = resolveOwnerPackage(cm, parsedDns.sourceIp, parsedDns.sourcePort, parsedDns.destIp, parsedDns.destPort, OsConstants.IPPROTO_UDP)
                val appRule = appRuleMap[ownerPkg]
                val appLabel = appRule?.appName ?: resolveAppLabel(ownerPkg)
                val isAppInternetBlocked = appRule?.isInternetBlocked == true
                val isAdBlockEnabled = appRule?.isAdBlockEnabled ?: true

                val verdict = TrackerBlocklistEngine.evaluateDomain(
                    rawDomain = parsedDns.domain,
                    ruleBundle = ruleBundle,
                    customRules = customRules,
                    strictMode = strictMode
                )

                val shouldBlock = isAppInternetBlocked || (isAdBlockEnabled && verdict.blocked)
                val reason = when {
                    isAppInternetBlocked -> BlockReason.APP_FIREWALL
                    !isAdBlockEnabled && verdict.blocked -> BlockReason.ALLOWED
                    else -> verdict.blockReason
                }

                val sinkholeReply = DnsPacketParser.buildSinkholeDnsResponse(parsedDns)
                runCatching { output.write(sinkholeReply) }

                repository.logTrafficEvent(
                    appName = appLabel,
                    packageName = ownerPkg,
                    domain = verdict.domain,
                    queryType = parsedDns.qTypeName,
                    isBlocked = shouldBlock,
                    blockReason = reason
                )
            } else {
                val ipHeader = DnsPacketParser.extractIpv4Header(buffer, length) ?: continue
                val ipVerdict = TrackerBlocklistEngine.evaluateRawIpPacket(
                    destIpBytes = ipHeader.destIp,
                    destIpString = ipHeader.destIpString,
                    ruleBundle = ruleBundle
                )
                if (ipVerdict != null) {
                    val ownerPkg = resolveOwnerPackage(
                        cm,
                        ipHeader.sourceIp,
                        ipHeader.sourcePort,
                        ipHeader.destIp,
                        ipHeader.destPort,
                        ipHeader.protocol
                    )
                    val appLabel = appRuleMap[ownerPkg]?.appName ?: resolveAppLabel(ownerPkg)
                    repository.logTrafficEvent(
                        appName = appLabel,
                        packageName = ownerPkg,
                        domain = ipVerdict.domain,
                        queryType = "RAW_IP",
                        isBlocked = true,
                        blockReason = BlockReason.IP_AD_RANGE
                    )
                }
            }
        }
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

    private fun buildNotification(paymentBypassActive: Boolean): Notification {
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

        val bodyText = if (paymentBypassActive) {
            getString(R.string.vpn_notification_bypass_text)
        } else {
            getString(R.string.vpn_notification_text)
        }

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
