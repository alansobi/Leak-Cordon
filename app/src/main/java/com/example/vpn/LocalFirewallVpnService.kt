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
import com.example.data.db.AppFirewallMode
import com.example.data.db.CustomDomainRuleEntity
import com.example.data.prefs.FirewallSettings
import com.example.data.repository.LeakCordonRepository
import com.example.engine.DnsPacketParser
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
        val customRules = repository.getCustomDomainRulesOnce()

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(1500)
            .addAddress(TUN_ADDRESS, 24)
            .addDnsServer(VIRTUAL_DNS)
            .addRoute(VIRTUAL_DNS, 32)
            .setBlocking(true)

        // Always exclude Leak Cordon itself from TUN inspection
        runCatching { builder.addDisallowedApplication(packageName) }

        // Exclude BYPASS apps and Banking Auto-Bypass apps so financial/UPI traffic is untouched
        appRules.forEach { rule ->
            val shouldBypass = rule.firewallMode == AppFirewallMode.BYPASS.name ||
                (rule.isBankingApp && (settings.bankingAutoBypass || settings.paymentBypassActive))
            if (shouldBypass) {
                runCatching { builder.addDisallowedApplication(rule.packageName) }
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

        val blockedPackages = appRules
            .filter { it.firewallMode == AppFirewallMode.BLOCKED.name }
            .map { it.packageName }
            .toSet()

        packetLoopJob = serviceScope.launch {
            runPacketInspectionLoop(
                pfd = pfd,
                blockedPackages = blockedPackages,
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
        blockedPackages: Set<String>,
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
                val ownerPkg = resolveOwnerPackage(cm, parsedDns)
                val appBlocked = ownerPkg in blockedPackages
                val verdict = TrackerBlocklistEngine.evaluateDomain(
                    rawDomain = parsedDns.domain,
                    customRules = customRules,
                    strictMode = strictMode
                )

                val action = when {
                    appBlocked || verdict.blocked -> "BLOCKED"
                    else -> "ALLOWED"
                }

                // Always respond with NXDOMAIN locally for sinkholed trackers or blocked apps
                val sinkholeReply = DnsPacketParser.buildSinkholeDnsResponse(parsedDns)
                runCatching { output.write(sinkholeReply) }

                repository.logDnsInspection(
                    domain = verdict.domain,
                    category = if (appBlocked && !verdict.blocked) "App Firewall" else verdict.category,
                    action = action,
                    packageName = ownerPkg,
                    queryType = parsedDns.qTypeName
                )
            }
        }
    }

    private fun resolveOwnerPackage(cm: ConnectivityManager?, dns: com.example.engine.ParsedDnsPacket): String {
        if (cm == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return "system"
        return runCatching {
            val srcAddr = java.net.InetAddress.getByAddress(dns.sourceIp)
            val dstAddr = java.net.InetAddress.getByAddress(dns.destIp)
            val uid = cm.getConnectionOwnerUid(
                OsConstants.IPPROTO_UDP,
                InetSocketAddress(srcAddr, dns.sourcePort),
                InetSocketAddress(dstAddr, dns.destPort)
            )
            if (uid > 0) {
                packageManager.getPackagesForUid(uid)?.firstOrNull() ?: "uid:$uid"
            } else {
                "system"
            }
        }.getOrDefault("system")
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
