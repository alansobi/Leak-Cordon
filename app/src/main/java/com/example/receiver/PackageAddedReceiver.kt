package com.example.receiver

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import com.example.FirewallApplication
import com.example.MainActivity
import com.example.R
import com.example.data.AppDatabase
import com.example.data.AppRuleEntity
import com.example.data.prefs.FirewallPreferences
import com.example.engine.BankingBypassManager
import com.example.vpn.LocalFirewallVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Intercepts newly installed applications (excluding updates) to quarantine untrusted apps
 * offline until the user explicitly taps "Allow Internet" or "Keep Blocked".
 */
class PackageAddedReceiver : BroadcastReceiver() {

    companion object {
        const val ACTION_QUARANTINE_ALLOW = "com.leakcordon.firewall.ACTION_QUARANTINE_ALLOW"
        const val ACTION_QUARANTINE_KEEP_BLOCKED = "com.leakcordon.firewall.ACTION_QUARANTINE_KEEP_BLOCKED"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
        const val EXTRA_NOTIFICATION_ID = "extra_notification_id"
    }

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val appContext = context.applicationContext

        when (action) {
            Intent.ACTION_PACKAGE_ADDED -> {
                if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
                val packageName = intent.data?.schemeSpecificPart?.takeIf { it.isNotBlank() } ?: return
                if (packageName == appContext.packageName) return

                val pendingResult = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        handleNewPackageInstalled(appContext, packageName)
                    } finally {
                        pendingResult.finish()
                    }
                }
            }

            ACTION_QUARANTINE_ALLOW -> {
                val packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME) ?: return
                val notifId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, packageName.hashCode())
                val pendingResult = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        val dao = AppDatabase.getInstance(appContext).firewallDao()
                        dao.updateQuarantined(packageName, quarantined = false)
                        dao.updateAllowWifi(packageName, allowWifi = true)
                        dao.updateAllowMobileData(packageName, allowMobileData = true)
                        cancelNotification(appContext, notifId)
                        reloadVpnIfRunning(appContext)
                    } finally {
                        pendingResult.finish()
                    }
                }
            }

            ACTION_QUARANTINE_KEEP_BLOCKED -> {
                val packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME) ?: return
                val notifId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, packageName.hashCode())
                val pendingResult = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        val dao = AppDatabase.getInstance(appContext).firewallDao()
                        dao.updateQuarantined(packageName, quarantined = true)
                        dao.updateAllowWifi(packageName, allowWifi = false)
                        dao.updateAllowMobileData(packageName, allowMobileData = false)
                        cancelNotification(appContext, notifId)
                    } finally {
                        pendingResult.finish()
                    }
                }
            }
        }
    }

    private suspend fun handleNewPackageInstalled(context: Context, packageName: String) {
        val bundle = FirewallApplication.getRuleBundle(context)
        val label = resolveAppLabel(context, packageName)
        val isBanking = BankingBypassManager.isBankingOrGovernmentApp(
            packageName = packageName,
            appLabel = label,
            allowlist = bundle.bankingPackages
        )

        val dao = AppDatabase.getInstance(context).firewallDao()
        if (isBanking) {
            dao.upsertAppRule(
                AppRuleEntity(
                    packageName = packageName,
                    appName = label,
                    isBypassedForBanking = true,
                    isInternetBlocked = false,
                    isAdBlockEnabled = false,
                    allowWifi = true,
                    allowMobileData = true,
                    blockWhenScreenOff = false,
                    isQuarantined = false
                )
            )
            reloadVpnIfRunning(context)
            return
        }

        dao.upsertAppRule(
            AppRuleEntity(
                packageName = packageName,
                appName = label,
                isBypassedForBanking = false,
                isInternetBlocked = false,
                isAdBlockEnabled = true,
                allowWifi = false,
                allowMobileData = false,
                blockWhenScreenOff = false,
                isQuarantined = true
            )
        )
        reloadVpnIfRunning(context)
        postQuarantineNotification(context, packageName, label)
    }

    private fun resolveAppLabel(context: Context, packageName: String): String {
        val pm = context.packageManager
        return runCatching {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }
            pm.getApplicationLabel(info).toString().trim().ifEmpty { packageName }
        }.getOrDefault(packageName)
    }

    private suspend fun reloadVpnIfRunning(context: Context) {
        val settings = FirewallPreferences(context).getSnapshot()
        if (settings.vpnCurrentlyRunning || settings.vpnDesiredEnabled) {
            val reloadIntent = Intent(context, LocalFirewallVpnService::class.java).apply {
                action = LocalFirewallVpnService.ACTION_RELOAD
            }
            runCatching { context.startService(reloadIntent) }
        }
    }

    private fun postQuarantineNotification(context: Context, packageName: String, appLabel: String) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val notifId = 3000 + (packageName.hashCode() and 0x0FFF)

        val openAppIntent = PendingIntent.getActivity(
            context,
            notifId,
            Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val allowIntent = PendingIntent.getBroadcast(
            context,
            notifId + 1,
            Intent(context, PackageAddedReceiver::class.java).apply {
                action = ACTION_QUARANTINE_ALLOW
                putExtra(EXTRA_PACKAGE_NAME, packageName)
                putExtra(EXTRA_NOTIFICATION_ID, notifId)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val keepBlockedIntent = PendingIntent.getBroadcast(
            context,
            notifId + 2,
            Intent(context, PackageAddedReceiver::class.java).apply {
                action = ACTION_QUARANTINE_KEEP_BLOCKED
                putExtra(EXTRA_PACKAGE_NAME, packageName)
                putExtra(EXTRA_NOTIFICATION_ID, notifId)
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val summary = "$appLabel ($packageName) is blocked from Wi-Fi and Mobile Data until approved."
        val notification = NotificationCompat.Builder(context, FirewallApplication.CHANNEL_ID_QUARANTINE)
            .setSmallIcon(R.drawable.ic_shield_notification)
            .setContentTitle("New App Quarantined: $appLabel")
            .setContentText(summary)
            .setStyle(NotificationCompat.BigTextStyle().bigText(summary))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openAppIntent)
            .addAction(R.drawable.ic_shield_notification, "Allow Internet", allowIntent)
            .addAction(R.drawable.ic_shield_notification, "Keep Blocked", keepBlockedIntent)
            .build()

        runCatching { manager.notify(notifId, notification) }
    }

    private fun cancelNotification(context: Context, notifId: Int) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        runCatching { manager.cancel(notifId) }
    }
}
